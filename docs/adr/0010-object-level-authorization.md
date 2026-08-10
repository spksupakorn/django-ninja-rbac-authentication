# ADR 0010 — Object-level authorization (resolver framework)

- สถานะ: Accepted
- วันที่: 2026-08-10

## Context

RBAC Phase 1 เป็น **global permission** ล้วน ๆ — permission code (`resource.action`) ถูกฝังใน
access token (`request.auth.permissions`) แล้วบังคับด้วย `require_permission(code)` ที่เป็น
decorator ระดับ API เช็ค "มี code นี้ไหม" อย่างเดียว **ไม่สนว่ากำลังแตะ object ไหน**

ผลคือสิทธิ์เป็น all-or-nothing ต่อทั้ง resource: ใครมี `user.update` = แก้ได้ **ทุก** user;
ใครไม่มี = แก้ไม่ได้เลยแม้แต่ record ของตัวเอง นี่กันไม่ได้เคสพื้นฐานของ multi-tenant/self-service —
"ผู้ใช้จัดการเฉพาะ object ที่เป็นของตัวเอง" (own record, ในอนาคตคือ resource ที่ถูก share ให้)

ต้องการเพิ่ม **แกน authorization ที่สอง**: การตัดสินใจขึ้นกับ *object เป้าหมาย* ไม่ใช่แค่ capability
ระดับ global — โดย **ไม่ทำลาย** โมเดล stateless เดิม (perms อยู่ใน token) และไม่พัง contract
ของ layered architecture (ADR-0003)

## Decision

**เพิ่ม framework แบบ pluggable resolver** ที่ layer domain (`apps/authz/authorization/`) ใต้ service
— ไม่ import จาก `apps/authz/api` (คง boundary ADR-0003) — ส่ง Phase นี้ **เฉพาะ ownership resolver**
(per-object ACL/sharing = resolver ตัวถัดไป, นอก scope)

**1. เช็คที่ service layer หลังโหลด object แล้ว** (ไม่ใช่ decorator ที่ API)
เพราะ object-check ต้องมี *ตัว object จริง* ซึ่งมาจาก async repository; service โหลด object อยู่แล้ว
(`get_user`) → เรียก `authorizer.enforce(...)` ต่อทันที ไม่ต้อง double-load, unit-test ง่าย,
async/repo อยู่ในชั้นที่ถูกต้อง `require_permission` ยังอยู่เป็น **coarse gate** ที่ API เหมือนเดิม

**2. Subject เป็น Protocol ไม่ใช่ API `Principal`**
`AuthorizationSubject` (`user_id: int`, `permissions: frozenset[str]`) เป็น Protocol ที่ API
`Principal` **structurally** ตรงอยู่แล้ว → router ส่ง `request.auth` เข้ามาตรง ๆ แต่ service depend
แค่ Protocol (ไม่รู้จัก API layer)

**3. Resolver เป็น async**
`Resolver.allows(subject, obj) -> bool` เป็น `async` เพื่อให้ resolver อนาคต (ACL/DB, relationship)
เสียบได้โดยไม่แตะ signature ของ `enforce`; `OwnerResolver` ตอนนี้เป็นแค่การเทียบ
`subject.user_id == owner_id(obj)` (pure, ไม่มี IO) — `owner_id` เป็น callable เล็ก ๆ ต่อ object type
(`user` → `dto.id`) ทำงานบน **DTO** ที่ service คืน (ไม่ใช่ model instance)

**4. Composition: global perm bypass resolver** (สำคัญสุด — backward compatible)

```
async def enforce(subject, code, obj, object_type):
    if code in subject.permissions:                 # ถือ global code (admin) → object ใดก็ได้
        return
    self_code = f"{code}.self"
    if self_code in subject.permissions:            # ถือ self capability (user) → เฉพาะของตัวเอง
        if await registry[object_type].allows(subject, obj):
            return
    raise PermissionDenied()
```

| role | perm ที่ถือ | ผลกับ object |
|------|-----------|--------------|
| **admin** | `user.update` (global, เดิม) | branch แรกผ่าน → **ทุก** user (พฤติกรรมเดิม ไม่เปลี่ยน) |
| **user** | `user.update.self` (ใหม่) | ต้องผ่าน resolver → **เฉพาะ** record ของตัวเอง มิฉะนั้น 403 |
| อื่น ๆ | ไม่มีทั้งคู่ | 403 |

บน `/v1/users/{id}` service จะ map ownership denial ของ subject ที่ไม่มี global code เป็น `404` เช่นเดียวกับ
record ที่ไม่มีอยู่จริง เพื่อไม่ให้ authenticated user ใช้ความต่างระหว่าง 403/404 enumerate user id. ข้อจำกัด
field-level เช่น self caller ส่ง `is_active` ยังคงตอบ `403` เพราะยืนยันได้แล้วว่า caller แตะ object ของตนเองได้

- ตั้งใจ **ไม่ rename** `user.update` → `user.update.any`: code เดิมคง "global" ต่อไป → admin
  ไม่ต้อง reseed, migration เก่าไม่ถูกแตะ, deploy แล้ว behavior admin เท่าเดิมเป๊ะ
- เพิ่ม catalog code ใหม่แค่ `user.read.self`, `user.update.self` → seed ให้ role `user` และ
  `admin` เพื่อให้ admin มี `PERMISSION_CATALOG` ครบถ้วน; admin ยังผ่าน global branch ก่อนเสมอ
  จึงไม่มีผลต่อ behavior เดิม

**5. Field-level guard บน self-update** (กัน privilege escalation)
"แก้ของตัวเอง" ต้อง **ไม่** กลายเป็นทางยกสิทธิ์: self-updater แก้ได้แค่ `email`/`password`;
`is_active` และการ assign role คง **admin-only** — service ปฏิเสธ `is_active` จาก caller ที่ผ่านมา
ทาง self-capability (ไม่มี global code)

**Surface แรก**: router ใหม่ `GET`/`PATCH /v1/users/{user_id}` (`auth=JWTAuth()` เท่านั้น —
`enforce()` เป็น source of truth เดียว เพราะเซ็ต capability ที่ผ่านได้เป็น dynamic: global *หรือ* self)
— แยกจาก `/v1/admin/users/*` เดิมที่ **ไม่แตะ**

## Consequences

- (+) ปลดล็อก self-service/ownership โดย **ไม่** เพิ่ม DB lookup ต่อ request (owner มาจาก object ที่
  service โหลดอยู่แล้ว) และ **ไม่** ทำลาย stateless token model
- (+) backward compatible เต็มตัว: admin ไม่ต้อง reseed, `/v1/admin/*` เดิมไม่เปลี่ยน, เพิ่มแค่ 2
  permission row + 1 router
- (+) extensible: ACL/sharing, relationship-based, org-scoped = แค่ลงทะเบียน resolver ใหม่ต่อ
  `object_type` โดย `enforce` signature ไม่เปลี่ยน (resolver เป็น async รองรับ DB ได้)
- (+) layering สะอาด: service depend แค่ Protocol, ไม่รู้จัก API `Principal`
- (−) enforcement ของ object-level อยู่ที่ **service ไม่ใช่ decorator** → อ่าน endpoint เผิน ๆ ไม่เห็น
  ว่ามี authz (ไม่มี `@require_permission` บรรทัดบน view); ต้องพึ่ง convention + test ครอบ
- (−) coarse gate หายจาก 2 endpoint นี้ (ใช้ `JWTAuth()` อย่างเดียว) → authenticated user ที่ไม่มี
  capability เลย ยัง "เข้าถึง service" ก่อนโดน `enforce` ปฏิเสธ (404 เพื่อปิด enumeration) — ยอมรับได้
  แม้ต้องโหลด object ก่อน deny
- (−) field-guard บน self-update เป็น logic แยกจาก `enforce` (object-can-act ≠ field-can-write) →
  ต้องระวังไม่ให้ field ใหม่ ๆ รั่วเข้า self path

## Alternatives considered

- **per-object ACL grant table ตั้งแต่แรก** (`ObjectPermission(user, code, type, id)`): ยืดหยุ่นสุด
  (sharing) แต่เพิ่ม DB lookup ต่อ request (perms ไม่อยู่ใน token ล้วน ๆ) + ต้องจัดการ cache/
  invalidation → เกินความจำเป็น Phase นี้ → เลื่อน (เป็น resolver ตัวถัดไปบน framework เดียวกัน)
- **decorator ระดับ API ที่โหลด object เอง** (`require_object_permission(code, resolver)`): declarative
  และ symmetric กับ `require_permission` แต่ double-load object (guard + view) และดัน async ORM
  เข้า API layer → ปฏิเสธ (เลือก service-layer)
- **rename เป็น `.any`/`.own` สองโค้ดชัด ๆ**: auditable ดี แต่ต้อง migrate admin
  `user.update` → `user.update.any` + reseed ทุก role → เสี่ยงกว่า, ไม่ backward compatible →
  ปฏิเสธ (คง global code เดิม + เติม `.self`)
- **object check เป็น predicate ล้วนไม่มี capability gate**: ให้ใครก็ได้ผ่าน resolver บน object ตัวเอง
  โดยไม่ต้องมี grant → เสีย auditability/least-privilege (role `user` ควรถูก **grant** สิทธิ์ self
  อย่างชัดเจน) → ปฏิเสธ (คง `.self` เป็น capability ที่ต้อง seed)
- **/me เป็น surface**: object = ตัวผู้เรียกเสมอ → resolver จริงเท่ากับ true เสมอ, ไม่ได้ทดสอบ
  deny-path → ปฏิเสธ (เลือก `/v1/users/{id}` ที่ address ด้วย id)

## Related

[[object-level-perm]] · [[ownership-resolver]] · [[authorization-subject]] ·
ADR-0001 (RBAC role→permission) · ADR-0002 (perms ใน token, staleness ≤15m) · ADR-0003 (layered
API/Service/Repository) · ADR-0007 (audit)
