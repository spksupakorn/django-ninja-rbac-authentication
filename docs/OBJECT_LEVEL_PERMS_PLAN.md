# Implementation Plan — Object-level permissions (ownership resolver)

อ้างอิง [ADR-0010](adr/0010-object-level-authorization.md) เรียงตาม dependency order + DoD ที่ verify ได้
วางบนโค้ดปัจจุบัน (global RBAC: perms ใน token + `require_permission` decorator; service คืน **DTO**;
`AdminService.update_user` มี field guard + `revoke_user`; `PermissionDenied` → 403 ที่ handler กลาง)

**เป้าหมาย**: เพิ่มแกน authz ที่สอง (ขึ้นกับ object เป้าหมาย) แบบ pluggable resolver, ส่งเฉพาะ
**ownership** — role `user` จัดการเฉพาะ record ของตัวเอง; admin (global) ยังทำได้ทุก object เหมือนเดิม

---

## O1 — Authorization framework (domain module)  → ADR-0010/0003
1. `apps/authz/authorization/__init__.py` — export `Authorizer`, `OwnerResolver`, `AuthorizationSubject`
2. `apps/authz/authorization/subject.py` — `AuthorizationSubject(Protocol)`: `user_id: int`,
   `permissions: frozenset[str]` (`runtime_checkable` ไม่จำเป็น). API `Principal` ตรง structurally อยู่แล้ว
   → **ไม่ import จาก `apps/authz/api`** (คง boundary ADR-0003)
3. `apps/authz/authorization/resolvers.py` — `Resolver(Protocol)`: `async def allows(subject, obj) -> bool`;
   `OwnerResolver` รับ `owner_id: Callable[[Any], int]` → `allows = (subject.user_id == owner_id(obj))`
   (pure, ไม่มี IO; `async` เพื่อ forward-compat กับ resolver ที่ต้อง DB)
4. `apps/authz/authorization/policy.py` — `Authorizer(registry: Mapping[str, Resolver])`:
   ```
   async def enforce(subject, code, obj, *, object_type):
       if code in subject.permissions: return              # global (admin) → any
       if f"{code}.self" in subject.permissions:           # self (user) → own only
           resolver = self._registry.get(object_type)
           if resolver is not None and await resolver.allows(subject, obj): return
       raise PermissionDenied()
   ```
   `object_type` ที่ไม่มีใน registry → **deny ปลอดภัย** (ไม่ throw KeyError)
5. `apps/authz/authorization/registry.py` — `default_authorizer()` คืน `Authorizer({"user": OwnerResolver(owner_id=lambda u: u.id)})`
   (owner_id ทำงานบน `UserDTO.id`)
- **DoD**: unit test `enforce` — global code ผ่าน object ใดก็ได้; `.self` + owner ผ่าน; `.self` + ไม่ใช่
  owner → `PermissionDenied`; ไม่มีทั้งคู่ → deny; `object_type` แปลก → deny (ไม่ crash);
  `OwnerResolver.allows` truth table; `mypy` ผ่าน (Protocol ตรง)

## O2 — Permission catalog + seed  → ADR-0010/0001
6. `apps/authz/permissions.py` — `PermissionCode` เพิ่ม `USER_READ_SELF = "user.read.self"`,
   `USER_UPDATE_SELF = "user.update.self"` (เข้า `PERMISSION_CATALOG` อัตโนมัติ)
7. `DEFAULT_ROLE_PERMISSIONS`: role `user` เปลี่ยนจาก `()` → `("user.read.self", "user.update.self")`;
   admin ยัง `= PERMISSION_CATALOG` (รวม `.self` ด้วย — ไม่มีผล เพราะ admin ผ่าน branch global ก่อน)
8. data migration `authz` — **additive**: `Permission.objects.get_or_create` 2 code ใหม่ +
   grant ให้ role `user` ผ่าน `RolePermission.get_or_create`; **ห้าม rename/ลบ** code เดิม (admin คง
   global code เดิม → ไม่ reseed) — idempotent, มี reverse ที่ลบเฉพาะ 2 code ใหม่
- **DoD**: migrate ผ่านบน Postgres; หลัง seed `user.permissions()` = `{user.read.self, user.update.self}`;
  `admin.permissions()` ยังครบ catalog เดิม + 2 ใหม่; re-run migration ไม่ error (idempotent)

## O3 — Service integration + field guard  → ADR-0010/0003/0007
9. `AdminService.__init__` รับ `authorizer: Authorizer | None = None` → `default_authorizer()`
10. เมธอด self-aware ใหม่ (แยกจาก admin path เดิมที่ **ไม่แตะ**):
    - `read_user(*, subject, user_id) -> UserDTO`: โหลด user (`get_user` เดิม, 404 ถ้าไม่มี) →
      `await authorizer.enforce(subject, "user.read", user, object_type="user")` → คืน DTO; ถ้า subject
      ไม่มี global code และ ownership deny ให้ map เป็น 404 เพื่อไม่ enumerate user id
    - `update_own_or_any(*, subject, user_id, email, password, is_active, context) -> UserDTO`:
      โหลด user → `enforce(subject, "user.update", user, object_type="user")`;
      **field guard**: ถ้า `"user.update" not in subject.permissions` (มาทาง `.self`) และ
      `is_active is not None` → `raise PermissionDenied()` (self ห้ามแตะ `is_active`) →
      จากนั้น delegate logic เขียนจริง/audit ไป `update_user` เดิม (คง `revoke_user` เมื่อ
      `is_active=False`, audit `USER_UPDATE` เดิม)
11. `enforce` ต้องเรียก **หลังโหลด object** (ไม่ double-load) และ **ก่อน** write ใด ๆ
- **DoD**: unit test service (async, `transaction=True`) — subject global อ่าน/แก้ user คนอื่นได้;
  subject self อ่าน/แก้ **ตัวเอง** ได้ (email/password); subject self แตะ user อื่น → 404 (ไม่ enumerate);
  subject self ส่ง `is_active` → `PermissionDenied`; แก้สำเร็จยัง audit `user.update` เหมือนเดิม

## O4 — Endpoint `/v1/users/{user_id}`  → ADR-0010/0003
12. router ใหม่ `apps/authz/api/routers/users.py` (`tags=["users"]`), mount ที่ `/v1/users` ใน API root
13. `GET /{user_id}` (`auth=JWTAuth()`): `subject = _principal(request)` (Principal → ตรง Protocol) →
    `AdminService().read_user(subject=subject, user_id=user_id)` → `UserOut`
14. `PATCH /{user_id}` (`auth=JWTAuth()`): schema `UserUpdateIn` เดิม (มี `is_active`) แต่ **service**
    ปฏิเสธ `is_active` จาก self (O3) → `update_own_or_any(...)` → `UserOut`
    - **ไม่ใส่** `@require_permission` (ใช้ `JWTAuth()` อย่างเดียว — capability ที่ผ่านได้เป็น dynamic;
      `enforce` เป็น source of truth เดียว)
15. `/v1/admin/users/*` เดิม **ไม่แตะ**; ยืนยัน OpenAPI (`/api/docs`) แสดง 2 endpoint ใหม่แยก tag
- **DoD**: e2e — admin `GET/PATCH /v1/users/{anyone}` 200; `user` `GET/PATCH /v1/users/{own_id}` 200
  (แก้ email/password); `user` แตะ `{other_id}` หรือ id ที่ไม่มี → 404; `user` PATCH ส่ง `is_active` → 403;
  ไม่มี token → 401

## O5 — Tests, coverage, docs
16. coverage: `apps.authz.authorization` ≥ 90% (policy/resolvers/registry); เพิ่มเคส composition +
    unknown object_type + field-guard เข้า suite service/endpoint
17. factory/fixtures: helper สร้าง principal (global vs self) ใน test; ใช้ `UserFactory` + seed role `user`
18. README: หัวข้อ "Object-level permissions" (แนวคิด global-bypass, `.self` code, self ห้ามแตะ
    `is_active`, endpoint `/v1/users/{id}`) + glossary (`object-level-perm`, `ownership-resolver`);
    ADR index เพิ่มแถว 0010; ยืนยัน `docker compose` + CI เขียว
- **DoD**: `ruff`/`mypy`/`pytest --cov` เขียว; e2e object-level ครบ; docs ตรงโค้ด + ADR-0010

---

## ลำดับ dependency
```
O1 → O2 → O3 → O4 → O5
   (O1 = framework ต้องมาก่อน; O3 ต้องมี Authorizer + `.self` code ใน seed; O4 ต้องมี service self-aware)
```

## จุดเสี่ยงที่ต้องเฝ้า
- **enforce หลังโหลด object เท่านั้น**: อย่าเช็คก่อนรู้ owner; และเรียก **ก่อน write** — ไม่งั้น self
  เขียนสำเร็จแล้วค่อย deny = mutate หลุด
- **field guard ≠ object guard**: `enforce` ตอบแค่ "แตะ object นี้ได้ไหม"; การจำกัด `is_active`/role
  เป็น logic แยก — field ใหม่ที่เพิ่มใน schema ต้องถาม "self เขียนได้ไหม" ทุกครั้ง (ค่าเริ่ม = ไม่ได้)
- **ห้าม rename code เดิม**: `user.update` ต้องคง global; migration additive เท่านั้น ไม่งั้น admin
  reseed/พังทันที deploy (ADR-0010)
- **object_type ไม่รู้จัก = deny**: registry.get → None → `PermissionDenied` (fail-closed) ไม่ใช่ KeyError
- **layering**: `authorization/` ห้าม import จาก `apps/authz/api`; service depend แค่ `AuthorizationSubject`
  Protocol (import-linter ควรครอบถ้ามี contract อยู่)
- **staleness เดิมยังอยู่**: subject.permissions มาจาก token → เปลี่ยน role แล้ว perms ใหม่มีผลใน ≤15m
  (ADR-0002) — object-level ไม่ได้ทำให้สดขึ้น

## นอก scope (Phase ถัดไป)
per-object ACL/sharing grant table (`ObjectPermission`, = resolver ตัวถัดไป) · relationship/
org-scoped resolver · audit ของ authorization **denial** (ตอนนี้แค่ 403) · object-level บน role/
audit resource · `user.delete.self` (self account deletion) · caching owner lookup เมื่อ resolver ต้อง DB
