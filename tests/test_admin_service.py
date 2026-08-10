import pytest

from apps.accounts.models import User
from apps.accounts.services.admin import AdminService
from apps.audit.actions import AuditAction
from apps.audit.context import AuditContext
from apps.audit.models import AuditLog
from apps.authz.models import Role
from apps.authz.security.passwords import verify_password
from apps.common.exceptions import EmailAlreadyExists, PermissionDenied, ResourceNotFound

CONTEXT = AuditContext(actor_id=1, actor_email="admin@example.com")


class Subject:
    def __init__(self, user_id: int, permissions: frozenset[str]) -> None:
        self.user_id = user_id
        self.permissions = permissions


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_admin_service_updates_user_and_keeps_empty_patch_idempotent() -> None:
    await Role.objects.aget_or_create(name="user")
    service = AdminService()
    user = await service.create_user(
        email="before@example.com", password="password123", context=CONTEXT
    )

    updated = await service.update_user(
        user_id=user.id,
        email="After@Example.com",
        password="new-password123",
        is_active=False,
        context=CONTEXT,
    )
    unchanged = await service.update_user(user_id=user.id, context=CONTEXT)

    assert updated.email == "after@example.com"
    assert not updated.is_active
    stored_user = await User.objects.aget(id=updated.id)
    assert await verify_password("new-password123", stored_user.password)
    assert unchanged.id == user.id

    # Password changes are auditable by field name, but the value never persists.
    audit = await AuditLog.objects.aget(action=AuditAction.USER_UPDATE)
    assert audit.metadata == {"changed_fields": ["email", "is_active", "password"]}
    assert "new-password123" not in str(audit.metadata)
    assert stored_user.password not in str(audit.metadata)


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_admin_service_translates_missing_resources_and_duplicate_email() -> None:
    await Role.objects.aget_or_create(name="user")
    service = AdminService()
    first = await service.create_user(
        email="first@example.com", password="password123", context=CONTEXT
    )
    second = await service.create_user(
        email="second@example.com", password="password123", context=CONTEXT
    )

    with pytest.raises(EmailAlreadyExists):
        await service.update_user(user_id=second.id, email=first.email, context=CONTEXT)
    with pytest.raises(ResourceNotFound):
        await service.get_user(999_999)
    with pytest.raises(ResourceNotFound):
        await service.update_user(user_id=999_999, is_active=False, context=CONTEXT)
    with pytest.raises(ResourceNotFound):
        await service.delete_user(999_999, context=CONTEXT)
    with pytest.raises(ResourceNotFound):
        await service.assign_role(user_id=999_999, role_id=1, context=CONTEXT)
    with pytest.raises(ResourceNotFound):
        await service.assign_role(user_id=first.id, role_id=999_999, context=CONTEXT)


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_self_service_user_access_enforces_ownership_and_field_guards() -> None:
    await Role.objects.aget_or_create(name="user")
    service = AdminService()
    owner = await service.create_user(
        email="owner@example.com", password="password123", context=CONTEXT
    )
    other = await service.create_user(
        email="other@example.com", password="password123", context=CONTEXT
    )
    self_subject = Subject(owner.id, frozenset({"user.read.self", "user.update.self"}))
    global_subject = Subject(999, frozenset({"user.read", "user.update"}))

    assert (await service.read_user(subject=self_subject, user_id=owner.id)).id == owner.id
    assert (await service.read_user(subject=global_subject, user_id=other.id)).id == other.id
    updated = await service.update_own_or_any(
        subject=self_subject,
        user_id=owner.id,
        email="renamed@example.com",
        password="new-password123",
        context=CONTEXT,
    )
    assert updated.email == "renamed@example.com"
    assert (await service.update_own_or_any(
        subject=global_subject,
        user_id=other.id,
        is_active=False,
        context=CONTEXT,
    )).is_active is False
    audit = await AuditLog.objects.aget(action=AuditAction.USER_UPDATE, target_id=str(owner.id))
    assert audit.metadata == {"changed_fields": ["email", "password"]}

    with pytest.raises(ResourceNotFound):
        await service.read_user(subject=self_subject, user_id=other.id)
    with pytest.raises(ResourceNotFound):
        await service.update_own_or_any(
            subject=self_subject,
            user_id=other.id,
            email="blocked@example.com",
            context=CONTEXT,
        )
    with pytest.raises(PermissionDenied):
        await service.update_own_or_any(
            subject=self_subject,
            user_id=owner.id,
            is_active=False,
            context=CONTEXT,
        )
