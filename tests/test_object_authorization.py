from dataclasses import dataclass

import pytest

from apps.authz.authorization.policy import Authorizer
from apps.authz.authorization.registry import default_authorizer
from apps.authz.authorization.resolvers import OwnerResolver
from apps.common.exceptions import PermissionDenied


@dataclass(frozen=True)
class Subject:
    user_id: int
    permissions: frozenset[str]


@dataclass(frozen=True)
class ObjectWithOwner:
    owner_id: int


@dataclass(frozen=True)
class UserObject:
    id: int


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("subject_id", "owner_id", "expected"),
    [(1, 1, True), (1, 2, False)],
)
async def test_owner_resolver_allows_only_the_owner(
    subject_id: int, owner_id: int, expected: bool
) -> None:
    resolver = OwnerResolver(owner_id=lambda obj: obj.owner_id)

    result = await resolver.allows(Subject(subject_id, frozenset()), ObjectWithOwner(owner_id))

    assert result is expected


@pytest.mark.asyncio
async def test_global_permission_bypasses_object_resolver() -> None:
    authorizer = Authorizer({"user": OwnerResolver(owner_id=lambda obj: obj.id)})

    await authorizer.enforce(
        Subject(user_id=1, permissions=frozenset({"user.update"})),
        "user.update",
        UserObject(id=2),
        object_type="user",
    )


@pytest.mark.asyncio
async def test_authorizer_rejects_self_code_as_the_enforcement_code() -> None:
    with pytest.raises(ValueError, match="global permission code"):
        await default_authorizer().enforce(
            Subject(user_id=1, permissions=frozenset({"user.update.self"})),
            "user.update.self",
            UserObject(id=2),
            object_type="user",
        )


@pytest.mark.asyncio
async def test_self_permission_allows_the_owned_object() -> None:
    await default_authorizer().enforce(
        Subject(user_id=1, permissions=frozenset({"user.read.self"})),
        "user.read",
        UserObject(id=1),
        object_type="user",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("permissions", "object_type"),
    [
        (frozenset({"user.read.self"}), "user"),
        (frozenset(), "user"),
        (frozenset({"user.read.self"}), "unknown"),
    ],
)
async def test_authorizer_denies_unowned_missing_or_unknown_object_permissions(
    permissions: frozenset[str], object_type: str
) -> None:
    with pytest.raises(PermissionDenied):
        await default_authorizer().enforce(
            Subject(user_id=1, permissions=permissions),
            "user.read",
            UserObject(id=2),
            object_type=object_type,
        )
