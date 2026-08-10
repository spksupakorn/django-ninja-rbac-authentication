"""Policy composition for global and object-level permissions."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from apps.authz.authorization.resolvers import Resolver
from apps.authz.authorization.subject import AuthorizationSubject
from apps.common.exceptions import PermissionDenied


class Authorizer:
    """Enforce global permissions, then optional object-level self permissions."""

    def __init__(self, registry: Mapping[str, Resolver]) -> None:
        self._registry = registry

    async def enforce(
        self,
        subject: AuthorizationSubject,
        code: str,
        obj: Any,
        *,
        object_type: str,
    ) -> None:
        """Raise when the subject lacks global or applicable self permission."""
        if code.endswith(".self"):
            raise ValueError("enforce() requires a global permission code")

        if code in subject.permissions:
            return

        resolver = self._registry.get(object_type)
        if f"{code}.self" in subject.permissions and resolver is not None:
            if await resolver.allows(subject, obj):
                return

        raise PermissionDenied()
