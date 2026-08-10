"""Pluggable object-level authorization resolvers."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol

from apps.authz.authorization.subject import AuthorizationSubject


class Resolver(Protocol):
    """Determine whether a subject may act on a specific object."""

    async def allows(self, subject: AuthorizationSubject, obj: Any) -> bool:
        """Return whether the subject is allowed to access the object."""


class OwnerResolver:
    """Allow access only when an object's owner is the authenticated subject."""

    def __init__(self, owner_id: Callable[[Any], int]) -> None:
        self._owner_id = owner_id

    async def allows(self, subject: AuthorizationSubject, obj: Any) -> bool:
        return subject.user_id == self._owner_id(obj)
