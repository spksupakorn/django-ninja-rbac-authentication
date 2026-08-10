"""Structural contract accepted by object-level authorization policies."""

from __future__ import annotations

from typing import Protocol


class AuthorizationSubject(Protocol):
    """An authenticated identity with capabilities embedded in its token."""

    @property
    def user_id(self) -> int:
        """The identifier of the authenticated user."""

    @property
    def permissions(self) -> frozenset[str]:
        """The capabilities granted to the authenticated user."""
