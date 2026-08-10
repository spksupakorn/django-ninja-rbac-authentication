"""Default registrations for object-level authorization."""

from __future__ import annotations

from apps.authz.authorization.policy import Authorizer
from apps.authz.authorization.resolvers import OwnerResolver


def default_authorizer() -> Authorizer:
    """Create the authorization policy for objects supported by this application."""
    return Authorizer({"user": OwnerResolver(owner_id=lambda user: user.id)})
