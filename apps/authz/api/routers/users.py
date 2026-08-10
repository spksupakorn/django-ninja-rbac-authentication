"""Object-level self-service user endpoints."""

from django.http import HttpRequest
from ninja import Router

from apps.accounts.repositories.dtos import UserDTO
from apps.accounts.services.admin import AdminService
from apps.audit.context import AuditContext
from apps.authz.api.auth import JWTAuth, Principal
from apps.authz.api.schemas import UserOut, UserUpdateIn
from apps.common.api.schemas import BuildResponse, success_response

router = Router(tags=["users"])


def _principal(request: HttpRequest) -> Principal:
    principal = request.auth
    if not isinstance(principal, Principal):
        raise RuntimeError("JWTAuth did not supply a principal")
    return principal


def _user_out(user: UserDTO) -> UserOut:
    return UserOut(
        id=user.id,
        email=user.email,
        is_active=user.is_active,
        is_staff=user.is_staff,
        date_joined=user.date_joined,
    )


@router.get("/{user_id}", auth=JWTAuth(), response=BuildResponse[UserOut])
async def read_user(request: HttpRequest, user_id: int) -> BuildResponse[UserOut]:
    """Return a user permitted by global or ownership-based authorization."""
    user = await AdminService().read_user(subject=_principal(request), user_id=user_id)
    return success_response(_user_out(user), message="User fetched.")


@router.patch("/{user_id}", auth=JWTAuth(), response=BuildResponse[UserOut])
async def update_user(
    request: HttpRequest, user_id: int, payload: UserUpdateIn
) -> BuildResponse[UserOut]:
    """Update the caller's user record, or any record with global access."""
    principal = _principal(request)
    user = await AdminService().update_own_or_any(
        subject=principal,
        user_id=user_id,
        email=str(payload.email) if payload.email is not None else None,
        password=payload.password,
        is_active=payload.is_active,
        context=AuditContext.from_request(request, principal),
    )
    return success_response(_user_out(user), message="User updated.")
