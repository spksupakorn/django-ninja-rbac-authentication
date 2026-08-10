from __future__ import annotations

from typing import Any

from django.db import migrations

USER_SELF_PERMISSION_CODES = ("user.read.self", "user.update.self")
ROLE_NAMES = ("admin", "user")


def add_user_self_permissions(apps: Any, schema_editor: Any) -> None:
    """Add self-service capabilities to built-in roles without changing global grants."""
    del schema_editor
    Permission = apps.get_model("authz", "Permission")
    Role = apps.get_model("authz", "Role")
    RolePermission = apps.get_model("authz", "RolePermission")

    permissions = {}
    for code in USER_SELF_PERMISSION_CODES:
        permission, _ = Permission.objects.get_or_create(code=code)
        permissions[code] = permission

    for role in Role.objects.filter(name__in=ROLE_NAMES):
        for permission in permissions.values():
            RolePermission.objects.get_or_create(role=role, permission=permission)


def remove_user_self_permissions(apps: Any, schema_editor: Any) -> None:
    """Remove only the grants and permission rows introduced by this migration."""
    del schema_editor
    Permission = apps.get_model("authz", "Permission")
    RolePermission = apps.get_model("authz", "RolePermission")

    permissions = Permission.objects.filter(code__in=USER_SELF_PERMISSION_CODES)
    RolePermission.objects.filter(permission__in=permissions).delete()
    permissions.delete()


class Migration(migrations.Migration):
    dependencies = [
        ("authz", "0007_refreshtoken_device_hash_refreshtoken_issued_ip"),
    ]

    operations = [
        migrations.RunPython(
            add_user_self_permissions,
            remove_user_self_permissions,
            elidable=False,
        ),
    ]
