"""Centralized Role-Based Access Control (RBAC) & Admin Hierarchy policy."""

from functools import wraps

from flask import abort, g

from app.security import login_required
from app.services.audit_service import record_audit_event


class Permission:
    """Canonical backend permission identifiers."""

    VIEW_ADMINS = "view_admins"
    MANAGE_REGULAR_ADMINS = "manage_regular_admins"
    MANAGE_SUPER_ADMINS = "manage_super_admins"
    MANAGE_DOCTORS = "manage_doctors"
    MANAGE_PATIENTS = "manage_patients"
    MANAGE_DEPARTMENTS = "manage_departments"
    APPROVE_REFUNDS = "approve_refunds"
    CHANGE_CONSULTATION_FEES = "change_consultation_fees"
    MANAGE_PAYMENT_SETTINGS = "manage_payment_settings"
    FINAL_FINANCIAL_DECISIONS = "final_financial_decisions"
    MANAGE_SYSTEM_SETTINGS = "manage_system_settings"
    MODERATE_REVIEWS = "moderate_reviews"


ADMIN_PERMISSION_MATRIX: dict[str, frozenset[str]] = {
    "default_super_admin": frozenset(
        {
            Permission.VIEW_ADMINS,
            Permission.MANAGE_REGULAR_ADMINS,
            Permission.MANAGE_SUPER_ADMINS,
            Permission.MANAGE_DOCTORS,
            Permission.MANAGE_PATIENTS,
            Permission.MANAGE_DEPARTMENTS,
            Permission.APPROVE_REFUNDS,
            Permission.CHANGE_CONSULTATION_FEES,
            Permission.MANAGE_PAYMENT_SETTINGS,
            Permission.FINAL_FINANCIAL_DECISIONS,
            Permission.MANAGE_SYSTEM_SETTINGS,
            Permission.MODERATE_REVIEWS,
        }
    ),
    "super_admin": frozenset(
        {
            Permission.VIEW_ADMINS,
            Permission.MANAGE_REGULAR_ADMINS,
            Permission.MANAGE_DOCTORS,
            Permission.MANAGE_PATIENTS,
            Permission.MANAGE_DEPARTMENTS,
            Permission.APPROVE_REFUNDS,
            Permission.CHANGE_CONSULTATION_FEES,
            Permission.MANAGE_PAYMENT_SETTINGS,
            Permission.FINAL_FINANCIAL_DECISIONS,
            Permission.MANAGE_SYSTEM_SETTINGS,
            Permission.MODERATE_REVIEWS,
        }
    ),
    "regular_admin": frozenset(
        {
            Permission.VIEW_ADMINS,
            Permission.MANAGE_DOCTORS,
            Permission.MANAGE_PATIENTS,
            Permission.MANAGE_DEPARTMENTS,
            Permission.APPROVE_REFUNDS,
            Permission.MODERATE_REVIEWS,
        }
    ),
}


def has_permission(user, permission: str) -> bool:
    """Checks whether an active admin user possesses the requested permission."""
    if user is None or getattr(user, "role", None) != "admin":
        return False
    if getattr(user, "status", None) != "active":
        return False
    admin_role = getattr(user, "admin_role", None)
    return permission in ADMIN_PERMISSION_MATRIX.get(admin_role, frozenset())


def can_manage_admin_target(actor, target_user=None, new_admin_role: str | None = None) -> bool:
    """Enforces the 3-level admin hierarchy for create/edit/promote/demote/status/delete.

    Rules:
    - Actor must be an active admin.
    - No application-level mutation is allowed on default_super_admin targets.
    - No admin can disable, demote, or delete themselves via admin management.
    - No one can create or promote a second default_super_admin.
    - Only default_super_admin can manage super_admin accounts or promote/demote super_admin.
    - super_admin can manage regular_admin accounts only.
    - regular_admin cannot manage any admin accounts.
    """
    if actor is None or getattr(actor, "role", None) != "admin" or getattr(actor, "status", None) != "active":
        return False

    actor_level = getattr(actor, "admin_role", None)

    if new_admin_role == "default_super_admin":
        return False

    if target_user is not None:
        if getattr(target_user, "role", None) != "admin":
            return False
        if getattr(target_user, "admin_role", None) == "default_super_admin":
            return False
        if getattr(target_user, "user_id", None) == getattr(actor, "user_id", None):
            return False

    if actor_level == "default_super_admin":
        if target_user is not None and target_user.admin_role not in {"super_admin", "regular_admin"}:
            return False
        if new_admin_role is not None and new_admin_role not in {"super_admin", "regular_admin"}:
            return False
        return True

    if actor_level == "super_admin":
        if target_user is not None and target_user.admin_role != "regular_admin":
            return False
        if new_admin_role is not None and new_admin_role != "regular_admin":
            return False
        return True

    return False


def permission_required(permission: str):
    """Route decorator enforcing admin role and specific backend Permission."""

    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def wrapped(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if not has_permission(user, permission):
                record_audit_event(
                    actor=user,
                    action=f"permission_check:{permission}",
                    outcome="denied",
                    detail={"required_permission": permission},
                )
                abort(403)
            return view_func(*args, **kwargs)

        return wrapped

    return decorator
