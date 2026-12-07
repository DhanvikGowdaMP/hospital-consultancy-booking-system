"""Authenticated notification inbox and mark-as-read routes."""

from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from app.security import is_safe_redirect_url, login_required
from app.services.notification_service import (
    get_unread_count,
    get_user_notifications,
    mark_all_notifications_read,
    mark_notification_read,
)

notifications_bp = Blueprint("notifications", __name__, url_prefix="/notifications")


def _safe_next_url() -> str:
    next_url = (request.form.get("next") or request.referrer or "").strip()
    if next_url and is_safe_redirect_url(next_url):
        return next_url
    return url_for("notifications.inbox")


@notifications_bp.route("", methods=["GET"])
@login_required
def inbox():
    """Displays the authenticated user's persistent notification inbox."""
    user = g.current_user
    notifications = get_user_notifications(user.user_id, limit=50)
    unread_count = get_unread_count(user.user_id)
    return render_template(
        "notifications/inbox.html",
        notifications=notifications,
        unread_count=unread_count,
        title="Notifications - Generic Hospital",
    )


@notifications_bp.route("/<int:notification_id>/read", methods=["POST"])
@login_required
def mark_read(notification_id: int):
    """Marks a single notification owned by the current user as read."""
    ok, error_msg, status_code = mark_notification_read(g.current_user, notification_id)
    if not ok:
        flash(error_msg or "Unable to update notification.", "danger")
        return redirect(_safe_next_url()), status_code
    flash("Notification marked as read.", "success")
    return redirect(_safe_next_url())


@notifications_bp.route("/read-all", methods=["POST"])
@login_required
def mark_all_read():
    """Marks all unread notifications owned by the current user as read."""
    updated_count = mark_all_notifications_read(g.current_user)
    if updated_count > 0:
        flash(f"Marked {updated_count} notification(s) as read.", "success")
    else:
        flash("All notifications are already read.", "info")
    return redirect(_safe_next_url())
