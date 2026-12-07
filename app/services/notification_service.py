"""Persistent in-app notification & decoupled email delivery service.

In-app notifications (`notifications`) are committed independently of email
delivery (`notification_email_deliveries`). Email delivery uses an atomic
conditional UPDATE claim (`pending` / eligible `failed` / stale `sending` ->
`sending`) with bounded retries. Note: Because SMTP lacks distributed two-phase
commit, a crash after SMTP acceptance but before DB commit to `sent` can allow
a stale lease reclaim (at-least-once semantics, not guaranteed exactly-once).
"""

from datetime import datetime, timedelta
from sqlalchemy import and_, or_
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.notification import Notification, NotificationEmailDelivery
from app.services.audit_service import record_audit_event
from app.services.mail_service import EmailDeliveryError, send_email

MAX_EMAIL_ATTEMPTS = 3
RETRY_BACKOFF_SECONDS = (60, 300, 900)
STALE_CLAIM_TIMEOUT_SECONDS = 300


def _persist_in_app_notification(
    recipient_user_id: int,
    event_type: str,
    title: str,
    message: str,
    channel: str,
    idempotency_key: str,
) -> Notification:
    """Creates or returns an existing in-app Notification idempotently."""
    safe_key = idempotency_key[:128]
    existing = Notification.query.filter_by(idempotency_key=safe_key).first()
    if existing is not None:
        return existing

    notification = Notification(
        recipient_user_id=recipient_user_id,
        event_type=event_type[:64],
        title=title[:160],
        message=message,
        is_read=False,
        channel=channel,
        delivery_status="sent",
        idempotency_key=safe_key,
    )
    db.session.add(notification)
    try:
        db.session.commit()
        return notification
    except IntegrityError:
        db.session.rollback()
        return Notification.query.filter_by(idempotency_key=safe_key).first()


def _ensure_pending_email_delivery(
    notification_id: int | None,
    recipient_user_id: int,
    recipient_email: str,
    event_type: str,
    email_idempotency_key: str,
) -> NotificationEmailDelivery:
    """Creates or returns an existing NotificationEmailDelivery row idempotently."""
    safe_key = email_idempotency_key[:128]
    existing = NotificationEmailDelivery.query.filter_by(idempotency_key=safe_key).first()
    if existing is not None:
        return existing

    delivery = NotificationEmailDelivery(
        notification_id=notification_id,
        recipient_user_id=recipient_user_id,
        recipient_email=recipient_email[:120],
        event_type=event_type[:64],
        idempotency_key=safe_key,
        delivery_status="pending",
        attempt_count=0,
    )
    db.session.add(delivery)
    try:
        db.session.commit()
        return delivery
    except IntegrityError:
        db.session.rollback()
        return NotificationEmailDelivery.query.filter_by(idempotency_key=safe_key).first()


def process_email_delivery(
    delivery_id: int,
    subject: str,
    body_text: str,
    body_html: str | None = None,
    actor_user=None,
) -> NotificationEmailDelivery | None:
    """Atomically claims a pending/retryable email delivery and attempts SMTP send."""
    now = datetime.utcnow()
    stale_cutoff = now - timedelta(seconds=STALE_CLAIM_TIMEOUT_SECONDS)

    claimed_rows = (
        db.session.query(NotificationEmailDelivery)
        .filter(
            NotificationEmailDelivery.delivery_id == delivery_id,
            NotificationEmailDelivery.attempt_count < MAX_EMAIL_ATTEMPTS,
            or_(
                NotificationEmailDelivery.delivery_status == "pending",
                and_(
                    NotificationEmailDelivery.delivery_status == "failed",
                    or_(
                        NotificationEmailDelivery.next_retry_at.is_(None),
                        NotificationEmailDelivery.next_retry_at <= now,
                    ),
                ),
                and_(
                    NotificationEmailDelivery.delivery_status == "sending",
                    NotificationEmailDelivery.claimed_at < stale_cutoff,
                ),
            ),
        )
        .update(
            {
                NotificationEmailDelivery.delivery_status: "sending",
                NotificationEmailDelivery.claimed_at: now,
                NotificationEmailDelivery.attempted_at: now,
                NotificationEmailDelivery.attempt_count: NotificationEmailDelivery.attempt_count + 1,
                NotificationEmailDelivery.updated_at: now,
            },
            synchronize_session=False,
        )
    )
    db.session.commit()

    delivery = db.session.get(NotificationEmailDelivery, delivery_id)
    if delivery is None or claimed_rows != 1:
        return delivery

    try:
        send_email(
            recipient_email=delivery.recipient_email,
            subject=subject,
            body_text=body_text,
            body_html=body_html,
        )
    except EmailDeliveryError as exc:
        done_at = datetime.utcnow()
        attempts = delivery.attempt_count
        if attempts < MAX_EMAIL_ATTEMPTS:
            backoff_sec = RETRY_BACKOFF_SECONDS[min(attempts - 1, len(RETRY_BACKOFF_SECONDS) - 1)]
            next_retry = done_at + timedelta(seconds=backoff_sec)
        else:
            next_retry = None

        db.session.query(NotificationEmailDelivery).filter(
            NotificationEmailDelivery.delivery_id == delivery_id,
            NotificationEmailDelivery.delivery_status == "sending",
        ).update(
            {
                NotificationEmailDelivery.delivery_status: "failed",
                NotificationEmailDelivery.error_message: f"SMTP delivery failed ({type(exc).__name__})"[:255],
                NotificationEmailDelivery.next_retry_at: next_retry,
                NotificationEmailDelivery.updated_at: done_at,
            },
            synchronize_session=False,
        )
        db.session.commit()

        record_audit_event(
            actor=actor_user,
            action="notification_delivery_failed",
            outcome="failure",
            detail={
                "delivery_id": delivery_id,
                "event_type": delivery.event_type,
                "recipient_user_id": delivery.recipient_user_id,
                "attempt_count": attempts,
                "error_type": type(exc).__name__,
            },
        )
        return db.session.get(NotificationEmailDelivery, delivery_id)

    sent_at = datetime.utcnow()
    db.session.query(NotificationEmailDelivery).filter(
        NotificationEmailDelivery.delivery_id == delivery_id,
        NotificationEmailDelivery.delivery_status == "sending",
    ).update(
        {
            NotificationEmailDelivery.delivery_status: "sent",
            NotificationEmailDelivery.sent_at: sent_at,
            NotificationEmailDelivery.error_message: None,
            NotificationEmailDelivery.next_retry_at: None,
            NotificationEmailDelivery.updated_at: sent_at,
        },
        synchronize_session=False,
    )
    db.session.commit()
    return db.session.get(NotificationEmailDelivery, delivery_id)


def create_and_dispatch_notification(
    recipient_user_id: int,
    event_type: str,
    title: str,
    message: str,
    idempotency_key: str,
    channel: str = "both",
    recipient_email: str | None = None,
    email_subject: str | None = None,
    email_body_text: str | None = None,
    email_body_html: str | None = None,
    actor_user=None,
) -> tuple[Notification | None, NotificationEmailDelivery | None]:
    """Persists an in-app notification and independently dispatches email delivery."""
    notification = None
    if channel in {"in_app", "both"}:
        notification = _persist_in_app_notification(
            recipient_user_id=recipient_user_id,
            event_type=event_type,
            title=title,
            message=message,
            channel=channel,
            idempotency_key=idempotency_key,
        )

    delivery = None
    if (
        channel in {"email", "both"}
        and recipient_email
        and email_subject
        and email_body_text
    ):
        email_key = f"email:{idempotency_key}"[:128]
        delivery = _ensure_pending_email_delivery(
            notification_id=notification.notification_id if notification is not None else None,
            recipient_user_id=recipient_user_id,
            recipient_email=recipient_email,
            event_type=event_type,
            email_idempotency_key=email_key,
        )
        if delivery is not None:
            delivery = process_email_delivery(
                delivery_id=delivery.delivery_id,
                subject=email_subject,
                body_text=email_body_text,
                body_html=email_body_html,
                actor_user=actor_user,
            )

    return notification, delivery


def get_user_notifications(user_id: int, limit: int = 30) -> list[Notification]:
    """Returns notifications strictly scoped to recipient_user_id, newest first."""
    return (
        Notification.query.filter_by(recipient_user_id=user_id)
        .order_by(Notification.created_at.desc(), Notification.notification_id.desc())
        .limit(limit)
        .all()
    )


def get_unread_count(user_id: int) -> int:
    """Returns the unread notification count for a user."""
    return Notification.query.filter_by(recipient_user_id=user_id, is_read=False).count()


def mark_notification_read(actor_user, notification_id: int) -> tuple[bool, str | None, int]:
    """Marks a single notification as read after verifying recipient ownership."""
    if actor_user is None:
        return False, "Authentication is required.", 401

    notification = db.session.get(Notification, notification_id)
    if notification is None:
        return False, "Notification not found.", 404

    if notification.recipient_user_id != actor_user.user_id:
        return False, "You are not authorized to modify this notification.", 403

    if not notification.is_read:
        notification.is_read = True
        notification.read_at = datetime.utcnow()
        db.session.commit()

    return True, None, 200


def mark_all_notifications_read(actor_user) -> int:
    """Marks all unread notifications belonging to actor_user as read."""
    if actor_user is None:
        return 0

    now = datetime.utcnow()
    updated = (
        db.session.query(Notification)
        .filter(
            Notification.recipient_user_id == actor_user.user_id,
            Notification.is_read.is_(False),
        )
        .update(
            {
                Notification.is_read: True,
                Notification.read_at: now,
            },
            synchronize_session=False,
        )
    )
    db.session.commit()
    return int(updated)
