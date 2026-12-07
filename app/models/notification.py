"""SQLAlchemy models for persistent in-app notifications and email delivery tracking."""

from datetime import datetime
from app.extensions import db

BIGINT_PK = db.BigInteger().with_variant(db.Integer, "sqlite")


class Notification(db.Model):
    """Persistent in-app notification record scoped to a single recipient user."""

    __tablename__ = "notifications"

    notification_id = db.Column(BIGINT_PK, primary_key=True, autoincrement=True)
    recipient_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.user_id", ondelete="CASCADE", onupdate="CASCADE"),
        nullable=False,
    )
    event_type = db.Column(db.String(64), nullable=False)
    title = db.Column(db.String(160), nullable=False)
    message = db.Column(db.Text, nullable=False)
    is_read = db.Column(db.Boolean, nullable=False, default=False)
    channel = db.Column(
        db.Enum("in_app", "email", "both", name="notification_channel"),
        nullable=False,
        default="in_app",
    )
    delivery_status = db.Column(
        db.Enum("pending", "sent", "failed", "skipped", name="notification_delivery_status"),
        nullable=False,
        default="sent",
    )
    idempotency_key = db.Column(db.String(128), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    read_at = db.Column(db.DateTime, nullable=True)

    __table_args__ = (
        db.UniqueConstraint("idempotency_key", name="uq_notifications_idempotency_key"),
        db.Index("idx_notifications_recipient_read_created", "recipient_user_id", "is_read", "created_at"),
        db.Index("idx_notifications_event_type", "event_type"),
    )

    recipient = db.relationship("User", foreign_keys=[recipient_user_id], lazy="select")


class NotificationEmailDelivery(db.Model):
    """Decoupled email delivery tracking with atomic claim/retry state machine."""

    __tablename__ = "notification_email_deliveries"

    delivery_id = db.Column(BIGINT_PK, primary_key=True, autoincrement=True)
    notification_id = db.Column(
        BIGINT_PK,
        db.ForeignKey("notifications.notification_id", ondelete="SET NULL", onupdate="CASCADE"),
        nullable=True,
    )
    recipient_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.user_id", ondelete="CASCADE", onupdate="CASCADE"),
        nullable=False,
    )
    recipient_email = db.Column(db.String(120), nullable=False)
    event_type = db.Column(db.String(64), nullable=False)
    idempotency_key = db.Column(db.String(128), nullable=False)
    delivery_status = db.Column(
        db.Enum("pending", "sending", "sent", "failed", name="email_delivery_status"),
        nullable=False,
        default="pending",
    )
    attempt_count = db.Column(db.Integer, nullable=False, default=0)
    error_message = db.Column(db.String(255), nullable=True)
    claimed_at = db.Column(db.DateTime, nullable=True)
    next_retry_at = db.Column(db.DateTime, nullable=True)
    attempted_at = db.Column(db.DateTime, nullable=True)
    sent_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    updated_at = db.Column(
        db.DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow
    )

    __table_args__ = (
        db.UniqueConstraint("idempotency_key", name="uq_email_deliveries_idempotency_key"),
        db.Index("idx_email_deliveries_claim", "delivery_status", "next_retry_at", "claimed_at"),
        db.Index("idx_email_deliveries_recipient", "recipient_user_id", "created_at"),
    )

    notification = db.relationship("Notification", foreign_keys=[notification_id], lazy="select")
    recipient = db.relationship("User", foreign_keys=[recipient_user_id], lazy="select")
