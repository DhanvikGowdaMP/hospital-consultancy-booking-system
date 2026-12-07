from datetime import datetime
from app.extensions import db


class Payment(db.Model):
    __tablename__ = "payments"

    payment_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    appointment_id = db.Column(db.Integer, db.ForeignKey("appointments.appointment_id", ondelete="RESTRICT"), unique=True, nullable=False)
    amount = db.Column(db.Numeric(10, 2), nullable=False)
    payment_method = db.Column(
        db.Enum("credit_card", "debit_card", "upi", "net_banking", "cash", name="payment_methods"),
        nullable=False
    )
    # Nullable to support pending payment initiation before gateway reference is assigned
    transaction_id = db.Column(db.String(100), unique=True, nullable=True)
    payment_status = db.Column(
        db.Enum("pending", "completed", "failed", "refunded", name="payment_statuses"),
        nullable=False,
        default="pending"
    )
    paid_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        db.CheckConstraint("amount >= 0.00", name="chk_payments_amount"),
    )

    # Relationships
    appointment = db.relationship("Appointment", back_populates="payment")
