"""SQLAlchemy model for generated individual appointment slots within an availability window."""

from datetime import datetime
from app.extensions import db


class AppointmentSlot(db.Model):
    __tablename__ = "appointment_slots"

    slot_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    availability_id = db.Column(
        db.Integer,
        db.ForeignKey("availability.availability_id", ondelete="CASCADE", onupdate="CASCADE"),
        nullable=False,
    )
    start_time = db.Column(db.Time, nullable=False)
    end_time = db.Column(db.Time, nullable=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        db.CheckConstraint("end_time > start_time", name="chk_appointment_slots_time"),
        db.UniqueConstraint("availability_id", "start_time", name="uq_appointment_slots_window_start"),
        db.UniqueConstraint("slot_id", "availability_id", name="uq_appointment_slots_id_avail"),
        db.Index("idx_appointment_slots_avail_active", "availability_id", "is_active", "start_time"),
    )

    availability = db.relationship("Availability", back_populates="slots")
    appointments = db.relationship(
        "Appointment",
        back_populates="slot",
        foreign_keys="Appointment.slot_id",
        overlaps="availability,appointments",
    )
