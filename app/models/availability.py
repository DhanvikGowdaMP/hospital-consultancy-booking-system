from datetime import datetime
from app.extensions import db


class Availability(db.Model):
    __tablename__ = "availability"

    availability_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey("doctors.doctor_id", ondelete="CASCADE"), nullable=False)
    slot_date = db.Column(db.Date, nullable=False)
    start_time = db.Column(db.Time, nullable=False)
    end_time = db.Column(db.Time, nullable=False)
    duration_minutes = db.Column(db.Integer, nullable=False, default=30)
    gap_minutes = db.Column(db.Integer, nullable=False, default=0)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        db.CheckConstraint("end_time > start_time", name="chk_availability_time"),
        db.CheckConstraint("duration_minutes >= 10 AND duration_minutes <= 120", name="chk_availability_duration"),
        db.CheckConstraint("gap_minutes >= 0 AND gap_minutes <= 60", name="chk_availability_gap"),
        db.UniqueConstraint("availability_id", "doctor_id", name="uq_availability_id_doctor"),
        db.Index("idx_availability_doctor_date", "doctor_id", "slot_date"),
    )

    # Relationships
    doctor = db.relationship("Doctor", back_populates="availabilities")
    slots = db.relationship(
        "AppointmentSlot",
        back_populates="availability",
        cascade="all, delete-orphan",
        order_by="AppointmentSlot.start_time.asc()",
    )
    appointments = db.relationship(
        "Appointment",
        back_populates="availability",
        foreign_keys="Appointment.availability_id",
        overlaps="slot,appointments",
    )
