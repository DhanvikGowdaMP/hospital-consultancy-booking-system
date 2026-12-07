from datetime import datetime
from app.extensions import db


class Appointment(db.Model):
    __tablename__ = "appointments"

    appointment_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    patient_id = db.Column(db.Integer, db.ForeignKey("patients.patient_id", ondelete="RESTRICT"), nullable=False)
    doctor_id = db.Column(db.Integer, db.ForeignKey("doctors.doctor_id", ondelete="RESTRICT"), nullable=False)
    availability_id = db.Column(
        db.Integer,
        db.ForeignKey("availability.availability_id", ondelete="RESTRICT"),
        nullable=False,
    )
    slot_id = db.Column(
        db.Integer,
        db.ForeignKey("appointment_slots.slot_id", ondelete="RESTRICT"),
        nullable=False,
    )
    appointment_date = db.Column(db.Date, nullable=False)
    status = db.Column(
        db.Enum("pending", "confirmed", "completed", "cancelled", "rejected", name="appointment_status"),
        nullable=False,
        default="pending",
    )
    # Evaluates to slot_id for pending, confirmed AND completed; NULL for cancelled/rejected
    active_slot_id = db.Column(
        db.Integer,
        db.Computed(
            "CASE WHEN status IN ('pending', 'confirmed', 'completed') THEN slot_id ELSE NULL END",
            persisted=True,
        ),
        nullable=True,
    )
    notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    updated_at = db.Column(
        db.DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow
    )

    __table_args__ = (
        db.UniqueConstraint("active_slot_id", name="uq_active_slot"),
        db.ForeignKeyConstraint(
            ["slot_id", "availability_id"],
            ["appointment_slots.slot_id", "appointment_slots.availability_id"],
            name="fk_appointments_slot_window",
            ondelete="RESTRICT",
        ),
        db.ForeignKeyConstraint(
            ["availability_id", "doctor_id"],
            ["availability.availability_id", "availability.doctor_id"],
            name="fk_appointments_avail_doctor",
            ondelete="RESTRICT",
        ),
    )

    # Relationships
    patient = db.relationship("Patient", back_populates="appointments")
    doctor = db.relationship(
        "Doctor",
        back_populates="appointments",
        foreign_keys=[doctor_id],
        overlaps="availability,appointments",
    )
    availability = db.relationship(
        "Availability",
        back_populates="appointments",
        foreign_keys=[availability_id],
        overlaps="doctor,slot,appointments",
    )
    slot = db.relationship(
        "AppointmentSlot",
        back_populates="appointments",
        foreign_keys=[slot_id],
        overlaps="availability,appointments",
    )
    payment = db.relationship("Payment", back_populates="appointment", uselist=False)
    review = db.relationship("Review", back_populates="appointment", uselist=False)
