from datetime import datetime
from app.extensions import db


class Doctor(db.Model):
    __tablename__ = "doctors"

    doctor_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.user_id", ondelete="CASCADE"), unique=True, nullable=False)
    full_name = db.Column(db.String(100), nullable=True)
    department_id = db.Column(db.Integer, db.ForeignKey("departments.department_id", ondelete="RESTRICT"), nullable=False)
    qualifications = db.Column(db.String(255), nullable=False)
    experience_years = db.Column(db.Integer, nullable=False)
    consultation_fee = db.Column(db.Numeric(10, 2), nullable=False)
    bio = db.Column(db.Text, nullable=True)
    is_available = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    updated_at = db.Column(
        db.DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow
    )

    __table_args__ = (
        db.CheckConstraint("experience_years >= 0", name="chk_doctors_experience"),
        db.CheckConstraint("consultation_fee >= 0.00", name="chk_doctors_fee"),
    )

    # Relationships
    user = db.relationship("User", back_populates="doctor_profile")
    department = db.relationship("Department", back_populates="doctors")
    availabilities = db.relationship("Availability", back_populates="doctor", cascade="all, delete-orphan")
    appointments = db.relationship("Appointment", back_populates="doctor")
    reviews = db.relationship("Review", back_populates="doctor")
