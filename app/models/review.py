from datetime import datetime
from app.extensions import db


class Review(db.Model):
    __tablename__ = "reviews"

    review_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    appointment_id = db.Column(db.Integer, db.ForeignKey("appointments.appointment_id", ondelete="RESTRICT"), unique=True, nullable=False)
    patient_id = db.Column(db.Integer, db.ForeignKey("patients.patient_id", ondelete="RESTRICT"), nullable=False)
    doctor_id = db.Column(db.Integer, db.ForeignKey("doctors.doctor_id", ondelete="RESTRICT"), nullable=False)
    rating = db.Column(db.Integer, nullable=False)
    comment = db.Column(db.Text, nullable=True)
    is_visible = db.Column(db.Boolean, nullable=False, default=True)
    moderation_reason = db.Column(db.String(255), nullable=True)
    moderated_by = db.Column(
        db.Integer,
        db.ForeignKey("users.user_id", ondelete="SET NULL", onupdate="CASCADE"),
        nullable=True,
    )
    moderated_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    __table_args__ = (
        db.CheckConstraint("rating >= 1 AND rating <= 5", name="chk_reviews_rating"),
        db.Index("idx_reviews_doctor_visible", "doctor_id", "is_visible", "created_at"),
    )

    # Relationships
    appointment = db.relationship("Appointment", back_populates="review")
    patient = db.relationship("Patient", back_populates="reviews")
    doctor = db.relationship("Doctor", back_populates="reviews")
    moderator = db.relationship("User", foreign_keys=[moderated_by], lazy="select")
