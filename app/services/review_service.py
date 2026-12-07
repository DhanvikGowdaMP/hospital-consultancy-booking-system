"""Patient review submission, doctor rating aggregation, and admin moderation service."""

from datetime import datetime
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.appointment import Appointment
from app.models.patient import Patient
from app.models.review import Review
from app.rbac import Permission, has_permission
from app.services.audit_service import record_audit_event
from app.services.mail_service import build_new_review_email
from app.services.notification_service import create_and_dispatch_notification

MAX_COMMENT_LENGTH = 1000
MAX_MODERATION_REASON_LENGTH = 255


def submit_patient_review(
    actor_user,
    appointment_id: int,
    rating,
    comment: str | None,
) -> tuple[Review | None, str | None, int]:
    """Submits a patient review for their own completed appointment."""
    if actor_user is None or getattr(actor_user, "role", None) != "patient":
        return None, "Only patients can submit consultation reviews.", 403

    patient = Patient.query.filter_by(user_id=actor_user.user_id).first()
    if patient is None:
        return None, "Patient profile not found.", 403

    appointment = db.session.get(Appointment, appointment_id)
    if appointment is None:
        return None, "Appointment not found.", 404

    if appointment.patient_id != patient.patient_id:
        return None, "You are not authorized to review this appointment.", 403

    if appointment.status != "completed":
        return None, "Reviews can only be submitted for completed appointments.", 409

    if isinstance(rating, bool) or not isinstance(rating, int) or rating < 1 or rating > 5:
        return None, "Rating must be an integer between 1 and 5.", 400

    cleaned_comment = (comment or "").strip()
    if len(cleaned_comment) > MAX_COMMENT_LENGTH:
        return None, f"Review comment must not exceed {MAX_COMMENT_LENGTH} characters.", 400
    stored_comment = cleaned_comment or None

    existing = Review.query.filter_by(appointment_id=appointment_id).first()
    if existing is not None:
        return None, "A review has already been submitted for this appointment.", 409

    review = Review(
        appointment_id=appointment.appointment_id,
        patient_id=patient.patient_id,
        doctor_id=appointment.doctor_id,
        rating=rating,
        comment=stored_comment,
        is_visible=True,
    )
    db.session.add(review)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        return None, "A review has already been submitted for this appointment.", 409

    record_audit_event(
        actor=actor_user,
        action="review_submitted",
        outcome="success",
        detail={
            "review_id": review.review_id,
            "appointment_id": appointment.appointment_id,
            "doctor_id": appointment.doctor_id,
            "rating": rating,
        },
    )

    # Notify doctor independently; notification failure never undoes the saved review.
    try:
        doctor = appointment.doctor
        doctor_user = doctor.user if doctor is not None else None
        if doctor_user is not None:
            doctor_name = f"Dr. {doctor_user.email.split('@')[0]}"
            appt_date = str(appointment.appointment_date)
            subject, body_text, body_html = build_new_review_email(
                doctor_name=doctor_name,
                rating=rating,
                appointment_date=appt_date,
            )
            create_and_dispatch_notification(
                recipient_user_id=doctor_user.user_id,
                event_type="review_submitted",
                title=f"New {rating}-Star Patient Review",
                message=f"A patient submitted a {rating}-star review for your consultation on {appt_date}.",
                idempotency_key=f"review_submitted:{review.review_id}:doctor:{doctor_user.user_id}",
                channel="both",
                recipient_email=doctor_user.email,
                email_subject=subject,
                email_body_text=body_text,
                email_body_html=body_html,
                actor_user=actor_user,
            )
    except Exception:
        db.session.rollback()

    return review, None, 201


def get_doctor_rating_stats(doctor_ids: list[int]) -> dict[int, dict[str, float | int | None]]:
    """Aggregates visible-only average rating and review count for multiple doctors in one query."""
    stats: dict[int, dict[str, float | int | None]] = {
        int(doc_id): {"average_rating": None, "review_count": 0}
        for doc_id in doctor_ids
    }
    if not doctor_ids:
        return stats

    rows = (
        db.session.query(
            Review.doctor_id,
            func.avg(Review.rating),
            func.count(Review.review_id),
        )
        .filter(
            Review.doctor_id.in_(doctor_ids),
            Review.is_visible.is_(True),
        )
        .group_by(Review.doctor_id)
        .all()
    )
    for doc_id, avg_val, count_val in rows:
        count_int = int(count_val or 0)
        stats[int(doc_id)] = {
            "average_rating": round(float(avg_val), 1) if count_int > 0 and avg_val is not None else None,
            "review_count": count_int,
        }
    return stats


def list_visible_doctor_reviews(doctor_id: int) -> list[Review]:
    """Returns only visible reviews for a doctor, newest first."""
    return (
        Review.query.filter_by(doctor_id=doctor_id, is_visible=True)
        .order_by(Review.created_at.desc(), Review.review_id.desc())
        .all()
    )


def list_reviews_for_moderation() -> list[Review]:
    """Returns all reviews for admin moderation, newest first."""
    return Review.query.order_by(Review.created_at.desc(), Review.review_id.desc()).all()


def moderate_review(
    actor_user,
    review_id: int,
    is_visible: bool,
    reason: str | None,
) -> tuple[Review | None, str | None, int]:
    """Hides or restores a review with RBAC, reason validation, and audit logging."""
    if not has_permission(actor_user, Permission.MODERATE_REVIEWS):
        return None, "You are not authorized to moderate reviews.", 403

    if not isinstance(is_visible, bool):
        return None, "Invalid moderation visibility flag.", 400

    review = db.session.get(Review, review_id)
    if review is None:
        return None, "Review not found.", 404

    cleaned_reason = (reason or "").strip()
    if len(cleaned_reason) > MAX_MODERATION_REASON_LENGTH:
        return (
            None,
            f"Moderation reason must not exceed {MAX_MODERATION_REASON_LENGTH} characters.",
            400,
        )

    if not is_visible and not cleaned_reason:
        return None, "A moderation reason is required when hiding a review.", 400

    review.is_visible = is_visible
    review.moderation_reason = cleaned_reason if cleaned_reason else None
    review.moderated_by = actor_user.user_id
    review.moderated_at = datetime.utcnow()
    db.session.commit()

    record_audit_event(
        actor=actor_user,
        action="review_moderated",
        outcome="success",
        detail={
            "review_id": review.review_id,
            "doctor_id": review.doctor_id,
            "is_visible": is_visible,
            "moderation_reason": review.moderation_reason,
        },
    )
    return review, None, 200
