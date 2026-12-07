from datetime import datetime, time, timedelta
from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from app.models.appointment import Appointment
from app.models.availability import Availability
from app.models.doctor import Doctor
from app.security import login_required, role_required
from app.services.appointment_service import (
    AppointmentServiceError,
    create_availability_slot,
    toggle_availability_slot,
    transition_appointment_status,
    update_consultation_notes,
    update_doctor_self_profile,
)
from app.services.settings_service import get_system_settings
from app.services.review_service import get_doctor_rating_stats, list_visible_doctor_reviews

# Doctor Blueprint
doctor_bp = Blueprint("doctor", __name__, url_prefix="/doctor")


@doctor_bp.route("/dashboard")
@login_required
@role_required("doctor")
def dashboard():
    """Authenticated Doctor Dashboard with live appointments, availability, and profile."""
    doctor = Doctor.query.filter_by(user_id=g.current_user.user_id).first()

    appointments = []
    slots = []
    if doctor is not None:
        appointments = (
            Appointment.query.filter_by(doctor_id=doctor.doctor_id)
            .order_by(Appointment.appointment_date.desc(), Appointment.appointment_id.desc())
            .all()
        )
        slots = (
            Availability.query.filter_by(doctor_id=doctor.doctor_id)
            .order_by(Availability.slot_date.asc(), Availability.start_time.asc())
            .all()
        )

    counts = {
        "total": len(appointments),
        "pending": sum(1 for a in appointments if a.status == "pending"),
        "confirmed": sum(1 for a in appointments if a.status == "confirmed"),
        "completed": sum(1 for a in appointments if a.status == "completed"),
    }

    doctor_reviews = list_visible_doctor_reviews(doctor.doctor_id) if doctor is not None else []
    doctor_rating_stats = (
        get_doctor_rating_stats([doctor.doctor_id]).get(
            doctor.doctor_id, {"average_rating": None, "review_count": 0}
        )
        if doctor is not None
        else {"average_rating": None, "review_count": 0}
    )

    settings = get_system_settings()

    return render_template(
        "doctor/dashboard.html",
        doctor=doctor,
        appointments=appointments,
        slots=slots,
        counts=counts,
        doctor_reviews=doctor_reviews,
        doctor_rating_stats=doctor_rating_stats,
        default_duration=settings.get("default_consultation_duration", 30),
        allowed_durations=settings.get("allowed_appointment_durations", [15, 20, 30, 45, 60]),
        allowed_gaps=settings.get("allowed_appointment_gaps", [0, 5, 10, 15]),
        title="Doctor Dashboard - Generic Hospital",
    )


@doctor_bp.route("/availability/create", methods=["POST"])
@login_required
@role_required("doctor")
def create_availability():
    """Creates a date-specific availability slot for the logged-in doctor."""
    doctor = Doctor.query.filter_by(user_id=g.current_user.user_id).first()
    if doctor is None:
        flash("Doctor profile not found.", "danger")
        return redirect(url_for("doctor.dashboard")), 404

    start_raw = (request.form.get("start_time") or "").strip()
    end_raw = (request.form.get("end_time") or "").strip()
    duration_raw = (request.form.get("duration_minutes") or "").strip()
    gap_raw = (request.form.get("gap_minutes") or "").strip()
    if start_raw and not end_raw:
        try:
            start_t = time.fromisoformat(start_raw)
            duration_mins = (
                int(duration_raw)
                if duration_raw.isdigit()
                else get_system_settings().get("default_consultation_duration", 30)
            )
            end_dt = datetime.combine(datetime.today().date(), start_t) + timedelta(minutes=duration_mins)
            if end_dt.date() == datetime.today().date():
                end_raw = end_dt.time().strftime("%H:%M")
        except ValueError:
            pass

    try:
        create_availability_slot(
            actor_user=g.current_user,
            doctor=doctor,
            slot_date_raw=request.form.get("slot_date", ""),
            start_time_raw=start_raw,
            end_time_raw=end_raw,
            duration_minutes_raw=duration_raw or None,
            gap_minutes_raw=gap_raw or None,
        )
        flash("Availability window and appointment slots added.", "success")
        return redirect(url_for("doctor.dashboard"))
    except AppointmentServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("doctor.dashboard")), exc.status_code


@doctor_bp.route("/availability/<int:availability_id>/toggle", methods=["POST"])
@login_required
@role_required("doctor")
def toggle_availability(availability_id: int):
    """Enables or disables an availability slot owned by the logged-in doctor."""
    doctor = Doctor.query.filter_by(user_id=g.current_user.user_id).first()
    if doctor is None:
        flash("Doctor profile not found.", "danger")
        return redirect(url_for("doctor.dashboard")), 404

    try:
        toggle_availability_slot(g.current_user, doctor, availability_id)
        flash("Availability slot updated.", "success")
        return redirect(url_for("doctor.dashboard"))
    except AppointmentServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("doctor.dashboard")), exc.status_code


def _doctor_transition(appointment_id: int, target_status: str, success_msg: str):
    try:
        transition_appointment_status(g.current_user, appointment_id, target_status)
        flash(success_msg, "success")
        return redirect(url_for("doctor.dashboard"))
    except AppointmentServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("doctor.dashboard")), exc.status_code


@doctor_bp.route("/appointments/<int:appointment_id>/confirm", methods=["POST"])
@login_required
@role_required("doctor")
def confirm_appointment(appointment_id: int):
    return _doctor_transition(appointment_id, "confirmed", "Appointment confirmed.")


@doctor_bp.route("/appointments/<int:appointment_id>/reject", methods=["POST"])
@login_required
@role_required("doctor")
def reject_appointment(appointment_id: int):
    return _doctor_transition(appointment_id, "rejected", "Appointment rejected.")


@doctor_bp.route("/appointments/<int:appointment_id>/complete", methods=["POST"])
@login_required
@role_required("doctor")
def complete_appointment(appointment_id: int):
    return _doctor_transition(appointment_id, "completed", "Appointment marked as completed.")


@doctor_bp.route("/appointments/<int:appointment_id>/cancel", methods=["POST"])
@login_required
@role_required("doctor")
def cancel_appointment(appointment_id: int):
    return _doctor_transition(appointment_id, "cancelled", "Appointment cancelled.")


@doctor_bp.route("/appointments/<int:appointment_id>/notes", methods=["POST"])
@login_required
@role_required("doctor")
def update_notes(appointment_id: int):
    """Creates, updates, or clears consultation notes for an assigned appointment."""
    try:
        update_consultation_notes(
            actor_user=g.current_user,
            appointment_id=appointment_id,
            notes=request.form.get("notes"),
        )
        flash("Consultation notes updated.", "success")
        return redirect(url_for("doctor.dashboard"))
    except AppointmentServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("doctor.dashboard")), exc.status_code


@doctor_bp.route("/profile/edit", methods=["POST"])
@login_required
@role_required("doctor")
def edit_profile():
    """Updates the logged-in doctor's profile (consultation_fee modification prohibited)."""
    doctor = Doctor.query.filter_by(user_id=g.current_user.user_id).first()
    if doctor is None:
        flash("Doctor profile not found.", "danger")
        return redirect(url_for("doctor.dashboard")), 404

    try:
        update_doctor_self_profile(
            actor_user=g.current_user,
            doctor=doctor,
            full_name=request.form.get("full_name"),
            qualifications=request.form.get("qualifications", ""),
            experience_raw=request.form.get("experience_years", ""),
            bio=request.form.get("bio"),
            is_available_raw=request.form.get("is_available"),
            consultation_fee_raw=request.form.get("consultation_fee"),
        )
        flash("Doctor profile updated.", "success")
        return redirect(url_for("doctor.dashboard"))
    except AppointmentServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("doctor.dashboard")), exc.status_code
