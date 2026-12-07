from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from app.models.appointment import Appointment
from app.models.patient import Patient
from app.security import login_required, role_required
from app.services.appointment_service import (
    AppointmentServiceError,
    book_appointment,
    discover_doctors_with_slots,
    get_active_departments,
    transition_appointment_status,
    update_patient_self_profile,
)
from app.services.review_service import submit_patient_review

# Patient Blueprint
patient_bp = Blueprint("patient", __name__, url_prefix="/patient")


@patient_bp.route("/dashboard")
@login_required
@role_required("patient")
def dashboard():
    """Authenticated Patient Dashboard with live appointments, discovery, and self-profile."""
    patient = Patient.query.filter_by(user_id=g.current_user.user_id).first()

    raw_dept = (request.args.get("department_id") or "").strip()
    selected_dept_id = int(raw_dept) if raw_dept.isdigit() else None
    raw_doctor = (request.args.get("doctor_id") or "").strip()
    selected_doctor_id = int(raw_doctor) if raw_doctor.isdigit() else None
    search_query = (request.args.get("q") or "").strip()

    departments = get_active_departments()
    doctors_with_slots = discover_doctors_with_slots(
        department_id=selected_dept_id,
        search_query=search_query,
    )

    appointments = []
    if patient is not None:
        appointments = (
            Appointment.query.filter_by(patient_id=patient.patient_id)
            .order_by(Appointment.appointment_date.desc(), Appointment.appointment_id.desc())
            .all()
        )

    upcoming_appointments = [a for a in appointments if a.status in ("pending", "confirmed")]
    history_appointments = [a for a in appointments if a.status in ("completed", "cancelled", "rejected")]
    counts = {
        "upcoming": len(upcoming_appointments),
        "completed": sum(1 for a in appointments if a.status == "completed"),
        "pending": sum(1 for a in appointments if a.status == "pending"),
        "cancelled": sum(1 for a in appointments if a.status in ("cancelled", "rejected")),
    }

    return render_template(
        "patient/dashboard.html",
        patient=patient,
        departments=departments,
        selected_dept_id=selected_dept_id,
        selected_doctor_id=selected_doctor_id,
        search_query=search_query,
        doctors_with_slots=doctors_with_slots,
        upcoming_appointments=upcoming_appointments,
        history_appointments=history_appointments,
        counts=counts,
        title="Patient Dashboard - Generic Hospital",
    )


@patient_bp.route("/appointments/book", methods=["POST"])
@login_required
@role_required("patient")
def book():
    """Books an available doctor consultation slot for the logged-in patient."""
    patient = Patient.query.filter_by(user_id=g.current_user.user_id).first()
    if patient is None:
        flash("Patient profile not found.", "danger")
        return redirect(url_for("patient.dashboard")), 404

    try:
        book_appointment(
            actor_user=g.current_user,
            patient=patient,
            doctor_id_raw=request.form.get("doctor_id", ""),
            slot_id_raw=request.form.get("slot_id", ""),
            notes=request.form.get("notes"),
        )
        flash("Appointment request submitted successfully.", "success")
        return redirect(url_for("patient.dashboard"))
    except AppointmentServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("patient.dashboard")), exc.status_code


@patient_bp.route("/appointments/<int:appointment_id>/cancel", methods=["POST"])
@login_required
@role_required("patient")
def cancel_appointment(appointment_id: int):
    """Cancels an eligible pending or confirmed appointment owned by the patient."""
    try:
        transition_appointment_status(g.current_user, appointment_id, "cancelled")
        flash("Appointment cancelled successfully.", "info")
        return redirect(url_for("patient.dashboard"))
    except AppointmentServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("patient.dashboard")), exc.status_code


@patient_bp.route("/profile/edit", methods=["POST"])
@login_required
@role_required("patient")
def edit_profile():
    """Updates the logged-in patient's own demographic profile."""
    patient = Patient.query.filter_by(user_id=g.current_user.user_id).first()
    if patient is None:
        flash("Patient profile not found.", "danger")
        return redirect(url_for("patient.dashboard")), 404

    try:
        update_patient_self_profile(
            actor_user=g.current_user,
            patient=patient,
            full_name=request.form.get("full_name", ""),
            phone=request.form.get("phone", ""),
            dob_raw=request.form.get("dob", ""),
            gender=request.form.get("gender", ""),
            blood_group=request.form.get("blood_group"),
            address=request.form.get("address"),
        )
        flash("Profile updated successfully.", "success")
        return redirect(url_for("patient.dashboard"))
    except AppointmentServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("patient.dashboard")), exc.status_code


@patient_bp.route("/appointments/<int:appointment_id>/review", methods=["POST"])
@login_required
@role_required("patient")
def submit_review(appointment_id: int):
    """Submits a 1-5 star review for an owned completed appointment."""
    raw_rating = (request.form.get("rating") or "").strip()
    parsed_rating = int(raw_rating) if raw_rating.isdigit() else raw_rating
    comment = request.form.get("comment")

    review, error_msg, status_code = submit_patient_review(
        actor_user=g.current_user,
        appointment_id=appointment_id,
        rating=parsed_rating,
        comment=comment,
    )
    if review is None:
        flash(error_msg or "Unable to submit review.", "danger")
        return redirect(url_for("patient.dashboard")), status_code

    flash("Thank you! Your review has been submitted.", "success")
    return redirect(url_for("patient.dashboard"))
