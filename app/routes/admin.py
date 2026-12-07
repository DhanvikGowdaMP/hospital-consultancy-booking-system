from decimal import Decimal, InvalidOperation
import re
import secrets

from flask import Blueprint, flash, g, redirect, render_template, request, url_for
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.appointment import Appointment
from app.models.department import Department
from app.models.doctor import Doctor
from app.models.patient import Patient
from app.models.payment import Payment
from app.models.user import User
from app.rbac import Permission, has_permission, permission_required
from app.security import admin_role_required, generate_timed_token, login_required, role_required
from app.services.admin_service import (
    AdminServiceError,
    approve_refund,
    change_admin_role,
    create_admin_account,
    create_department,
    create_patient_account,
    delete_admin_account,
    delete_department,
    delete_doctor_account,
    delete_patient_account,
    edit_admin_name,
    edit_department,
    edit_doctor_profile,
    edit_patient_profile,
    get_admin_analytics,
    list_admin_accounts,
    toggle_department_status,
    update_admin_status,
    update_doctor_fee,
    update_doctor_status,
    update_patient_status,
)
from app.services.audit_service import record_audit_event
from app.services.mail_service import EmailDeliveryError, build_external_url, send_verification_email
from app.services.review_service import list_reviews_for_moderation, moderate_review
from app.services.settings_service import (
    SettingsPermissionError,
    SettingsValidationError,
    get_database_engine_status,
    get_system_settings,
    update_system_settings,
)

# Admin Blueprint
admin_bp = Blueprint("admin", __name__, url_prefix="/admin")

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
AUTHORIZED_ADMIN_ROLES = ("default_super_admin", "super_admin", "regular_admin")


@admin_bp.route("/dashboard")
@login_required
@role_required("admin")
@admin_role_required(*AUTHORIZED_ADMIN_ROLES)
def dashboard():
    """Authenticated Admin Dashboard for all three authorized admin tiers."""
    departments = Department.query.order_by(Department.department_id.asc()).all()
    admin_accounts = list_admin_accounts()
    doctors = Doctor.query.order_by(Doctor.doctor_id.asc()).all()
    patients = Patient.query.order_by(Patient.patient_id.asc()).all()
    payments = Payment.query.order_by(Payment.payment_id.asc()).all()
    appointments = Appointment.query.order_by(Appointment.appointment_date.desc(), Appointment.appointment_id.desc()).all()
    appt_counts = {
        "total": len(appointments),
        "pending": sum(1 for a in appointments if a.status == "pending"),
        "confirmed": sum(1 for a in appointments if a.status == "confirmed"),
        "completed": sum(1 for a in appointments if a.status == "completed"),
        "cancelled": sum(1 for a in appointments if a.status == "cancelled"),
        "rejected": sum(1 for a in appointments if a.status == "rejected"),
    }
    return render_template(
        "admin/dashboard.html",
        admin_user=g.current_user,
        departments=departments,
        admin_accounts=admin_accounts,
        doctors=doctors,
        patients=patients,
        payments=payments,
        appointments=appointments,
        appt_counts=appt_counts,
        analytics=get_admin_analytics(),
        system_settings=get_system_settings(),
        db_engine_status=get_database_engine_status(),
        reviews_for_moderation=list_reviews_for_moderation(),
        title="Admin Dashboard - Generic Hospital",
    )


@admin_bp.route("/admins", methods=["GET"])
@permission_required(Permission.VIEW_ADMINS)
def list_admins():
    """Lists administrator accounts (view-only for Regular Admins)."""
    admins = list_admin_accounts()
    return render_template(
        "admin/dashboard.html",
        admin_user=g.current_user,
        departments=Department.query.order_by(Department.department_id.asc()).all(),
        admin_accounts=admins,
        doctors=Doctor.query.order_by(Doctor.doctor_id.asc()).all(),
        patients=Patient.query.order_by(Patient.patient_id.asc()).all(),
        payments=Payment.query.order_by(Payment.payment_id.asc()).all(),
        title="Admin Dashboard - Generic Hospital",
    )


@admin_bp.route("/admins/create", methods=["POST"])
@login_required
@role_required("admin")
def create_admin():
    """Creates a Regular Admin (DSA/Other SA) or Super Admin (DSA only)."""
    try:
        create_admin_account(
            actor=g.current_user,
            email=request.form.get("email", ""),
            password=request.form.get("password", ""),
            admin_role=request.form.get("admin_role", ""),
            admin_full_name=request.form.get("admin_full_name", ""),
        )
        flash("Administrator account created successfully.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/admins/<int:target_user_id>/edit", methods=["POST"])
@login_required
@role_required("admin")
def edit_admin(target_user_id: int):
    """Updates an authorized administrator's actual full name."""
    try:
        edit_admin_name(
            actor=g.current_user,
            target_user_id=target_user_id,
            admin_full_name=request.form.get("admin_full_name", ""),
        )
        flash("Administrator name updated.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/admins/<int:target_user_id>/status", methods=["POST"])
@login_required
@role_required("admin")
def set_admin_status(target_user_id: int):
    """Enables, disables, or suspends an authorized target administrator."""
    try:
        update_admin_status(
            actor=g.current_user,
            target_user_id=target_user_id,
            new_status=(request.form.get("status") or "").strip().lower(),
        )
        flash("Administrator status updated.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/admins/<int:target_user_id>/role", methods=["POST"])
@login_required
@role_required("admin")
def set_admin_role(target_user_id: int):
    """Promotes or demotes an administrator. Strictly DSA-only."""
    try:
        change_admin_role(
            actor=g.current_user,
            target_user_id=target_user_id,
            new_admin_role=(request.form.get("admin_role") or "").strip(),
        )
        flash("Administrator role updated.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/admins/<int:target_user_id>/delete", methods=["POST"])
@login_required
@role_required("admin")
def remove_admin(target_user_id: int):
    """Deletes an authorized target administrator (never DSA)."""
    try:
        delete_admin_account(actor=g.current_user, target_user_id=target_user_id)
        flash("Administrator account removed.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/doctors/create", methods=["POST"])
@permission_required(Permission.MANAGE_DOCTORS)
def create_doctor():
    """Creates a doctor account internally by an authorized administrator.

    Regular Admins may create doctor profiles but cannot set consultation fees
    (attempting to supply consultation_fee as a Regular Admin returns 403).
    """
    full_name = (request.form.get("full_name") or "").strip()
    email = (request.form.get("email") or "").strip().lower()
    department_id_raw = (request.form.get("department_id") or "").strip()
    qualifications = (request.form.get("qualifications") or "").strip()
    experience_raw = (request.form.get("experience_years") or "").strip()
    fee_raw = (request.form.get("consultation_fee") or "").strip()
    bio = (request.form.get("bio") or "").strip() or None
    initial_password = request.form.get("initial_password") or ""

    # Enforce consultation fee restriction on doctor creation
    if fee_raw and not has_permission(g.current_user, Permission.CHANGE_CONSULTATION_FEES):
        record_audit_event(
            actor=g.current_user,
            action="doctor_create_with_fee",
            outcome="denied",
            target_type="doctor",
            detail={"email": email},
        )
        flash("Regular Admins cannot set consultation fees.", "danger")
        return redirect(url_for("admin.dashboard")), 403

    errors = []
    if not full_name or len(full_name) > 100:
        errors.append("Please provide doctor full name (up to 100 characters).")
    if not email or len(email) > 120 or not EMAIL_REGEX.match(email):
        errors.append("Please provide a valid doctor email address.")

    try:
        department_id = int(department_id_raw)
    except ValueError:
        department_id = 0
        errors.append("Please select a valid department.")

    if not qualifications or len(qualifications) > 255:
        errors.append("Please provide doctor qualifications (up to 255 characters).")

    try:
        experience_years = int(experience_raw)
        if experience_years < 0:
            errors.append("Experience years cannot be negative.")
    except ValueError:
        experience_years = 0
        errors.append("Experience years must be a valid integer.")

    if fee_raw:
        try:
            consultation_fee = Decimal(fee_raw)
            if consultation_fee < Decimal("0.00"):
                errors.append("Consultation fee cannot be negative.")
        except InvalidOperation:
            consultation_fee = Decimal("0.00")
            errors.append("Consultation fee must be a valid decimal amount.")
    else:
        consultation_fee = Decimal("0.00")

    if department_id and db.session.get(Department, department_id) is None:
        errors.append("Selected department does not exist.")

    if errors:
        for err in errors:
            flash(err, "danger")
        return redirect(url_for("admin.dashboard")), 400

    if User.query.filter_by(email=email).first() is not None:
        flash("An account with this email address already exists.", "danger")
        return redirect(url_for("admin.dashboard")), 409

    temp_password = initial_password.strip() if initial_password.strip() else secrets.token_urlsafe(16)

    new_user = User(
        email=email,
        password_hash=generate_password_hash(temp_password),
        role="doctor",
        admin_role=None,
        status="active",
        email_verified=False,
        email_verification_token_version=0,
    )

    try:
        db.session.add(new_user)
        db.session.flush()
        new_doctor = Doctor(
            user_id=new_user.user_id,
            full_name=full_name,
            department_id=department_id,
            qualifications=qualifications,
            experience_years=experience_years,
            consultation_fee=consultation_fee,
            bio=bio,
            is_available=True,
        )
        db.session.add(new_doctor)
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        flash("An account with this email address already exists.", "danger")
        return redirect(url_for("admin.dashboard")), 409

    record_audit_event(
        actor=g.current_user,
        action="doctor_create",
        outcome="success",
        target_type="doctor",
        target_id=new_doctor.doctor_id,
        target_user_id=new_user.user_id,
        detail={"department_id": department_id, "fee_set": bool(fee_raw)},
    )

    token = generate_timed_token(
        {"uid": new_user.user_id, "ver": new_user.email_verification_token_version},
        salt="email-verification",
    )
    verification_url = build_external_url("auth.verify_email", token=token)

    try:
        send_verification_email(new_user.email, verification_url, recipient_role="doctor")
    except EmailDeliveryError:
        flash(
            "Doctor account created with unverified email, but the verification email could not be sent due to an SMTP delivery failure.",
            "warning",
        )
        return redirect(url_for("admin.dashboard"))

    flash("Doctor account created and verification email sent.", "success")
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/doctors/<int:doctor_id>/edit", methods=["POST"])
@permission_required(Permission.MANAGE_DOCTORS)
def edit_doctor(doctor_id: int):
    """Edits doctor profile fields; blocks consultation_fee edits for Regular Admins."""
    try:
        edit_doctor_profile(
            actor=g.current_user,
            doctor_id=doctor_id,
            full_name=request.form.get("full_name"),
            department_id_raw=request.form.get("department_id"),
            qualifications=request.form.get("qualifications"),
            experience_raw=request.form.get("experience_years"),
            bio=request.form.get("bio"),
            is_available_raw=request.form.get("is_available"),
            consultation_fee_raw=request.form.get("consultation_fee"),
        )
        flash("Doctor profile updated.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/doctors/<int:doctor_id>/fee", methods=["POST"])
@permission_required(Permission.CHANGE_CONSULTATION_FEES)
def set_doctor_fee(doctor_id: int):
    """Updates doctor consultation fee (DSA & Other Super Admins only)."""
    try:
        update_doctor_fee(
            actor=g.current_user,
            doctor_id=doctor_id,
            fee_raw=request.form.get("consultation_fee", ""),
        )
        flash("Doctor consultation fee updated.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/doctors/<int:doctor_id>/status", methods=["POST"])
@permission_required(Permission.MANAGE_DOCTORS)
def set_doctor_status(doctor_id: int):
    """Enables, disables, or suspends a doctor account."""
    try:
        update_doctor_status(
            actor=g.current_user,
            doctor_id=doctor_id,
            new_status=(request.form.get("status") or "").strip().lower(),
        )
        flash("Doctor account status updated.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/doctors/<int:doctor_id>/delete", methods=["POST"])
@permission_required(Permission.MANAGE_DOCTORS)
def remove_doctor(doctor_id: int):
    """Deletes a doctor account only when no dependent appointments or reviews exist."""
    try:
        delete_doctor_account(actor=g.current_user, doctor_id=doctor_id)
        flash("Doctor account deleted.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/patients/create", methods=["POST"])
@permission_required(Permission.MANAGE_PATIENTS)
def create_patient():
    """Creates a patient account and profile by an authorized administrator."""
    try:
        create_patient_account(
            actor=g.current_user,
            email=request.form.get("email", ""),
            password=request.form.get("password", ""),
            full_name=request.form.get("full_name", ""),
            phone=request.form.get("phone", ""),
            dob_raw=request.form.get("dob", ""),
            gender=request.form.get("gender", ""),
            blood_group=request.form.get("blood_group"),
            address=request.form.get("address"),
        )
        flash("Patient account created successfully.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/patients/<int:patient_id>/edit", methods=["POST"])
@permission_required(Permission.MANAGE_PATIENTS)
def edit_patient(patient_id: int):
    """Updates patient demographic profile details."""
    try:
        edit_patient_profile(
            actor=g.current_user,
            patient_id=patient_id,
            full_name=request.form.get("full_name"),
            phone=request.form.get("phone"),
            dob_raw=request.form.get("dob"),
            gender=request.form.get("gender"),
            blood_group=request.form.get("blood_group"),
            address=request.form.get("address"),
        )
        flash("Patient profile updated.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/patients/<int:patient_id>/status", methods=["POST"])
@permission_required(Permission.MANAGE_PATIENTS)
def set_patient_status(patient_id: int):
    """Enables, disables, or suspends a patient account."""
    try:
        update_patient_status(
            actor=g.current_user,
            patient_id=patient_id,
            new_status=(request.form.get("status") or "").strip().lower(),
        )
        flash("Patient account status updated.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/patients/<int:patient_id>/delete", methods=["POST"])
@permission_required(Permission.MANAGE_PATIENTS)
def remove_patient(patient_id: int):
    """Deletes a patient account only when no dependent appointments or reviews exist."""
    try:
        delete_patient_account(actor=g.current_user, patient_id=patient_id)
        flash("Patient account deleted.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/payments/<int:payment_id>/refund", methods=["POST"])
@permission_required(Permission.APPROVE_REFUNDS)
def refund_payment(payment_id: int):
    """Approves a refund for a completed payment (permitted for all 3 admin levels)."""
    try:
        approve_refund(actor=g.current_user, payment_id=payment_id)
        flash("Refund approved and payment marked as refunded.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/financial/payment-settings", methods=["POST"])
@permission_required(Permission.MANAGE_PAYMENT_SETTINGS)
def manage_payment_settings():
    """RBAC boundary for payment settings management (DSA & Other SA only; persistence pending future phase)."""
    record_audit_event(
        actor=g.current_user,
        action="payment_settings_access",
        outcome="success",
        target_type="financial_settings",
    )
    flash(
        "Payment settings authorization verified (persistent gateway configuration is scheduled for a future phase).",
        "info",
    )
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/financial/final-decision", methods=["POST"])
@permission_required(Permission.FINAL_FINANCIAL_DECISIONS)
def final_financial_decision():
    """RBAC boundary for final financial decisions (DSA & Other SA only; workflow pending future phase)."""
    record_audit_event(
        actor=g.current_user,
        action="final_financial_decision_access",
        outcome="success",
        target_type="financial_decision",
    )
    flash(
        "Final financial decision authorization verified (settlement workflow is scheduled for a future phase).",
        "info",
    )
    return redirect(url_for("admin.dashboard"))


@admin_bp.route("/departments/create", methods=["POST"])
@permission_required(Permission.MANAGE_DEPARTMENTS)
def add_department():
    """Creates a new clinical department."""
    try:
        create_department(
            actor=g.current_user,
            name=request.form.get("name", ""),
            description=request.form.get("description"),
        )
        flash("Department created successfully.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/departments/<int:department_id>/edit", methods=["POST"])
@permission_required(Permission.MANAGE_DEPARTMENTS)
def update_department(department_id: int):
    """Updates an existing clinical department."""
    try:
        edit_department(
            actor=g.current_user,
            department_id=department_id,
            name=request.form.get("name", ""),
            description=request.form.get("description"),
        )
        flash("Department updated successfully.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/departments/<int:department_id>/status", methods=["POST"])
@permission_required(Permission.MANAGE_DEPARTMENTS)
def set_department_status(department_id: int):
    """Activates or deactivates a clinical department."""
    try:
        toggle_department_status(
            actor=g.current_user,
            department_id=department_id,
            new_status=request.form.get("status", ""),
        )
        flash("Department status updated.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/departments/<int:department_id>/delete", methods=["POST"])
@permission_required(Permission.MANAGE_DEPARTMENTS)
def remove_department(department_id: int):
    """Deletes a clinical department only when no doctors are associated with it."""
    try:
        delete_department(actor=g.current_user, department_id=department_id)
        flash("Department deleted.", "success")
        return redirect(url_for("admin.dashboard"))
    except AdminServiceError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), exc.status_code


@admin_bp.route("/settings", methods=["POST"])
@permission_required(Permission.MANAGE_SYSTEM_SETTINGS)
def update_settings():
    """Updates non-secret system configuration settings (Super Admins only)."""
    try:
        allowed_durations_raw = (
            request.form.get("allowed_appointment_durations")
            if "allowed_appointment_durations" in request.form
            else None
        )
        allowed_gaps_raw = (
            request.form.get("allowed_appointment_gaps")
            if "allowed_appointment_gaps" in request.form
            else None
        )
        update_system_settings(
            actor=g.current_user,
            duration_raw=request.form.get("default_consultation_duration", ""),
            registration_enabled_raw=request.form.get("patient_registration_enabled", ""),
            allowed_durations_raw=allowed_durations_raw,
            allowed_gaps_raw=allowed_gaps_raw,
        )
        flash("System settings updated.", "success")
        return redirect(url_for("admin.dashboard"))
    except SettingsPermissionError as exc:
        flash(exc.message, "danger")
        return redirect(url_for("admin.dashboard")), 403
    except SettingsValidationError as exc:
        flash(str(exc), "danger")
        return redirect(url_for("admin.dashboard")), 400


@admin_bp.route("/reviews/<int:review_id>/moderate", methods=["POST"])
@permission_required(Permission.MODERATE_REVIEWS)
def moderate_review_route(review_id: int):
    """Hides or restores a patient review with RBAC, reason validation, and audit logging."""
    action = (request.form.get("action") or "").strip().lower()
    if action not in {"hide", "restore"}:
        flash("Invalid moderation action.", "danger")
        return redirect(url_for("admin.dashboard")), 400

    is_visible = action == "restore"
    reason = request.form.get("reason")
    review, error_msg, status_code = moderate_review(
        actor_user=g.current_user,
        review_id=review_id,
        is_visible=is_visible,
        reason=reason,
    )
    if review is None:
        flash(error_msg or "Unable to moderate review.", "danger")
        return redirect(url_for("admin.dashboard")), status_code

    flash("Review hidden from public and doctor feeds." if not is_visible else "Review restored.", "success")
    return redirect(url_for("admin.dashboard"))
