"""Transaction-safe administrative hierarchy, user management, and financial service."""

from datetime import date
from decimal import Decimal, InvalidOperation
import re

from sqlalchemy import extract, func
from sqlalchemy.exc import IntegrityError
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models.appointment import Appointment
from app.models.department import Department
from app.models.doctor import Doctor
from app.models.patient import Patient
from app.models.payment import Payment
from app.models.review import Review
from app.models.user import User
from app.rbac import Permission, can_manage_admin_target, has_permission
from app.security import validate_password_strength
from app.services.audit_service import record_audit_event

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
ALLOWED_STATUSES = {"active", "inactive", "suspended"}
ALLOWED_GENDERS = {"male", "female", "other"}


class AdminServiceError(Exception):
    """Base exception for admin service operations with HTTP status code."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class AuthorizationDeniedError(AdminServiceError):
    def __init__(self, message: str = "You do not have permission to perform this action.") -> None:
        super().__init__(message, status_code=403)


class ResourceNotFoundError(AdminServiceError):
    def __init__(self, message: str = "Requested record was not found.") -> None:
        super().__init__(message, status_code=404)


class ConflictError(AdminServiceError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=409)


def list_admin_accounts() -> list[User]:
    return User.query.filter_by(role="admin").order_by(User.user_id.asc()).all()


def create_admin_account(
    actor: User,
    email: str,
    password: str,
    admin_role: str,
    admin_full_name: str = "",
) -> User:
    normalized_email = (email or "").strip().lower()
    target_role = (admin_role or "").strip()
    cleaned_name = (admin_full_name or "").strip()

    if target_role not in {"super_admin", "regular_admin"}:
        record_audit_event(
            actor=actor,
            action="admin_create",
            outcome="denied",
            target_type="admin",
            detail={"requested_admin_role": target_role},
        )
        raise AuthorizationDeniedError("Invalid or prohibited administrator role.")

    if not can_manage_admin_target(actor, target_user=None, new_admin_role=target_role):
        record_audit_event(
            actor=actor,
            action="admin_create",
            outcome="denied",
            target_type="admin",
            detail={"requested_admin_role": target_role},
        )
        raise AuthorizationDeniedError("You are not authorized to create this administrator level.")

    if not cleaned_name or len(cleaned_name) > 100:
        raise AdminServiceError("Admin full name is required (up to 100 characters).", 400)

    if not normalized_email or len(normalized_email) > 120 or not EMAIL_REGEX.match(normalized_email):
        raise AdminServiceError("Please provide a valid email address.", 400)

    pwd_err = validate_password_strength(password or "")
    if pwd_err:
        raise AdminServiceError(pwd_err, 400)

    if User.query.filter_by(email=normalized_email).first() is not None:
        raise ConflictError("An account with this email address already exists.")

    new_admin = User(
        email=normalized_email,
        password_hash=generate_password_hash(password),
        role="admin",
        admin_role=target_role,
        admin_full_name=cleaned_name,
        status="active",
        email_verified=True,
        email_verification_token_version=0,
    )
    try:
        db.session.add(new_admin)
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        raise ConflictError("An account with this email address already exists.") from exc

    record_audit_event(
        actor=actor,
        action="admin_create",
        outcome="success",
        target_type="admin",
        target_id=new_admin.user_id,
        target_user_id=new_admin.user_id,
        detail={"admin_role": target_role, "email": normalized_email},
    )
    return new_admin


def edit_admin_name(actor: User, target_user_id: int, admin_full_name: str) -> User:
    target = db.session.get(User, target_user_id)
    if target is None or target.role != "admin":
        raise ResourceNotFoundError("Administrator account not found.")

    if not can_manage_admin_target(actor, target_user=target):
        record_audit_event(
            actor=actor,
            action="admin_name_edit",
            outcome="denied",
            target_type="admin",
            target_id=target.user_id,
            target_user_id=target.user_id,
        )
        raise AuthorizationDeniedError("You are not authorized to edit this administrator.")

    cleaned_name = (admin_full_name or "").strip()
    if not cleaned_name or len(cleaned_name) > 100:
        raise AdminServiceError("Admin full name must be between 1 and 100 characters.", 400)

    target.admin_full_name = cleaned_name
    db.session.commit()
    record_audit_event(
        actor=actor,
        action="admin_name_edit",
        outcome="success",
        target_type="admin",
        target_id=target.user_id,
        target_user_id=target.user_id,
    )
    return target


def update_admin_status(actor: User, target_user_id: int, new_status: str) -> User:
    target = db.session.get(User, target_user_id)
    if target is None or target.role != "admin":
        raise ResourceNotFoundError("Administrator account not found.")

    if not can_manage_admin_target(actor, target_user=target):
        record_audit_event(
            actor=actor,
            action="admin_status_change",
            outcome="denied",
            target_type="admin",
            target_id=target.user_id,
            target_user_id=target.user_id,
            detail={"requested_status": new_status, "target_admin_role": target.admin_role},
        )
        raise AuthorizationDeniedError("You are not authorized to modify this administrator account.")

    if new_status not in ALLOWED_STATUSES:
        raise AdminServiceError("Invalid account status.", 400)

    previous_status = target.status
    target.status = new_status
    db.session.commit()

    record_audit_event(
        actor=actor,
        action="admin_status_change",
        outcome="success",
        target_type="admin",
        target_id=target.user_id,
        target_user_id=target.user_id,
        detail={"from_status": previous_status, "to_status": new_status},
    )
    return target


def change_admin_role(actor: User, target_user_id: int, new_admin_role: str) -> User:
    """Promotes or demotes an admin account. Strictly restricted to Default Super Admin."""
    target = db.session.get(User, target_user_id)
    if target is None or target.role != "admin":
        raise ResourceNotFoundError("Administrator account not found.")

    if not can_manage_admin_target(actor, target_user=target, new_admin_role=new_admin_role):
        record_audit_event(
            actor=actor,
            action="admin_role_change",
            outcome="denied",
            target_type="admin",
            target_id=target.user_id,
            target_user_id=target.user_id,
            detail={"target_admin_role": target.admin_role, "requested_admin_role": new_admin_role},
        )
        raise AuthorizationDeniedError("Only the Default Super Admin can promote or demote Super Admins.")

    if actor.admin_role != "default_super_admin":
        record_audit_event(
            actor=actor,
            action="admin_role_change",
            outcome="denied",
            target_type="admin",
            target_id=target.user_id,
            target_user_id=target.user_id,
            detail={"requested_admin_role": new_admin_role},
        )
        raise AuthorizationDeniedError("Only the Default Super Admin can change administrator levels.")

    previous_role = target.admin_role
    target.admin_role = new_admin_role
    db.session.commit()

    record_audit_event(
        actor=actor,
        action="admin_role_change",
        outcome="success",
        target_type="admin",
        target_id=target.user_id,
        target_user_id=target.user_id,
        detail={"from_admin_role": previous_role, "to_admin_role": new_admin_role},
    )
    return target


def delete_admin_account(actor: User, target_user_id: int) -> None:
    target = db.session.get(User, target_user_id)
    if target is None or target.role != "admin":
        raise ResourceNotFoundError("Administrator account not found.")

    if not can_manage_admin_target(actor, target_user=target):
        record_audit_event(
            actor=actor,
            action="admin_delete",
            outcome="denied",
            target_type="admin",
            target_id=target.user_id,
            target_user_id=target.user_id,
            detail={"target_admin_role": target.admin_role},
        )
        raise AuthorizationDeniedError("You are not authorized to delete this administrator account.")

    deleted_id = target.user_id
    deleted_role = target.admin_role
    db.session.delete(target)
    db.session.commit()

    record_audit_event(
        actor=actor,
        action="admin_delete",
        outcome="success",
        target_type="admin",
        target_id=deleted_id,
        target_user_id=deleted_id,
        detail={"deleted_admin_role": deleted_role},
    )


def edit_doctor_profile(
    actor: User,
    doctor_id: int,
    *,
    full_name: str | None = None,
    department_id_raw: str | None = None,
    qualifications: str | None = None,
    experience_raw: str | None = None,
    bio: str | None = None,
    is_available_raw: str | None = None,
    consultation_fee_raw: str | None = None,
) -> Doctor:
    if not has_permission(actor, Permission.MANAGE_DOCTORS):
        raise AuthorizationDeniedError()

    doctor = db.session.get(Doctor, doctor_id)
    if doctor is None:
        raise ResourceNotFoundError("Doctor profile not found.")

    if full_name is not None:
        cleaned_name = full_name.strip()
        if not cleaned_name or len(cleaned_name) > 100:
            raise AdminServiceError("Doctor full name must be between 1 and 100 characters.", 400)
        doctor.full_name = cleaned_name

    # Enforce strict backend consultation_fee restriction for Regular Admins
    if consultation_fee_raw is not None and consultation_fee_raw.strip() != "":
        try:
            requested_fee = Decimal(consultation_fee_raw.strip())
        except InvalidOperation as exc:
            raise AdminServiceError("Consultation fee must be a valid decimal amount.", 400) from exc
        if requested_fee < Decimal("0.00"):
            raise AdminServiceError("Consultation fee cannot be negative.", 400)

        if requested_fee != doctor.consultation_fee:
            if not has_permission(actor, Permission.CHANGE_CONSULTATION_FEES):
                record_audit_event(
                    actor=actor,
                    action="doctor_fee_change",
                    outcome="denied",
                    target_type="doctor",
                    target_id=doctor.doctor_id,
                    target_user_id=doctor.user_id,
                )
                raise AuthorizationDeniedError(
                    "Regular Admins are not permitted to set or modify consultation fees."
                )
            doctor.consultation_fee = requested_fee

    if department_id_raw is not None and department_id_raw.strip() != "":
        try:
            dept_id = int(department_id_raw.strip())
        except ValueError as exc:
            raise AdminServiceError("Invalid department identifier.", 400) from exc
        if db.session.get(Department, dept_id) is None:
            raise AdminServiceError("Selected department does not exist.", 400)
        doctor.department_id = dept_id

    if qualifications is not None:
        cleaned_qual = qualifications.strip()
        if not cleaned_qual or len(cleaned_qual) > 255:
            raise AdminServiceError("Qualifications must be between 1 and 255 characters.", 400)
        doctor.qualifications = cleaned_qual

    if experience_raw is not None and experience_raw.strip() != "":
        try:
            exp = int(experience_raw.strip())
        except ValueError as exc:
            raise AdminServiceError("Experience years must be an integer.", 400) from exc
        if exp < 0:
            raise AdminServiceError("Experience years cannot be negative.", 400)
        doctor.experience_years = exp

    if bio is not None:
        doctor.bio = bio.strip() or None

    if is_available_raw is not None:
        doctor.is_available = is_available_raw.strip().lower() in {"1", "true", "yes", "on"}

    db.session.commit()
    record_audit_event(
        actor=actor,
        action="doctor_profile_edit",
        outcome="success",
        target_type="doctor",
        target_id=doctor.doctor_id,
        target_user_id=doctor.user_id,
    )
    return doctor


def update_doctor_fee(actor: User, doctor_id: int, fee_raw: str) -> Doctor:
    if not has_permission(actor, Permission.CHANGE_CONSULTATION_FEES):
        record_audit_event(
            actor=actor,
            action="doctor_fee_change",
            outcome="denied",
            target_type="doctor",
            target_id=doctor_id,
        )
        raise AuthorizationDeniedError("Only Super Admins can change doctor consultation fees.")

    doctor = db.session.get(Doctor, doctor_id)
    if doctor is None:
        raise ResourceNotFoundError("Doctor profile not found.")

    try:
        new_fee = Decimal((fee_raw or "").strip())
    except InvalidOperation as exc:
        raise AdminServiceError("Consultation fee must be a valid decimal amount.", 400) from exc

    if new_fee < Decimal("0.00"):
        raise AdminServiceError("Consultation fee cannot be negative.", 400)

    old_fee = doctor.consultation_fee
    doctor.consultation_fee = new_fee
    db.session.commit()

    record_audit_event(
        actor=actor,
        action="doctor_fee_change",
        outcome="success",
        target_type="doctor",
        target_id=doctor.doctor_id,
        target_user_id=doctor.user_id,
        detail={"from_fee": str(old_fee), "to_fee": str(new_fee)},
    )
    return doctor


def update_doctor_status(actor: User, doctor_id: int, new_status: str) -> User:
    if not has_permission(actor, Permission.MANAGE_DOCTORS):
        raise AuthorizationDeniedError()
    doctor = db.session.get(Doctor, doctor_id)
    if doctor is None or doctor.user is None:
        raise ResourceNotFoundError("Doctor account not found.")
    if new_status not in ALLOWED_STATUSES:
        raise AdminServiceError("Invalid account status.", 400)

    old_status = doctor.user.status
    doctor.user.status = new_status
    db.session.commit()

    record_audit_event(
        actor=actor,
        action="doctor_status_change",
        outcome="success",
        target_type="doctor",
        target_id=doctor.doctor_id,
        target_user_id=doctor.user_id,
        detail={"from_status": old_status, "to_status": new_status},
    )
    return doctor.user


def delete_doctor_account(actor: User, doctor_id: int) -> None:
    if not has_permission(actor, Permission.MANAGE_DOCTORS):
        raise AuthorizationDeniedError()
    doctor = db.session.get(Doctor, doctor_id)
    if doctor is None or doctor.user is None:
        raise ResourceNotFoundError("Doctor account not found.")

    has_appointments = Appointment.query.filter_by(doctor_id=doctor.doctor_id).first() is not None
    has_reviews = Review.query.filter_by(doctor_id=doctor.doctor_id).first() is not None
    if has_appointments or has_reviews:
        record_audit_event(
            actor=actor,
            action="doctor_delete",
            outcome="failed",
            target_type="doctor",
            target_id=doctor.doctor_id,
            target_user_id=doctor.user_id,
            detail={"reason": "dependent_clinical_or_financial_records"},
        )
        raise ConflictError(
            "Cannot delete doctor account with existing appointments or reviews. Disable the account instead."
        )

    user = doctor.user
    target_uid = user.user_id
    db.session.delete(user)
    db.session.commit()

    record_audit_event(
        actor=actor,
        action="doctor_delete",
        outcome="success",
        target_type="doctor",
        target_id=doctor_id,
        target_user_id=target_uid,
    )


def create_patient_account(
    actor: User,
    *,
    email: str,
    password: str,
    full_name: str,
    phone: str,
    dob_raw: str,
    gender: str,
    blood_group: str | None = None,
    address: str | None = None,
) -> Patient:
    """Creates a patient user and demographic profile by an authorized administrator."""
    if not has_permission(actor, Permission.MANAGE_PATIENTS):
        record_audit_event(
            actor=actor,
            action="patient_create",
            outcome="denied",
            target_type="patient",
        )
        raise AuthorizationDeniedError()

    normalized_email = (email or "").strip().lower()
    cleaned_name = (full_name or "").strip()
    cleaned_phone = (phone or "").strip()
    cleaned_gender = (gender or "").strip().lower()

    if not normalized_email or len(normalized_email) > 120 or not EMAIL_REGEX.match(normalized_email):
        raise AdminServiceError("Please provide a valid email address.", 400)

    pwd_err = validate_password_strength(password or "")
    if pwd_err:
        raise AdminServiceError(pwd_err, 400)

    if not cleaned_name or len(cleaned_name) > 100:
        raise AdminServiceError("Full name must be between 1 and 100 characters.", 400)
    if not cleaned_phone or len(cleaned_phone) > 20:
        raise AdminServiceError("Phone number must be between 1 and 20 characters.", 400)
    if cleaned_gender not in ALLOWED_GENDERS:
        raise AdminServiceError("Invalid gender selection.", 400)

    try:
        parsed_dob = date.fromisoformat((dob_raw or "").strip())
    except ValueError as exc:
        raise AdminServiceError("Invalid date of birth (YYYY-MM-DD).", 400) from exc
    if parsed_dob >= date.today():
        raise AdminServiceError("Date of birth must be in the past.", 400)

    if User.query.filter_by(email=normalized_email).first() is not None:
        raise ConflictError("An account with this email address already exists.")

    new_user = User(
        email=normalized_email,
        password_hash=generate_password_hash(password),
        role="patient",
        admin_role=None,
        status="active",
        email_verified=True,
        email_verification_token_version=0,
    )
    try:
        db.session.add(new_user)
        db.session.flush()
        new_patient = Patient(
            user_id=new_user.user_id,
            full_name=cleaned_name,
            phone=cleaned_phone,
            date_of_birth=parsed_dob,
            gender=cleaned_gender,
            blood_group=(blood_group or "").strip()[:5] or None,
            address=(address or "").strip() or None,
        )
        db.session.add(new_patient)
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        raise ConflictError("An account with this email address already exists.") from exc

    record_audit_event(
        actor=actor,
        action="patient_create",
        outcome="success",
        target_type="patient",
        target_id=new_patient.patient_id,
        target_user_id=new_user.user_id,
        detail={"email": normalized_email},
    )
    return new_patient


def edit_patient_profile(
    actor: User,
    patient_id: int,
    *,
    full_name: str | None = None,
    phone: str | None = None,
    dob_raw: str | None = None,
    gender: str | None = None,
    blood_group: str | None = None,
    address: str | None = None,
) -> Patient:
    if not has_permission(actor, Permission.MANAGE_PATIENTS):
        raise AuthorizationDeniedError()

    patient = db.session.get(Patient, patient_id)
    if patient is None:
        raise ResourceNotFoundError("Patient profile not found.")

    if full_name is not None:
        cleaned = full_name.strip()
        if not cleaned or len(cleaned) > 100:
            raise AdminServiceError("Full name must be between 1 and 100 characters.", 400)
        patient.full_name = cleaned

    if phone is not None:
        cleaned_phone = phone.strip()
        if not cleaned_phone or len(cleaned_phone) > 20:
            raise AdminServiceError("Phone number must be between 1 and 20 characters.", 400)
        patient.phone = cleaned_phone

    if dob_raw is not None and dob_raw.strip() != "":
        try:
            parsed_dob = date.fromisoformat(dob_raw.strip())
        except ValueError as exc:
            raise AdminServiceError("Invalid date of birth (YYYY-MM-DD).", 400) from exc
        if parsed_dob >= date.today():
            raise AdminServiceError("Date of birth must be in the past.", 400)
        patient.date_of_birth = parsed_dob

    if gender is not None:
        cleaned_gender = gender.strip().lower()
        if cleaned_gender not in ALLOWED_GENDERS:
            raise AdminServiceError("Invalid gender selection.", 400)
        patient.gender = cleaned_gender

    if blood_group is not None:
        patient.blood_group = blood_group.strip()[:5] or None

    if address is not None:
        patient.address = address.strip() or None

    db.session.commit()
    record_audit_event(
        actor=actor,
        action="patient_profile_edit",
        outcome="success",
        target_type="patient",
        target_id=patient.patient_id,
        target_user_id=patient.user_id,
    )
    return patient


def update_patient_status(actor: User, patient_id: int, new_status: str) -> User:
    if not has_permission(actor, Permission.MANAGE_PATIENTS):
        raise AuthorizationDeniedError()
    patient = db.session.get(Patient, patient_id)
    if patient is None or patient.user is None:
        raise ResourceNotFoundError("Patient account not found.")
    if new_status not in ALLOWED_STATUSES:
        raise AdminServiceError("Invalid account status.", 400)

    old_status = patient.user.status
    patient.user.status = new_status
    db.session.commit()

    record_audit_event(
        actor=actor,
        action="patient_status_change",
        outcome="success",
        target_type="patient",
        target_id=patient.patient_id,
        target_user_id=patient.user_id,
        detail={"from_status": old_status, "to_status": new_status},
    )
    return patient.user


def delete_patient_account(actor: User, patient_id: int) -> None:
    if not has_permission(actor, Permission.MANAGE_PATIENTS):
        raise AuthorizationDeniedError()
    patient = db.session.get(Patient, patient_id)
    if patient is None or patient.user is None:
        raise ResourceNotFoundError("Patient account not found.")

    has_appointments = Appointment.query.filter_by(patient_id=patient.patient_id).first() is not None
    has_reviews = Review.query.filter_by(patient_id=patient.patient_id).first() is not None
    if has_appointments or has_reviews:
        record_audit_event(
            actor=actor,
            action="patient_delete",
            outcome="failed",
            target_type="patient",
            target_id=patient.patient_id,
            target_user_id=patient.user_id,
            detail={"reason": "dependent_clinical_or_financial_records"},
        )
        raise ConflictError(
            "Cannot delete patient account with existing appointments or reviews. Disable the account instead."
        )

    user = patient.user
    target_uid = user.user_id
    db.session.delete(user)
    db.session.commit()

    record_audit_event(
        actor=actor,
        action="patient_delete",
        outcome="success",
        target_type="patient",
        target_id=patient_id,
        target_user_id=target_uid,
    )


def approve_refund(actor: User, payment_id: int) -> Payment:
    if not has_permission(actor, Permission.APPROVE_REFUNDS):
        record_audit_event(
            actor=actor,
            action="refund_approve",
            outcome="denied",
            target_type="payment",
            target_id=payment_id,
        )
        raise AuthorizationDeniedError()

    payment = db.session.get(Payment, payment_id)
    if payment is None:
        raise ResourceNotFoundError("Payment record not found.")

    if payment.payment_status != "completed":
        raise ConflictError("Only completed payments can be refunded.")

    payment.payment_status = "refunded"
    db.session.commit()

    record_audit_event(
        actor=actor,
        action="refund_approve",
        outcome="success",
        target_type="payment",
        target_id=payment.payment_id,
        detail={"appointment_id": payment.appointment_id, "amount": str(payment.amount)},
    )
    return payment


def create_department(actor: User, name: str, description: str | None = None) -> Department:
    """Creates a clinical department after validating name and preventing case-insensitive duplicates."""
    if not has_permission(actor, Permission.MANAGE_DEPARTMENTS):
        record_audit_event(
            actor=actor,
            action="department_create",
            outcome="denied",
            target_type="department",
        )
        raise AuthorizationDeniedError()

    cleaned_name = (name or "").strip()
    if not cleaned_name or len(cleaned_name) > 100:
        raise AdminServiceError("Department name must be between 1 and 100 characters.", 400)

    cleaned_desc = (description or "").strip() or None
    if cleaned_desc and len(cleaned_desc) > 1000:
        raise AdminServiceError("Department description must be 1000 characters or fewer.", 400)

    existing = Department.query.filter(func.lower(Department.name) == cleaned_name.lower()).first()
    if existing is not None:
        raise ConflictError("A department with this name already exists.")

    dept = Department(name=cleaned_name, description=cleaned_desc, status="active")
    try:
        db.session.add(dept)
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        raise ConflictError("A department with this name already exists.") from exc

    record_audit_event(
        actor=actor,
        action="department_create",
        outcome="success",
        target_type="department",
        target_id=dept.department_id,
        detail={"name": cleaned_name},
    )
    return dept


def edit_department(
    actor: User,
    department_id: int,
    *,
    name: str,
    description: str | None = None,
) -> Department:
    """Updates department name and description with case-insensitive duplicate protection."""
    if not has_permission(actor, Permission.MANAGE_DEPARTMENTS):
        raise AuthorizationDeniedError()

    dept = db.session.get(Department, department_id)
    if dept is None:
        raise ResourceNotFoundError("Department not found.")

    cleaned_name = (name or "").strip()
    if not cleaned_name or len(cleaned_name) > 100:
        raise AdminServiceError("Department name must be between 1 and 100 characters.", 400)

    cleaned_desc = (description or "").strip() or None
    if cleaned_desc and len(cleaned_desc) > 1000:
        raise AdminServiceError("Department description must be 1000 characters or fewer.", 400)

    duplicate = (
        Department.query.filter(
            func.lower(Department.name) == cleaned_name.lower(),
            Department.department_id != department_id,
        ).first()
    )
    if duplicate is not None:
        raise ConflictError("Another department with this name already exists.")

    dept.name = cleaned_name
    dept.description = cleaned_desc
    db.session.commit()

    record_audit_event(
        actor=actor,
        action="department_edit",
        outcome="success",
        target_type="department",
        target_id=dept.department_id,
        detail={"name": cleaned_name},
    )
    return dept


def toggle_department_status(actor: User, department_id: int, new_status: str) -> Department:
    """Activates or deactivates a department."""
    if not has_permission(actor, Permission.MANAGE_DEPARTMENTS):
        raise AuthorizationDeniedError()

    dept = db.session.get(Department, department_id)
    if dept is None:
        raise ResourceNotFoundError("Department not found.")

    cleaned_status = (new_status or "").strip().lower()
    if cleaned_status not in {"active", "inactive"}:
        raise AdminServiceError("Invalid department status.", 400)

    old_status = dept.status
    dept.status = cleaned_status
    db.session.commit()

    record_audit_event(
        actor=actor,
        action="department_status_change",
        outcome="success",
        target_type="department",
        target_id=dept.department_id,
        detail={"from_status": old_status, "to_status": cleaned_status},
    )
    return dept


def delete_department(actor: User, department_id: int) -> None:
    """Deletes a department only if no doctors are associated with it."""
    if not has_permission(actor, Permission.MANAGE_DEPARTMENTS):
        raise AuthorizationDeniedError()

    dept = db.session.get(Department, department_id)
    if dept is None:
        raise ResourceNotFoundError("Department not found.")

    has_doctors = Doctor.query.filter_by(department_id=department_id).first() is not None
    if has_doctors:
        record_audit_event(
            actor=actor,
            action="department_delete",
            outcome="failed",
            target_type="department",
            target_id=department_id,
            detail={"reason": "enrolled_doctors_exist"},
        )
        raise ConflictError(
            "Cannot delete department with enrolled doctors. Deactivate the department instead."
        )

    dept_name = dept.name
    db.session.delete(dept)
    db.session.commit()

    record_audit_event(
        actor=actor,
        action="department_delete",
        outcome="success",
        target_type="department",
        target_id=department_id,
        detail={"name": dept_name},
    )


def get_admin_analytics() -> dict:
    """Computes live database-derived appointment, department, and payment analytics."""
    today = date.today()
    total_appointments = Appointment.query.count()
    monthly_appointments = (
        Appointment.query.filter(
            extract("year", Appointment.appointment_date) == today.year,
            extract("month", Appointment.appointment_date) == today.month,
        ).count()
    )

    active_departments_count = Department.query.filter_by(status="active").count()
    dist_rows = (
        db.session.query(Department.name, func.count(Appointment.appointment_id))
        .outerjoin(Doctor, Doctor.department_id == Department.department_id)
        .outerjoin(Appointment, Appointment.doctor_id == Doctor.doctor_id)
        .group_by(Department.department_id, Department.name)
        .order_by(func.count(Appointment.appointment_id).desc(), Department.name.asc())
        .all()
    )
    department_distribution = [{"name": name, "count": int(cnt)} for name, cnt in dist_rows]

    def _sum_by_status(status_name: str) -> tuple[int, Decimal]:
        row = (
            db.session.query(func.count(Payment.payment_id), func.coalesce(func.sum(Payment.amount), 0))
            .filter(Payment.payment_status == status_name)
            .first()
        )
        cnt = int(row[0] or 0)
        total = Decimal(str(row[1] or "0.00")).quantize(Decimal("0.01"))
        return cnt, total

    completed_count, completed_total = _sum_by_status("completed")
    refunded_count, refunded_total = _sum_by_status("refunded")
    pending_count, pending_total = _sum_by_status("pending")
    failed_count, _ = _sum_by_status("failed")
    total_payment_records = Payment.query.count()

    return {
        "monthly_appointments": monthly_appointments,
        "total_appointments": total_appointments,
        "active_departments_count": active_departments_count,
        "department_distribution": department_distribution,
        "completed_count": completed_count,
        "completed_total": completed_total,
        "refunded_count": refunded_count,
        "refunded_total": refunded_total,
        "pending_count": pending_count,
        "pending_total": pending_total,
        "failed_count": failed_count,
        "total_payment_records": total_payment_records,
    }
