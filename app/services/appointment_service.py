"""Service layer for P3.4: Doctor Discovery, Availability, Appointment FSM & Self-Profiles."""

from datetime import date, datetime, datetime as _real_datetime, time, timedelta
from zoneinfo import ZoneInfo

from flask import current_app, has_app_context
from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from app.extensions import db
from app.models.appointment import Appointment
from app.models.appointment_slot import AppointmentSlot
from app.models.availability import Availability
from app.models.department import Department
from app.models.doctor import Doctor
from app.models.patient import Patient
from app.models.user import User
from app.services.audit_service import record_audit_event
from app.services.mail_service import build_appointment_email
from app.services.notification_service import create_and_dispatch_notification
from app.services.review_service import get_doctor_rating_stats
from app.services.settings_service import get_system_settings

ACTIVE_LOCKED_APPT_STATUSES = ("pending", "confirmed", "completed")
ALLOWED_GENDERS = {"male", "female", "other"}


def get_app_now() -> datetime:
    """Returns current naive local datetime in the configured APP_TIMEZONE."""
    tz_name = "Asia/Kolkata"
    if has_app_context():
        tz_name = (current_app.config.get("APP_TIMEZONE") or "Asia/Kolkata").strip() or "Asia/Kolkata"
    try:
        return datetime.now(ZoneInfo(tz_name)).replace(tzinfo=None)
    except Exception:
        return datetime.now().replace(tzinfo=None)


def get_availability_display_status(window: Availability | None, now: datetime | None = None) -> str:
    """Returns 'Active' for enabled unexpired windows, otherwise 'Inactive'."""
    if window is None or not window.is_active:
        return "Inactive"
    ref_now = now or get_app_now()
    window_end = _real_datetime.combine(window.slot_date, window.end_time)
    if window_end <= ref_now:
        return "Inactive"
    return "Active"


def get_slot_display_status(slot: AppointmentSlot | None, now: datetime | None = None) -> str:
    """Returns 'Completed', 'Booked', 'Inactive', or 'Available' in priority order."""
    if slot is None:
        return "Inactive"
    appts = list(getattr(slot, "appointments", None) or [])
    if any(a.status == "completed" for a in appts):
        return "Completed"
    if any(a.status in ("pending", "confirmed") for a in appts):
        return "Booked"

    window = getattr(slot, "availability", None)
    if window is None or not window.is_active or not slot.is_active:
        return "Inactive"

    ref_now = now or get_app_now()
    if _real_datetime.combine(window.slot_date, window.end_time) <= ref_now:
        return "Inactive"
    if _real_datetime.combine(window.slot_date, slot.start_time) <= ref_now:
        return "Inactive"
    return "Available"

VALID_TRANSITIONS: dict[str, set[str]] = {
    "pending": {"confirmed", "rejected", "cancelled"},
    "confirmed": {"completed", "cancelled"},
    "completed": set(),
    "cancelled": set(),
    "rejected": set(),
}


class AppointmentServiceError(Exception):
    """Domain error carrying an HTTP status code."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class ForbiddenError(AppointmentServiceError):
    def __init__(self, message: str = "You do not have permission to access this resource.") -> None:
        super().__init__(message, status_code=403)


class NotFoundError(AppointmentServiceError):
    def __init__(self, message: str = "Requested record was not found.") -> None:
        super().__init__(message, status_code=404)


class ConflictError(AppointmentServiceError):
    def __init__(self, message: str) -> None:
        super().__init__(message, status_code=409)


def get_active_departments() -> list[Department]:
    return (
        Department.query.filter_by(status="active")
        .order_by(Department.department_id.asc())
        .all()
    )


def _format_name_from_email(email: str | None) -> str:
    """Derives a clean capitalized display name from an email local-part without exposing the domain."""
    local_part = (email or "").split("@", 1)[0].strip()
    if not local_part:
        return ""
    tokens = [t for t in local_part.replace(".", " ").replace("_", " ").replace("-", " ").split() if t]
    if not tokens:
        return ""
    return " ".join(part.capitalize() for part in tokens)


def format_doctor_display_name(doctor: Doctor | None) -> tuple[str, str]:
    """Returns stored actual doctor name and initials, or 'Name not provided' fallback."""
    if doctor is None:
        return "Name not provided", "DR"
    stored_name = (getattr(doctor, "full_name", None) or "").strip()
    if not stored_name:
        return "Name not provided", "DR"
    tokens = [t for t in stored_name.replace(".", " ").split() if t]
    initials = "".join(part[0].upper() for part in tokens[:2]) if tokens else "DR"
    return stored_name, (initials if len(initials) >= 2 else f"D{initials}")


def format_doctor_name(doctor: Doctor | None) -> str:
    """Returns the primary stored full name for a Doctor with safe fallback."""
    return format_doctor_display_name(doctor)[0]


def format_patient_name(patient: Patient | None) -> str:
    """Returns the primary stored full name for a Patient with safe fallback."""
    if patient is None:
        return "Name not provided"
    cleaned = (getattr(patient, "full_name", None) or "").strip()
    return cleaned if cleaned else "Name not provided"


def format_admin_name(user: User | None) -> str:
    """Returns the primary stored full name for an Admin user with safe fallback."""
    if user is None:
        return "Name not provided"
    cleaned = (getattr(user, "admin_full_name", None) or "").strip()
    return cleaned if cleaned else "Name not provided"


def format_admin_role(admin_role: str | None) -> str:
    """Formats canonical admin_role enum values into human-readable labels."""
    labels = {
        "default_super_admin": "Default Super Admin",
        "super_admin": "Super Admin",
        "regular_admin": "Regular Admin",
    }
    return labels.get(admin_role or "", (admin_role or "Administrator").replace("_", " ").title())


def get_doctor_discovery_summary_counts() -> dict[str, int]:
    """Returns registered and verified/available doctor counts for discovery empty states."""
    total_registered = Doctor.query.count()
    verified_available = (
        Doctor.query.join(User, Doctor.user_id == User.user_id)
        .join(Department, Doctor.department_id == Department.department_id)
        .filter(
            User.status == "active",
            User.email_verified.is_(True),
            Doctor.is_available.is_(True),
            Department.status == "active",
        )
        .count()
    )
    return {
        "total_registered": int(total_registered),
        "verified_available": int(verified_available),
    }


def discover_doctors_with_slots(
    department_id: int | None = None,
    search_query: str | None = None,
    availability_filter: str | None = None,
    sort_by: str | None = None,
) -> list[tuple[Doctor, list[Availability]]]:
    """Returns active, verified, available doctors and their open future slots."""
    query = (
        Doctor.query.join(User, Doctor.user_id == User.user_id)
        .join(Department, Doctor.department_id == Department.department_id)
        .filter(
            User.status == "active",
            User.email_verified.is_(True),
            Doctor.is_available.is_(True),
            Department.status == "active",
        )
    )
    if department_id is not None:
        query = query.filter(Doctor.department_id == department_id)

    cleaned_q = (search_query or "").strip()
    if cleaned_q:
        pattern = f"%{cleaned_q}%"
        query = query.filter(
            or_(
                Doctor.full_name.ilike(pattern),
                User.email.ilike(pattern),
                Doctor.qualifications.ilike(pattern),
                Department.name.ilike(pattern),
                Doctor.bio.ilike(pattern),
            )
        )

    doctors = query.order_by(Doctor.doctor_id.asc()).all()
    rating_stats = get_doctor_rating_stats([doc.doctor_id for doc in doctors])
    now = get_app_now()
    today = now.date()

    results: list[tuple[Doctor, list[AppointmentSlot]]] = []
    for doc in doctors:
        doc_stats = rating_stats.get(doc.doctor_id, {"average_rating": None, "review_count": 0})
        doc.average_rating = doc_stats["average_rating"]
        doc.review_count = doc_stats["review_count"]
        doc.display_name, doc.initials = format_doctor_display_name(doc)

        candidate_slots = (
            AppointmentSlot.query.join(
                Availability, AppointmentSlot.availability_id == Availability.availability_id
            )
            .filter(
                Availability.doctor_id == doc.doctor_id,
                Availability.is_active.is_(True),
                AppointmentSlot.is_active.is_(True),
                Availability.slot_date >= today,
            )
            .order_by(Availability.slot_date.asc(), AppointmentSlot.start_time.asc())
            .all()
        )

        unexpired_window_slots = [
            s
            for s in candidate_slots
            if _real_datetime.combine(s.availability.slot_date, s.availability.end_time) > now
        ]
        slot_entries = [
            {
                "slot": s,
                "slot_date": s.availability.slot_date,
                "status": get_slot_display_status(s, now=now),
            }
            for s in unexpired_window_slots
        ]
        for entry in slot_entries:
            entry["is_booked"] = entry["status"] in ("Booked", "Completed")

        open_slots = [entry["slot"] for entry in slot_entries if entry["status"] == "Available"]
        doc.all_window_slots = slot_entries
        doc.booked_slots_count = sum(1 for entry in slot_entries if entry["is_booked"])
        doc.next_available_slot = open_slots[0] if open_slots else None
        if availability_filter == "available" and not open_slots:
            continue
        if availability_filter == "unavailable" and open_slots:
            continue
        results.append((doc, open_slots))

    if sort_by == "experience":
        results.sort(key=lambda item: (-item[0].experience_years, item[0].doctor_id))
    elif sort_by == "rating":
        results.sort(
            key=lambda item: (
                -(item[0].average_rating if item[0].average_rating is not None else -1.0),
                -item[0].review_count,
                item[0].doctor_id,
            )
        )
    return results


def _has_overlapping_active_slot(
    doctor_id: int,
    slot_date: date,
    start_time: time,
    end_time: time,
    exclude_availability_id: int | None = None,
) -> bool:
    query = Availability.query.filter(
        Availability.doctor_id == doctor_id,
        Availability.slot_date == slot_date,
        Availability.is_active.is_(True),
        Availability.start_time < end_time,
        Availability.end_time > start_time,
    )
    if exclude_availability_id is not None:
        query = query.filter(Availability.availability_id != exclude_availability_id)
    return query.first() is not None


def generate_slots_for_window(
    start_time: time,
    end_time: time,
    duration_minutes: int,
    gap_minutes: int,
) -> list[tuple[time, time]]:
    """Generates non-overlapping (start, end) slot pairs strictly inside [start_time, end_time]."""
    if duration_minutes <= 0 or gap_minutes < 0:
        raise AppointmentServiceError("Invalid appointment duration or gap.", 400)

    anchor = date(2000, 1, 1)
    cursor = datetime.combine(anchor, start_time)
    window_end = datetime.combine(anchor, end_time)
    duration_delta = timedelta(minutes=duration_minutes)
    step_delta = timedelta(minutes=duration_minutes + gap_minutes)

    generated: list[tuple[time, time]] = []
    while cursor + duration_delta <= window_end:
        slot_end = cursor + duration_delta
        generated.append((cursor.time(), slot_end.time()))
        cursor = cursor + step_delta

    if not generated:
        raise AppointmentServiceError(
            "The selected availability window is too short for the chosen appointment duration.",
            400,
        )
    return generated


def create_availability_slot(
    actor_user: User,
    doctor: Doctor,
    slot_date_raw: str,
    start_time_raw: str,
    end_time_raw: str,
    duration_minutes_raw: str | int | None = None,
    gap_minutes_raw: str | int | None = None,
) -> Availability:
    """Creates a date-specific availability window and generates its AppointmentSlot records."""
    try:
        parsed_date = date.fromisoformat((slot_date_raw or "").strip())
    except ValueError as exc:
        raise AppointmentServiceError("Please provide a valid slot date (YYYY-MM-DD).", 400) from exc

    if parsed_date < get_app_now().date():
        raise AppointmentServiceError("Slot date cannot be in the past.", 400)

    try:
        parsed_start = time.fromisoformat((start_time_raw or "").strip())
        parsed_end = time.fromisoformat((end_time_raw or "").strip())
    except ValueError as exc:
        raise AppointmentServiceError("Please provide valid start and end times (HH:MM).", 400) from exc

    if parsed_end <= parsed_start:
        raise AppointmentServiceError("End time must be after start time.", 400)

    settings = get_system_settings()
    allowed_durations = settings["allowed_appointment_durations"]
    allowed_gaps = settings["allowed_appointment_gaps"]

    if duration_minutes_raw is None or str(duration_minutes_raw).strip() == "":
        duration_minutes = settings["default_consultation_duration"]
    else:
        try:
            duration_minutes = int(str(duration_minutes_raw).strip())
        except ValueError as exc:
            raise AppointmentServiceError("Appointment duration must be a valid integer.", 400) from exc
    if duration_minutes not in allowed_durations:
        raise AppointmentServiceError(
            f"Selected appointment duration ({duration_minutes} min) is not permitted by system settings.",
            400,
        )

    if gap_minutes_raw is None or str(gap_minutes_raw).strip() == "":
        gap_minutes = 0 if 0 in allowed_gaps else allowed_gaps[0]
    else:
        try:
            gap_minutes = int(str(gap_minutes_raw).strip())
        except ValueError as exc:
            raise AppointmentServiceError("Appointment gap must be a valid integer.", 400) from exc
    if gap_minutes not in allowed_gaps:
        raise AppointmentServiceError(
            f"Selected appointment gap ({gap_minutes} min) is not permitted by system settings.",
            400,
        )

    slot_pairs = generate_slots_for_window(parsed_start, parsed_end, duration_minutes, gap_minutes)

    if _has_overlapping_active_slot(doctor.doctor_id, parsed_date, parsed_start, parsed_end):
        raise ConflictError("This time slot overlaps with an existing active availability slot.")

    window = Availability(
        doctor_id=doctor.doctor_id,
        slot_date=parsed_date,
        start_time=parsed_start,
        end_time=parsed_end,
        duration_minutes=duration_minutes,
        gap_minutes=gap_minutes,
        is_active=True,
    )
    db.session.add(window)
    db.session.flush()

    for s_start, s_end in slot_pairs:
        db.session.add(
            AppointmentSlot(
                availability_id=window.availability_id,
                start_time=s_start,
                end_time=s_end,
                is_active=True,
            )
        )
    db.session.commit()

    record_audit_event(
        actor=actor_user,
        action="availability_create",
        outcome="success",
        target_type="availability",
        target_id=window.availability_id,
        target_user_id=actor_user.user_id,
        detail={
            "slot_date": parsed_date.isoformat(),
            "duration_minutes": duration_minutes,
            "gap_minutes": gap_minutes,
            "generated_slots": len(slot_pairs),
        },
    )
    return window


def toggle_availability_slot(actor_user: User, doctor: Doctor, availability_id: int) -> Availability:
    """Enables or disables an availability slot owned by the doctor."""
    slot = db.session.get(Availability, availability_id)
    if slot is None:
        raise NotFoundError("Availability slot not found.")
    if slot.doctor_id != doctor.doctor_id:
        record_audit_event(
            actor=actor_user,
            action="availability_toggle",
            outcome="denied",
            target_type="availability",
            target_id=availability_id,
        )
        raise ForbiddenError("You can only manage your own availability slots.")

    if slot.is_active:
        has_active_appt = (
            Appointment.query.filter(
                Appointment.availability_id == slot.availability_id,
                Appointment.status.in_(ACTIVE_LOCKED_APPT_STATUSES),
            ).first()
            is not None
        )
        if has_active_appt:
            raise ConflictError("Cannot disable an availability slot that has an active or completed appointment.")
        slot.is_active = False
    else:
        if _has_overlapping_active_slot(
            doctor.doctor_id,
            slot.slot_date,
            slot.start_time,
            slot.end_time,
            exclude_availability_id=slot.availability_id,
        ):
            raise ConflictError("Cannot re-enable slot because it overlaps another active slot.")
        slot.is_active = True

    db.session.commit()
    record_audit_event(
        actor=actor_user,
        action="availability_toggle",
        outcome="success",
        target_type="availability",
        target_id=slot.availability_id,
        target_user_id=actor_user.user_id,
        detail={"is_active": slot.is_active},
    )
    return slot


def book_appointment(
    actor_user: User,
    patient: Patient,
    doctor_id_raw: str,
    slot_id_raw: str,
    notes: str | None = None,
) -> Appointment:
    """Books an individual AppointmentSlot atomically using uq_active_slot as concurrency barrier."""
    try:
        doctor_id = int((doctor_id_raw or "").strip())
        slot_id = int((slot_id_raw or "").strip())
    except ValueError as exc:
        raise AppointmentServiceError("Invalid doctor or appointment slot identifier.", 400) from exc

    doctor = db.session.get(Doctor, doctor_id)
    if (
        doctor is None
        or doctor.user is None
        or doctor.user.status != "active"
        or not doctor.user.email_verified
        or not doctor.is_available
        or doctor.department is None
        or doctor.department.status != "active"
    ):
        raise AppointmentServiceError("Selected doctor is currently unavailable for booking.", 400)

    slot = db.session.get(AppointmentSlot, slot_id)
    if slot is None or slot.availability is None:
        raise NotFoundError("Selected appointment slot does not exist.")
    window = slot.availability
    if window.doctor_id != doctor.doctor_id:
        raise AppointmentServiceError("Selected appointment slot does not belong to the chosen doctor.", 400)
    if not window.is_active:
        raise AppointmentServiceError("Selected availability window is not active.", 400)
    now = get_app_now()
    if _real_datetime.combine(window.slot_date, window.end_time) <= now:
        raise AppointmentServiceError("Cannot book a slot from an expired availability window.", 400)
    if not slot.is_active:
        raise AppointmentServiceError("Selected appointment slot is not active.", 400)
    if _real_datetime.combine(window.slot_date, slot.start_time) <= now:
        raise AppointmentServiceError("Cannot book an appointment slot whose start time has already passed.", 400)

    existing = (
        Appointment.query.filter(
            Appointment.slot_id == slot.slot_id,
            Appointment.status.in_(ACTIVE_LOCKED_APPT_STATUSES),
        ).first()
    )
    if existing is not None:
        raise ConflictError("This consultation slot has already been booked.")

    cleaned_notes = (notes or "").strip() or None
    if cleaned_notes and len(cleaned_notes) > 500:
        raise AppointmentServiceError("Appointment notes must be 500 characters or fewer.", 400)
    appointment = Appointment(
        patient_id=patient.patient_id,
        doctor_id=doctor.doctor_id,
        availability_id=window.availability_id,
        slot_id=slot.slot_id,
        appointment_date=window.slot_date,
        status="pending",
        notes=cleaned_notes,
    )

    try:
        db.session.add(appointment)
        db.session.commit()
    except IntegrityError as exc:
        db.session.rollback()
        raise ConflictError("This consultation slot has already been booked.") from exc

    record_audit_event(
        actor=actor_user,
        action="appointment_book",
        outcome="success",
        target_type="appointment",
        target_id=appointment.appointment_id,
        target_user_id=doctor.user_id,
        detail={
            "availability_id": window.availability_id,
            "slot_id": slot.slot_id,
            "slot_date": window.slot_date.isoformat(),
        },
    )
    _dispatch_appointment_lifecycle_notifications(
        appointment=appointment,
        event_type="appointment_booked",
        actor_user=actor_user,
    )
    return appointment


def _dispatch_appointment_lifecycle_notifications(
    appointment: Appointment,
    event_type: str,
    actor_user: User | None = None,
) -> None:
    """Dispatches non-blocking in-app and email notifications for appointment lifecycle events."""
    try:
        patient = appointment.patient
        doctor = appointment.doctor
        patient_user = patient.user if patient is not None else None
        doctor_user = doctor.user if doctor is not None else None
        slot = appointment.slot or appointment.availability

        appt_date = appointment.appointment_date.isoformat()
        time_range = (
            f"{slot.start_time.strftime('%H:%M')} - {slot.end_time.strftime('%H:%M')}"
            if slot is not None
            else None
        )
        patient_name = format_patient_name(patient)
        doctor_label = format_doctor_name(doctor)

        targets: list[tuple[User, str, str, str, str]] = []
        if event_type == "appointment_booked":
            if doctor_user is not None:
                targets.append(
                    (
                        doctor_user,
                        doctor_label,
                        f"Patient: {patient_name}",
                        "New Appointment Request",
                        f"{patient_name} booked an appointment for {appt_date}"
                        + (f" ({time_range})." if time_range else "."),
                    )
                )
            if patient_user is not None:
                targets.append(
                    (
                        patient_user,
                        patient_name,
                        doctor_label,
                        "Appointment Request Submitted",
                        f"Your appointment with {doctor_label} on {appt_date}"
                        + (f" ({time_range}) " if time_range else " ")
                        + "is pending confirmation.",
                    )
                )
        elif event_type == "appointment_confirmed" and patient_user is not None:
            targets.append(
                (
                    patient_user,
                    patient_name,
                    doctor_label,
                    "Appointment Confirmed",
                    f"Your appointment with {doctor_label} on {appt_date}"
                    + (f" ({time_range}) " if time_range else " ")
                    + "has been confirmed.",
                )
            )
        elif event_type == "appointment_rejected" and patient_user is not None:
            targets.append(
                (
                    patient_user,
                    patient_name,
                    doctor_label,
                    "Appointment Request Declined",
                    f"Your appointment request with {doctor_label} on {appt_date}"
                    + (f" ({time_range}) " if time_range else " ")
                    + "was declined.",
                )
            )
        elif event_type == "appointment_completed" and patient_user is not None:
            targets.append(
                (
                    patient_user,
                    patient_name,
                    doctor_label,
                    "Consultation Completed",
                    f"Your consultation with {doctor_label} on {appt_date} is marked completed. You can now leave a review.",
                )
            )
        elif event_type == "appointment_cancelled":
            actor_role = getattr(actor_user, "role", None)
            if actor_role == "patient" and doctor_user is not None:
                targets.append(
                    (
                        doctor_user,
                        doctor_label,
                        f"Patient: {patient_name}",
                        "Appointment Cancelled",
                        f"{patient_name} cancelled the appointment on {appt_date}"
                        + (f" ({time_range})." if time_range else "."),
                    )
                )
            elif actor_role != "patient" and patient_user is not None:
                targets.append(
                    (
                        patient_user,
                        patient_name,
                        doctor_label,
                        "Appointment Cancelled",
                        f"Your appointment with {doctor_label} on {appt_date}"
                        + (f" ({time_range}) " if time_range else " ")
                        + "was cancelled.",
                    )
                )

        for recipient_user, recipient_name, counterpart_label, title, message in targets:
            subject, body_text, body_html = build_appointment_email(
                event_type=event_type,
                recipient_name=recipient_name,
                counterpart_label=counterpart_label,
                appointment_date=appt_date,
                time_range=time_range,
            )
            create_and_dispatch_notification(
                recipient_user_id=recipient_user.user_id,
                event_type=event_type,
                title=title,
                message=message,
                idempotency_key=f"{event_type}:{appointment.appointment_id}:user:{recipient_user.user_id}",
                channel="both",
                recipient_email=recipient_user.email,
                email_subject=subject,
                email_body_text=body_text,
                email_body_html=body_html,
                actor_user=actor_user,
            )
    except Exception:
        db.session.rollback()


def transition_appointment_status(actor_user: User, appointment_id: int, target_status: str) -> Appointment:
    """Transitions an appointment through the finite state machine with strict ownership checks."""
    appt = db.session.get(Appointment, appointment_id)
    if appt is None:
        raise NotFoundError("Appointment not found.")

    if actor_user.role == "patient":
        patient = Patient.query.filter_by(user_id=actor_user.user_id).first()
        if patient is None or appt.patient_id != patient.patient_id:
            record_audit_event(
                actor=actor_user,
                action=f"appointment_{target_status}",
                outcome="denied",
                target_type="appointment",
                target_id=appointment_id,
            )
            raise ForbiddenError("You can only manage your own appointments.")
        if target_status != "cancelled":
            raise ForbiddenError("Patients can only cancel appointments.")
    elif actor_user.role == "doctor":
        doctor = Doctor.query.filter_by(user_id=actor_user.user_id).first()
        if doctor is None or appt.doctor_id != doctor.doctor_id:
            record_audit_event(
                actor=actor_user,
                action=f"appointment_{target_status}",
                outcome="denied",
                target_type="appointment",
                target_id=appointment_id,
            )
            raise ForbiddenError("You can only manage appointments assigned to you.")
        if target_status not in {"confirmed", "rejected", "completed", "cancelled"}:
            raise ForbiddenError("Invalid doctor appointment action.")
    else:
        raise ForbiddenError()

    allowed_next = VALID_TRANSITIONS.get(appt.status, set())
    if target_status not in allowed_next:
        raise ConflictError(
            f"Illegal transition: cannot change appointment from '{appt.status}' to '{target_status}'."
        )

    previous_status = appt.status
    appt.status = target_status
    db.session.commit()

    record_audit_event(
        actor=actor_user,
        action=f"appointment_{target_status}",
        outcome="success",
        target_type="appointment",
        target_id=appt.appointment_id,
        detail={"from_status": previous_status, "to_status": target_status},
    )
    _dispatch_appointment_lifecycle_notifications(
        appointment=appt,
        event_type=f"appointment_{target_status}",
        actor_user=actor_user,
    )
    return appt


def update_patient_self_profile(
    actor_user: User,
    patient: Patient,
    *,
    full_name: str,
    phone: str,
    dob_raw: str,
    gender: str,
    blood_group: str | None = None,
    address: str | None = None,
) -> Patient:
    cleaned_name = (full_name or "").strip()
    cleaned_phone = (phone or "").strip()
    cleaned_gender = (gender or "").strip().lower()

    if not cleaned_name or len(cleaned_name) > 100:
        raise AppointmentServiceError("Full name must be between 1 and 100 characters.", 400)
    if not cleaned_phone or len(cleaned_phone) > 20:
        raise AppointmentServiceError("Phone number must be between 1 and 20 characters.", 400)
    if cleaned_gender not in ALLOWED_GENDERS:
        raise AppointmentServiceError("Please select a valid gender.", 400)
    try:
        parsed_dob = date.fromisoformat((dob_raw or "").strip())
    except ValueError as exc:
        raise AppointmentServiceError("Please provide a valid date of birth (YYYY-MM-DD).", 400) from exc
    if parsed_dob >= date.today():
        raise AppointmentServiceError("Date of birth must be in the past.", 400)

    patient.full_name = cleaned_name
    patient.phone = cleaned_phone
    patient.date_of_birth = parsed_dob
    patient.gender = cleaned_gender
    patient.blood_group = (blood_group or "").strip()[:5] or None
    patient.address = (address or "").strip() or None
    db.session.commit()

    record_audit_event(
        actor=actor_user,
        action="patient_self_profile_edit",
        outcome="success",
        target_type="patient",
        target_id=patient.patient_id,
        target_user_id=actor_user.user_id,
    )
    return patient


def update_doctor_self_profile(
    actor_user: User,
    doctor: Doctor,
    *,
    full_name: str | None = None,
    qualifications: str,
    experience_raw: str,
    bio: str | None = None,
    is_available_raw: str | None = None,
    consultation_fee_raw: str | None = None,
) -> Doctor:
    if consultation_fee_raw is not None and consultation_fee_raw.strip() != "":
        record_audit_event(
            actor=actor_user,
            action="doctor_self_fee_edit",
            outcome="denied",
            target_type="doctor",
            target_id=doctor.doctor_id,
            target_user_id=actor_user.user_id,
        )
        raise ForbiddenError("Doctors are not permitted to modify consultation fees.")

    if full_name is not None:
        cleaned_name = full_name.strip()
        if not cleaned_name or len(cleaned_name) > 100:
            raise AppointmentServiceError("Doctor full name must be between 1 and 100 characters.", 400)
        doctor.full_name = cleaned_name

    cleaned_qual = (qualifications or "").strip()
    if not cleaned_qual or len(cleaned_qual) > 255:
        raise AppointmentServiceError("Qualifications must be between 1 and 255 characters.", 400)

    try:
        exp = int((experience_raw or "").strip())
    except ValueError as exc:
        raise AppointmentServiceError("Experience years must be a valid integer.", 400) from exc
    if exp < 0:
        raise AppointmentServiceError("Experience years cannot be negative.", 400)

    doctor.qualifications = cleaned_qual
    doctor.experience_years = exp
    doctor.bio = (bio or "").strip() or None
    if is_available_raw is not None:
        doctor.is_available = is_available_raw.strip().lower() in {"1", "true", "yes", "on"}
    db.session.commit()

    record_audit_event(
        actor=actor_user,
        action="doctor_self_profile_edit",
        outcome="success",
        target_type="doctor",
        target_id=doctor.doctor_id,
        target_user_id=actor_user.user_id,
    )
    return doctor


def update_consultation_notes(actor_user: User, appointment_id: int, notes: str | None) -> Appointment:
    """Adds, edits, or clears consultation notes for a doctor's confirmed or completed appointment."""
    if actor_user is None or actor_user.role != "doctor":
        raise ForbiddenError("Only doctors can manage consultation notes.")

    doctor = Doctor.query.filter_by(user_id=actor_user.user_id).first()
    if doctor is None:
        raise ForbiddenError("Doctor profile not found.")

    appt = db.session.get(Appointment, appointment_id)
    if appt is None:
        raise NotFoundError("Appointment not found.")

    if appt.doctor_id != doctor.doctor_id:
        record_audit_event(
            actor=actor_user,
            action="appointment_notes_update",
            outcome="denied",
            target_type="appointment",
            target_id=appointment_id,
        )
        raise ForbiddenError("You can only manage consultation notes for your own appointments.")

    if appt.status not in {"confirmed", "completed"}:
        raise ConflictError(
            f"Consultation notes can only be updated for confirmed or completed appointments (current: '{appt.status}')."
        )

    cleaned_notes = (notes or "").strip() or None
    if cleaned_notes and len(cleaned_notes) > 1000:
        raise AppointmentServiceError("Consultation notes must be 1000 characters or fewer.", 400)

    appt.notes = cleaned_notes
    db.session.commit()

    record_audit_event(
        actor=actor_user,
        action="appointment_notes_update",
        outcome="success",
        target_type="appointment",
        target_id=appt.appointment_id,
        detail={
            "has_notes": cleaned_notes is not None,
            "notes_length": len(cleaned_notes) if cleaned_notes else 0,
        },
    )
    return appt
