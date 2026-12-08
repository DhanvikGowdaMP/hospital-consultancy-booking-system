"""Real Gmail SMTP email delivery service for verification and password recovery.

Never simulates email delivery and never logs credentials or secret tokens.
"""

import html
import smtplib
from email.message import EmailMessage

from flask import current_app, url_for


class EmailDeliveryError(RuntimeError):
    """Raised when SMTP configuration is incomplete or real SMTP delivery fails."""


def _sanitize_header_value(value: str) -> str:
    """Strips CR/LF characters to prevent email header injection."""
    return " ".join((value or "").replace("\r", " ").replace("\n", " ").split())


def _safe_smtp_detail(exc: BaseException, username: str, password: str) -> str:
    """Returns a single-line, credential-free diagnostic string for an SMTP/OS exception."""
    raw = ""
    smtp_error = getattr(exc, "smtp_error", None)
    if isinstance(smtp_error, bytes):
        raw = smtp_error.decode("utf-8", errors="replace")
    elif smtp_error is not None:
        raw = str(smtp_error)
    else:
        raw = str(exc)

    if password:
        raw = raw.replace(password, "[REDACTED]")
    if username:
        raw = raw.replace(username, "[REDACTED]")
    return _sanitize_header_value(raw)[:300]


def build_external_url(endpoint: str, **values) -> str:
    """Builds an absolute verification or reset URL using APP_BASE_URL when configured."""
    base_url = (current_app.config.get("APP_BASE_URL") or "").strip().rstrip("/")
    relative_path = url_for(endpoint, _external=False, **values)
    if base_url:
        return f"{base_url}{relative_path}"
    return url_for(endpoint, _external=True, **values)


def send_email(recipient_email: str, subject: str, body_text: str, body_html: str | None = None) -> None:
    """Sends a real email via configured Gmail SMTP with App Password authentication."""
    server_host = (current_app.config.get("MAIL_SERVER") or "").strip()
    server_port = int(current_app.config.get("MAIL_PORT") or 587)
    use_tls = bool(current_app.config.get("MAIL_USE_TLS", True))
    use_ssl = bool(current_app.config.get("MAIL_USE_SSL", False))
    username = (current_app.config.get("MAIL_USERNAME") or "").strip()
    password = current_app.config.get("MAIL_PASSWORD") or ""
    sender = (current_app.config.get("MAIL_DEFAULT_SENDER") or username).strip()
    timeout = int(current_app.config.get("MAIL_TIMEOUT_SECONDS") or 15)

    if not server_host or not username or not password or not sender:
        current_app.logger.error(
            "SMTP configuration incomplete: host_set=%s port=%s use_tls=%s use_ssl=%s "
            "username_set=%s password_set=%s sender_set=%s",
            bool(server_host),
            server_port,
            use_tls,
            use_ssl,
            bool(username),
            bool(password),
            bool(sender),
        )
        raise EmailDeliveryError(
            "Email service is not configured. Please set MAIL_USERNAME and MAIL_PASSWORD (Gmail App Password)."
        )

    msg = EmailMessage()
    msg["Subject"] = _sanitize_header_value(subject)
    msg["From"] = _sanitize_header_value(sender)
    msg["To"] = _sanitize_header_value(recipient_email)
    msg.set_content(body_text)
    if body_html:
        msg.add_alternative(body_html, subtype="html")

    try:
        if use_ssl:
            with smtplib.SMTP_SSL(server_host, server_port, timeout=timeout) as smtp:
                smtp.ehlo()
                smtp.login(username, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(server_host, server_port, timeout=timeout) as smtp:
                smtp.ehlo()
                if use_tls:
                    smtp.starttls()
                    smtp.ehlo()
                smtp.login(username, password)
                smtp.send_message(msg)
    except (smtplib.SMTPException, OSError) as exc:
        current_app.logger.error(
            "SMTP delivery failed: host=%s port=%s use_tls=%s use_ssl=%s timeout=%s "
            "exc_type=%s smtp_code=%s errno=%s detail=%s",
            server_host,
            server_port,
            use_tls,
            use_ssl,
            timeout,
            type(exc).__name__,
            getattr(exc, "smtp_code", None),
            getattr(exc, "errno", None),
            _safe_smtp_detail(exc, username, password),
        )
        raise EmailDeliveryError(
            f"Unable to deliver email via SMTP ({type(exc).__name__})."
        ) from exc


def send_verification_email(recipient_email: str, verification_url: str, recipient_role: str = "patient") -> None:
    """Sends an email verification message with a timed signed link."""
    role_label = "Doctor" if recipient_role == "doctor" else "Patient"
    subject = "Verify Your Generic Hospital Account Email"
    body_text = (
        f"Hello,\n\n"
        f"Please verify your email address for your Generic Hospital {role_label} account "
        f"by opening the link below:\n\n"
        f"{verification_url}\n\n"
        f"This link is time-limited. If you did not request this, you can safely ignore this message.\n\n"
        f"Regards,\nGeneric Hospital"
    )
    body_html = (
        f"<p>Hello,</p>"
        f"<p>Please verify your email address for your Generic Hospital <strong>{role_label}</strong> account:</p>"
        f"<p><a href=\"{verification_url}\">Verify Email Address</a></p>"
        f"<p>This link is time-limited. If you did not request this, you can safely ignore this email.</p>"
        f"<p>Regards,<br>Generic Hospital</p>"
    )
    send_email(recipient_email, subject, body_text, body_html)


def send_password_reset_email(recipient_email: str, reset_url: str) -> None:
    """Sends a password reset message with a timed signed link."""
    subject = "Generic Hospital Password Reset Request"
    body_text = (
        "Hello,\n\n"
        "A password reset was requested for your Generic Hospital account. "
        "Use the link below to set a new password:\n\n"
        f"{reset_url}\n\n"
        "This link is time-limited and single-use. If you did not request a reset, ignore this email.\n\n"
        "Regards,\nGeneric Hospital"
    )
    body_html = (
        "<p>Hello,</p>"
        "<p>A password reset was requested for your Generic Hospital account.</p>"
        f"<p><a href=\"{reset_url}\">Reset Password</a></p>"
        "<p>This link is time-limited and single-use. If you did not request a reset, ignore this email.</p>"
        "<p>Regards,<br>Generic Hospital</p>"
    )
    send_email(recipient_email, subject, body_text, body_html)


_APPOINTMENT_EMAIL_COPY: dict[str, tuple[str, str]] = {
    "appointment_booked": (
        "Appointment Request Received",
        "An appointment request has been booked",
    ),
    "appointment_confirmed": (
        "Appointment Confirmed",
        "Your appointment has been confirmed",
    ),
    "appointment_rejected": (
        "Appointment Request Declined",
        "Your appointment request was declined",
    ),
    "appointment_cancelled": (
        "Appointment Cancelled",
        "An appointment has been cancelled",
    ),
    "appointment_completed": (
        "Consultation Completed",
        "Your consultation has been marked completed",
    ),
}


def build_appointment_email(
    event_type: str,
    recipient_name: str,
    counterpart_label: str,
    appointment_date: str,
    time_range: str | None = None,
) -> tuple[str, str, str]:
    """Builds sanitized subject, plain-text, and escaped HTML email content for appointment events."""
    title_prefix, lead_sentence = _APPOINTMENT_EMAIL_COPY.get(
        event_type,
        ("Appointment Update", "There is an update to your appointment"),
    )
    safe_name = _sanitize_header_value(recipient_name) or "User"
    safe_counterpart = _sanitize_header_value(counterpart_label)
    safe_date = _sanitize_header_value(appointment_date)
    safe_time = _sanitize_header_value(time_range or "")

    subject = _sanitize_header_value(f"Generic Hospital: {title_prefix} ({safe_date})")
    when_line = f"{safe_date} ({safe_time})" if safe_time else safe_date

    body_text = (
        f"Hello {safe_name},\n\n"
        f"{lead_sentence} ({safe_counterpart}) for {when_line}.\n\n"
        "Please sign in to your Generic Hospital dashboard to view full details.\n\n"
        "Regards,\nGeneric Hospital"
    )
    body_html = (
        f"<p>Hello {html.escape(safe_name)},</p>"
        f"<p>{html.escape(lead_sentence)} (<strong>{html.escape(safe_counterpart)}</strong>) "
        f"for <strong>{html.escape(when_line)}</strong>.</p>"
        "<p>Please sign in to your Generic Hospital dashboard to view full details.</p>"
        "<p>Regards,<br>Generic Hospital</p>"
    )
    return subject, body_text, body_html


def build_new_review_email(
    doctor_name: str,
    rating: int,
    appointment_date: str,
) -> tuple[str, str, str]:
    """Builds sanitized subject, plain-text, and escaped HTML email content for a new review."""
    safe_doctor = _sanitize_header_value(doctor_name) or "Doctor"
    safe_date = _sanitize_header_value(appointment_date)
    star_count = int(rating)

    subject = _sanitize_header_value(f"Generic Hospital: New {star_count}-Star Patient Review")
    body_text = (
        f"Hello {safe_doctor},\n\n"
        f"A patient submitted a {star_count}-star review for your completed consultation on {safe_date}.\n\n"
        "Sign in to your Doctor Dashboard to view your visible reviews.\n\n"
        "Regards,\nGeneric Hospital"
    )
    body_html = (
        f"<p>Hello {html.escape(safe_doctor)},</p>"
        f"<p>A patient submitted a <strong>{star_count}-star</strong> review for your completed consultation "
        f"on <strong>{html.escape(safe_date)}</strong>.</p>"
        "<p>Sign in to your Doctor Dashboard to view your visible reviews.</p>"
        "<p>Regards,<br>Generic Hospital</p>"
    )
    return subject, body_text, body_html


def send_appointment_notification_email(
    recipient_email: str,
    event_type: str,
    recipient_name: str,
    counterpart_label: str,
    appointment_date: str,
    time_range: str | None = None,
) -> None:
    """Sends an appointment lifecycle notification email."""
    subject, body_text, body_html = build_appointment_email(
        event_type=event_type,
        recipient_name=recipient_name,
        counterpart_label=counterpart_label,
        appointment_date=appointment_date,
        time_range=time_range,
    )
    send_email(recipient_email, subject, body_text, body_html)


def send_new_review_email(
    recipient_email: str,
    doctor_name: str,
    rating: int,
    appointment_date: str,
) -> None:
    """Sends a new patient review notification email to the doctor."""
    subject, body_text, body_html = build_new_review_email(
        doctor_name=doctor_name,
        rating=rating,
        appointment_date=appointment_date,
    )
    send_email(recipient_email, subject, body_text, body_html)
