from datetime import date
import hmac
import re

from flask import (
    Blueprint,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db
from app.models.patient import Patient
from app.models.user import User
from app.security import (
    generate_timed_token,
    get_client_ip,
    get_rate_limiter,
    is_safe_redirect_url,
    login_user_session,
    logout_user_session,
    validate_password_strength,
    verify_timed_token,
)
from app.services.mail_service import (
    EmailDeliveryError,
    build_external_url,
    send_password_reset_email,
    send_verification_email,
)
from app.services.settings_service import get_system_settings

# Authentication Blueprint
auth_bp = Blueprint("auth", __name__, url_prefix="/auth")

ALLOWED_ROLES = {"patient", "doctor", "admin"}
ALLOWED_GENDERS = {"male", "female", "other"}
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DUMMY_HASH = generate_password_hash("dummy-timing-equalizer-password-123")

ROLE_METADATA = {
    "patient": {
        "title": "Patient Portal",
        "badge_class": "badge-status-confirmed",
        "icon": "bi-person-circle",
        "description": "Access personal appointment scheduling, health consultancy, and visit history.",
        "allow_registration": True,
    },
    "doctor": {
        "title": "Doctor Portal",
        "badge_class": "badge-status-info",
        "icon": "bi-clipboard2-pulse",
        "description": "Review patient consultation rosters, clinical schedules, and appointment requests.",
        "allow_registration": False,
        "registration_notice": "Staff access only. Doctor accounts are provisioned internally by hospital administration.",
    },
    "admin": {
        "title": "Administrator Portal",
        "badge_class": "badge-status-pending",
        "icon": "bi-shield-lock",
        "description": "Manage hospital departments, doctor profiles, and system configuration.",
        "allow_registration": False,
        "registration_notice": "Restricted area. Administrative credentials are authenticated through internal access controls.",
    },
}

DASHBOARD_ENDPOINTS = {
    "patient": "patient.dashboard",
    "doctor": "doctor.dashboard",
    "admin": "admin.dashboard",
}


def _dashboard_redirect_for_user(user: User, next_url: str | None = None):
    if next_url and is_safe_redirect_url(next_url):
        if next_url.startswith(f"/{user.role}/"):
            return redirect(next_url)
    return redirect(url_for(DASHBOARD_ENDPOINTS[user.role]))


@auth_bp.route("/portal", methods=["GET"])
def portal_select():
    """Portal Selection Interface for Patients, Doctors, and Administrators."""
    return render_template("auth/portal_select.html", title="Select Portal - Generic Hospital")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    """Role-specific Login Interface authenticating all 5 account categories."""
    raw_role = request.args.get("role", "patient")
    role = raw_role.lower().strip() if raw_role else "patient"
    if role not in ALLOWED_ROLES:
        role = "patient"

    role_info = ROLE_METADATA[role]
    next_url = request.args.get("next") or request.form.get("next")

    if getattr(g, "current_user", None) is not None:
        return _dashboard_redirect_for_user(g.current_user, next_url)

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        remember_me = bool(request.form.get("remember_me"))

        if not email or not password:
            flash("Please enter both your email address and password.", "danger")
            return (
                render_template(
                    "auth/login.html",
                    role=role,
                    role_info=role_info,
                    next_url=next_url,
                    title=f"{role_info['title']} Login - Generic Hospital",
                ),
                400,
            )

        limiter = get_rate_limiter()
        client_ip = get_client_ip()
        max_attempts = int(current_app.config.get("LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 5))
        window_seconds = int(current_app.config.get("LOGIN_RATE_LIMIT_WINDOW_SECONDS", 300))
        account_key = f"{client_ip}:{email}"
        ip_key = client_ip

        if limiter.is_limited("login_acct", account_key, max_attempts, window_seconds) or limiter.is_limited(
            "login_ip", ip_key, max_attempts * 3, window_seconds
        ):
            flash(
                "Too many failed login attempts. Please wait a few minutes before trying again.",
                "danger",
            )
            return (
                render_template(
                    "auth/login.html",
                    role=role,
                    role_info=role_info,
                    next_url=next_url,
                    title=f"{role_info['title']} Login - Generic Hospital",
                ),
                429,
            )

        user = User.query.filter_by(email=email).first()
        password_ok = check_password_hash(user.password_hash if user else DUMMY_HASH, password)

        # Validate credentials + portal role without revealing which field was wrong
        if user is None or not password_ok or user.role != role:
            limiter.record_attempt("login_acct", account_key, window_seconds)
            limiter.record_attempt("login_ip", ip_key, window_seconds)
            flash("Invalid email or password.", "danger")
            return (
                render_template(
                    "auth/login.html",
                    role=role,
                    role_info=role_info,
                    next_url=next_url,
                    title=f"{role_info['title']} Login - Generic Hospital",
                ),
                401,
            )

        if user.role == "admin" and user.admin_role not in {"default_super_admin", "super_admin", "regular_admin"}:
            flash("Account role configuration is invalid. Contact system administration.", "danger")
            return (
                render_template(
                    "auth/login.html",
                    role=role,
                    role_info=role_info,
                    next_url=next_url,
                    title=f"{role_info['title']} Login - Generic Hospital",
                ),
                403,
            )

        if user.status != "active":
            flash(
                "Your account is currently inactive or suspended. Please contact hospital administration.",
                "danger",
            )
            return (
                render_template(
                    "auth/login.html",
                    role=role,
                    role_info=role_info,
                    next_url=next_url,
                    title=f"{role_info['title']} Login - Generic Hospital",
                ),
                403,
            )

        if not user.email_verified:
            flash(
                "Please verify your email address before signing in. You can request a new verification link below.",
                "warning",
            )
            return (
                render_template(
                    "auth/login.html",
                    role=role,
                    role_info=role_info,
                    next_url=next_url,
                    show_resend_link=True,
                    title=f"{role_info['title']} Login - Generic Hospital",
                ),
                403,
            )

        limiter.reset("login_acct", account_key)
        login_user_session(user, remember=remember_me)
        flash("Signed in successfully.", "success")
        return _dashboard_redirect_for_user(user, next_url)

    return render_template(
        "auth/login.html",
        role=role,
        role_info=role_info,
        next_url=next_url,
        title=f"{role_info['title']} Login - Generic Hospital",
    )


@auth_bp.route("/logout", methods=["POST"])
def logout():
    """Invalidates the active user session."""
    logout_user_session()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.portal_select"))


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    """Patient-only Registration Interface."""
    if not get_system_settings().get("patient_registration_enabled", True):
        if request.method == "POST":
            flash("Public patient registration is currently disabled by hospital administration.", "warning")
            return render_template("auth/register.html", title="Patient Registration - Generic Hospital"), 403
        flash("Public patient registration is currently disabled by hospital administration.", "warning")

    if request.method == "POST":
        # Explicitly reject any attempt to tamper with role/admin_role
        submitted_role = (request.form.get("role") or "").strip().lower()
        submitted_admin_role = (request.form.get("admin_role") or "").strip()
        if (submitted_role and submitted_role != "patient") or submitted_admin_role:
            flash("Public registration is strictly restricted to patient accounts.", "danger")
            return render_template("auth/register.html", title="Patient Registration - Generic Hospital"), 403

        full_name = (request.form.get("full_name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        phone = (request.form.get("phone") or "").strip()
        dob_raw = (request.form.get("dob") or "").strip()
        gender = (request.form.get("gender") or "").strip().lower()
        address = (request.form.get("address") or "").strip() or None
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""
        terms_accepted = bool(request.form.get("terms"))

        errors = []
        if not full_name or len(full_name) > 100:
            errors.append("Please provide a valid full name (up to 100 characters).")
        if not email or len(email) > 120 or not EMAIL_REGEX.match(email):
            errors.append("Please provide a valid email address.")
        if not phone or len(phone) > 20:
            errors.append("Please provide a valid phone number.")

        parsed_dob = None
        if not dob_raw:
            errors.append("Please provide your date of birth.")
        else:
            try:
                parsed_dob = date.fromisoformat(dob_raw)
                if parsed_dob >= date.today():
                    errors.append("Date of birth must be in the past.")
            except ValueError:
                errors.append("Please provide a valid date of birth (YYYY-MM-DD).")

        if gender not in ALLOWED_GENDERS:
            errors.append("Please select a valid gender (Male, Female, or Other).")

        pwd_err = validate_password_strength(password)
        if pwd_err:
            errors.append(pwd_err)
        if password != confirm_password:
            errors.append("Passwords do not match.")
        if not terms_accepted:
            errors.append("You must accept the Terms of Service and Privacy Policy.")

        if errors:
            for err in errors:
                flash(err, "danger")
            return render_template("auth/register.html", title="Patient Registration - Generic Hospital"), 400

        if User.query.filter_by(email=email).first() is not None:
            flash("An account with this email address already exists.", "danger")
            return render_template("auth/register.html", title="Patient Registration - Generic Hospital"), 409

        new_user = User(
            email=email,
            password_hash=generate_password_hash(password),
            role="patient",
            admin_role=None,
            status="active",
            email_verified=False,
            email_verification_token_version=0,
        )

        try:
            db.session.add(new_user)
            db.session.flush()
            new_patient = Patient(
                user_id=new_user.user_id,
                full_name=full_name,
                phone=phone,
                date_of_birth=parsed_dob,
                gender=gender,
                address=address,
            )
            db.session.add(new_patient)
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("An account with this email address already exists.", "danger")
            return render_template("auth/register.html", title="Patient Registration - Generic Hospital"), 409

        token = generate_timed_token(
            {"uid": new_user.user_id, "ver": new_user.email_verification_token_version},
            salt="email-verification",
        )
        verification_url = build_external_url("auth.verify_email", token=token)

        try:
            send_verification_email(new_user.email, verification_url, recipient_role="patient")
        except EmailDeliveryError:
            flash(
                "Your patient account was created, but we could not send the verification email due to an SMTP delivery failure. "
                "Please use 'Resend Verification Email' once email service is available.",
                "warning",
            )
            return redirect(url_for("auth.resend_verification"))

        flash(
            "Registration successful! A verification email has been sent to your inbox. "
            "Please verify your email address before signing in.",
            "success",
        )
        return redirect(url_for("auth.login", role="patient"))

    return render_template("auth/register.html", title="Patient Registration - Generic Hospital")


@auth_bp.route("/verify-email/<token>", methods=["GET"])
def verify_email(token: str):
    """Verifies a user's email address via signed, timed, versioned token."""
    payload, err = verify_timed_token(token, salt="email-verification")
    if err == "expired":
        flash("This verification link has expired. Please request a new verification email.", "danger")
        return redirect(url_for("auth.resend_verification"))
    if err or not payload or "uid" not in payload or "ver" not in payload:
        flash("Invalid verification link.", "danger")
        return redirect(url_for("auth.login", role="patient"))

    user = db.session.get(User, payload["uid"])
    if user is None:
        flash("Invalid verification link.", "danger")
        return redirect(url_for("auth.login", role="patient"))

    if payload["ver"] != user.email_verification_token_version:
        flash(
            "This verification link is no longer valid because a newer verification email was issued.",
            "danger",
        )
        return redirect(url_for("auth.resend_verification"))

    if user.email_verified:
        flash("Your email address is already verified. Please sign in.", "info")
        return redirect(url_for("auth.login", role=user.role))

    # Only update email_verified; never reactivate an admin-disabled account
    user.email_verified = True
    db.session.commit()

    if user.status != "active":
        flash(
            "Your email address is verified, but your account is currently inactive or suspended. "
            "Please contact hospital administration.",
            "warning",
        )
        return redirect(url_for("auth.login", role=user.role))

    flash("Email verified successfully! You may now sign in.", "success")
    return redirect(url_for("auth.login", role=user.role))


@auth_bp.route("/resend-verification", methods=["GET", "POST"])
def resend_verification():
    """Issues a new verification email and invalidates older verification links."""
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        if not email or not EMAIL_REGEX.match(email):
            flash("Please provide a valid email address.", "danger")
            return (
                render_template(
                    "auth/resend_verification.html",
                    title="Resend Verification Email - Generic Hospital",
                ),
                400,
            )

        limiter = get_rate_limiter()
        client_ip = get_client_ip()
        max_attempts = int(current_app.config.get("LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 5))
        window_seconds = int(current_app.config.get("LOGIN_RATE_LIMIT_WINDOW_SECONDS", 300))
        rate_key = f"{client_ip}:{email}"
        if limiter.is_limited("resend_verif", rate_key, max_attempts, window_seconds):
            flash("Too many verification requests. Please wait before trying again.", "danger")
            return (
                render_template(
                    "auth/resend_verification.html",
                    title="Resend Verification Email - Generic Hospital",
                ),
                429,
            )
        limiter.record_attempt("resend_verif", rate_key, window_seconds)

        user = User.query.filter_by(email=email).first()
        if user is not None and not user.email_verified and user.status == "active":
            user.email_verification_token_version += 1
            db.session.commit()

            token = generate_timed_token(
                {"uid": user.user_id, "ver": user.email_verification_token_version},
                salt="email-verification",
            )
            verification_url = build_external_url("auth.verify_email", token=token)
            try:
                send_verification_email(user.email, verification_url, recipient_role=user.role)
            except EmailDeliveryError as exc:
                current_app.logger.error(
                    "Verification email delivery failed on /auth/resend-verification "
                    "for user_id=%s role=%s: %s",
                    user.user_id,
                    user.role,
                    exc,
                )
                flash(
                    "Unable to send verification email due to an SMTP delivery failure. Please try again later.",
                    "danger",
                )
                return (
                    render_template(
                        "auth/resend_verification.html",
                        title="Resend Verification Email - Generic Hospital",
                    ),
                    503,
                )

        flash(
            "If an unverified active account matches that email, a new verification link has been sent.",
            "info",
        )
        return redirect(url_for("auth.login", role="patient"))

    return render_template(
        "auth/resend_verification.html",
        title="Resend Verification Email - Generic Hospital",
    )


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    """Initiates password recovery via real Gmail SMTP for non-DSA accounts."""
    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        if not email or not EMAIL_REGEX.match(email):
            flash("Please provide a valid email address.", "danger")
            return (
                render_template(
                    "auth/forgot_password.html",
                    title="Forgot Password - Generic Hospital",
                ),
                400,
            )

        limiter = get_rate_limiter()
        client_ip = get_client_ip()
        max_attempts = int(current_app.config.get("LOGIN_RATE_LIMIT_MAX_ATTEMPTS", 5))
        window_seconds = int(current_app.config.get("LOGIN_RATE_LIMIT_WINDOW_SECONDS", 300))
        rate_key = f"{client_ip}:{email}"
        if limiter.is_limited("forgot_pwd", rate_key, max_attempts, window_seconds):
            flash("Too many password reset requests. Please wait before trying again.", "danger")
            return (
                render_template(
                    "auth/forgot_password.html",
                    title="Forgot Password - Generic Hospital",
                ),
                429,
            )
        limiter.record_attempt("forgot_pwd", rate_key, window_seconds)

        user = User.query.filter_by(email=email).first()
        # DSA password recovery is strictly DBA-only; never issue a web reset link for DSA
        if (
            user is not None
            and user.status == "active"
            and user.email_verified
            and user.admin_role != "default_super_admin"
        ):
            token = generate_timed_token(
                {"uid": user.user_id, "pwd_fp": user.password_hash[:24]},
                salt="password-reset",
            )
            reset_url = build_external_url("auth.reset_password", token=token)
            try:
                send_password_reset_email(user.email, reset_url)
            except EmailDeliveryError:
                flash(
                    "Unable to send password reset email due to an SMTP delivery failure. Please try again later.",
                    "danger",
                )
                return (
                    render_template(
                        "auth/forgot_password.html",
                        title="Forgot Password - Generic Hospital",
                    ),
                    503,
                )

        flash(
            "If an eligible active account matches that email, a password reset link has been sent.",
            "info",
        )
        return redirect(url_for("auth.login", role="patient"))

    return render_template(
        "auth/forgot_password.html",
        title="Forgot Password - Generic Hospital",
    )


@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token: str):
    """Completes password recovery using a signed, timed, single-use token."""
    payload, err = verify_timed_token(token, salt="password-reset")
    if err == "expired":
        flash("This password reset link has expired. Please request a new one.", "danger")
        return redirect(url_for("auth.forgot_password"))
    if err or not payload or "uid" not in payload or "pwd_fp" not in payload:
        flash("Invalid password reset link.", "danger")
        return redirect(url_for("auth.forgot_password"))

    user = db.session.get(User, payload["uid"])
    if (
        user is None
        or user.status != "active"
        or user.admin_role == "default_super_admin"
        or not hmac.compare_digest(payload["pwd_fp"], user.password_hash[:24])
    ):
        flash("This password reset link is invalid or has already been used.", "danger")
        return redirect(url_for("auth.forgot_password"))

    if request.method == "POST":
        password = request.form.get("password") or ""
        confirm_password = request.form.get("confirm_password") or ""

        pwd_err = validate_password_strength(password)
        if pwd_err:
            flash(pwd_err, "danger")
            return (
                render_template(
                    "auth/reset_password.html",
                    token=token,
                    title="Reset Password - Generic Hospital",
                ),
                400,
            )
        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return (
                render_template(
                    "auth/reset_password.html",
                    token=token,
                    title="Reset Password - Generic Hospital",
                ),
                400,
            )

        user.password_hash = generate_password_hash(password)
        db.session.commit()
        flash("Your password has been updated. Please sign in with your new password.", "success")
        return redirect(url_for("auth.login", role=user.role))

    return render_template(
        "auth/reset_password.html",
        token=token,
        title="Reset Password - Generic Hospital",
    )
