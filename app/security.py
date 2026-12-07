"""Security, session management, CSRF protection, rate limiting, and RBAC helpers."""

import hmac
import secrets
import time
from collections import defaultdict, deque
from functools import wraps
from urllib.parse import urlparse

from flask import (
    abort,
    current_app,
    flash,
    g,
    redirect,
    request,
    session,
    url_for,
)
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.extensions import db
from app.models.user import User


class SlidingWindowRateLimiter:
    """In-memory sliding-window rate limiter keyed by action and identifier."""

    def __init__(self) -> None:
        self._attempts: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def _prune(self, key: tuple[str, str], window_seconds: int, now: float) -> deque[float]:
        bucket = self._attempts[key]
        cutoff = now - window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        return bucket

    def is_limited(self, action: str, identifier: str, max_attempts: int, window_seconds: int) -> bool:
        now = time.monotonic()
        bucket = self._prune((action, identifier), window_seconds, now)
        return len(bucket) >= max_attempts

    def record_attempt(self, action: str, identifier: str, window_seconds: int) -> None:
        now = time.monotonic()
        bucket = self._prune((action, identifier), window_seconds, now)
        bucket.append(now)

    def reset(self, action: str, identifier: str) -> None:
        self._attempts.pop((action, identifier), None)

    def clear_all(self) -> None:
        self._attempts.clear()


def get_rate_limiter() -> SlidingWindowRateLimiter:
    limiter = current_app.extensions.get("rate_limiter")
    if limiter is None:
        limiter = SlidingWindowRateLimiter()
        current_app.extensions["rate_limiter"] = limiter
    return limiter


def get_client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def get_csrf_token() -> str:
    """Returns or generates the per-session CSRF synchronizer token."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def validate_csrf_request() -> None:
    """Validates CSRF token for all state-changing HTTP methods."""
    if not current_app.config.get("CSRF_ENABLED", True):
        return
    if request.method in {"GET", "HEAD", "OPTIONS", "TRACE"}:
        return

    expected = session.get("_csrf_token")
    submitted = request.form.get("csrf_token") or request.headers.get("X-CSRFToken")
    if not expected or not submitted or not hmac.compare_digest(expected, submitted):
        abort(400, description="Invalid or missing CSRF token.")


def login_user_session(user: User, remember: bool = False) -> None:
    """Rotates session state to prevent session fixation and binds user identity."""
    session.clear()
    session["user_id"] = user.user_id
    session["role"] = user.role
    session["admin_role"] = user.admin_role
    session["_csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = bool(remember)


def logout_user_session() -> None:
    """Invalidates the entire session on logout."""
    session.clear()


def load_current_user() -> None:
    """Loads g.current_user from session and enforces active + verified state per request."""
    g.current_user = None
    user_id = session.get("user_id")
    if user_id is None:
        return

    user = db.session.get(User, user_id)
    if (
        user is None
        or user.status != "active"
        or not user.email_verified
        or user.role != session.get("role")
        or user.admin_role != session.get("admin_role")
    ):
        session.clear()
        g.current_user = None
        return

    g.current_user = user


def init_security(app) -> None:
    """Registers CSRF, request-level user validation, and rate limiter on the Flask app."""
    app.extensions["rate_limiter"] = SlidingWindowRateLimiter()

    @app.context_processor
    def inject_security_context():
        return {
            "csrf_token": get_csrf_token,
            "current_user": getattr(g, "current_user", None),
        }

    @app.before_request
    def before_request_security():
        validate_csrf_request()
        load_current_user()


def login_required(view_func):
    """Requires an authenticated, active, email-verified user."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if getattr(g, "current_user", None) is None:
            flash("Please sign in to access this page.", "warning")
            return redirect(url_for("auth.login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped


def role_required(*allowed_roles: str):
    """Requires g.current_user to have one of the specified base roles."""

    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def wrapped(*args, **kwargs):
            user = g.current_user
            if user.role not in allowed_roles:
                abort(403)
            return view_func(*args, **kwargs)

        return wrapped

    return decorator


def admin_role_required(*allowed_admin_roles: str):
    """Requires g.current_user to be an admin with one of the specified admin_role levels."""

    def decorator(view_func):
        @wraps(view_func)
        @role_required("admin")
        def wrapped(*args, **kwargs):
            user = g.current_user
            if user.admin_role not in allowed_admin_roles:
                abort(403)
            return view_func(*args, **kwargs)

        return wrapped

    return decorator


def generate_timed_token(payload: dict, salt: str) -> str:
    """Generates a signed, timestamped URL-safe token."""
    serializer = URLSafeTimedSerializer(current_app.config["SECRET_KEY"])
    return serializer.dumps(payload, salt=salt)


def verify_timed_token(token: str, salt: str, max_age: int | None = None) -> tuple[dict | None, str | None]:
    """Verifies a timed token, returning (payload, error_code)."""
    if max_age is None:
        max_age = current_app.config.get("AUTH_TOKEN_MAX_AGE_SECONDS", 3600)
    serializer = URLSafeTimedSerializer(current_app.config["SECRET_KEY"])
    try:
        data = serializer.loads(token, salt=salt, max_age=max_age)
        if not isinstance(data, dict):
            return None, "invalid"
        return data, None
    except SignatureExpired:
        return None, "expired"
    except BadSignature:
        return None, "invalid"


def validate_password_strength(password: str) -> str | None:
    """Validates user password complexity; returns error message or None."""
    if not password or len(password) < 8:
        return "Password must be at least 8 characters long."
    if password != password.strip():
        return "Password must not start or end with spaces."
    if not any(c.isalpha() for c in password) or not any(c.isdigit() for c in password):
        return "Password must include at least one letter and one number."
    return None


def is_safe_redirect_url(target: str | None) -> bool:
    """Allows relative in-app redirect targets only."""
    if not target:
        return False
    parsed = urlparse(target)
    return parsed.scheme == "" and parsed.netloc == "" and target.startswith("/")
