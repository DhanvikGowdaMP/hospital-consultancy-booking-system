"""Structured, secret-free security audit logging service.

Writes JSON-line audit records to a protected log file in development/production
(logs/security_audit.log) and keeps an in-memory buffer during TestingConfig runs.
Never logs passwords, hashes, App Passwords, tokens, or session secrets.
"""

from datetime import datetime, timezone
import json
import logging
from logging.handlers import RotatingFileHandler
import os

from flask import current_app, has_request_context, request

AUDIT_LOGGER_NAME = "generic_hospital.audit"

SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "pwd",
    "secret",
    "token",
    "hash",
    "csrf",
    "cookie",
    "auth",
    "key",
)


def _sanitize_value(key: str, value):
    lower_key = key.lower()
    if any(frag in lower_key for frag in SENSITIVE_KEY_FRAGMENTS):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): _sanitize_value(str(k), v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(key, item) for item in value]
    return value


def _sanitize_detail(detail: dict | None) -> dict:
    if not detail:
        return {}
    return {str(k): _sanitize_value(str(k), v) for k, v in detail.items()}


def init_audit_logging(app) -> None:
    """Initializes the audit logger and in-memory testing buffer."""
    app.extensions["audit_records"] = []
    logger = logging.getLogger(AUDIT_LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    if app.config.get("TESTING"):
        return

    # Configure rotating file handler once for non-testing environments
    has_file_handler = any(isinstance(h, RotatingFileHandler) for h in logger.handlers)
    if not has_file_handler:
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        log_dir = os.path.join(project_root, "logs")
        os.makedirs(log_dir, exist_ok=True)
        log_path = os.path.join(log_dir, "security_audit.log")
        handler = RotatingFileHandler(
            log_path,
            maxBytes=2 * 1024 * 1024,
            backupCount=5,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)


def record_audit_event(
    *,
    actor,
    action: str,
    outcome: str,
    target_type: str | None = None,
    target_id: int | str | None = None,
    target_user_id: int | None = None,
    detail: dict | None = None,
) -> dict:
    """Records a structured audit event without exposing credentials or tokens."""
    client_ip = "unknown"
    if has_request_context():
        forwarded = request.headers.get("X-Forwarded-For", "")
        client_ip = forwarded.split(",")[0].strip() if forwarded else (request.remote_addr or "unknown")

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor_user_id": getattr(actor, "user_id", None),
        "actor_role": getattr(actor, "role", None),
        "actor_admin_role": getattr(actor, "admin_role", None),
        "target_type": target_type,
        "target_id": target_id,
        "target_user_id": target_user_id,
        "action": action,
        "outcome": outcome,
        "detail": _sanitize_detail(detail),
        "client_ip": client_ip,
    }

    serialized = json.dumps(entry, sort_keys=True, default=str)
    logging.getLogger(AUDIT_LOGGER_NAME).info(serialized)

    if current_app:
        records = current_app.extensions.setdefault("audit_records", [])
        records.append(entry)

    return entry
