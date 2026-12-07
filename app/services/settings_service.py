"""System configuration & settings service with atomic JSON persistence."""

import json
import os
import tempfile

from flask import current_app

from app.extensions import db
from app.rbac import Permission, has_permission
from app.services.audit_service import record_audit_event

MIN_CONSULTATION_DURATION = 10
MAX_CONSULTATION_DURATION = 120
MIN_GAP_MINUTES = 0
MAX_GAP_MINUTES = 60

DEFAULT_ALLOWED_DURATIONS = [15, 20, 30, 45, 60]
DEFAULT_ALLOWED_GAPS = [0, 5, 10, 15]

DEFAULT_SYSTEM_SETTINGS = {
    "default_consultation_duration": 30,
    "allowed_appointment_durations": list(DEFAULT_ALLOWED_DURATIONS),
    "allowed_appointment_gaps": list(DEFAULT_ALLOWED_GAPS),
    "patient_registration_enabled": True,
}


class SettingsValidationError(ValueError):
    """Raised when submitted system settings fail validation."""


class SettingsPermissionError(PermissionError):
    """Raised when an unauthorized admin attempts to update system settings."""


def _settings_file_path() -> str:
    os.makedirs(current_app.instance_path, exist_ok=True)
    return os.path.join(current_app.instance_path, "system_settings.json")


def _normalize_int_list(raw_values, min_val: int, max_val: int, fallback: list[int]) -> list[int]:
    if not isinstance(raw_values, list):
        return list(fallback)
    cleaned = sorted(
        {
            v
            for v in raw_values
            if isinstance(v, int) and not isinstance(v, bool) and min_val <= v <= max_val
        }
    )
    return cleaned if cleaned else list(fallback)


def _normalize_settings(raw: dict | None) -> dict:
    settings = {
        "default_consultation_duration": DEFAULT_SYSTEM_SETTINGS["default_consultation_duration"],
        "allowed_appointment_durations": list(DEFAULT_ALLOWED_DURATIONS),
        "allowed_appointment_gaps": list(DEFAULT_ALLOWED_GAPS),
        "patient_registration_enabled": DEFAULT_SYSTEM_SETTINGS["patient_registration_enabled"],
    }
    if not isinstance(raw, dict):
        return settings

    allowed_durations = _normalize_int_list(
        raw.get("allowed_appointment_durations"),
        MIN_CONSULTATION_DURATION,
        MAX_CONSULTATION_DURATION,
        DEFAULT_ALLOWED_DURATIONS,
    )
    allowed_gaps = _normalize_int_list(
        raw.get("allowed_appointment_gaps"),
        MIN_GAP_MINUTES,
        MAX_GAP_MINUTES,
        DEFAULT_ALLOWED_GAPS,
    )
    settings["allowed_appointment_durations"] = allowed_durations
    settings["allowed_appointment_gaps"] = allowed_gaps

    duration = raw.get("default_consultation_duration")
    if isinstance(duration, int) and not isinstance(duration, bool) and duration in allowed_durations:
        settings["default_consultation_duration"] = duration
    elif DEFAULT_SYSTEM_SETTINGS["default_consultation_duration"] in allowed_durations:
        settings["default_consultation_duration"] = DEFAULT_SYSTEM_SETTINGS["default_consultation_duration"]
    else:
        settings["default_consultation_duration"] = allowed_durations[0]

    reg_enabled = raw.get("patient_registration_enabled")
    if isinstance(reg_enabled, bool):
        settings["patient_registration_enabled"] = reg_enabled

    return settings


def get_system_settings() -> dict:
    """Loads system settings safely, recovering to defaults if missing or malformed."""
    if current_app.config.get("TESTING"):
        stored = current_app.extensions.get("system_settings")
        if stored is None:
            stored = dict(DEFAULT_SYSTEM_SETTINGS)
            current_app.extensions["system_settings"] = stored
        return _normalize_settings(stored)

    path = _settings_file_path()
    if not os.path.isfile(path):
        return dict(DEFAULT_SYSTEM_SETTINGS)

    try:
        with open(path, "r", encoding="utf-8") as f:
            parsed = json.load(f)
        return _normalize_settings(parsed)
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return dict(DEFAULT_SYSTEM_SETTINGS)


def _save_system_settings(settings: dict) -> None:
    if current_app.config.get("TESTING"):
        current_app.extensions["system_settings"] = dict(settings)
        return

    path = _settings_file_path()
    directory = os.path.dirname(path)
    fd, tmp_path = tempfile.mkstemp(prefix=".sys_settings_", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
            json.dump(settings, tmp_file, indent=2, sort_keys=True)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def _parse_int_options(raw_value, label: str, min_val: int, max_val: int) -> list[int]:
    """Parses a comma-separated string or list of integer options within [min_val, max_val]."""
    if isinstance(raw_value, (list, tuple)):
        tokens = [str(item).strip() for item in raw_value if str(item).strip()]
    else:
        tokens = [part.strip() for part in (raw_value or "").split(",") if part.strip()]

    if not tokens:
        raise SettingsValidationError(f"Please provide at least one valid value for {label}.")

    parsed: set[int] = set()
    for tok in tokens:
        try:
            val = int(tok)
        except ValueError as exc:
            raise SettingsValidationError(f"{label} must contain whole numbers only.") from exc
        if val < min_val or val > max_val:
            raise SettingsValidationError(
                f"{label} values must be between {min_val} and {max_val} minutes."
            )
        parsed.add(val)
    return sorted(parsed)


def update_system_settings(
    actor,
    duration_raw: str,
    registration_enabled_raw: str | None,
    allowed_durations_raw=None,
    allowed_gaps_raw=None,
) -> dict:
    """Validates, persists atomically, and audits system settings changes."""
    if not has_permission(actor, Permission.MANAGE_SYSTEM_SETTINGS):
        record_audit_event(
            actor=actor,
            action="system_settings_update",
            outcome="denied",
            target_type="system_settings",
        )
        raise SettingsPermissionError("Only Super Admins can modify system settings.")

    current_settings = get_system_settings()

    if allowed_durations_raw is not None:
        allowed_durations = _parse_int_options(
            allowed_durations_raw,
            "Allowed appointment durations",
            MIN_CONSULTATION_DURATION,
            MAX_CONSULTATION_DURATION,
        )
    else:
        allowed_durations = list(current_settings["allowed_appointment_durations"])

    if allowed_gaps_raw is not None:
        allowed_gaps = _parse_int_options(
            allowed_gaps_raw,
            "Allowed appointment gaps",
            MIN_GAP_MINUTES,
            MAX_GAP_MINUTES,
        )
    else:
        allowed_gaps = list(current_settings["allowed_appointment_gaps"])

    try:
        duration = int((duration_raw or "").strip())
    except ValueError as exc:
        raise SettingsValidationError(
            f"Default consultation duration must be an integer between {MIN_CONSULTATION_DURATION} and {MAX_CONSULTATION_DURATION} minutes."
        ) from exc

    if duration < MIN_CONSULTATION_DURATION or duration > MAX_CONSULTATION_DURATION:
        raise SettingsValidationError(
            f"Default consultation duration must be between {MIN_CONSULTATION_DURATION} and {MAX_CONSULTATION_DURATION} minutes."
        )

    if duration not in allowed_durations:
        raise SettingsValidationError(
            "Default consultation duration must be one of the allowed appointment durations."
        )

    reg_val = (registration_enabled_raw or "").strip().lower()
    if reg_val in {"1", "true", "yes", "on", "enabled"}:
        registration_enabled = True
    elif reg_val in {"0", "false", "no", "off", "disabled"}:
        registration_enabled = False
    else:
        raise SettingsValidationError("Invalid Patient Registration Access value.")

    updated = {
        "default_consultation_duration": duration,
        "allowed_appointment_durations": allowed_durations,
        "allowed_appointment_gaps": allowed_gaps,
        "patient_registration_enabled": registration_enabled,
    }
    _save_system_settings(updated)

    record_audit_event(
        actor=actor,
        action="system_settings_update",
        outcome="success",
        target_type="system_settings",
        detail=updated,
    )
    return updated


def get_database_engine_status() -> str:
    """Returns read-only database dialect status without exposing credentials or URIs."""
    try:
        dialect = db.engine.dialect.name.lower()
        if dialect == "mysql":
            return "MySQL (Active)"
        if dialect == "sqlite":
            return "SQLite (Testing)"
        return f"{dialect.capitalize()} (Active)"
    except Exception:
        return "Unavailable"
