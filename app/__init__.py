import os
from flask import Flask, g, render_template
from app.config import Config, DevelopmentConfig, TestingConfig, ProductionConfig
from app.extensions import db, migrate
from app.rbac import Permission, can_manage_admin_target, has_permission
from app.security import init_security
from app.services.audit_service import init_audit_logging
from app.services.notification_service import get_unread_count
from app.routes.main import main_bp
from app.routes.auth import auth_bp
from app.routes.patient import patient_bp
from app.routes.doctor import doctor_bp
from app.routes.admin import admin_bp
from app.routes.notifications import notifications_bp


def create_app(config_class=None):
    """Application factory for the Generic Hospital system."""
    app = Flask(__name__)

    # Determine configuration class
    if config_class is None:
        env = os.environ.get("FLASK_ENV", "development").lower()
        if env == "testing":
            config_class = TestingConfig
        elif env == "production":
            config_class = ProductionConfig
        else:
            config_class = DevelopmentConfig

    app.config.from_object(config_class)

    if config_class is ProductionConfig:
        secret = app.config.get("SECRET_KEY")
        if not secret or secret == "dev-secret-key-generic-hospital":
            raise RuntimeError(
                "Production configuration error: SECRET_KEY must be set to a non-default secret value."
            )
        if not app.config.get("SQLALCHEMY_DATABASE_URI"):
            raise RuntimeError(
                "Production configuration error: Production database credentials "
                "(DATABASE_URL or TIDB_* / non-dev DB_*) must be configured."
            )

    # Initialize extensions with the application instance
    db.init_app(app)
    migrate.init_app(app, db)
    init_security(app)
    init_audit_logging(app)

    app.jinja_env.globals.update(
        has_permission=has_permission,
        can_manage_admin_target=can_manage_admin_target,
        Permission=Permission,
    )

    from app.services.appointment_service import (
        format_admin_name,
        format_admin_role,
        format_doctor_name,
        format_patient_name,
        get_availability_display_status,
        get_slot_display_status,
    )

    app.jinja_env.globals.update(
        format_doctor_name=format_doctor_name,
        format_patient_name=format_patient_name,
        format_admin_name=format_admin_name,
        format_admin_role=format_admin_role,
        get_availability_display_status=get_availability_display_status,
        get_slot_display_status=get_slot_display_status,
    )

    @app.context_processor
    def inject_notification_context():
        user = getattr(g, "current_user", None)
        unread = get_unread_count(user.user_id) if user is not None else 0
        return {"unread_notification_count": unread}

    # Register blueprints
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(patient_bp)
    app.register_blueprint(doctor_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(notifications_bp)

    _register_error_handlers(app)

    return app


_ERROR_PAGE_CONFIG = {
    400: (
        "Bad Request",
        "Your request could not be processed. Please refresh the page and try again.",
        "bi-exclamation-circle",
        "#fef3c7",
        "#b45309",
    ),
    403: (
        "Access Denied",
        "You don't have permission to access this page. Please return to your dashboard.",
        "bi-shield-lock",
        "#fee2e2",
        "#b91c1c",
    ),
    404: (
        "Page Not Found",
        "The page you're looking for may have been moved or is no longer available.",
        "bi-compass",
        "#e0f2fe",
        "#0f4c81",
    ),
    405: (
        "Method Not Allowed",
        "This action is not supported using the current request method. Please use the portal controls.",
        "bi-slash-circle",
        "#fef3c7",
        "#b45309",
    ),
    429: (
        "Too Many Requests",
        "You're making requests too quickly. Please wait a moment and try again.",
        "bi-hourglass-split",
        "#fef3c7",
        "#b45309",
    ),
    500: (
        "Internal Server Error",
        "Something went wrong while processing your request. Our team has been notified. Please try again later.",
        "bi-heart-pulse",
        "#fee2e2",
        "#b91c1c",
    ),
}


def _register_error_handlers(app: Flask) -> None:
    """Registers branded, non-leaking HTTP error pages for 400, 403, 404, 405, 429, and 500."""

    def _render_error(status_code: int):
        title, message, icon_class, icon_bg, icon_color = _ERROR_PAGE_CONFIG[status_code]
        return (
            render_template(
                "errors/error.html",
                status_code=status_code,
                error_title=title,
                error_message=message,
                icon_class=icon_class,
                icon_bg=icon_bg,
                icon_color=icon_color,
                title=f"{status_code} {title} - Generic Hospital",
            ),
            status_code,
        )

    for code in (400, 403, 404, 405, 429):
        app.register_error_handler(code, lambda _err, c=code: _render_error(c))

    @app.errorhandler(500)
    def handle_internal_error(err):
        app.logger.exception("Unhandled internal server error: %s", type(err).__name__)
        try:
            db.session.rollback()
        except Exception:
            pass
        return _render_error(500)
