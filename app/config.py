import os
import ssl
from datetime import timedelta
from dotenv import load_dotenv
from sqlalchemy.engine import URL, make_url

# Load environment variables from .env file for local development
load_dotenv()


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _build_production_secret_key() -> str | None:
    """Require an explicit non-default SECRET_KEY in production."""
    secret = (os.environ.get("SECRET_KEY") or "").strip()
    if not secret or secret == "dev-secret-key-generic-hospital":
        return None
    return secret


def _build_production_ssl_context() -> ssl.SSLContext:
    """Create a strict TLS context with certificate and hostname verification."""
    ca_path = (os.environ.get("TIDB_SSL_CA") or os.environ.get("DB_SSL_CA") or "").strip()
    if not ca_path:
        try:
            import certifi

            ca_path = certifi.where()
        except ImportError:
            ca_path = ""

    ctx = ssl.create_default_context(cafile=ca_path) if ca_path else ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _build_production_database_uri() -> str | URL | None:
    """Resolve the production database URI without falling back to local dev defaults.

    Priority:
      1. DATABASE_URL (normalized to mysql+pymysql when needed)
      2. TIDB_HOST / TIDB_PORT / TIDB_USER / TIDB_PASSWORD / TIDB_DB_NAME
      3. Non-local DB_HOST / DB_PORT / DB_USER / DB_PASSWORD / DB_NAME
    """
    database_url = (os.environ.get("DATABASE_URL") or "").strip()
    if database_url:
        if database_url.startswith("mysql://"):
            database_url = "mysql+pymysql://" + database_url[len("mysql://") :]
        parsed = make_url(database_url)
        if parsed.host in {"localhost", "127.0.0.1"} or parsed.database == "generic_hospital_dev":
            return None
        return database_url

    tidb_host = (os.environ.get("TIDB_HOST") or "").strip()
    tidb_port = int((os.environ.get("TIDB_PORT") or "4000").strip() or 4000)
    tidb_user = (os.environ.get("TIDB_USER") or "").strip()
    tidb_password = os.environ.get("TIDB_PASSWORD") or ""
    tidb_db = (os.environ.get("TIDB_DB_NAME") or "").strip()
    if tidb_host or tidb_user or tidb_db:
        if not all([tidb_host, tidb_user, tidb_password, tidb_db]):
            return None
        return URL.create(
            drivername="mysql+pymysql",
            username=tidb_user,
            password=tidb_password,
            host=tidb_host,
            port=tidb_port,
            database=tidb_db,
            query={"charset": "utf8mb4"},
        )

    db_host = (os.environ.get("DB_HOST") or "").strip()
    db_port = int((os.environ.get("DB_PORT") or "3306").strip() or 3306)
    db_user = (os.environ.get("DB_USER") or "").strip()
    db_password = os.environ.get("DB_PASSWORD") or ""
    db_name = (os.environ.get("DB_NAME") or "").strip()
    if (
        db_host
        and db_host not in {"localhost", "127.0.0.1"}
        and db_name
        and db_name != "generic_hospital_dev"
        and db_user
        and db_password
    ):
        return URL.create(
            drivername="mysql+pymysql",
            username=db_user,
            password=db_password,
            host=db_host,
            port=db_port,
            database=db_name,
            query={"charset": "utf8mb4"},
        )

    return None


class Config:
    """Base application configuration loaded strictly from environment variables."""

    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-secret-key-generic-hospital")

    # Database configuration parameters targeting generic_hospital_dev
    DB_HOST = os.environ.get("DB_HOST", "localhost")
    DB_PORT = os.environ.get("DB_PORT", "3306")
    DB_NAME = os.environ.get("DB_NAME", "generic_hospital_dev")
    DB_USER = os.environ.get("DB_USER", "generic_hospital_app")
    DB_PASSWORD = os.environ.get("DB_PASSWORD", "")

    # Construct SQLAlchemy Database URI safely using URL.create()
    SQLALCHEMY_DATABASE_URI = URL.create(
        drivername="mysql+pymysql",
        username=DB_USER,
        password=DB_PASSWORD,
        host=DB_HOST,
        port=int(DB_PORT or 3306),
        database=DB_NAME,
        query={"charset": "utf8mb4"},
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Connection pool options to prevent stale drops and manage resource allocation
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 280,
        "pool_size": 10,
        "max_overflow": 20,
        "pool_timeout": 30,
    }

    # Session & Cookie Security
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", False)
    PERMANENT_SESSION_LIFETIME = timedelta(
        minutes=int(os.environ.get("SESSION_LIFETIME_MINUTES", "30") or 30)
    )

    # Authentication Security & Tokens
    CSRF_ENABLED = True
    AUTH_TOKEN_MAX_AGE_SECONDS = int(os.environ.get("AUTH_TOKEN_MAX_AGE_SECONDS", "3600") or 3600)
    LOGIN_RATE_LIMIT_MAX_ATTEMPTS = int(os.environ.get("LOGIN_RATE_LIMIT_MAX_ATTEMPTS", "5") or 5)
    LOGIN_RATE_LIMIT_WINDOW_SECONDS = int(
        os.environ.get("LOGIN_RATE_LIMIT_WINDOW_SECONDS", "300") or 300
    )

    # Application Timezone
    APP_TIMEZONE = os.environ.get("APP_TIMEZONE", "Asia/Kolkata").strip() or "Asia/Kolkata"

    # External URL Base for Verification & Password Reset Links
    APP_BASE_URL = os.environ.get("APP_BASE_URL", "").strip().rstrip("/")

    # Real Gmail SMTP Configuration
    MAIL_SERVER = os.environ.get("MAIL_SERVER", "smtp.gmail.com").strip()
    MAIL_PORT = int(os.environ.get("MAIL_PORT", "587") or 587)
    MAIL_USE_TLS = _env_bool("MAIL_USE_TLS", True)
    MAIL_USE_SSL = _env_bool("MAIL_USE_SSL", False)
    MAIL_USERNAME = os.environ.get("MAIL_USERNAME", "").strip()
    MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD", "")
    MAIL_DEFAULT_SENDER = os.environ.get("MAIL_DEFAULT_SENDER", "").strip() or MAIL_USERNAME
    MAIL_TIMEOUT_SECONDS = int(os.environ.get("MAIL_TIMEOUT_SECONDS", "15") or 15)


class DevelopmentConfig(Config):
    """Development-specific configuration."""

    DEBUG = True


class TestingConfig(Config):
    """Testing-specific configuration with isolated in-memory SQLite."""

    TESTING = True
    DEBUG = False
    SECRET_KEY = "test-secret-key"
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {}
    SESSION_COOKIE_SECURE = False
    CSRF_ENABLED = True
    APP_BASE_URL = "http://localhost"
    MAIL_SERVER = "smtp.gmail.com"
    MAIL_PORT = 587
    MAIL_USE_TLS = True
    MAIL_USE_SSL = False
    MAIL_USERNAME = "test-sender@gmail.com"
    MAIL_PASSWORD = "test-app-password"
    MAIL_DEFAULT_SENDER = "test-sender@gmail.com"


class ProductionConfig(Config):
    """Production-specific configuration requiring explicit non-dev DB credentials, SECRET_KEY, and TLS."""

    DEBUG = False
    SECRET_KEY = _build_production_secret_key()
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", True)
    SQLALCHEMY_DATABASE_URI = _build_production_database_uri()
    SQLALCHEMY_ENGINE_OPTIONS = {
        **Config.SQLALCHEMY_ENGINE_OPTIONS,
        "connect_args": {"ssl": _build_production_ssl_context()},
    }
