from datetime import datetime
from app.extensions import db


class User(db.Model):
    __tablename__ = "users"

    user_id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.Enum("patient", "doctor", "admin", name="user_roles"), nullable=False)
    admin_role = db.Column(
        db.Enum("default_super_admin", "super_admin", "regular_admin", name="admin_roles"),
        nullable=True
    )
    admin_full_name = db.Column(db.String(100), nullable=True)
    # Generated stored column enforcing AT MOST ONE Default Super Admin
    default_sa_marker = db.Column(
        db.SmallInteger,
        db.Computed(
            "CASE WHEN admin_role = 'default_super_admin' THEN 1 ELSE NULL END",
            persisted=True
        ),
        nullable=True
    )
    status = db.Column(
        db.Enum("active", "inactive", "suspended", name="user_status"),
        nullable=False,
        default="active"
    )
    email_verified = db.Column(db.Boolean, nullable=False, default=False)
    email_verification_token_version = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    updated_at = db.Column(
        db.DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow
    )

    __table_args__ = (
        db.UniqueConstraint("default_sa_marker", name="uq_one_default_super_admin"),
        db.CheckConstraint(
            "(role = 'admin' AND admin_role IN ('default_super_admin', 'super_admin', 'regular_admin')) OR "
            "(role IN ('patient', 'doctor') AND admin_role IS NULL)",
            name="chk_user_role_admin_consistency"
        ),
    )

    # 1:1 Profiles
    patient_profile = db.relationship("Patient", back_populates="user", uselist=False, cascade="all, delete-orphan")
    doctor_profile = db.relationship("Doctor", back_populates="user", uselist=False, cascade="all, delete-orphan")
