import re
import smtplib
import unittest
from datetime import date, timedelta
from unittest.mock import MagicMock, patch

from flask import g
from werkzeug.security import check_password_hash, generate_password_hash

from app import create_app
from app.config import TestingConfig
from app.extensions import db
from app.models.department import Department
from app.models.doctor import Doctor
from app.models.patient import Patient
from app.models.user import User
from app.security import admin_role_required, generate_timed_token


def extract_csrf_token(html_bytes: bytes) -> str:
    match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
    return match.group(1).decode("utf-8") if match else ""


def extract_link_from_smtp_message(msg) -> str:
    body_part = msg.get_body(preferencelist=("plain", "html")) if hasattr(msg, "get_body") else None
    body = body_part.get_content() if body_part is not None else str(msg)
    match = re.search(r"https?://[^\s<>\"]+", body)
    return match.group(0) if match else ""


class P32AuthenticationTestCase(unittest.TestCase):
    """Comprehensive P3.2 authentication, SMTP verification, and security test suite."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        self.dept = Department(name="Cardiology", status="active")
        db.session.add(self.dept)
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _get_csrf(self, path="/auth/login?role=patient") -> str:
        resp = self.client.get(path)
        return extract_csrf_token(resp.data)

    def _create_user(
        self,
        email: str,
        password: str = "SecurePass123!",
        role: str = "patient",
        admin_role: str | None = None,
        status: str = "active",
        email_verified: bool = True,
        token_version: int = 0,
    ) -> User:
        user = User(
            email=email,
            password_hash=generate_password_hash(password),
            role=role,
            admin_role=admin_role,
            status=status,
            email_verified=email_verified,
            email_verification_token_version=token_version,
        )
        db.session.add(user)
        db.session.flush()
        if role == "patient":
            db.session.add(
                Patient(
                    user_id=user.user_id,
                    full_name=f"Patient {email}",
                    phone="5550001",
                    date_of_birth=date(1990, 1, 1),
                    gender="other",
                )
            )
        elif role == "doctor":
            db.session.add(
                Doctor(
                    user_id=user.user_id,
                    department_id=self.dept.department_id,
                    qualifications="MBBS",
                    experience_years=4,
                    consultation_fee=100.00,
                )
            )
        db.session.commit()
        return user

    # 1. Patient registration, duplicate prevention, role tampering, and mocked SMTP
    @patch("app.services.mail_service.smtplib.SMTP")
    def test_patient_registration_and_smtp_dispatch(self, mock_smtp):
        smtp_instance = MagicMock()
        mock_smtp.return_value.__enter__.return_value = smtp_instance

        csrf = self._get_csrf("/auth/register")
        resp = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf,
                "full_name": "Alice Patient",
                "email": "alice@example.com",
                "phone": "555-1234",
                "dob": "1995-05-10",
                "gender": "female",
                "address": "123 Main St",
                "password": "StrongPassword123",
                "confirm_password": "StrongPassword123",
                "terms": "on",
            },
        )
        self.assertEqual(resp.status_code, 302)
        user = User.query.filter_by(email="alice@example.com").first()
        self.assertIsNotNone(user)
        self.assertEqual(user.role, "patient")
        self.assertIsNone(user.admin_role)
        self.assertFalse(user.email_verified)
        self.assertEqual(user.email_verification_token_version, 0)
        self.assertTrue(check_password_hash(user.password_hash, "StrongPassword123"))

        smtp_instance.starttls.assert_called_once()
        smtp_instance.login.assert_called_once_with("test-sender@gmail.com", "test-app-password")
        smtp_instance.send_message.assert_called_once()
        sent_msg = smtp_instance.send_message.call_args[0][0]
        self.assertEqual(sent_msg["To"], "alice@example.com")
        self.assertIn("http://localhost/auth/verify-email/", extract_link_from_smtp_message(sent_msg))

    @patch("app.services.mail_service.smtplib.SMTP")
    def test_duplicate_email_registration_rejected(self, mock_smtp):
        self._create_user("dup@example.com", role="patient")
        csrf = self._get_csrf("/auth/register")
        resp = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf,
                "full_name": "Dup Patient",
                "email": "dup@example.com",
                "phone": "555-1234",
                "dob": "1995-05-10",
                "gender": "male",
                "password": "StrongPassword123",
                "confirm_password": "StrongPassword123",
                "terms": "on",
            },
        )
        self.assertEqual(resp.status_code, 409)
        self.assertIn(b"already exists", resp.data)
        mock_smtp.assert_not_called()

    def test_public_registration_blocks_role_tampering(self):
        csrf = self._get_csrf("/auth/register")
        resp = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf,
                "role": "admin",
                "admin_role": "super_admin",
                "full_name": "Evil User",
                "email": "evil@example.com",
                "phone": "555-0000",
                "dob": "1990-01-01",
                "gender": "male",
                "password": "StrongPassword123",
                "confirm_password": "StrongPassword123",
                "terms": "on",
            },
        )
        self.assertEqual(resp.status_code, 403)
        self.assertIsNone(User.query.filter_by(email="evil@example.com").first())

    @patch("app.services.mail_service.smtplib.SMTP", side_effect=smtplib.SMTPException("SMTP down"))
    def test_smtp_failure_reported_honestly_on_registration(self, mock_smtp):
        csrf = self._get_csrf("/auth/register")
        resp = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf,
                "full_name": "Bob Patient",
                "email": "bob@example.com",
                "phone": "555-9999",
                "dob": "1991-02-02",
                "gender": "male",
                "password": "StrongPassword123",
                "confirm_password": "StrongPassword123",
                "terms": "on",
            },
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"could not send the verification email", resp.data)
        self.assertNotIn(b"verification email has been sent", resp.data)

    # 2. Email verification, expired/invalid tokens, resend + old-token invalidation
    @patch("app.services.mail_service.smtplib.SMTP")
    def test_email_verification_and_resend_token_invalidation(self, mock_smtp):
        smtp_instance = MagicMock()
        mock_smtp.return_value.__enter__.return_value = smtp_instance

        user = self._create_user("verify@example.com", email_verified=False, token_version=0)
        old_token = generate_timed_token(
            {"uid": user.user_id, "ver": 0}, salt="email-verification"
        )

        # Resend verification increments version and invalidates old_token
        csrf = self._get_csrf("/auth/resend-verification")
        resp = self.client.post(
            "/auth/resend-verification",
            data={"csrf_token": csrf, "email": "verify@example.com"},
        )
        self.assertEqual(resp.status_code, 302)
        db.session.refresh(user)
        self.assertEqual(user.email_verification_token_version, 1)

        sent_msg = smtp_instance.send_message.call_args[0][0]
        new_link = extract_link_from_smtp_message(sent_msg)
        new_path = new_link.replace("http://localhost", "")

        # Old token must be rejected
        old_resp = self.client.get(f"/auth/verify-email/{old_token}", follow_redirects=True)
        self.assertIn(b"no longer valid", old_resp.data)
        db.session.refresh(user)
        self.assertFalse(user.email_verified)

        # New token succeeds
        new_resp = self.client.get(new_path, follow_redirects=True)
        self.assertIn(b"Email verified successfully", new_resp.data)
        db.session.refresh(user)
        self.assertTrue(user.email_verified)

        # Repeated verification is rejected cleanly
        repeat_resp = self.client.get(new_path, follow_redirects=True)
        self.assertIn(b"already verified", repeat_resp.data)

    def test_expired_and_invalid_verification_tokens(self):
        user = self._create_user("exp@example.com", email_verified=False)
        token = generate_timed_token({"uid": user.user_id, "ver": 0}, salt="email-verification")

        with patch.dict(self.app.config, {"AUTH_TOKEN_MAX_AGE_SECONDS": -1}):
            resp = self.client.get(f"/auth/verify-email/{token}", follow_redirects=True)
            self.assertIn(b"expired", resp.data)

        bad_resp = self.client.get("/auth/verify-email/tampered-token", follow_redirects=True)
        self.assertIn(b"Invalid verification link", bad_resp.data)

    def test_verification_does_not_reactivate_admin_disabled_account(self):
        user = self._create_user("disabled@example.com", status="inactive", email_verified=False)
        token = generate_timed_token({"uid": user.user_id, "ver": 0}, salt="email-verification")

        resp = self.client.get(f"/auth/verify-email/{token}", follow_redirects=True)
        self.assertIn(b"inactive or suspended", resp.data)
        db.session.refresh(user)
        self.assertTrue(user.email_verified)
        self.assertEqual(user.status, "inactive")

        # Login still rejected
        csrf = self._get_csrf("/auth/login?role=patient")
        login_resp = self.client.post(
            "/auth/login?role=patient",
            data={"csrf_token": csrf, "email": "disabled@example.com", "password": "SecurePass123!"},
        )
        self.assertEqual(login_resp.status_code, 403)

    # 3. All 5 account categories login & dashboard redirection
    def test_all_five_account_categories_login_and_redirect(self):
        cases = [
            ("pat@example.com", "patient", None, "/patient/dashboard"),
            ("doc@example.com", "doctor", None, "/doctor/dashboard"),
            ("regadmin@example.com", "admin", "regular_admin", "/admin/dashboard"),
            ("supadmin@example.com", "admin", "super_admin", "/admin/dashboard"),
            ("dsa@example.com", "admin", "default_super_admin", "/admin/dashboard"),
        ]
        for email, role, admin_role, expected_path in cases:
            self._create_user(email=email, role=role, admin_role=admin_role, email_verified=True)
            csrf = self._get_csrf(f"/auth/login?role={role}")
            resp = self.client.post(
                f"/auth/login?role={role}",
                data={"csrf_token": csrf, "email": email, "password": "SecurePass123!"},
            )
            self.assertEqual(resp.status_code, 302)
            self.assertIn(expected_path, resp.location)

            dash = self.client.get(expected_path)
            self.assertEqual(dash.status_code, 200)

            # Logout before next case
            logout_csrf = extract_csrf_token(dash.data)
            self.client.post("/auth/logout", data={"csrf_token": logout_csrf})

    def test_unverified_and_wrong_portal_login_rejected(self):
        self._create_user("unver@example.com", role="patient", email_verified=False)
        csrf = self._get_csrf("/auth/login?role=patient")
        resp = self.client.post(
            "/auth/login?role=patient",
            data={"csrf_token": csrf, "email": "unver@example.com", "password": "SecurePass123!"},
        )
        self.assertEqual(resp.status_code, 403)
        self.assertIn(b"verify your email", resp.data)

        # Wrong portal returns generic invalid credentials
        self._create_user("docportal@example.com", role="doctor", email_verified=True)
        resp_wrong = self.client.post(
            "/auth/login?role=patient",
            data={"csrf_token": csrf, "email": "docportal@example.com", "password": "SecurePass123!"},
        )
        self.assertEqual(resp_wrong.status_code, 401)
        self.assertIn(b"Invalid email or password", resp_wrong.data)

    # 4. Doctor provisioning authorization & email verification
    @patch("app.services.mail_service.smtplib.SMTP")
    def test_admin_creates_unverified_doctor_and_blocks_until_verified(self, mock_smtp):
        smtp_instance = MagicMock()
        mock_smtp.return_value.__enter__.return_value = smtp_instance

        self._create_user("admin.creator@example.com", role="admin", admin_role="super_admin")
        csrf = self._get_csrf("/auth/login?role=admin")
        self.client.post(
            "/auth/login?role=admin",
            data={"csrf_token": csrf, "email": "admin.creator@example.com", "password": "SecurePass123!"},
        )
        dash = self.client.get("/admin/dashboard")
        admin_csrf = extract_csrf_token(dash.data)

        create_resp = self.client.post(
            "/admin/doctors/create",
            data={
                "csrf_token": admin_csrf,
                "full_name": "Dr. New Doctor",
                "email": "newdoc@example.com",
                "department_id": str(self.dept.department_id),
                "qualifications": "MBBS, MD",
                "experience_years": "6",
                "consultation_fee": "150.00",
                "initial_password": "DocPassword123",
            },
        )
        self.assertEqual(create_resp.status_code, 302)

        doc_user = User.query.filter_by(email="newdoc@example.com").first()
        self.assertIsNotNone(doc_user)
        self.assertEqual(doc_user.role, "doctor")
        self.assertFalse(doc_user.email_verified)

        # Logout admin
        self.client.post("/auth/logout", data={"csrf_token": admin_csrf})

        # Unverified doctor cannot log in
        doc_csrf = self._get_csrf("/auth/login?role=doctor")
        fail_login = self.client.post(
            "/auth/login?role=doctor",
            data={"csrf_token": doc_csrf, "email": "newdoc@example.com", "password": "DocPassword123"},
        )
        self.assertEqual(fail_login.status_code, 403)

        # Verify doctor email via sent link
        sent_msg = smtp_instance.send_message.call_args[0][0]
        verify_link = extract_link_from_smtp_message(sent_msg).replace("http://localhost", "")
        self.client.get(verify_link)

        # Now doctor can log in
        ok_login = self.client.post(
            "/auth/login?role=doctor",
            data={"csrf_token": doc_csrf, "email": "newdoc@example.com", "password": "DocPassword123"},
        )
        self.assertEqual(ok_login.status_code, 302)
        self.assertIn("/doctor/dashboard", ok_login.location)

    def test_unauthorized_doctor_creation_blocked(self):
        self._create_user("pat.nocreate@example.com", role="patient")
        csrf = self._get_csrf("/auth/login?role=patient")
        self.client.post(
            "/auth/login?role=patient",
            data={"csrf_token": csrf, "email": "pat.nocreate@example.com", "password": "SecurePass123!"},
        )
        dash = self.client.get("/patient/dashboard")
        pat_csrf = extract_csrf_token(dash.data)

        resp = self.client.post(
            "/admin/doctors/create",
            data={
                "csrf_token": pat_csrf,
                "full_name": "Dr. Unauth",
                "email": "unauthdoc@example.com",
                "department_id": str(self.dept.department_id),
                "qualifications": "MBBS",
                "experience_years": "2",
                "consultation_fee": "50.00",
            },
        )
        self.assertEqual(resp.status_code, 403)
        self.assertIsNone(User.query.filter_by(email="unauthdoc@example.com").first())

    # 5. Password recovery & DSA protection
    @patch("app.services.mail_service.smtplib.SMTP")
    def test_password_recovery_and_single_use_invalidation(self, mock_smtp):
        smtp_instance = MagicMock()
        mock_smtp.return_value.__enter__.return_value = smtp_instance

        user = self._create_user("recover@example.com", role="patient", email_verified=True)
        csrf = self._get_csrf("/auth/forgot-password")
        self.client.post("/auth/forgot-password", data={"csrf_token": csrf, "email": "recover@example.com"})

        sent_msg = smtp_instance.send_message.call_args[0][0]
        reset_path = extract_link_from_smtp_message(sent_msg).replace("http://localhost", "")

        reset_page = self.client.get(reset_path)
        self.assertEqual(reset_page.status_code, 200)
        reset_csrf = extract_csrf_token(reset_page.data)

        post_reset = self.client.post(
            reset_path,
            data={
                "csrf_token": reset_csrf,
                "password": "NewPassword456",
                "confirm_password": "NewPassword456",
            },
        )
        self.assertEqual(post_reset.status_code, 302)
        db.session.refresh(user)
        self.assertTrue(check_password_hash(user.password_hash, "NewPassword456"))

        # Re-using the same reset link must fail
        reuse = self.client.get(reset_path, follow_redirects=True)
        self.assertIn(b"invalid or has already been used", reuse.data)

    @patch("app.services.mail_service.smtplib.SMTP")
    def test_dsa_password_recovery_blocked_in_web_app(self, mock_smtp):
        self._create_user("dsa.recover@example.com", role="admin", admin_role="default_super_admin")
        csrf = self._get_csrf("/auth/forgot-password")
        resp = self.client.post(
            "/auth/forgot-password",
            data={"csrf_token": csrf, "email": "dsa.recover@example.com"},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)
        mock_smtp.assert_not_called()

    # 6. Session fixation, logout invalidation, CSRF, rate limiting, RBAC & cross-user isolation
    def test_session_fixation_protection_and_logout_invalidation(self):
        self._create_user("sess@example.com", role="patient")
        with self.client.session_transaction() as sess:
            sess["pre_login_marker"] = "attacker_fixed_value"

        csrf = self._get_csrf("/auth/login?role=patient")
        self.client.post(
            "/auth/login?role=patient",
            data={"csrf_token": csrf, "email": "sess@example.com", "password": "SecurePass123!"},
        )

        with self.client.session_transaction() as sess:
            self.assertNotIn("pre_login_marker", sess)
            self.assertNotEqual(sess.get("_csrf_token"), csrf)
            new_csrf = sess.get("_csrf_token")

        self.client.post("/auth/logout", data={"csrf_token": new_csrf})
        after_logout = self.client.get("/patient/dashboard")
        self.assertEqual(after_logout.status_code, 302)
        self.assertIn("/auth/login", after_logout.location)

    def test_csrf_rejection(self):
        resp = self.client.post(
            "/auth/login?role=patient",
            data={"email": "x@example.com", "password": "Password123!"},
        )
        self.assertEqual(resp.status_code, 400)

    def test_login_rate_limiting(self):
        self._create_user("ratelimit@example.com", role="patient")
        csrf = self._get_csrf("/auth/login?role=patient")
        for _ in range(5):
            r = self.client.post(
                "/auth/login?role=patient",
                data={"csrf_token": csrf, "email": "ratelimit@example.com", "password": "WrongPassword1"},
            )
            self.assertEqual(r.status_code, 401)

        blocked = self.client.post(
            "/auth/login?role=patient",
            data={"csrf_token": csrf, "email": "ratelimit@example.com", "password": "SecurePass123!"},
        )
        self.assertEqual(blocked.status_code, 429)
        self.assertIn(b"Too many failed login attempts", blocked.data)

    def test_admin_hierarchy_decorator_enforcement(self):
        reg = self._create_user("reg.hier@example.com", role="admin", admin_role="regular_admin")
        sup = self._create_user("sup.hier@example.com", role="admin", admin_role="super_admin")

        @self.app.route("/test-super-only")
        @admin_role_required("default_super_admin", "super_admin")
        def super_only():
            return "OK", 200

        with self.client.session_transaction() as sess:
            sess["user_id"] = reg.user_id
            sess["role"] = "admin"
            sess["admin_role"] = "regular_admin"
        self.assertEqual(self.client.get("/test-super-only").status_code, 403)

        with self.client.session_transaction() as sess:
            sess["user_id"] = sup.user_id
            sess["role"] = "admin"
            sess["admin_role"] = "super_admin"
        self.assertEqual(self.client.get("/test-super-only").status_code, 200)

    def test_cross_user_isolation_and_unauthorized_routes(self):
        pat_a = self._create_user("pata@example.com", role="patient")
        pat_b = self._create_user("patb@example.com", role="patient")

        # Patient cannot access doctor or admin dashboards
        with self.client.session_transaction() as sess:
            sess["user_id"] = pat_a.user_id
            sess["role"] = "patient"
            sess["admin_role"] = None

        self.assertEqual(self.client.get("/doctor/dashboard").status_code, 403)
        self.assertEqual(self.client.get("/admin/dashboard").status_code, 403)

        # Patient A's request context loads only Patient A, never Patient B
        with self.app.test_request_context("/patient/dashboard"):
            from flask import session
            from app.security import load_current_user

            session["user_id"] = pat_a.user_id
            session["role"] = "patient"
            session["admin_role"] = None
            load_current_user()
            self.assertEqual(g.current_user.user_id, pat_a.user_id)
            self.assertNotEqual(g.current_user.user_id, pat_b.user_id)


if __name__ == "__main__":
    unittest.main()
