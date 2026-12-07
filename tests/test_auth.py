import re
import unittest
from unittest.mock import MagicMock, patch
from werkzeug.security import generate_password_hash

from app import create_app
from app.config import TestingConfig
from app.extensions import db
from app.models.user import User


def _extract_csrf(html_bytes: bytes) -> str:
    match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
    return match.group(1).decode("utf-8") if match else ""


class AuthTestCase(unittest.TestCase):
    """Test suite for authentication UI routes, role validation, and P3.2 auth."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def test_portal_selection(self):
        """Test GET /auth/portal returns 200 and displays all three portals."""
        response = self.client.get("/auth/portal")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Patient Portal", response.data)
        self.assertIn(b"Doctor Portal", response.data)
        self.assertIn(b"Administrator Portal", response.data)

    def test_patient_login_get(self):
        """Test GET /auth/login?role=patient displays patient login interface."""
        response = self.client.get("/auth/login?role=patient")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Patient Portal", response.data)
        self.assertIn(b"Register here", response.data)

    def test_doctor_login_get(self):
        """Test GET /auth/login?role=doctor displays doctor login interface and staff notice."""
        response = self.client.get("/auth/login?role=doctor")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Doctor Portal", response.data)
        self.assertIn(b"Staff access only", response.data)

    def test_admin_login_get(self):
        """Test GET /auth/login?role=admin displays admin login interface and restricted notice."""
        response = self.client.get("/auth/login?role=admin")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Administrator Portal", response.data)
        self.assertIn(b"Restricted area", response.data)

    def test_invalid_role_defaults_to_patient(self):
        """Test invalid or unapproved role query parameter safely defaults to patient."""
        response = self.client.get("/auth/login?role=unauthorized_role")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Patient Portal", response.data)

    def test_default_role_without_param(self):
        """Test GET /auth/login without query param defaults to patient."""
        response = self.client.get("/auth/login")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Patient Portal", response.data)

    def test_login_post_authenticates_verified_patient(self):
        """Test POST /auth/login authenticates a verified active patient and redirects."""
        user = User(
            email="test@example.com",
            password_hash=generate_password_hash("Password123!"),
            role="patient",
            admin_role=None,
            status="active",
            email_verified=True,
        )
        db.session.add(user)
        db.session.commit()

        page = self.client.get("/auth/login?role=patient")
        csrf = _extract_csrf(page.data)
        response = self.client.post(
            "/auth/login?role=patient",
            data={"csrf_token": csrf, "email": "test@example.com", "password": "Password123!"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertIn("/patient/dashboard", response.location)

    def test_register_get(self):
        """Test GET /auth/register displays patient registration form."""
        response = self.client.get("/auth/register")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Create Patient Profile", response.data)
        self.assertIn(b"Full Name", response.data)

    @patch("app.services.mail_service.smtplib.SMTP")
    def test_register_post_creates_unverified_patient(self, mock_smtp):
        """Test POST /auth/register creates User + Patient and dispatches verification email."""
        mock_smtp.return_value.__enter__.return_value = MagicMock()
        page = self.client.get("/auth/register")
        csrf = _extract_csrf(page.data)
        response = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf,
                "full_name": "Jane Doe",
                "email": "jane@example.com",
                "phone": "555-0199",
                "dob": "1990-01-01",
                "gender": "female",
                "password": "SecurePassword123!",
                "confirm_password": "SecurePassword123!",
                "terms": "on",
            },
        )
        self.assertEqual(response.status_code, 302)
        created = User.query.filter_by(email="jane@example.com").first()
        self.assertIsNotNone(created)
        self.assertFalse(created.email_verified)
        self.assertEqual(created.role, "patient")


if __name__ == "__main__":
    unittest.main()
