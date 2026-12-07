import unittest
from werkzeug.security import generate_password_hash

from app import create_app
from app.config import TestingConfig
from app.extensions import db
from app.models.user import User


class AdminDashboardTestCase(unittest.TestCase):
    """Test suite for the authenticated Admin Dashboard UI."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        user = User(
            email="admin.ui@example.com",
            password_hash=generate_password_hash("Password123!"),
            role="admin",
            admin_role="regular_admin",
            status="active",
            email_verified=True,
        )
        db.session.add(user)
        db.session.commit()
        self.admin_user_id = user.user_id

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _authenticate_admin(self):
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.admin_user_id
            sess["role"] = "admin"
            sess["admin_role"] = "regular_admin"

    def test_unauthenticated_redirects_to_login(self):
        """Test unauthenticated GET /admin/dashboard redirects to login."""
        response = self.client.get("/admin/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/auth/login", response.location)

    def test_admin_dashboard_status_code(self):
        """Test authenticated GET /admin/dashboard returns HTTP 200 OK."""
        self._authenticate_admin()
        response = self.client.get("/admin/dashboard")
        self.assertEqual(response.status_code, 200)

    def test_dashboard_welcome_and_ui_preview_badge(self):
        """Test header displays Administrator Portal without obsolete Phase 2 prototype labels."""
        self._authenticate_admin()
        response = self.client.get("/admin/dashboard")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Administrator Portal", response.data)
        self.assertIn(b"Admin Portal", response.data)
        self.assertNotIn(b"UI Preview", response.data)
        self.assertNotIn(b"Phase 2 Prototype", response.data)

    def test_all_seven_confirmed_departments_present(self):
        """Test all seven confirmed departments appear in department management."""
        self._authenticate_admin()
        response = self.client.get("/admin/dashboard")
        self.assertIn(b"Cardiology", response.data)
        self.assertIn(b"Neurology", response.data)
        self.assertIn(b"Orthopedics", response.data)
        self.assertIn(b"Dermatology", response.data)
        self.assertIn(b"Pediatrics", response.data)
        self.assertIn(b"General Medicine", response.data)
        self.assertIn(b"Gynecology", response.data)

    def test_administrative_hierarchy_representation(self):
        """Test 3-level RBAC hierarchy rules are represented."""
        self._authenticate_admin()
        response = self.client.get("/admin/dashboard")
        self.assertIn(b"Default Super Admin", response.data)
        self.assertIn(b"Other Super Admins", response.data)
        self.assertIn(b"Regular Admins", response.data)
        self.assertIn(b"Exactly 1", response.data)
        self.assertIn(b"Multiple (No fixed max)", response.data)
        self.assertIn(b"No (Immutable)", response.data)

    def test_doctor_and_patient_management_all_three_levels(self):
        """Test all three administrative levels have full patient and doctor management capabilities."""
        self._authenticate_admin()
        response = self.client.get("/admin/dashboard")
        self.assertIn(b"View &amp; Edit Patient Profiles", response.data)
        self.assertIn(b"Change User Permissions", response.data)
        self.assertIn(b"Enable &amp; Disable User Accounts", response.data)
        self.assertIn(b"Add &amp; Delete Users", response.data)
        self.assertIn(b"Fully Manage Doctor Accounts &amp; Profiles", response.data)

    def test_financial_permissions_and_proposed_labels(self):
        """Test confirmed fee change/refund rules and proposed labels for unconfirmed settings."""
        self._authenticate_admin()
        response = self.client.get("/admin/dashboard")
        self.assertIn(b"Consultation Fee Changes", response.data)
        self.assertIn(b"Refund Approval", response.data)
        self.assertIn(b"Payment Settings Management", response.data)
        self.assertIn(b"Final Financial Decisions", response.data)
        self.assertIn(b"Proposed &ndash; Pending Approval", response.data)

    def test_empty_states_and_neutral_counters(self):
        """Test empty states for patients, doctors, appointments, and reviews without fake records."""
        self._authenticate_admin()
        response = self.client.get("/admin/dashboard")
        self.assertIn(b"No Patient Records Registered Yet", response.data)
        self.assertIn(b"No Doctor Profiles Enrolled Yet", response.data)
        self.assertIn(b"No Appointments in System Queue", response.data)
        self.assertIn(b"No Patient Reviews Submitted", response.data)
        self.assertIn(b"0.00 (No payments recorded)", response.data)
        self.assertNotIn(b"[0.00 Currency Placeholder]", response.data)

    def test_admin_navigation_and_exit(self):
        """Test admin navigation links and exit action."""
        self._authenticate_admin()
        response = self.client.get("/admin/dashboard")
        self.assertIn(b"Admin Navigation", response.data)
        self.assertIn(b"Exit Dashboard", response.data)


if __name__ == "__main__":
    unittest.main()
