import unittest
from werkzeug.security import generate_password_hash

from app import create_app
from app.config import TestingConfig
from app.extensions import db
from app.models.department import Department
from app.models.doctor import Doctor
from app.models.user import User


class DoctorDashboardTestCase(unittest.TestCase):
    """Test suite for the authenticated Doctor Dashboard UI."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        dept = Department(name="Cardiology", status="active")
        db.session.add(dept)
        db.session.flush()

        user = User(
            email="doctor.ui@example.com",
            password_hash=generate_password_hash("Password123!"),
            role="doctor",
            status="active",
            email_verified=True,
        )
        db.session.add(user)
        db.session.flush()

        doctor = Doctor(
            user_id=user.user_id,
            department_id=dept.department_id,
            qualifications="MBBS, MD",
            experience_years=5,
            consultation_fee=100.00,
        )
        db.session.add(doctor)
        db.session.commit()
        self.doctor_user_id = user.user_id

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _authenticate_doctor(self):
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.doctor_user_id
            sess["role"] = "doctor"
            sess["admin_role"] = None

    def test_unauthenticated_redirects_to_login(self):
        """Test unauthenticated GET /doctor/dashboard redirects to login."""
        response = self.client.get("/doctor/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/auth/login", response.location)

    def test_doctor_dashboard_status_code(self):
        """Test authenticated GET /doctor/dashboard returns HTTP 200 OK."""
        self._authenticate_doctor()
        response = self.client.get("/doctor/dashboard")
        self.assertEqual(response.status_code, 200)

    def test_dashboard_welcome_and_ui_preview_badge(self):
        """Test header displays Doctor Dashboard without obsolete Phase 2 prototype labels."""
        self._authenticate_doctor()
        response = self.client.get("/doctor/dashboard")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Welcome, Doctor", response.data)
        self.assertIn(b"Practitioner Portal", response.data)
        self.assertNotIn(b"UI Preview", response.data)
        self.assertNotIn(b"Phase 2 Prototype", response.data)

    def test_overview_statistics(self):
        """Test 4 overview statistics are present with neutral preview values."""
        self._authenticate_doctor()
        response = self.client.get("/doctor/dashboard")
        self.assertIn(b"Today's Appointments", response.data)
        self.assertIn(b"Pending Requests", response.data)
        self.assertIn(b"Confirmed Appointments", response.data)
        self.assertIn(b"Completed Consultations", response.data)

    def test_appointment_management_empty_table(self):
        """Test appointment management table exists with empty state and no fake patient rows."""
        self._authenticate_doctor()
        response = self.client.get("/doctor/dashboard")
        self.assertIn(b"Appointment Management", response.data)
        self.assertIn(b"No Active Appointment Requests", response.data)
        self.assertIn(b"Appointment Date &amp; Time", response.data)
        self.assertIn(b"Patient Name", response.data)

    def test_availability_management_section(self):
        """Test availability management section and slot creation controls are rendered."""
        self._authenticate_doctor()
        response = self.client.get("/doctor/dashboard")
        self.assertIn(b"Availability Management", response.data)
        self.assertIn(b"Add Availability Slot", response.data)
        self.assertIn(b"/doctor/availability/create", response.data)

    def test_doctor_profile_summary_live_data(self):
        """Test profile summary displays authenticated doctor profile data without fee edit input."""
        self._authenticate_doctor()
        response = self.client.get("/doctor/dashboard")
        self.assertIn(b"Doctor Profile Summary", response.data)
        self.assertIn(b"doctor.ui@example.com", response.data)
        self.assertIn(b"Cardiology", response.data)
        self.assertIn(b"MBBS, MD", response.data)
        self.assertIn(b"5 Years", response.data)
        self.assertIn(b"100.00", response.data)
        self.assertNotIn(b'name="consultation_fee"', response.data)

    def test_recent_activity_and_my_reviews_empty_states(self):
        """Test recent activity and 'My Reviews' section exist with empty states and no fake ratings."""
        self._authenticate_doctor()
        response = self.client.get("/doctor/dashboard")
        self.assertIn(b"Recent Activity", response.data)
        self.assertIn(b"No Recent Consultation Updates", response.data)
        self.assertIn(b"My Reviews", response.data)
        self.assertIn(b"No Patient Reviews Recorded Yet", response.data)

    def test_doctor_navigation_and_exit(self):
        """Test navigation links and exit dashboard action."""
        self._authenticate_doctor()
        response = self.client.get("/doctor/dashboard")
        self.assertIn(b"Doctor Navigation", response.data)
        self.assertIn(b"My Reviews", response.data)
        self.assertIn(b"Exit Dashboard", response.data)


if __name__ == "__main__":
    unittest.main()
