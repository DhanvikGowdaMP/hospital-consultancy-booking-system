from datetime import date
import unittest
from werkzeug.security import generate_password_hash

from app import create_app
from app.config import TestingConfig
from app.extensions import db
from app.models.patient import Patient
from app.models.user import User


class PatientDashboardTestCase(unittest.TestCase):
    """Test suite for the authenticated Patient Dashboard UI."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        user = User(
            email="patient.ui@example.com",
            password_hash=generate_password_hash("Password123!"),
            role="patient",
            status="active",
            email_verified=True,
        )
        db.session.add(user)
        db.session.flush()
        patient = Patient(
            user_id=user.user_id,
            full_name="UI Test Patient",
            phone="5550101",
            date_of_birth=date(1992, 3, 15),
            gender="female",
        )
        db.session.add(patient)
        db.session.commit()
        self.patient_user_id = user.user_id

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _authenticate_patient(self):
        with self.client.session_transaction() as sess:
            sess["user_id"] = self.patient_user_id
            sess["role"] = "patient"
            sess["admin_role"] = None

    def test_unauthenticated_redirects_to_login(self):
        """Test unauthenticated GET /patient/dashboard redirects to login."""
        response = self.client.get("/patient/dashboard")
        self.assertEqual(response.status_code, 302)
        self.assertIn("/auth/login", response.location)

    def test_dashboard_status_code(self):
        """Test authenticated GET /patient/dashboard returns HTTP 200 OK."""
        self._authenticate_patient()
        response = self.client.get("/patient/dashboard")
        self.assertEqual(response.status_code, 200)

    def test_dashboard_header_and_preview_badge(self):
        """Test header displays Patient Dashboard without obsolete prototype badges or fabricated IDs."""
        self._authenticate_patient()
        response = self.client.get("/patient/dashboard")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Patient Dashboard", response.data)
        self.assertIn(b"Patient Portal", response.data)
        self.assertNotIn(b"UI Preview", response.data)
        self.assertNotIn(b"Phase 2 Prototype", response.data)
        self.assertNotIn(b"GH-PAT-PREVIEW", response.data)
        self.assertNotIn(b"Active Account", response.data)

    def test_overview_metric_cards(self):
        """Test overview metric cards are present with preview counters."""
        self._authenticate_patient()
        response = self.client.get("/patient/dashboard")
        self.assertIn(b"Upcoming Appointments", response.data)
        self.assertIn(b"Completed Consultations", response.data)
        self.assertIn(b"Pending Requests", response.data)
        self.assertIn(b"Cancelled Appointments", response.data)

    def test_upcoming_appointments_empty_state(self):
        """Test upcoming appointments section and empty state banner are present."""
        self._authenticate_patient()
        response = self.client.get("/patient/dashboard")
        self.assertIn(b"Upcoming Appointments", response.data)
        self.assertIn(b"No Upcoming Appointments Scheduled", response.data)

    def test_quick_actions(self):
        """Test quick actions are present with functional links/anchors."""
        self._authenticate_patient()
        response = self.client.get("/patient/dashboard")
        self.assertIn(b"Quick Actions", response.data)
        self.assertIn(b"Find Doctors", response.data)
        self.assertIn(b"Book Appointment", response.data)
        self.assertIn(b"View History", response.data)
        self.assertIn(b"My Profile", response.data)

    def test_recent_activity_empty_state(self):
        """Test recent activity section and empty state banner."""
        self._authenticate_patient()
        response = self.client.get("/patient/dashboard")
        self.assertIn(b"Recent Appointment Activity", response.data)
        self.assertIn(b"No Recent Consultation Activity Recorded", response.data)

    def test_profile_summary_and_no_emergency_contact(self):
        """Test My Profile section exists and excludes emergency contact/health history."""
        self._authenticate_patient()
        response = self.client.get("/patient/dashboard")
        self.assertIn(b"My Profile", response.data)
        self.assertNotIn(b"Emergency Contact", response.data)
        self.assertNotIn(b"Health Profile", response.data)
        self.assertNotIn(b"Medical History", response.data)

    def test_navigation_elements(self):
        """Test navigation links and exit placeholder."""
        self._authenticate_patient()
        response = self.client.get("/patient/dashboard")
        self.assertIn(b"Patient Navigation", response.data)
        self.assertIn(b"Exit Dashboard", response.data)


if __name__ == "__main__":
    unittest.main()
