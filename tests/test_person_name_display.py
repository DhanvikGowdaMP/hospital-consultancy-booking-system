from datetime import date, time, timedelta
from decimal import Decimal
import unittest
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from app import create_app
from app.config import TestingConfig
from app.extensions import db
from app.models.appointment_slot import AppointmentSlot
from app.models.availability import Availability
from app.models.department import Department
from app.models.doctor import Doctor
from app.models.notification import Notification
from app.models.patient import Patient
from app.models.review import Review
from app.models.user import User
from app.services.appointment_service import (
    book_appointment,
    format_admin_name,
    format_admin_role,
    format_doctor_name,
    format_patient_name,
)


class PersonNameDisplayTestCase(unittest.TestCase):
    """Comprehensive tests for actual stored person names, fallbacks, RBAC, and privacy."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        self.dept = Department(name="Cardiology", status="active")
        db.session.add(self.dept)
        db.session.commit()

        self.dsa = self._make_user("chief.director@hospital.local", "admin", admin_role="default_super_admin", admin_full_name="Dr. Vikram Rao")
        self.sa = self._make_user("ops.lead@hospital.local", "admin", admin_role="super_admin", admin_full_name="Meera Krishnan")
        self.reg = self._make_user("desk.coordinator@hospital.local", "admin", admin_role="regular_admin", admin_full_name="Rohan Kapoor")

        self.doc_u = self._make_user("x.y.random@hospital.local", "doctor")
        self.doc = Doctor(
            user_id=self.doc_u.user_id,
            full_name="Dr. Evelyn Carter",
            department_id=self.dept.department_id,
            qualifications="MBBS, MD",
            experience_years=10,
            consultation_fee=Decimal("150.00"),
            is_available=True,
        )
        db.session.add(self.doc)
        db.session.flush()

        self.pat_a_u = self._make_user("pat.alpha@hospital.local", "patient")
        self.pat_a = Patient(
            user_id=self.pat_a_u.user_id,
            full_name="Aarav Mehta",
            phone="5550101",
            date_of_birth=date(1990, 5, 1),
            gender="male",
        )
        self.pat_b_u = self._make_user("pat.beta@hospital.local", "patient")
        self.pat_b = Patient(
            user_id=self.pat_b_u.user_id,
            full_name="Priya Nair",
            phone="5550102",
            date_of_birth=date(1992, 8, 12),
            gender="female",
        )
        db.session.add_all([self.pat_a, self.pat_b])
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _make_user(self, email: str, role: str, admin_role: str | None = None, admin_full_name: str | None = None) -> User:
        u = User(
            email=email,
            password_hash=generate_password_hash("StrongPass123"),
            role=role,
            admin_role=admin_role,
            admin_full_name=admin_full_name,
            status="active",
            email_verified=True,
        )
        db.session.add(u)
        db.session.commit()
        return u

    def _login(self, user: User) -> str:
        with self.client.session_transaction() as sess:
            sess.clear()
            sess["user_id"] = user.user_id
            sess["role"] = user.role
            sess["admin_role"] = user.admin_role
            sess["_csrf_token"] = "name-csrf"
        return "name-csrf"

    def test_missing_name_fallbacks_never_use_email_usernames(self):
        self.assertEqual(format_patient_name(None), "Name not provided")
        self.assertEqual(format_patient_name(Patient(patient_id=7, full_name="   ")), "Name not provided")

        legacy_doc = Doctor(doctor_id=4, full_name=None, user=self.doc_u)
        self.assertEqual(format_doctor_name(None), "Name not provided")
        self.assertEqual(format_doctor_name(legacy_doc), "Name not provided")

        legacy_admin = User(user_id=9, email="legacy.admin@hospital.local", role="admin", admin_role="regular_admin", admin_full_name=None)
        self.assertEqual(format_admin_name(None), "Name not provided")
        self.assertEqual(format_admin_name(legacy_admin), "Name not provided")

        self.assertEqual(format_admin_role("default_super_admin"), "Default Super Admin")
        self.assertEqual(format_admin_role("super_admin"), "Super Admin")
        self.assertEqual(format_admin_role("regular_admin"), "Regular Admin")

    @patch("app.routes.admin.send_verification_email")
    def test_doctor_creation_persistence_and_editing_with_rbac(self, mock_send_verify):
        csrf = self._login(self.sa)

        # Whitespace-only name rejected
        r_bad = self.client.post(
            "/admin/doctors/create",
            data={
                "csrf_token": csrf,
                "full_name": "   ",
                "email": "doc.bad@hospital.local",
                "department_id": str(self.dept.department_id),
                "qualifications": "MBBS",
                "experience_years": "4",
                "consultation_fee": "100.00",
            },
        )
        self.assertEqual(r_bad.status_code, 400)

        # Create doctor with actual full name
        r_ok = self.client.post(
            "/admin/doctors/create",
            data={
                "csrf_token": csrf,
                "full_name": "  Dr. Kavita Iyer  ",
                "email": "k.iyer.user@hospital.local",
                "department_id": str(self.dept.department_id),
                "qualifications": "MBBS, DM",
                "experience_years": "8",
                "consultation_fee": "200.00",
                "initial_password": "DocPassword123!",
            },
        )
        self.assertEqual(r_ok.status_code, 302)
        new_doc_u = User.query.filter_by(email="k.iyer.user@hospital.local").first()
        new_doc_u.email_verified = True
        db.session.commit()
        new_doc = Doctor.query.filter_by(user_id=new_doc_u.user_id).first()
        self.assertEqual(new_doc.full_name, "Dr. Kavita Iyer")

        # Admin edits doctor name
        r_edit_admin = self.client.post(
            f"/admin/doctors/{new_doc.doctor_id}/edit",
            data={
                "csrf_token": csrf,
                "full_name": "Dr. Kavita S. Iyer",
                "department_id": str(self.dept.department_id),
                "qualifications": "MBBS, DM",
                "experience_years": "8",
            },
        )
        self.assertEqual(r_edit_admin.status_code, 302)
        db.session.refresh(new_doc)
        self.assertEqual(new_doc.full_name, "Dr. Kavita S. Iyer")

        # Logout and login as the doctor -> name persists & self-profile edit updates it
        self.client.post("/auth/logout", data={"csrf_token": csrf})
        doc_csrf = self._login(new_doc_u)
        doc_dash = self.client.get("/doctor/dashboard").data
        self.assertIn(b"Dr. Kavita S. Iyer", doc_dash)
        self.assertNotIn(b"Dr. K Iyer User", doc_dash)

        r_self = self.client.post(
            "/doctor/profile/edit",
            data={
                "csrf_token": doc_csrf,
                "full_name": "Dr. Kavita Subramanian",
                "qualifications": "MBBS, DM",
                "experience_years": "9",
            },
        )
        self.assertEqual(r_self.status_code, 302)
        db.session.refresh(new_doc)
        self.assertEqual(new_doc.full_name, "Dr. Kavita Subramanian")

        # Unauthorized patient cannot edit doctor
        pat_csrf = self._login(self.pat_a_u)
        r_unauth = self.client.post(
            f"/admin/doctors/{new_doc.doctor_id}/edit",
            data={"csrf_token": pat_csrf, "full_name": "Hacked Name"},
        )
        self.assertEqual(r_unauth.status_code, 403)

    def test_admin_creation_and_name_editing_respects_hierarchy_and_dsa_protection(self):
        # DSA creates Super Admin with actual name
        dsa_csrf = self._login(self.dsa)
        r_create = self.client.post(
            "/admin/admins/create",
            data={
                "csrf_token": dsa_csrf,
                "admin_full_name": "Ananya Deshmukh",
                "email": "admin.user99@hospital.local",
                "password": "StrongPassword123!",
                "admin_role": "super_admin",
            },
        )
        self.assertEqual(r_create.status_code, 302)
        sa2 = User.query.filter_by(email="admin.user99@hospital.local").first()
        self.assertEqual(sa2.admin_full_name, "Ananya Deshmukh")

        # DSA edits Super Admin name
        r_dsa_edit = self.client.post(
            f"/admin/admins/{sa2.user_id}/edit",
            data={"csrf_token": dsa_csrf, "admin_full_name": "Ananya R. Deshmukh"},
        )
        self.assertEqual(r_dsa_edit.status_code, 302)
        db.session.refresh(sa2)
        self.assertEqual(sa2.admin_full_name, "Ananya R. Deshmukh")

        # Other Super Admin CANNOT edit DSA's name (403)
        sa_csrf = self._login(self.sa)
        r_sa_edit_dsa = self.client.post(
            f"/admin/admins/{self.dsa.user_id}/edit",
            data={"csrf_token": sa_csrf, "admin_full_name": "Hijacked DSA"},
        )
        self.assertEqual(r_sa_edit_dsa.status_code, 403)

        # Regular Admin CANNOT edit any admin's name (403)
        reg_csrf = self._login(self.reg)
        r_reg_edit = self.client.post(
            f"/admin/admins/{sa2.user_id}/edit",
            data={"csrf_token": reg_csrf, "admin_full_name": "Unauthorized"},
        )
        self.assertEqual(r_reg_edit.status_code, 403)

    @patch("app.services.notification_service.send_email")
    def test_actual_names_and_secondary_emails_across_dashboards_and_privacy(self, mock_send_email):
        avail = Availability(
            doctor_id=self.doc.doctor_id,
            slot_date=date.today() + timedelta(days=3),
            start_time=time(10, 0),
            end_time=time(11, 0),
            is_active=True,
        )
        db.session.add(avail)
        db.session.flush()
        s1 = AppointmentSlot(availability_id=avail.availability_id, start_time=time(10, 0), end_time=time(10, 30), is_active=True)
        s2 = AppointmentSlot(availability_id=avail.availability_id, start_time=time(10, 30), end_time=time(11, 0), is_active=True)
        db.session.add_all([s1, s2])
        db.session.commit()

        appt1 = book_appointment(self.pat_a_u, self.pat_a, str(self.doc.doctor_id), str(s1.slot_id))
        appt1.status = "completed"
        db.session.add(Review(appointment_id=appt1.appointment_id, patient_id=self.pat_a.patient_id, doctor_id=self.doc.doctor_id, rating=5, comment="Great", is_visible=True))
        db.session.commit()

        # Notification uses actual stored Doctor name (not email local-part "Dr. X Y Random")
        notif = Notification.query.filter_by(recipient_user_id=self.pat_a_u.user_id, event_type="appointment_booked").first()
        self.assertIsNotNone(notif)
        self.assertIn("Dr. Evelyn Carter", notif.message)
        self.assertNotIn("X Y Random", notif.message)

        # Patient B dashboard: sees Dr. Evelyn Carter + Cardiology + secondary email, never Aarav Mehta's PII
        self._login(self.pat_b_u)
        pat_html = self.client.get("/patient/dashboard").data
        self.assertIn(b"Dr. Evelyn Carter", pat_html)
        self.assertIn(b"Cardiology", pat_html)
        self.assertIn(b"x.y.random@hospital.local", pat_html)
        self.assertNotIn(b"Aarav Mehta", pat_html)
        self.assertNotIn(b"pat.alpha@hospital.local", pat_html)

        # Patient A dashboard: sees Dr. Evelyn Carter in history
        self._login(self.pat_a_u)
        pat_a_html = self.client.get("/patient/dashboard").data
        self.assertIn(b"Dr. Evelyn Carter", pat_a_html)

        # Public homepage: simplified layout never exposes doctor or patient emails/names
        home_html = self.client.get("/").data
        self.assertIn(b"Modern Healthcare, Seamless Appointments", home_html)
        self.assertNotIn(b"Find Qualified Doctors", home_html)
        self.assertNotIn(b"x.y.random@hospital.local", home_html)
        self.assertNotIn(b"Aarav Mehta", home_html)

        # Doctor dashboard: sees Aarav Mehta + pat.alpha@hospital.local + own Dr. Evelyn Carter profile
        self._login(self.doc_u)
        doc_html = self.client.get("/doctor/dashboard").data
        self.assertIn(b"Aarav Mehta", doc_html)
        self.assertIn(b"pat.alpha@hospital.local", doc_html)
        self.assertIn(b"Dr. Evelyn Carter", doc_html)

        # Admin dashboard: sees actual Patient, Doctor, and Admin names + roles + secondary emails
        self._login(self.dsa)
        admin_html = self.client.get("/admin/dashboard").data
        self.assertIn(b"Aarav Mehta", admin_html)
        self.assertIn(b"pat.alpha@hospital.local", admin_html)
        self.assertIn(b"Dr. Evelyn Carter", admin_html)
        self.assertIn(b"x.y.random@hospital.local", admin_html)
        self.assertIn(b"Dr. Vikram Rao", admin_html)
        self.assertIn(b"Meera Krishnan", admin_html)
        self.assertIn(b"Rohan Kapoor", admin_html)
        self.assertIn(b"Default Super Admin", admin_html)
        self.assertIn(b"Super Admin", admin_html)
        self.assertIn(b"Regular Admin", admin_html)


if __name__ == "__main__":
    unittest.main()
