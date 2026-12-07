"""Tests for live homepage doctor discovery, filtering, sorting, and role-aware navigation."""

from datetime import date, time, timedelta
from decimal import Decimal
import unittest
from unittest.mock import patch
from sqlalchemy.exc import OperationalError
from werkzeug.security import generate_password_hash

from app import create_app
from app.config import TestingConfig
from app.extensions import db
from app.models.appointment import Appointment
from app.models.availability import Availability
from app.models.department import Department
from app.models.doctor import Doctor
from app.models.patient import Patient
from app.models.review import Review
from app.models.user import User


class HomepageDoctorDiscoveryTestCase(unittest.TestCase):
    """Verifies public homepage doctor discovery, filters, visible-only ratings, and CTAs."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        self.cardio = Department(name="Cardiology", status="active")
        self.neuro = Department(name="Neurology", status="active")
        db.session.add_all([self.cardio, self.neuro])
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _make_doctor(
        self,
        email: str,
        dept: Department,
        exp: int,
        verified: bool = True,
        available: bool = True,
        full_name: str | None = None,
    ) -> tuple[User, Doctor]:
        u = User(
            email=email,
            password_hash=generate_password_hash("StrongPass123"),
            role="doctor",
            status="active",
            email_verified=verified,
        )
        db.session.add(u)
        db.session.flush()
        d = Doctor(
            user_id=u.user_id,
            full_name=full_name,
            department_id=dept.department_id,
            qualifications="MBBS, MD",
            experience_years=exp,
            consultation_fee=Decimal("250.00"),
            bio="Experienced consultant",
            is_available=available,
        )
        db.session.add(d)
        db.session.commit()
        return u, d

    def _make_patient(self, email: str) -> tuple[User, Patient]:
        u = User(
            email=email,
            password_hash=generate_password_hash("StrongPass123"),
            role="patient",
            status="active",
            email_verified=True,
        )
        db.session.add(u)
        db.session.flush()
        p = Patient(
            user_id=u.user_id,
            full_name="Test Patient",
            phone="555-0199",
            date_of_birth=date(1992, 1, 15),
            gender="other",
        )
        db.session.add(p)
        db.session.commit()
        return u, p

    def _make_slot(self, doc: Doctor, days_ahead: int = 2, hour: int = 10) -> Availability:
        from app.models.appointment_slot import AppointmentSlot
        slot = Availability(
            doctor_id=doc.doctor_id,
            slot_date=date.today() + timedelta(days=days_ahead),
            start_time=time(hour, 0),
            end_time=time(hour, 30),
            is_active=True,
        )
        db.session.add(slot)
        db.session.flush()
        child = AppointmentSlot(
            availability_id=slot.availability_id,
            start_time=slot.start_time,
            end_time=slot.end_time,
            is_active=True,
        )
        db.session.add(child)
        db.session.commit()
        return slot

    def _login_session(self, user: User):
        with self.client.session_transaction() as sess:
            sess["user_id"] = user.user_id
            sess["role"] = user.role
            sess["admin_role"] = user.admin_role

    def test_empty_states_no_doctors_and_unverified_only(self):
        # Simplified homepage renders cleanly with no doctor/department sections or status card
        resp_empty = self.client.get("/")
        self.assertEqual(resp_empty.status_code, 200)
        self.assertIn(b"Modern Healthcare, Seamless Appointments", resp_empty.data)
        self.assertIn(b"Patient Benefits &amp; Features", resp_empty.data)
        self.assertNotIn(b"Find Qualified Doctors", resp_empty.data)
        self.assertNotIn(b"Pending DB Integration", resp_empty.data)
        self.assertNotIn(b"Schedule Consultation", resp_empty.data)

        # Unverified doctor is never exposed by discovery service or homepage
        self._make_doctor("unverified.doc@hospital.local", self.cardio, exp=5, verified=False, full_name="Dr. Unverified")
        from app.services.appointment_service import discover_doctors_with_slots, get_doctor_discovery_summary_counts
        summary = get_doctor_discovery_summary_counts()
        self.assertEqual(summary["total_registered"], 1)
        self.assertEqual(summary["verified_available"], 0)
        self.assertEqual(discover_doctors_with_slots(), [])
        resp_unverified = self.client.get("/")
        self.assertEqual(resp_unverified.status_code, 200)
        self.assertNotIn(b"unverified.doc@hospital.local", resp_unverified.data)

    def test_search_department_availability_sort_and_visible_ratings(self):
        _, doc_a = self._make_doctor("alice.sharma@hospital.local", self.cardio, exp=12, verified=True, full_name="Dr. Alice Sharma")
        _, doc_b = self._make_doctor("bob.verma@hospital.local", self.neuro, exp=4, verified=True, full_name="Dr. Bob Verma")
        self._make_slot(doc_a, days_ahead=2, hour=9)
        _, pat = self._make_patient("patient.disc@hospital.local")

        # Add 1 visible (5-star) and 1 hidden (1-star) review for doc_a
        s1 = self._make_slot(doc_a, days_ahead=3, hour=10)
        s2 = self._make_slot(doc_a, days_ahead=4, hour=11)
        a1 = Appointment(patient_id=pat.patient_id, doctor_id=doc_a.doctor_id, availability_id=s1.availability_id, slot_id=s1.slots[0].slot_id, appointment_date=s1.slot_date, status="completed")
        a2 = Appointment(patient_id=pat.patient_id, doctor_id=doc_a.doctor_id, availability_id=s2.availability_id, slot_id=s2.slots[0].slot_id, appointment_date=s2.slot_date, status="completed")
        db.session.add_all([a1, a2])
        db.session.flush()
        db.session.add(Review(appointment_id=a1.appointment_id, patient_id=pat.patient_id, doctor_id=doc_a.doctor_id, rating=5, comment="Excellent", is_visible=True))
        db.session.add(Review(appointment_id=a2.appointment_id, patient_id=pat.patient_id, doctor_id=doc_a.doctor_id, rating=1, comment="Hidden", is_visible=False))
        db.session.commit()

        from app.services.appointment_service import discover_doctors_with_slots

        # Discovery service returns actual names and visible-only 5.0 (1 review)
        all_docs = discover_doctors_with_slots()
        self.assertEqual([d.display_name for d, _ in all_docs], ["Dr. Alice Sharma", "Dr. Bob Verma"])
        self.assertEqual(all_docs[0][0].average_rating, 5.0)
        self.assertEqual(all_docs[0][0].review_count, 1)
        self.assertEqual(len(all_docs[0][1]), 1)
        self.assertEqual(len(all_docs[1][1]), 0)

        # Search by name
        res_q = discover_doctors_with_slots(search_query="Alice")
        self.assertEqual([d.display_name for d, _ in res_q], ["Dr. Alice Sharma"])

        # Filter by department
        res_dept = discover_doctors_with_slots(department_id=self.neuro.department_id)
        self.assertEqual([d.display_name for d, _ in res_dept], ["Dr. Bob Verma"])

        # Filter by availability=available
        res_avail = discover_doctors_with_slots(availability_filter="available")
        self.assertEqual([d.display_name for d, _ in res_avail], ["Dr. Alice Sharma"])

        # Sort by rating
        res_sort = discover_doctors_with_slots(sort_by="rating")
        self.assertEqual([d.display_name for d, _ in res_sort], ["Dr. Alice Sharma", "Dr. Bob Verma"])

        # No filter matches
        self.assertEqual(discover_doctors_with_slots(search_query="NonExistentDoctorName"), [])

    def test_role_aware_navigation_and_error_state(self):
        doc_user, doc = self._make_doctor("elena.roy@hospital.local", self.cardio, exp=7, verified=True, full_name="Dr. Elena Roy")
        self._make_slot(doc, days_ahead=2, hour=14)
        pat_user, _ = self._make_patient("pat.nav@hospital.local")

        # 1. Simplified homepage navigation & sections for anonymous visitor
        resp_anon = self.client.get("/")
        self.assertEqual(resp_anon.status_code, 200)
        self.assertIn(b"Portal Login", resp_anon.data)
        self.assertIn(b"/#process", resp_anon.data)
        self.assertIn(b"/#benefits", resp_anon.data)
        self.assertIn(b"Appointment Management", resp_anon.data)
        self.assertIn(b"Doctor Information", resp_anon.data)
        self.assertIn(b"Booking History", resp_anon.data)
        self.assertIn(b"Organized Records", resp_anon.data)
        self.assertNotIn(b"Find Qualified Doctors", resp_anon.data)
        self.assertNotIn(b"id=\"departments\"", resp_anon.data)
        self.assertNotIn(b"id=\"doctors\"", resp_anon.data)
        self.assertNotIn(b"Schedule Consultation", resp_anon.data)
        self.assertNotIn(b"Book Appointment", resp_anon.data)
        self.assertNotIn(b"Quick Links", resp_anon.data)
        self.assertNotIn(b"Medical Departments", resp_anon.data)
        self.assertNotIn(b"Platform Information", resp_anon.data)
        self.assertIn(b"Digital Health", resp_anon.data)
        self.assertIn(b"Secure Portal", resp_anon.data)
        self.assertIn(b"All rights reserved.", resp_anon.data)

        # 2. Authenticated patient -> dashboard discovery & highlight still works
        self._login_session(pat_user)
        resp_pat = self.client.get("/")
        self.assertIn(b"/patient/dashboard", resp_pat.data)
        resp_dash = self.client.get(f"/patient/dashboard?doctor_id={doc.doctor_id}")
        self.assertEqual(resp_dash.status_code, 200)
        self.assertIn(b"border-primary border-2 shadow-sm", resp_dash.data)

        # 3. Graceful DB error state on / still renders 200 cleanly
        with patch("app.routes.main.discover_doctors_with_slots", side_effect=OperationalError("stmt", {}, Exception("db down"))):
            resp_err = self.client.get("/")
            self.assertEqual(resp_err.status_code, 200)


if __name__ == "__main__":
    unittest.main()
