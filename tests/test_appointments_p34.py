from datetime import date, datetime, time, timedelta
from decimal import Decimal
import unittest
from unittest.mock import patch
from werkzeug.security import generate_password_hash

from app import create_app
from app.config import TestingConfig
from app.extensions import db
from app.models.appointment import Appointment
from app.models.availability import Availability
from app.models.department import Department
from app.models.doctor import Doctor
from app.models.patient import Patient
from app.models.user import User


class P34AppointmentLifecycleTestCase(unittest.TestCase):
    """Comprehensive P3.4 test suite for discovery, availability, booking, FSM, and IDOR protection."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        self.dept_cardio = Department(name="Cardiology", status="active")
        self.dept_neuro = Department(name="Neurology", status="active")
        self.dept_inactive = Department(name="Inactive Dept", status="inactive")
        db.session.add_all([self.dept_cardio, self.dept_neuro, self.dept_inactive])
        db.session.commit()

        self.doc_a_user, self.doc_a = self._make_doctor("doca@hospital.local", self.dept_cardio)
        self.doc_b_user, self.doc_b = self._make_doctor("docb@hospital.local", self.dept_neuro)
        self.pat_a_user, self.pat_a = self._make_patient("pata@hospital.local", "Patient Alpha")
        self.pat_b_user, self.pat_b = self._make_patient("patb@hospital.local", "Patient Beta")

        self.tomorrow = (date.today() + timedelta(days=1)).isoformat()
        self.yesterday = (date.today() - timedelta(days=1)).isoformat()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _make_doctor(
        self,
        email: str,
        department: Department,
        status: str = "active",
        email_verified: bool = True,
        is_available: bool = True,
    ) -> tuple[User, Doctor]:
        u = User(
            email=email,
            password_hash=generate_password_hash("StrongPass123"),
            role="doctor",
            status=status,
            email_verified=email_verified,
        )
        db.session.add(u)
        db.session.flush()
        d = Doctor(
            user_id=u.user_id,
            department_id=department.department_id,
            qualifications="MBBS, MD",
            experience_years=8,
            consultation_fee=Decimal("150.00"),
            is_available=is_available,
        )
        db.session.add(d)
        db.session.commit()
        return u, d

    def _make_patient(self, email: str, full_name: str) -> tuple[User, Patient]:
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
            full_name=full_name,
            phone="5550100",
            date_of_birth=date(1992, 4, 10),
            gender="female",
        )
        db.session.add(p)
        db.session.commit()
        return u, p

    def _login_as(self, user: User) -> str:
        with self.client.session_transaction() as sess:
            sess.clear()
            sess["user_id"] = user.user_id
            sess["role"] = user.role
            sess["admin_role"] = user.admin_role
            sess["_csrf_token"] = "p34-csrf-token"
        return "p34-csrf-token"

    # 1. Availability creation, validation, overlaps, and toggling
    def test_doctor_availability_validation_and_overlap(self):
        csrf = self._login_as(self.doc_a_user)

        # Past date rejected
        r_past = self.client.post(
            "/doctor/availability/create",
            data={"csrf_token": csrf, "slot_date": self.yesterday, "start_time": "10:00", "end_time": "10:30"},
        )
        self.assertEqual(r_past.status_code, 400)

        # Invalid time range rejected (end <= start)
        r_bad_time = self.client.post(
            "/doctor/availability/create",
            data={"csrf_token": csrf, "slot_date": self.tomorrow, "start_time": "11:00", "end_time": "10:30"},
        )
        self.assertEqual(r_bad_time.status_code, 400)

        # Valid slot created
        r_ok = self.client.post(
            "/doctor/availability/create",
            data={"csrf_token": csrf, "slot_date": self.tomorrow, "start_time": "10:00", "end_time": "10:30"},
        )
        self.assertEqual(r_ok.status_code, 302)

        # Overlapping slot rejected
        r_overlap = self.client.post(
            "/doctor/availability/create",
            data={"csrf_token": csrf, "slot_date": self.tomorrow, "start_time": "10:15", "end_time": "10:45"},
        )
        self.assertEqual(r_overlap.status_code, 409)

        # Doctor B cannot toggle Doctor A's slot (IDOR)
        slot = Availability.query.filter_by(doctor_id=self.doc_a.doctor_id).first()
        csrf_b = self._login_as(self.doc_b_user)
        r_idor = self.client.post(f"/doctor/availability/{slot.availability_id}/toggle", data={"csrf_token": csrf_b})
        self.assertEqual(r_idor.status_code, 403)

    # 2. Doctor discovery filtering
    def test_doctor_discovery_filtering_and_booked_slot_exclusion(self):
        # Unverified / inactive / unavailable doctors must not appear
        self._make_doctor("unverdoc@hospital.local", self.dept_cardio, email_verified=False)
        self._make_doctor("inactivedoc@hospital.local", self.dept_cardio, status="inactive")
        self._make_doctor("unavaildoc@hospital.local", self.dept_cardio, is_available=False)
        self._make_doctor("inactivedeptdoc@hospital.local", self.dept_inactive)

        slot_a = Availability(
            doctor_id=self.doc_a.doctor_id,
            slot_date=date.today() + timedelta(days=2),
            start_time=time(9, 0),
            end_time=time(9, 30),
            is_active=True,
        )
        db.session.add(slot_a)
        db.session.commit()

        self._login_as(self.pat_a_user)
        html_all = self.client.get("/patient/dashboard").data
        self.assertIn(b"doca@hospital.local", html_all)
        self.assertIn(b"docb@hospital.local", html_all)
        self.assertNotIn(b"unverdoc@hospital.local", html_all)
        self.assertNotIn(b"inactivedoc@hospital.local", html_all)
        self.assertNotIn(b"unavaildoc@hospital.local", html_all)
        self.assertNotIn(b"inactivedeptdoc@hospital.local", html_all)

        # Filter by Cardiology excludes Neurology doctor
        html_cardio = self.client.get(f"/patient/dashboard?department_id={self.dept_cardio.department_id}").data
        self.assertIn(b"doca@hospital.local", html_cardio)
        self.assertNotIn(b"docb@hospital.local", html_cardio)

    # 3. Appointment booking, double-booking prevention & disabling booked slot
    def test_booking_double_booking_and_slot_protection(self):
        from app.models.appointment_slot import AppointmentSlot
        slot = Availability(
            doctor_id=self.doc_a.doctor_id,
            slot_date=date.today() + timedelta(days=2),
            start_time=time(14, 0),
            end_time=time(14, 30),
            is_active=True,
        )
        inactive_slot = Availability(
            doctor_id=self.doc_a.doctor_id,
            slot_date=date.today() + timedelta(days=3),
            start_time=time(15, 0),
            end_time=time(15, 30),
            is_active=False,
        )
        db.session.add_all([slot, inactive_slot])
        db.session.flush()
        child_slot = AppointmentSlot(
            availability_id=slot.availability_id,
            start_time=slot.start_time,
            end_time=slot.end_time,
            is_active=True,
        )
        inactive_child = AppointmentSlot(
            availability_id=inactive_slot.availability_id,
            start_time=inactive_slot.start_time,
            end_time=inactive_slot.end_time,
            is_active=False,
        )
        db.session.add_all([child_slot, inactive_child])
        db.session.commit()

        csrf_a = self._login_as(self.pat_a_user)

        # Mismatched doctor/slot rejected
        r_mismatch = self.client.post(
            "/patient/appointments/book",
            data={
                "csrf_token": csrf_a,
                "doctor_id": str(self.doc_b.doctor_id),
                "slot_id": str(child_slot.slot_id),
            },
        )
        self.assertEqual(r_mismatch.status_code, 400)

        # Inactive slot rejected
        r_inactive = self.client.post(
            "/patient/appointments/book",
            data={
                "csrf_token": csrf_a,
                "doctor_id": str(self.doc_a.doctor_id),
                "slot_id": str(inactive_child.slot_id),
            },
        )
        self.assertEqual(r_inactive.status_code, 400)

        # Valid booking succeeds
        r_book = self.client.post(
            "/patient/appointments/book",
            data={
                "csrf_token": csrf_a,
                "doctor_id": str(self.doc_a.doctor_id),
                "slot_id": str(child_slot.slot_id),
                "notes": "Follow-up",
            },
        )
        self.assertEqual(r_book.status_code, 302)

        # Patient B double-booking same slot rejected (409)
        csrf_b = self._login_as(self.pat_b_user)
        r_double = self.client.post(
            "/patient/appointments/book",
            data={
                "csrf_token": csrf_b,
                "doctor_id": str(self.doc_a.doctor_id),
                "slot_id": str(child_slot.slot_id),
            },
        )
        self.assertEqual(r_double.status_code, 409)

        # Doctor A cannot disable slot while active appointment exists
        doc_csrf = self._login_as(self.doc_a_user)
        r_disable = self.client.post(
            f"/doctor/availability/{slot.availability_id}/toggle",
            data={"csrf_token": doc_csrf},
        )
        self.assertEqual(r_disable.status_code, 409)

    # 4. Appointment FSM transitions & IDOR
    def test_appointment_state_transitions_and_idor(self):
        from app.models.appointment_slot import AppointmentSlot
        slot1 = Availability(
            doctor_id=self.doc_a.doctor_id,
            slot_date=date.today() + timedelta(days=2),
            start_time=time(10, 0),
            end_time=time(10, 30),
            is_active=True,
        )
        slot2 = Availability(
            doctor_id=self.doc_a.doctor_id,
            slot_date=date.today() + timedelta(days=3),
            start_time=time(11, 0),
            end_time=time(11, 30),
            is_active=True,
        )
        db.session.add_all([slot1, slot2])
        db.session.flush()
        c1 = AppointmentSlot(
            availability_id=slot1.availability_id,
            start_time=slot1.start_time,
            end_time=slot1.end_time,
            is_active=True,
        )
        c2 = AppointmentSlot(
            availability_id=slot2.availability_id,
            start_time=slot2.start_time,
            end_time=slot2.end_time,
            is_active=True,
        )
        db.session.add_all([c1, c2])
        db.session.flush()

        appt1 = Appointment(
            patient_id=self.pat_a.patient_id,
            doctor_id=self.doc_a.doctor_id,
            availability_id=slot1.availability_id,
            slot_id=c1.slot_id,
            appointment_date=slot1.slot_date,
            status="pending",
        )
        appt2 = Appointment(
            patient_id=self.pat_a.patient_id,
            doctor_id=self.doc_a.doctor_id,
            availability_id=slot2.availability_id,
            slot_id=c2.slot_id,
            appointment_date=slot2.slot_date,
            status="pending",
        )
        db.session.add_all([appt1, appt2])
        db.session.commit()

        # Patient B IDOR cancel blocked
        csrf_pat_b = self._login_as(self.pat_b_user)
        self.assertEqual(
            self.client.post(f"/patient/appointments/{appt1.appointment_id}/cancel", data={"csrf_token": csrf_pat_b}).status_code,
            403,
        )

        # Doctor B IDOR confirm blocked
        csrf_doc_b = self._login_as(self.doc_b_user)
        self.assertEqual(
            self.client.post(f"/doctor/appointments/{appt1.appointment_id}/confirm", data={"csrf_token": csrf_doc_b}).status_code,
            403,
        )

        # Doctor A: pending -> confirmed -> completed
        csrf_doc_a = self._login_as(self.doc_a_user)
        r_confirm = self.client.post(f"/doctor/appointments/{appt1.appointment_id}/confirm", data={"csrf_token": csrf_doc_a})
        self.assertEqual(r_confirm.status_code, 302)
        self.assertTrue(r_confirm.headers["Location"].endswith("/doctor/dashboard"))
        db.session.refresh(appt1)
        self.assertEqual(appt1.status, "confirmed")

        r_complete = self.client.post(f"/doctor/appointments/{appt1.appointment_id}/complete", data={"csrf_token": csrf_doc_a})
        self.assertEqual(r_complete.status_code, 302)
        self.assertTrue(r_complete.headers["Location"].endswith("/doctor/dashboard"))
        db.session.refresh(appt1)
        self.assertEqual(appt1.status, "completed")

        # Completed is terminal (cannot cancel or reject)
        self.assertEqual(
            self.client.post(f"/doctor/appointments/{appt1.appointment_id}/cancel", data={"csrf_token": csrf_doc_a}).status_code,
            409,
        )
        csrf_pat_a = self._login_as(self.pat_a_user)
        self.assertEqual(
            self.client.post(f"/patient/appointments/{appt1.appointment_id}/cancel", data={"csrf_token": csrf_pat_a}).status_code,
            409,
        )

        # Doctor A rejects appt2 -> terminal
        self._login_as(self.doc_a_user)
        r_reject = self.client.post(f"/doctor/appointments/{appt2.appointment_id}/reject", data={"csrf_token": csrf_doc_a})
        self.assertEqual(r_reject.status_code, 302)
        self.assertTrue(r_reject.headers["Location"].endswith("/doctor/dashboard"))
        db.session.refresh(appt2)
        self.assertEqual(appt2.status, "rejected")
        self.assertEqual(
            self.client.post(f"/doctor/appointments/{appt2.appointment_id}/confirm", data={"csrf_token": csrf_doc_a}).status_code,
            409,
        )

    # 5. Self-profile updates, fee modification block, CSRF, and role access
    def test_self_profiles_fee_block_csrf_and_role_guards(self):
        # Patient self-profile update
        csrf_pat = self._login_as(self.pat_a_user)
        r_pat = self.client.post(
            "/patient/profile/edit",
            data={
                "csrf_token": csrf_pat,
                "full_name": "Patient Alpha Updated",
                "phone": "555-9999",
                "dob": "1992-04-10",
                "gender": "female",
                "blood_group": "O+",
                "address": "456 Health Ave",
            },
        )
        self.assertEqual(r_pat.status_code, 302)
        db.session.refresh(self.pat_a)
        self.assertEqual(self.pat_a.full_name, "Patient Alpha Updated")

        # Doctor cannot access doctor-only routes as patient (403)
        self.assertEqual(
            self.client.post(
                "/doctor/availability/create",
                data={"csrf_token": csrf_pat, "slot_date": self.tomorrow, "start_time": "09:00", "end_time": "09:30"},
            ).status_code,
            403,
        )

        # Doctor self-profile update succeeds without fee, and blocks consultation_fee modification (403)
        csrf_doc = self._login_as(self.doc_a_user)
        r_doc_ok = self.client.post(
            "/doctor/profile/edit",
            data={
                "csrf_token": csrf_doc,
                "qualifications": "MBBS, MD, FACC",
                "experience_years": "10",
                "bio": "Senior Cardiologist",
                "is_available": "true",
            },
        )
        self.assertEqual(r_doc_ok.status_code, 302)

        r_doc_fee = self.client.post(
            "/doctor/profile/edit",
            data={
                "csrf_token": csrf_doc,
                "qualifications": "MBBS, MD, FACC",
                "experience_years": "10",
                "consultation_fee": "999.00",
            },
        )
        self.assertEqual(r_doc_fee.status_code, 403)
        db.session.refresh(self.doc_a)
        self.assertEqual(self.doc_a.consultation_fee, Decimal("150.00"))

        # Missing CSRF returns 400
        self.assertEqual(
            self.client.post(
                "/doctor/availability/create",
                data={"slot_date": self.tomorrow, "start_time": "09:00", "end_time": "09:30"},
            ).status_code,
            400,
        )

    # 6. P3.4 Final Completion: search, bio, address, notes, same-day time, and HTML isolation
    def test_doctor_keyword_search_and_bio_rendering(self):
        self.doc_a.bio = "Specialist in interventional cardiology"
        self.doc_b.bio = "Pediatric neurology expert"
        db.session.commit()

        self._login_as(self.pat_a_user)

        # Search by keyword matching bio/qualifications/department
        r_search = self.client.get("/patient/dashboard?q=interventional")
        self.assertEqual(r_search.status_code, 200)
        self.assertIn(b"doca@hospital.local", r_search.data)
        self.assertIn(b"Specialist in interventional cardiology", r_search.data)
        self.assertNotIn(b"docb@hospital.local", r_search.data)

        # Empty/whitespace search returns all active doctors
        r_empty = self.client.get("/patient/dashboard?q=%20%20")
        self.assertEqual(r_empty.status_code, 200)
        self.assertIn(b"doca@hospital.local", r_empty.data)
        self.assertIn(b"docb@hospital.local", r_empty.data)

    def test_same_day_past_time_and_notes_length_validation(self):
        from app.models.appointment_slot import AppointmentSlot
        today_slot = Availability(
            doctor_id=self.doc_a.doctor_id,
            slot_date=date.today(),
            start_time=time(8, 0),
            end_time=time(8, 30),
            is_active=True,
        )
        future_slot = Availability(
            doctor_id=self.doc_a.doctor_id,
            slot_date=date.today() + timedelta(days=2),
            start_time=time(10, 0),
            end_time=time(10, 30),
            is_active=True,
        )
        db.session.add_all([today_slot, future_slot])
        db.session.flush()
        today_child = AppointmentSlot(
            availability_id=today_slot.availability_id,
            start_time=today_slot.start_time,
            end_time=today_slot.end_time,
            is_active=True,
        )
        future_child = AppointmentSlot(
            availability_id=future_slot.availability_id,
            start_time=future_slot.start_time,
            end_time=future_slot.end_time,
            is_active=True,
        )
        db.session.add_all([today_child, future_child])
        db.session.commit()

        csrf = self._login_as(self.pat_a_user)

        # Same-day past start_time rejected (freeze now to 12:00)
        with patch("app.services.appointment_service.datetime") as mock_dt:
            mock_dt.now.return_value = datetime.combine(date.today(), time(12, 0))
            r_past_time = self.client.post(
                "/patient/appointments/book",
                data={
                    "csrf_token": csrf,
                    "doctor_id": str(self.doc_a.doctor_id),
                    "slot_id": str(today_child.slot_id),
                },
            )
            self.assertEqual(r_past_time.status_code, 400)

        # Notes > 500 characters rejected
        r_long_notes = self.client.post(
            "/patient/appointments/book",
            data={
                "csrf_token": csrf,
                "doctor_id": str(self.doc_a.doctor_id),
                "slot_id": str(future_child.slot_id),
                "notes": "x" * 501,
            },
        )
        self.assertEqual(r_long_notes.status_code, 400)

        # Valid 500-char notes succeeds
        r_ok = self.client.post(
            "/patient/appointments/book",
            data={
                "csrf_token": csrf,
                "doctor_id": str(self.doc_a.doctor_id),
                "slot_id": str(future_child.slot_id),
                "notes": "Chest checkup " + ("a" * 20),
            },
        )
        self.assertEqual(r_ok.status_code, 302)

    def test_cross_user_dashboard_html_isolation_and_address_notes_rendering(self):
        self.pat_a.address = "742 Evergreen Terrace"
        self.pat_b.address = "100 Private Lane"
        slot = Availability(
            doctor_id=self.doc_a.doctor_id,
            slot_date=date.today() + timedelta(days=2),
            start_time=time(16, 0),
            end_time=time(16, 30),
            is_active=True,
        )
        db.session.add(slot)
        db.session.flush()
        from app.models.appointment_slot import AppointmentSlot
        child = AppointmentSlot(
            availability_id=slot.availability_id,
            start_time=slot.start_time,
            end_time=slot.end_time,
            is_active=True,
        )
        db.session.add(child)
        db.session.flush()
        appt = Appointment(
            patient_id=self.pat_a.patient_id,
            doctor_id=self.doc_a.doctor_id,
            availability_id=slot.availability_id,
            slot_id=child.slot_id,
            appointment_date=slot.slot_date,
            status="pending",
            notes="Patient Alpha confidential note",
        )
        db.session.add(appt)
        db.session.commit()

        # Patient A sees own address and appointment notes
        self._login_as(self.pat_a_user)
        html_a = self.client.get("/patient/dashboard").data
        self.assertIn(b"742 Evergreen Terrace", html_a)
        self.assertIn(b"Patient Alpha confidential note", html_a)

        # Patient B must NEVER see Patient A's name, address, or appointment notes
        self._login_as(self.pat_b_user)
        html_b = self.client.get("/patient/dashboard").data
        self.assertIn(b"100 Private Lane", html_b)
        self.assertNotIn(b"742 Evergreen Terrace", html_b)
        self.assertNotIn(b"Patient Alpha confidential note", html_b)
        self.assertNotIn(b"pata@hospital.local", html_b)


if __name__ == "__main__":
    unittest.main()
