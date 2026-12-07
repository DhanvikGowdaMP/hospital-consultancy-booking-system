from datetime import date, time, timedelta
from decimal import Decimal
import unittest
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


class P35DoctorBackendTestCase(unittest.TestCase):
    """Comprehensive P3.5 test suite for consultation notes, doctor isolation, bio, and assigned patients."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        self.dept = Department(name="Cardiology", status="active")
        db.session.add(self.dept)
        db.session.commit()

        self.doc_a_user, self.doc_a = self._make_doctor("doca.p35@hospital.local", bio="Cardiology specialist bio")
        self.doc_b_user, self.doc_b = self._make_doctor("docb.p35@hospital.local", bio="Other doctor bio")
        self.pat_a_user, self.pat_a = self._make_patient("pata.p35@hospital.local", "Assigned Patient A", "555-1111", "A+")
        self.pat_b_user, self.pat_b = self._make_patient("patb.p35@hospital.local", "Private Patient B", "555-2222", "O-")

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _make_doctor(self, email: str, bio: str) -> tuple[User, Doctor]:
        u = User(
            email=email,
            password_hash=generate_password_hash("StrongPass123"),
            role="doctor",
            status="active",
            email_verified=True,
        )
        db.session.add(u)
        db.session.flush()
        d = Doctor(
            user_id=u.user_id,
            department_id=self.dept.department_id,
            qualifications="MBBS, MD",
            experience_years=10,
            consultation_fee=Decimal("200.00"),
            bio=bio,
            is_available=True,
        )
        db.session.add(d)
        db.session.commit()
        return u, d

    def _make_patient(self, email: str, full_name: str, phone: str, blood_group: str) -> tuple[User, Patient]:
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
            phone=phone,
            date_of_birth=date(1991, 8, 12),
            gender="female",
            blood_group=blood_group,
        )
        db.session.add(p)
        db.session.commit()
        return u, p

    def _make_appointment(self, doctor: Doctor, patient: Patient, status: str, day_offset: int, notes: str | None = None) -> Appointment:
        from app.models.appointment_slot import AppointmentSlot
        slot = Availability(
            doctor_id=doctor.doctor_id,
            slot_date=date.today() + timedelta(days=day_offset),
            start_time=time(10, 0),
            end_time=time(10, 30),
            is_active=True,
        )
        db.session.add(slot)
        db.session.flush()
        child_slot = AppointmentSlot(
            availability_id=slot.availability_id,
            start_time=slot.start_time,
            end_time=slot.end_time,
            is_active=True,
        )
        db.session.add(child_slot)
        db.session.flush()
        appt = Appointment(
            patient_id=patient.patient_id,
            doctor_id=doctor.doctor_id,
            availability_id=slot.availability_id,
            slot_id=child_slot.slot_id,
            appointment_date=slot.slot_date,
            status=status,
            notes=notes,
        )
        db.session.add(appt)
        db.session.commit()
        return appt

    def _login_as(self, user: User) -> str:
        with self.client.session_transaction() as sess:
            sess.clear()
            sess["user_id"] = user.user_id
            sess["role"] = user.role
            sess["admin_role"] = user.admin_role
            sess["_csrf_token"] = "p35-csrf-token"
        return "p35-csrf-token"

    def test_consultation_notes_add_edit_completed_and_clear(self):
        confirmed_appt = self._make_appointment(self.doc_a, self.pat_a, "confirmed", 1)
        completed_appt = self._make_appointment(self.doc_a, self.pat_a, "completed", 2)

        csrf = self._login_as(self.doc_a_user)

        # 1. Add notes to confirmed appointment
        r_add = self.client.post(
            f"/doctor/appointments/{confirmed_appt.appointment_id}/notes",
            data={"csrf_token": csrf, "notes": "Initial clinical assessment"},
        )
        self.assertEqual(r_add.status_code, 302)
        db.session.refresh(confirmed_appt)
        self.assertEqual(confirmed_appt.notes, "Initial clinical assessment")

        # 2. Edit existing notes
        r_edit = self.client.post(
            f"/doctor/appointments/{confirmed_appt.appointment_id}/notes",
            data={"csrf_token": csrf, "notes": "Updated follow-up plan"},
        )
        self.assertEqual(r_edit.status_code, 302)
        db.session.refresh(confirmed_appt)
        self.assertEqual(confirmed_appt.notes, "Updated follow-up plan")

        # 3. Update notes on completed appointment
        r_comp = self.client.post(
            f"/doctor/appointments/{completed_appt.appointment_id}/notes",
            data={"csrf_token": csrf, "notes": "Post-consultation summary"},
        )
        self.assertEqual(r_comp.status_code, 302)
        db.session.refresh(completed_appt)
        self.assertEqual(completed_appt.notes, "Post-consultation summary")
        self.assertEqual(completed_appt.status, "completed")

        # 4. Clear notes safely -> stored as None
        r_clear = self.client.post(
            f"/doctor/appointments/{confirmed_appt.appointment_id}/notes",
            data={"csrf_token": csrf, "notes": "   "},
        )
        self.assertEqual(r_clear.status_code, 302)
        db.session.refresh(confirmed_appt)
        self.assertIsNone(confirmed_appt.notes)

        # 5. Audit log records metadata without clinical note content
        records = [r for r in self.app.extensions["audit_records"] if r["action"] == "appointment_notes_update"]
        self.assertTrue(len(records) >= 4)
        for rec in records:
            self.assertNotIn("Initial clinical assessment", str(rec))
            self.assertNotIn("Post-consultation summary", str(rec))
            self.assertIn("notes_length", rec["detail"])

    def test_consultation_notes_status_and_length_rejections(self):
        pending_appt = self._make_appointment(self.doc_a, self.pat_a, "pending", 1)
        cancelled_appt = self._make_appointment(self.doc_a, self.pat_a, "cancelled", 2)
        rejected_appt = self._make_appointment(self.doc_a, self.pat_a, "rejected", 3)
        confirmed_appt = self._make_appointment(self.doc_a, self.pat_a, "confirmed", 4)

        csrf = self._login_as(self.doc_a_user)

        for disallowed in (pending_appt, cancelled_appt, rejected_appt):
            resp = self.client.post(
                f"/doctor/appointments/{disallowed.appointment_id}/notes",
                data={"csrf_token": csrf, "notes": "Should fail"},
            )
            self.assertEqual(resp.status_code, 409)

        # Exceeding 1000 chars rejected (400)
        r_long = self.client.post(
            f"/doctor/appointments/{confirmed_appt.appointment_id}/notes",
            data={"csrf_token": csrf, "notes": "n" * 1001},
        )
        self.assertEqual(r_long.status_code, 400)

    def test_cross_doctor_isolation_and_dashboard_rendering(self):
        appt_a = self._make_appointment(
            self.doc_a, self.pat_a, "confirmed", 1, notes="Doctor A confidential note"
        )
        self._make_appointment(
            self.doc_b, self.pat_b, "confirmed", 2, notes="Doctor B confidential note"
        )

        # Doctor B cannot modify Doctor A's notes (403)
        csrf_b = self._login_as(self.doc_b_user)
        r_idor = self.client.post(
            f"/doctor/appointments/{appt_a.appointment_id}/notes",
            data={"csrf_token": csrf_b, "notes": "Tampered"},
        )
        self.assertEqual(r_idor.status_code, 403)

        # Doctor B dashboard excludes Doctor A's appointments, patients, and notes
        html_b = self.client.get("/doctor/dashboard").data
        self.assertIn(b"Other doctor bio", html_b)
        self.assertIn(b"Private Patient B", html_b)
        self.assertIn(b"555-2222", html_b)
        self.assertIn(b"O-", html_b)
        self.assertIn(b"Doctor B confidential note", html_b)
        self.assertNotIn(b"Assigned Patient A", html_b)
        self.assertNotIn(b"555-1111", html_b)
        self.assertNotIn(b"Doctor A confidential note", html_b)

        # Doctor A sees bio, assigned patient info, appointment notes, and no fee input
        self._login_as(self.doc_a_user)
        html_a = self.client.get("/doctor/dashboard").data
        self.assertIn(b"Cardiology specialist bio", html_a)
        self.assertIn(b"Assigned Patient A", html_a)
        self.assertIn(b"555-1111", html_a)
        self.assertIn(b"1991-08-12", html_a)
        self.assertIn(b"A+", html_a)
        self.assertIn(b"Doctor A confidential note", html_a)
        self.assertNotIn(b'name="consultation_fee"', html_a)

    def test_consultation_fee_block_csrf_and_role_guards(self):
        appt = self._make_appointment(self.doc_a, self.pat_a, "confirmed", 1)

        # Missing CSRF returns 400
        self._login_as(self.doc_a_user)
        self.assertEqual(
            self.client.post(
                f"/doctor/appointments/{appt.appointment_id}/notes",
                data={"notes": "No CSRF"},
            ).status_code,
            400,
        )

        # Patient blocked (403)
        pat_csrf = self._login_as(self.pat_a_user)
        self.assertEqual(
            self.client.post(
                f"/doctor/appointments/{appt.appointment_id}/notes",
                data={"csrf_token": pat_csrf, "notes": "Patient attempt"},
            ).status_code,
            403,
        )

        # Doctor consultation_fee edit still blocked (403)
        doc_csrf = self._login_as(self.doc_a_user)
        self.assertEqual(
            self.client.post(
                "/doctor/profile/edit",
                data={
                    "csrf_token": doc_csrf,
                    "qualifications": "MBBS, MD",
                    "experience_years": "10",
                    "consultation_fee": "500.00",
                },
            ).status_code,
            403,
        )


if __name__ == "__main__":
    unittest.main()
