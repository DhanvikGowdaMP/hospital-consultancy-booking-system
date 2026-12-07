import os
import tempfile
from datetime import date, time, timedelta
import unittest
from unittest.mock import patch

from werkzeug.security import generate_password_hash

from app import create_app
from app.config import TestingConfig
from app.extensions import db
from app.models.appointment import Appointment
from app.models.appointment_slot import AppointmentSlot
from app.models.availability import Availability
from app.models.department import Department
from app.models.doctor import Doctor
from app.models.notification import Notification
from app.models.patient import Patient
from app.models.user import User
from app.services import settings_service
from app.services.appointment_service import (
    AppointmentServiceError,
    book_appointment,
    create_availability_slot,
    generate_slots_for_window,
    toggle_availability_slot,
    transition_appointment_status,
)


class P37SlotSchedulingTestCase(unittest.TestCase):
    """Comprehensive tests for Stage 2B slot-based scheduling."""

    def setUp(self):
        self._tmp_dir = tempfile.TemporaryDirectory()
        self._settings_patcher = patch(
            "app.services.settings_service._settings_file_path",
            return_value=os.path.join(self._tmp_dir.name, "system_settings.json"),
        )
        self._settings_patcher.start()

        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        self.dept = Department(name="Cardiology", status="active")
        db.session.add(self.dept)
        db.session.commit()

        self.super_admin = self._make_user("superadmin@hospital.local", "admin", admin_role="super_admin")
        self.regular_admin = self._make_user("regadmin@hospital.local", "admin", admin_role="regular_admin")

        self.doc_user, self.doc = self._make_doctor("doc.slot@hospital.local", self.dept)
        self.pat_a_user, self.pat_a = self._make_patient("pat.alpha@hospital.local", "Patient Alpha")
        self.pat_b_user, self.pat_b = self._make_patient("pat.beta@hospital.local", "Patient Beta")

        self.future_date = (date.today() + timedelta(days=3)).isoformat()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()
        self._settings_patcher.stop()
        self._tmp_dir.cleanup()

    def _make_user(self, email: str, role: str, admin_role: str | None = None) -> User:
        u = User(
            email=email,
            password_hash=generate_password_hash("StrongPass123"),
            role=role,
            admin_role=admin_role,
            status="active",
            email_verified=True,
        )
        db.session.add(u)
        db.session.commit()
        return u

    def _make_doctor(self, email: str, dept: Department) -> tuple[User, Doctor]:
        u = self._make_user(email, "doctor")
        d = Doctor(
            user_id=u.user_id,
            department_id=dept.department_id,
            qualifications="MBBS, MD",
            experience_years=10,
            consultation_fee=150,
            is_available=True,
        )
        db.session.add(d)
        db.session.commit()
        return u, d

    def _make_patient(self, email: str, full_name: str) -> tuple[User, Patient]:
        u = self._make_user(email, "patient")
        p = Patient(
            user_id=u.user_id,
            full_name=full_name,
            phone="+15550001111",
            date_of_birth=date(1990, 5, 10),
            gender="other",
            blood_group="O+",
        )
        db.session.add(p)
        db.session.commit()
        return u, p

    def _login(self, user: User) -> str:
        with self.client.session_transaction() as sess:
            sess.clear()
            sess["user_id"] = user.user_id
            sess["role"] = user.role
            sess["admin_role"] = user.admin_role
            sess["_csrf_token"] = "p37-csrf"
        return "p37-csrf"

    # 1. Slot generation & remainder truncation
    def test_slot_generation_math_and_truncation(self):
        # 14:00 - 17:00, 30m, 0m gap => 6 slots
        slots_no_gap = generate_slots_for_window(time(14, 0), time(17, 0), 30, 0)
        self.assertEqual(len(slots_no_gap), 6)
        self.assertEqual(slots_no_gap[0], (time(14, 0), time(14, 30)))
        self.assertEqual(slots_no_gap[-1], (time(16, 30), time(17, 0)))

        # 14:00 - 15:00, 20m, 10m gap => 14:00-14:20, 14:30-14:50 (10m remainder truncated)
        slots_with_gap = generate_slots_for_window(time(14, 0), time(15, 0), 20, 10)
        self.assertEqual(
            slots_with_gap,
            [(time(14, 0), time(14, 20)), (time(14, 30), time(14, 50))],
        )

        # Window too short => 400 error
        with self.assertRaises(AppointmentServiceError) as ctx:
            generate_slots_for_window(time(14, 0), time(14, 20), 30, 0)
        self.assertEqual(ctx.exception.status_code, 400)

    # 2. Legacy slot preservation (booked & unbooked) across admin setting changes & toggles
    def test_legacy_slots_preserved_across_settings_changes_and_toggles(self):
        legacy_unbooked = Availability(
            doctor_id=self.doc.doctor_id,
            slot_date=date.today() + timedelta(days=5),
            start_time=time(9, 0),
            end_time=time(12, 0),
            duration_minutes=None,
            gap_minutes=None,
            is_active=True,
        )
        legacy_booked = Availability(
            doctor_id=self.doc.doctor_id,
            slot_date=date.today() + timedelta(days=6),
            start_time=time(13, 0),
            end_time=time(16, 0),
            duration_minutes=None,
            gap_minutes=None,
            is_active=True,
        )
        db.session.add_all([legacy_unbooked, legacy_booked])
        db.session.flush()

        s_unbooked = AppointmentSlot(
            availability_id=legacy_unbooked.availability_id,
            start_time=time(9, 0),
            end_time=time(12, 0),
            is_active=True,
        )
        s_booked = AppointmentSlot(
            availability_id=legacy_booked.availability_id,
            start_time=time(13, 0),
            end_time=time(16, 0),
            is_active=True,
        )
        db.session.add_all([s_unbooked, s_booked])
        db.session.flush()

        appt = Appointment(
            patient_id=self.pat_a.patient_id,
            doctor_id=self.doc.doctor_id,
            availability_id=legacy_booked.availability_id,
            slot_id=s_booked.slot_id,
            appointment_date=legacy_booked.slot_date,
            status="confirmed",
        )
        db.session.add(appt)
        db.session.commit()

        # Admin changes allowed durations, gaps, and default duration
        csrf = self._login(self.super_admin)
        resp = self.client.post(
            "/admin/settings",
            data={
                "csrf_token": csrf,
                "default_consultation_duration": "15",
                "allowed_appointment_durations": "15, 20",
                "allowed_appointment_gaps": "0, 5",
                "patient_registration_enabled": "true",
            },
        )
        self.assertEqual(resp.status_code, 302)

        # Toggle unbooked legacy window off then back on
        toggle_availability_slot(self.doc_user, self.doc, legacy_unbooked.availability_id)
        toggle_availability_slot(self.doc_user, self.doc, legacy_unbooked.availability_id)

        # Verify neither legacy window was split or modified
        unbooked_children = AppointmentSlot.query.filter_by(availability_id=legacy_unbooked.availability_id).all()
        booked_children = AppointmentSlot.query.filter_by(availability_id=legacy_booked.availability_id).all()
        self.assertEqual(len(unbooked_children), 1)
        self.assertEqual(unbooked_children[0].slot_id, s_unbooked.slot_id)
        self.assertEqual((unbooked_children[0].start_time, unbooked_children[0].end_time), (time(9, 0), time(12, 0)))

        self.assertEqual(len(booked_children), 1)
        self.assertEqual(booked_children[0].slot_id, s_booked.slot_id)
        self.assertEqual((booked_children[0].start_time, booked_children[0].end_time), (time(13, 0), time(16, 0)))

    # 3. Admin settings RBAC & validation
    def test_admin_settings_rbac_and_validation(self):
        # Regular admin & doctor & patient cannot update system settings
        for unauthorized in (self.regular_admin, self.doc_user, self.pat_a_user):
            csrf = self._login(unauthorized)
            r = self.client.post(
                "/admin/settings",
                data={
                    "csrf_token": csrf,
                    "default_consultation_duration": "30",
                    "allowed_appointment_durations": "15, 30",
                    "allowed_appointment_gaps": "0, 5",
                    "patient_registration_enabled": "true",
                },
            )
            self.assertEqual(r.status_code, 403)

        # Super admin rejected when default_consultation_duration not in allowed_appointment_durations
        csrf = self._login(self.super_admin)
        r_mismatch = self.client.post(
            "/admin/settings",
            data={
                "csrf_token": csrf,
                "default_consultation_duration": "60",
                "allowed_appointment_durations": "15, 30",
                "allowed_appointment_gaps": "0, 5",
                "patient_registration_enabled": "true",
            },
        )
        self.assertEqual(r_mismatch.status_code, 400)
        dash_after = self.client.get("/admin/dashboard").data
        self.assertIn(b"Default consultation duration must be one of the allowed appointment durations", dash_after)

    # 4. Doctor availability validation (disallowed duration/gap, overlap, past date)
    def test_doctor_availability_validation(self):
        # Disallowed duration (e.g. 25)
        with self.assertRaises(AppointmentServiceError) as ctx_dur:
            create_availability_slot(self.doc_user, self.doc, self.future_date, "10:00", "12:00", 25, 0)
        self.assertEqual(ctx_dur.exception.status_code, 400)

        # Disallowed gap (e.g. 7)
        with self.assertRaises(AppointmentServiceError) as ctx_gap:
            create_availability_slot(self.doc_user, self.doc, self.future_date, "10:00", "12:00", 30, 7)
        self.assertEqual(ctx_gap.exception.status_code, 400)

        # Past date
        yesterday = (date.today() - timedelta(days=1)).isoformat()
        with self.assertRaises(AppointmentServiceError) as ctx_past:
            create_availability_slot(self.doc_user, self.doc, yesterday, "10:00", "12:00", 30, 0)
        self.assertEqual(ctx_past.exception.status_code, 400)

        # Valid creation, then overlapping window rejected (409)
        create_availability_slot(self.doc_user, self.doc, self.future_date, "10:00", "12:00", 30, 0)
        with self.assertRaises(AppointmentServiceError) as ctx_ovl:
            create_availability_slot(self.doc_user, self.doc, self.future_date, "11:00", "13:00", 30, 0)
        self.assertEqual(ctx_ovl.exception.status_code, 409)

    # 5. Multi-patient booking within one availability window & zero-PII privacy
    def test_multi_patient_booking_and_zero_pii_on_booked_slots(self):
        csrf_doc = self._login(self.doc_user)
        r_create = self.client.post(
            "/doctor/availability/create",
            data={
                "csrf_token": csrf_doc,
                "slot_date": self.future_date,
                "start_time": "14:00",
                "end_time": "15:00",
                "duration_minutes": "30",
                "gap_minutes": "0",
            },
        )
        self.assertEqual(r_create.status_code, 302)

        window = Availability.query.filter_by(doctor_id=self.doc.doctor_id).first()
        self.assertIsNotNone(window)
        slots = (
            AppointmentSlot.query.filter_by(availability_id=window.availability_id)
            .order_by(AppointmentSlot.start_time.asc())
            .all()
        )
        self.assertEqual(len(slots), 2)
        slot1, slot2 = slots

        # Patient A books slot 1 (14:00 - 14:30)
        csrf_a = self._login(self.pat_a_user)
        r_book_a = self.client.post(
            "/patient/appointments/book",
            data={
                "csrf_token": csrf_a,
                "doctor_id": str(self.doc.doctor_id),
                "slot_id": str(slot1.slot_id),
                "notes": "Secret Alpha Symptom",
            },
        )
        self.assertEqual(r_book_a.status_code, 302)

        # Patient B sees slot 1 as Booked without Patient A's PII, and can book slot 2 (14:30 - 15:00)
        csrf_b = self._login(self.pat_b_user)
        dash_b = self.client.get("/patient/dashboard").data
        self.assertIn(b"Booked", dash_b)
        self.assertNotIn(b"Patient Alpha", dash_b)
        self.assertNotIn(b"pat.alpha@hospital.local", dash_b)
        self.assertNotIn(b"Secret Alpha Symptom", dash_b)

        # Public homepage also leaks zero PII
        home = self.client.get("/").data
        self.assertNotIn(b"Patient Alpha", home)
        self.assertNotIn(b"Secret Alpha Symptom", home)

        r_book_b = self.client.post(
            "/patient/appointments/book",
            data={
                "csrf_token": csrf_b,
                "doctor_id": str(self.doc.doctor_id),
                "slot_id": str(slot2.slot_id),
            },
        )
        self.assertEqual(r_book_b.status_code, 302)

        appts = Appointment.query.order_by(Appointment.appointment_id.asc()).all()
        self.assertEqual(len(appts), 2)
        self.assertEqual(appts[0].slot_id, slot1.slot_id)
        self.assertEqual(appts[1].slot_id, slot2.slot_id)

    # 6. Double-booking conflict, cancel/reject release, completed permanent lock
    def test_slot_release_on_cancel_reject_and_completed_lock(self):
        window = create_availability_slot(self.doc_user, self.doc, self.future_date, "14:00", "15:00", 30, 0)
        slot1, slot2 = sorted(window.slots, key=lambda s: s.start_time)

        # Patient A books slot1
        appt_a = book_appointment(self.pat_a_user, self.pat_a, str(self.doc.doctor_id), str(slot1.slot_id))

        # Patient B cannot book slot1 while pending (409)
        with self.assertRaises(AppointmentServiceError) as ctx_dup:
            book_appointment(self.pat_b_user, self.pat_b, str(self.doc.doctor_id), str(slot1.slot_id))
        self.assertEqual(ctx_dup.exception.status_code, 409)

        # Patient A cancels -> slot1 released -> Patient B can book slot1
        transition_appointment_status(self.pat_a_user, appt_a.appointment_id, "cancelled")
        appt_b = book_appointment(self.pat_b_user, self.pat_b, str(self.doc.doctor_id), str(slot1.slot_id))
        self.assertEqual(appt_b.slot_id, slot1.slot_id)

        # Doctor rejects -> slot1 released -> Patient A can book slot1
        transition_appointment_status(self.doc_user, appt_b.appointment_id, "rejected")
        appt_a2 = book_appointment(self.pat_a_user, self.pat_a, str(self.doc.doctor_id), str(slot1.slot_id))

        # Confirm and complete -> permanently locked (409)
        transition_appointment_status(self.doc_user, appt_a2.appointment_id, "confirmed")
        transition_appointment_status(self.doc_user, appt_a2.appointment_id, "completed")
        with self.assertRaises(AppointmentServiceError) as ctx_done:
            book_appointment(self.pat_b_user, self.pat_b, str(self.doc.doctor_id), str(slot1.slot_id))
        self.assertEqual(ctx_done.exception.status_code, 409)

        # Slot2 remains independently bookable
        appt_s2 = book_appointment(self.pat_b_user, self.pat_b, str(self.doc.doctor_id), str(slot2.slot_id))
        self.assertEqual(appt_s2.slot_id, slot2.slot_id)

    # 7. Notifications carry exact AppointmentSlot times
    @patch("app.services.notification_service.send_email")
    def test_notifications_use_exact_booked_slot_times(self, mock_send_email):
        window = create_availability_slot(self.doc_user, self.doc, self.future_date, "14:00", "15:00", 30, 0)
        slot2 = sorted(window.slots, key=lambda s: s.start_time)[1]  # 14:30 - 15:00

        book_appointment(self.pat_a_user, self.pat_a, str(self.doc.doctor_id), str(slot2.slot_id))
        notif = Notification.query.filter_by(
            recipient_user_id=self.pat_a_user.user_id,
            event_type="appointment_booked",
        ).first()
        self.assertIsNotNone(notif)
        self.assertIn("14:30", notif.message)
        self.assertIn("15:00", notif.message)
        self.assertNotIn("14:00", notif.message)


if __name__ == "__main__":
    unittest.main()
