from datetime import date, datetime, time, timedelta
from decimal import Decimal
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
from app.models.patient import Patient
from app.models.user import User
from app.services.appointment_service import (
    AppointmentServiceError,
    ConflictError,
    book_appointment,
    get_availability_display_status,
    get_slot_display_status,
    toggle_availability_slot,
    transition_appointment_status,
)


class SlotAvailabilityStatusTestCase(unittest.TestCase):
    """Focused tests for parent availability Active/Inactive, slot status, and booking validation."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        self.dept = Department(name="Cardiology", status="active")
        db.session.add(self.dept)
        db.session.commit()

        self.doc_u = self._make_user("alice.sharma@hospital.local", "doctor")
        self.doc = Doctor(
            user_id=self.doc_u.user_id,
            department_id=self.dept.department_id,
            qualifications="MBBS, MD",
            experience_years=10,
            consultation_fee=Decimal("150.00"),
            is_available=True,
        )
        db.session.add(self.doc)
        db.session.flush()

        self.pat_a_u = self._make_user("pat.a@hospital.local", "patient")
        self.pat_a = Patient(
            user_id=self.pat_a_u.user_id,
            full_name="Patient Alpha",
            phone="5550101",
            date_of_birth=date(1990, 1, 1),
            gender="male",
        )
        self.pat_b_u = self._make_user("pat.b@hospital.local", "patient")
        self.pat_b = Patient(
            user_id=self.pat_b_u.user_id,
            full_name="Patient Beta",
            phone="5550102",
            date_of_birth=date(1992, 2, 2),
            gender="female",
        )
        db.session.add_all([self.pat_a, self.pat_b])
        db.session.commit()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _make_user(self, email: str, role: str) -> User:
        u = User(
            email=email,
            password_hash=generate_password_hash("StrongPass123"),
            role=role,
            status="active",
            email_verified=True,
        )
        db.session.add(u)
        db.session.commit()
        return u

    def _make_window_with_slots(
        self,
        slot_date: date,
        start_t: time,
        end_t: time,
        slot_pairs: list[tuple[time, time]],
        is_active: bool = True,
        slot_active: bool = True,
    ) -> tuple[Availability, list[AppointmentSlot]]:
        win = Availability(
            doctor_id=self.doc.doctor_id,
            slot_date=slot_date,
            start_time=start_t,
            end_time=end_t,
            duration_minutes=30,
            gap_minutes=0,
            is_active=is_active,
        )
        db.session.add(win)
        db.session.flush()
        slots = []
        for s_start, s_end in slot_pairs:
            s = AppointmentSlot(
                availability_id=win.availability_id,
                start_time=s_start,
                end_time=s_end,
                is_active=slot_active,
            )
            db.session.add(s)
            slots.append(s)
        db.session.commit()
        return win, slots

    def _login(self, user: User):
        with self.client.session_transaction() as sess:
            sess.clear()
            sess["user_id"] = user.user_id
            sess["role"] = user.role
            sess["admin_role"] = user.admin_role
            sess["_csrf_token"] = "status-csrf"

    def test_parent_availability_status_rules_and_doctor_table(self):
        today = date(2026, 12, 10)
        frozen_now = datetime(2026, 12, 10, 14, 15)

        # 1. Future enabled -> Active
        win_future, _ = self._make_window_with_slots(
            today + timedelta(days=1), time(10, 0), time(11, 0), [(time(10, 0), time(10, 30))], is_active=True
        )
        self.assertEqual(get_availability_display_status(win_future, now=frozen_now), "Active")

        # 2. Currently running enabled -> Active
        win_running, _ = self._make_window_with_slots(
            today, time(14, 0), time(15, 0), [(time(14, 0), time(14, 30)), (time(14, 30), time(15, 0))], is_active=True
        )
        self.assertEqual(get_availability_display_status(win_running, now=frozen_now), "Active")

        # 3. Expired even when DB is_active=True -> Inactive (and DB is_active remains True)
        win_expired, _ = self._make_window_with_slots(
            today - timedelta(days=1), time(9, 0), time(10, 0), [(time(9, 0), time(9, 30))], is_active=True
        )
        self.assertEqual(get_availability_display_status(win_expired, now=frozen_now), "Inactive")
        self.assertTrue(win_expired.is_active)

        # 4. Manually disabled future -> Inactive; re-enabled -> Active
        toggle_availability_slot(self.doc_u, self.doc, win_future.availability_id)
        db.session.refresh(win_future)
        self.assertFalse(win_future.is_active)
        self.assertEqual(get_availability_display_status(win_future, now=frozen_now), "Inactive")

        toggle_availability_slot(self.doc_u, self.doc, win_future.availability_id)
        db.session.refresh(win_future)
        self.assertTrue(win_future.is_active)
        self.assertEqual(get_availability_display_status(win_future, now=frozen_now), "Active")

        # 5. Doctor Availability Management table renders Inactive for expired window with is_active=True
        with patch("app.services.appointment_service.get_app_now", return_value=frozen_now):
            self._login(self.doc_u)
            html = self.client.get("/doctor/dashboard").data.decode("utf-8")
            self.assertIn("Inactive", html)
            self.assertIn("Active", html)
            self.assertNotIn(">Disabled<", html)

    def test_individual_slot_status_priority_and_cancel_reject_parent_preservation(self):
        frozen_now = datetime(2026, 12, 10, 14, 15)
        future_day = date(2026, 12, 12)
        past_day = date(2026, 12, 9)

        win, slots = self._make_window_with_slots(
            future_day,
            time(14, 0),
            time(16, 0),
            [
                (time(14, 0), time(14, 30)),
                (time(14, 30), time(15, 0)),
                (time(15, 0), time(15, 30)),
                (time(15, 30), time(16, 0)),
            ],
        )
        s_avail, s_pend, s_conf, s_comp = slots

        # Unbooked future slot -> Available
        self.assertEqual(get_slot_display_status(s_avail, now=frozen_now), "Available")

        # Pending -> Booked
        a_pend = Appointment(patient_id=self.pat_a.patient_id, doctor_id=self.doc.doctor_id, availability_id=win.availability_id, slot_id=s_pend.slot_id, appointment_date=future_day, status="pending")
        # Confirmed -> Booked
        a_conf = Appointment(patient_id=self.pat_a.patient_id, doctor_id=self.doc.doctor_id, availability_id=win.availability_id, slot_id=s_conf.slot_id, appointment_date=future_day, status="confirmed")
        # Completed -> Completed
        a_comp = Appointment(patient_id=self.pat_a.patient_id, doctor_id=self.doc.doctor_id, availability_id=win.availability_id, slot_id=s_comp.slot_id, appointment_date=future_day, status="completed")
        db.session.add_all([a_pend, a_conf, a_comp])
        db.session.commit()

        self.assertEqual(get_slot_display_status(s_pend, now=frozen_now), "Booked")
        self.assertEqual(get_slot_display_status(s_conf, now=frozen_now), "Booked")
        self.assertEqual(get_slot_display_status(s_comp, now=frozen_now), "Completed")

        # Cancel pending -> slot becomes Available, parent window stays Active!
        transition_appointment_status(self.pat_a_u, a_pend.appointment_id, "cancelled")
        db.session.expire_all()
        self.assertEqual(get_slot_display_status(db.session.get(AppointmentSlot, s_pend.slot_id), now=frozen_now), "Available")
        self.assertTrue(db.session.get(Availability, win.availability_id).is_active)
        self.assertEqual(get_availability_display_status(db.session.get(Availability, win.availability_id), now=frozen_now), "Active")

        # Book s_avail & reject -> slot becomes Available, parent window stays Active!
        a_rej = Appointment(patient_id=self.pat_b.patient_id, doctor_id=self.doc.doctor_id, availability_id=win.availability_id, slot_id=s_avail.slot_id, appointment_date=future_day, status="pending")
        db.session.add(a_rej)
        db.session.commit()
        transition_appointment_status(self.doc_u, a_rej.appointment_id, "rejected")
        db.session.expire_all()
        self.assertEqual(get_slot_display_status(db.session.get(AppointmentSlot, s_avail.slot_id), now=frozen_now), "Available")
        self.assertTrue(db.session.get(Availability, win.availability_id).is_active)

        # Past-start unbooked slot inside running window -> Inactive; past pending -> still Booked
        win_run, run_slots = self._make_window_with_slots(
            date(2026, 12, 10), time(14, 0), time(15, 0), [(time(14, 0), time(14, 30)), (time(14, 30), time(15, 0))]
        )
        self.assertEqual(get_slot_display_status(run_slots[0], now=frozen_now), "Inactive")
        self.assertEqual(get_slot_display_status(run_slots[1], now=frozen_now), "Available")

        # Disabled slot -> Inactive; disabled parent -> Inactive
        win_dis, dis_slots = self._make_window_with_slots(future_day + timedelta(days=1), time(9, 0), time(9, 30), [(time(9, 0), time(9, 30))], is_active=False)
        self.assertEqual(get_slot_display_status(dis_slots[0], now=frozen_now), "Inactive")

        win_slot_dis, s_dis_list = self._make_window_with_slots(future_day + timedelta(days=2), time(9, 0), time(9, 30), [(time(9, 0), time(9, 30))], is_active=True, slot_active=False)
        self.assertEqual(get_slot_display_status(s_dis_list[0], now=frozen_now), "Inactive")

        # Expired pending appointment retains Booked (not Inactive)
        win_past, past_slots = self._make_window_with_slots(past_day, time(10, 0), time(10, 30), [(time(10, 0), time(10, 30))])
        a_past_pend = Appointment(patient_id=self.pat_a.patient_id, doctor_id=self.doc.doctor_id, availability_id=win_past.availability_id, slot_id=past_slots[0].slot_id, appointment_date=past_day, status="pending")
        db.session.add(a_past_pend)
        db.session.commit()
        self.assertEqual(get_slot_display_status(past_slots[0], now=frozen_now), "Booked")

    @patch("app.services.notification_service.send_email")
    def test_booking_validation_and_concurrency_protection(self, mock_send_email):
        frozen_now = datetime(2026, 12, 10, 14, 15)
        future_day = date(2026, 12, 12)
        past_day = date(2026, 12, 9)

        win_fut, fut_slots = self._make_window_with_slots(future_day, time(10, 0), time(11, 0), [(time(10, 0), time(10, 30)), (time(10, 30), time(11, 0))])
        win_exp, exp_slots = self._make_window_with_slots(past_day, time(10, 0), time(10, 30), [(time(10, 0), time(10, 30))])
        win_run, run_slots = self._make_window_with_slots(date(2026, 12, 10), time(14, 0), time(15, 0), [(time(14, 0), time(14, 30)), (time(14, 30), time(15, 0))])
        win_dis, dis_slots = self._make_window_with_slots(future_day + timedelta(days=1), time(9, 0), time(9, 30), [(time(9, 0), time(9, 30))], is_active=False)
        win_sdis, sdis_slots = self._make_window_with_slots(future_day + timedelta(days=2), time(9, 0), time(9, 30), [(time(9, 0), time(9, 30))], is_active=True, slot_active=False)

        with patch("app.services.appointment_service.get_app_now", return_value=frozen_now):
            # Expired parent / expired slot rejected
            with self.assertRaises(AppointmentServiceError) as ctx_exp:
                book_appointment(self.pat_a_u, self.pat_a, str(self.doc.doctor_id), str(exp_slots[0].slot_id))
            self.assertEqual(ctx_exp.exception.status_code, 400)

            # Past-start slot inside running window rejected
            with self.assertRaises(AppointmentServiceError) as ctx_past:
                book_appointment(self.pat_a_u, self.pat_a, str(self.doc.doctor_id), str(run_slots[0].slot_id))
            self.assertEqual(ctx_past.exception.status_code, 400)

            # Disabled parent window rejected
            with self.assertRaises(AppointmentServiceError) as ctx_dis:
                book_appointment(self.pat_a_u, self.pat_a, str(self.doc.doctor_id), str(dis_slots[0].slot_id))
            self.assertEqual(ctx_dis.exception.status_code, 400)

            # Disabled individual slot rejected
            with self.assertRaises(AppointmentServiceError) as ctx_sdis:
                book_appointment(self.pat_a_u, self.pat_a, str(self.doc.doctor_id), str(sdis_slots[0].slot_id))
            self.assertEqual(ctx_sdis.exception.status_code, 400)

            # Future available slot succeeds; second patient double-booking rejected (409)
            appt1 = book_appointment(self.pat_a_u, self.pat_a, str(self.doc.doctor_id), str(fut_slots[0].slot_id))
            with self.assertRaises(ConflictError):
                book_appointment(self.pat_b_u, self.pat_b, str(self.doc.doctor_id), str(fut_slots[0].slot_id))

            # Cancelled slot can be booked again
            transition_appointment_status(self.pat_a_u, appt1.appointment_id, "cancelled")
            appt2 = book_appointment(self.pat_b_u, self.pat_b, str(self.doc.doctor_id), str(fut_slots[0].slot_id))

            # Rejected slot can be booked again
            transition_appointment_status(self.doc_u, appt2.appointment_id, "rejected")
            appt3 = book_appointment(self.pat_a_u, self.pat_a, str(self.doc.doctor_id), str(fut_slots[0].slot_id))

            # Completed slot permanently locked (409)
            transition_appointment_status(self.doc_u, appt3.appointment_id, "confirmed")
            transition_appointment_status(self.doc_u, appt3.appointment_id, "completed")
            with self.assertRaises(ConflictError):
                book_appointment(self.pat_b_u, self.pat_b, str(self.doc.doctor_id), str(fut_slots[0].slot_id))


if __name__ == "__main__":
    unittest.main()
