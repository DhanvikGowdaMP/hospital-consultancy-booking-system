"""Comprehensive P3.9 test suite for patient reviews, moderation, and notifications."""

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
from app.models.notification import Notification, NotificationEmailDelivery
from app.models.patient import Patient
from app.models.review import Review
from app.models.user import User
from app.services.appointment_service import (
    book_appointment,
    discover_doctors_with_slots,
    transition_appointment_status,
)
from app.services.mail_service import EmailDeliveryError
from app.services.notification_service import (
    MAX_EMAIL_ATTEMPTS,
    STALE_CLAIM_TIMEOUT_SECONDS,
    create_and_dispatch_notification,
    get_unread_count,
    mark_all_notifications_read,
    mark_notification_read,
    process_email_delivery,
)
from app.services.review_service import (
    get_doctor_rating_stats,
    list_visible_doctor_reviews,
    moderate_review,
    submit_patient_review,
)


class P39ReviewsAndNotificationsTestCase(unittest.TestCase):
    """P3.9 tests for reviews, moderation, decoupled notifications, and appointment hooks."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        self.dept = Department(name="Cardiology", status="active")
        db.session.add(self.dept)
        db.session.commit()

        self.doc_a_user, self.doc_a = self._make_doctor("doca.p39@hospital.local")
        self.doc_b_user, self.doc_b = self._make_doctor("docb.p39@hospital.local")
        self.pat_a_user, self.pat_a = self._make_patient("pata.p39@hospital.local", "Patient Alpha")
        self.pat_b_user, self.pat_b = self._make_patient("patb.p39@hospital.local", "Patient Beta")
        self.admin_user = self._make_admin("admin.p39@hospital.local", "regular_admin")

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _make_doctor(self, email: str) -> tuple[User, Doctor]:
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
            experience_years=8,
            consultation_fee=Decimal("150.00"),
            bio="Specialist bio",
            is_available=True,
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
            phone="555-0100",
            date_of_birth=date(1995, 5, 10),
            gender="other",
        )
        db.session.add(p)
        db.session.commit()
        return u, p

    def _make_admin(self, email: str, admin_role: str) -> User:
        u = User(
            email=email,
            password_hash=generate_password_hash("StrongPass123"),
            role="admin",
            admin_role=admin_role,
            status="active",
            email_verified=True,
        )
        db.session.add(u)
        db.session.commit()
        return u

    def _make_slot(self, doctor: Doctor, days_ahead: int = 2, hour: int = 10) -> Availability:
        from app.models.appointment_slot import AppointmentSlot
        slot = Availability(
            doctor_id=doctor.doctor_id,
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

    def _make_appointment(self, patient: Patient, doctor: Doctor, status: str = "completed", days_ahead: int = 2, hour: int = 10) -> Appointment:
        slot = self._make_slot(doctor, days_ahead=days_ahead, hour=hour)
        appt = Appointment(
            patient_id=patient.patient_id,
            doctor_id=doctor.doctor_id,
            availability_id=slot.availability_id,
            slot_id=slot.slots[0].slot_id,
            appointment_date=slot.slot_date,
            status=status,
        )
        db.session.add(appt)
        db.session.commit()
        return appt

    def _login(self, user: User) -> str:
        with self.client.session_transaction() as sess:
            sess["user_id"] = user.user_id
            sess["role"] = user.role
            sess["admin_role"] = user.admin_role
            sess["_csrf_token"] = "test-csrf-token"
        return "test-csrf-token"

    # ------------------------------------------------------------------
    # Review Tests
    # ------------------------------------------------------------------
    @patch("app.services.notification_service.send_email")
    def test_valid_review_boundaries_and_audit(self, mock_send_email):
        appt1 = self._make_appointment(self.pat_a, self.doc_a, status="completed", days_ahead=2, hour=9)
        appt2 = self._make_appointment(self.pat_b, self.doc_a, status="completed", days_ahead=3, hour=10)

        rev1, err1, code1 = submit_patient_review(self.pat_a_user, appt1.appointment_id, 1, "Minimum rating")
        rev2, err2, code2 = submit_patient_review(self.pat_b_user, appt2.appointment_id, 5, None)

        self.assertEqual(code1, 201)
        self.assertIsNone(err1)
        self.assertEqual(rev1.rating, 1)
        self.assertTrue(rev1.is_visible)

        self.assertEqual(code2, 201)
        self.assertIsNone(err2)
        self.assertEqual(rev2.rating, 5)
        self.assertIsNone(rev2.comment)

        stats = get_doctor_rating_stats([self.doc_a.doctor_id, self.doc_b.doctor_id])
        self.assertEqual(stats[self.doc_a.doctor_id]["review_count"], 2)
        self.assertEqual(stats[self.doc_a.doctor_id]["average_rating"], 3.0)
        self.assertEqual(stats[self.doc_b.doctor_id]["review_count"], 0)
        self.assertIsNone(stats[self.doc_b.doctor_id]["average_rating"])

        audit_actions = [rec["action"] for rec in self.app.extensions["audit_records"]]
        self.assertIn("review_submitted", audit_actions)
        self.assertEqual(mock_send_email.call_count, 2)

    def test_review_validation_rejects_bad_ratings_and_long_comments(self):
        appt = self._make_appointment(self.pat_a, self.doc_a, status="completed")

        for bad_rating in (0, 6, 3.5, "5", True, False, None):
            rev, err, code = submit_patient_review(self.pat_a_user, appt.appointment_id, bad_rating, "Valid")
            self.assertIsNone(rev)
            self.assertEqual(code, 400)
            self.assertIn("integer between 1 and 5", err)

        rev, err, code = submit_patient_review(self.pat_a_user, appt.appointment_id, 4, "x" * 1001)
        self.assertIsNone(rev)
        self.assertEqual(code, 400)
        self.assertIn("1000", err)

    def test_review_rejects_non_completed_other_patient_and_duplicate(self):
        for status in ("pending", "confirmed", "cancelled", "rejected"):
            appt = self._make_appointment(self.pat_a, self.doc_a, status=status, days_ahead=4, hour=11)
            rev, _, code = submit_patient_review(self.pat_a_user, appt.appointment_id, 5, "Too early")
            self.assertIsNone(rev)
            self.assertEqual(code, 409)

        completed_appt = self._make_appointment(self.pat_a, self.doc_a, status="completed", days_ahead=5, hour=12)
        rev_other, _, code_other = submit_patient_review(self.pat_b_user, completed_appt.appointment_id, 5, "Not mine")
        self.assertIsNone(rev_other)
        self.assertEqual(code_other, 403)

        with patch("app.services.notification_service.send_email"):
            rev_ok, _, code_ok = submit_patient_review(self.pat_a_user, completed_appt.appointment_id, 4, "Great")
            self.assertIsNotNone(rev_ok)
            self.assertEqual(code_ok, 201)

        rev_dup, err_dup, code_dup = submit_patient_review(self.pat_a_user, completed_appt.appointment_id, 5, "Dup")
        self.assertIsNone(rev_dup)
        self.assertEqual(code_dup, 409)
        self.assertIn("already been submitted", err_dup)

    @patch("app.services.notification_service.send_email")
    def test_review_moderation_hides_and_restores_across_doctor_and_discovery(self, _mock_mail):
        appt1 = self._make_appointment(self.pat_a, self.doc_a, status="completed", days_ahead=2, hour=9)
        appt2 = self._make_appointment(self.pat_b, self.doc_a, status="completed", days_ahead=3, hour=10)
        rev1, _, _ = submit_patient_review(self.pat_a_user, appt1.appointment_id, 5, "Visible feedback")
        rev2, _, _ = submit_patient_review(self.pat_b_user, appt2.appointment_id, 1, "Abusive feedback")

        # Hiding without a reason must fail
        _, err_no_reason, code_no_reason = moderate_review(self.admin_user, rev2.review_id, False, "   ")
        self.assertEqual(code_no_reason, 400)
        self.assertIn("reason is required", err_no_reason)

        # Non-admin moderation must fail 403
        _, _, code_forbidden = moderate_review(self.doc_a_user, rev2.review_id, False, "Hide attempt")
        self.assertEqual(code_forbidden, 403)

        # Admin hides rev2
        hidden, _, code_hide = moderate_review(self.admin_user, rev2.review_id, False, "Inappropriate language")
        self.assertEqual(code_hide, 200)
        self.assertFalse(hidden.is_visible)
        self.assertEqual(hidden.moderated_by, self.admin_user.user_id)
        self.assertIsNotNone(hidden.moderated_at)

        # Doctor feed & discovery stats must exclude hidden review
        visible = list_visible_doctor_reviews(self.doc_a.doctor_id)
        self.assertEqual([r.review_id for r in visible], [rev1.review_id])
        cards = discover_doctors_with_slots()
        doc_a_card = next(d for d, _ in cards if d.doctor_id == self.doc_a.doctor_id)
        self.assertEqual(doc_a_card.review_count, 1)
        self.assertEqual(doc_a_card.average_rating, 5.0)

        # Doctor dashboard HTML must not show hidden comment
        self._login(self.doc_a_user)
        resp = self.client.get("/doctor/dashboard")
        self.assertEqual(resp.status_code, 200)
        self.assertIn(b"Visible feedback", resp.data)
        self.assertNotIn(b"Abusive feedback", resp.data)

        # Admin restores rev2 via HTTP route
        csrf = self._login(self.admin_user)
        resp_restore = self.client.post(
            f"/admin/reviews/{rev2.review_id}/moderate",
            data={"csrf_token": csrf, "action": "restore", "reason": "Reviewed and approved"},
        )
        self.assertEqual(resp_restore.status_code, 302)
        db.session.refresh(rev2)
        self.assertTrue(rev2.is_visible)

        audit_actions = [rec["action"] for rec in self.app.extensions["audit_records"]]
        self.assertIn("review_moderated", audit_actions)

    # ------------------------------------------------------------------
    # Notification, Delivery State Machine & Ownership Tests
    # ------------------------------------------------------------------
    @patch("app.services.notification_service.send_email")
    def test_notification_idempotency_and_email_failure_isolation(self, mock_send_email):
        # 1. Success + idempotency deduplication
        n1, d1 = create_and_dispatch_notification(
            recipient_user_id=self.pat_a_user.user_id,
            event_type="appointment_confirmed",
            title="Confirmed",
            message="Your appointment is confirmed.",
            idempotency_key="appt_confirmed:100:user:1",
            channel="both",
            recipient_email=self.pat_a_user.email,
            email_subject="Confirmed",
            email_body_text="Your appointment is confirmed.",
        )
        n2, d2 = create_and_dispatch_notification(
            recipient_user_id=self.pat_a_user.user_id,
            event_type="appointment_confirmed",
            title="Confirmed",
            message="Your appointment is confirmed.",
            idempotency_key="appt_confirmed:100:user:1",
            channel="both",
            recipient_email=self.pat_a_user.email,
            email_subject="Confirmed",
            email_body_text="Your appointment is confirmed.",
        )
        self.assertEqual(n1.notification_id, n2.notification_id)
        self.assertEqual(d1.delivery_id, d2.delivery_id)
        self.assertEqual(d1.delivery_status, "sent")
        self.assertEqual(mock_send_email.call_count, 1)

        # 2. SMTP failure does NOT roll back in-app notification
        mock_send_email.side_effect = EmailDeliveryError("SMTP timeout")
        n_fail, d_fail = create_and_dispatch_notification(
            recipient_user_id=self.pat_a_user.user_id,
            event_type="appointment_booked",
            title="Booked",
            message="Booked message.",
            idempotency_key="appt_booked:101:user:1",
            channel="both",
            recipient_email=self.pat_a_user.email,
            email_subject="Booked",
            email_body_text="Booked message.",
        )
        self.assertIsNotNone(n_fail)
        self.assertIsNotNone(db.session.get(Notification, n_fail.notification_id))
        self.assertEqual(d_fail.delivery_status, "failed")
        self.assertEqual(d_fail.attempt_count, 1)
        self.assertIsNotNone(d_fail.next_retry_at)
        self.assertIn(
            "notification_delivery_failed",
            [rec["action"] for rec in self.app.extensions["audit_records"]],
        )

    @patch("app.services.notification_service.send_email")
    def test_delivery_retry_limit_and_stale_lease_claim(self, mock_send_email):
        mock_send_email.side_effect = EmailDeliveryError("Transient SMTP failure")
        _, delivery = create_and_dispatch_notification(
            recipient_user_id=self.pat_a_user.user_id,
            event_type="appointment_booked",
            title="Retry Test",
            message="Body",
            idempotency_key="retry_test:1",
            channel="both",
            recipient_email=self.pat_a_user.email,
            email_subject="Retry",
            email_body_text="Body",
        )
        self.assertEqual(delivery.attempt_count, 1)
        self.assertEqual(delivery.delivery_status, "failed")

        # Active future next_retry_at prevents immediate re-claim
        still_waiting = process_email_delivery(delivery.delivery_id, "Retry", "Body")
        self.assertEqual(still_waiting.attempt_count, 1)

        # Advance retry window twice until MAX_EMAIL_ATTEMPTS reached
        for expected_attempts in (2, 3):
            delivery.next_retry_at = datetime.utcnow() - timedelta(seconds=1)
            db.session.commit()
            delivery = process_email_delivery(delivery.delivery_id, "Retry", "Body")
            self.assertEqual(delivery.attempt_count, expected_attempts)

        self.assertEqual(delivery.attempt_count, MAX_EMAIL_ATTEMPTS)
        self.assertIsNone(delivery.next_retry_at)

        # Further attempts are blocked at MAX_EMAIL_ATTEMPTS
        mock_send_email.side_effect = None
        capped = process_email_delivery(delivery.delivery_id, "Retry", "Body")
        self.assertEqual(capped.attempt_count, MAX_EMAIL_ATTEMPTS)
        self.assertEqual(capped.delivery_status, "failed")

        # Active `sending` lease blocks concurrent claim; stale `sending` lease can be reclaimed
        stale_row = NotificationEmailDelivery(
            recipient_user_id=self.pat_a_user.user_id,
            recipient_email=self.pat_a_user.email,
            event_type="appointment_confirmed",
            idempotency_key="email:stale_lease_test",
            delivery_status="sending",
            attempt_count=1,
            claimed_at=datetime.utcnow(),
        )
        db.session.add(stale_row)
        db.session.commit()

        fresh_claim = process_email_delivery(stale_row.delivery_id, "Sub", "Body")
        self.assertEqual(fresh_claim.attempt_count, 1)
        self.assertEqual(fresh_claim.delivery_status, "sending")

        stale_row.claimed_at = datetime.utcnow() - timedelta(seconds=STALE_CLAIM_TIMEOUT_SECONDS + 10)
        db.session.commit()
        reclaimed = process_email_delivery(stale_row.delivery_id, "Sub", "Body")
        self.assertEqual(reclaimed.attempt_count, 2)
        self.assertEqual(reclaimed.delivery_status, "sent")

    @patch("app.services.notification_service.send_email")
    def test_notification_inbox_ownership_and_read_actions(self, _mock_mail):
        n_a1, _ = create_and_dispatch_notification(
            recipient_user_id=self.pat_a_user.user_id,
            event_type="appointment_booked",
            title="A1",
            message="Msg A1",
            idempotency_key="inbox:a1",
            channel="in_app",
        )
        n_a2, _ = create_and_dispatch_notification(
            recipient_user_id=self.pat_a_user.user_id,
            event_type="appointment_confirmed",
            title="A2",
            message="Msg A2",
            idempotency_key="inbox:a2",
            channel="in_app",
        )
        n_b1, _ = create_and_dispatch_notification(
            recipient_user_id=self.pat_b_user.user_id,
            event_type="appointment_booked",
            title="B1",
            message="Msg B1",
            idempotency_key="inbox:b1",
            channel="in_app",
        )

        self.assertEqual(get_unread_count(self.pat_a_user.user_id), 2)

        # Cross-user mark-as-read rejected with 403
        ok, _, code = mark_notification_read(self.pat_a_user, n_b1.notification_id)
        self.assertFalse(ok)
        self.assertEqual(code, 403)

        csrf = self._login(self.pat_a_user)
        resp_forbidden = self.client.post(
            f"/notifications/{n_b1.notification_id}/read",
            data={"csrf_token": csrf},
        )
        self.assertEqual(resp_forbidden.status_code, 403)

        # Owner marks one read, then all read
        resp_one = self.client.post(
            f"/notifications/{n_a1.notification_id}/read",
            data={"csrf_token": csrf},
        )
        self.assertEqual(resp_one.status_code, 302)
        self.assertEqual(get_unread_count(self.pat_a_user.user_id), 1)

        resp_all = self.client.post("/notifications/read-all", data={"csrf_token": csrf})
        self.assertEqual(resp_all.status_code, 302)
        self.assertEqual(get_unread_count(self.pat_a_user.user_id), 0)
        self.assertEqual(get_unread_count(self.pat_b_user.user_id), 1)

    # ------------------------------------------------------------------
    # Appointment Lifecycle Integration Tests (Non-Payment Only)
    # ------------------------------------------------------------------
    @patch("app.services.notification_service.send_email")
    def test_appointment_lifecycle_notifications_and_no_payment_events(self, mock_send_email):
        slot1 = self._make_slot(self.doc_a, days_ahead=2, hour=9)
        appt1 = book_appointment(self.pat_a_user, self.pat_a, str(self.doc_a.doctor_id), str(slot1.slots[0].slot_id), "Checkup")
        transition_appointment_status(self.doc_a_user, appt1.appointment_id, "confirmed")
        transition_appointment_status(self.doc_a_user, appt1.appointment_id, "completed")

        slot2 = self._make_slot(self.doc_a, days_ahead=3, hour=10)
        appt2 = book_appointment(self.pat_a_user, self.pat_a, str(self.doc_a.doctor_id), str(slot2.slots[0].slot_id))
        transition_appointment_status(self.doc_a_user, appt2.appointment_id, "rejected")

        slot3 = self._make_slot(self.doc_a, days_ahead=4, hour=11)
        appt3 = book_appointment(self.pat_a_user, self.pat_a, str(self.doc_a.doctor_id), str(slot3.slots[0].slot_id))
        transition_appointment_status(self.pat_a_user, appt3.appointment_id, "cancelled")

        event_types = {n.event_type for n in Notification.query.all()}
        self.assertEqual(
            event_types,
            {
                "appointment_booked",
                "appointment_confirmed",
                "appointment_completed",
                "appointment_rejected",
                "appointment_cancelled",
            },
        )
        # Strictly no P3.8 payment or refund events
        for ev in event_types:
            self.assertNotIn("payment", ev)
            self.assertNotIn("refund", ev)

        self.assertGreaterEqual(mock_send_email.call_count, 7)

    @patch("app.services.notification_service.send_email")
    def test_patient_http_review_submission_and_csrf(self, _mock_mail):
        appt = self._make_appointment(self.pat_a, self.doc_a, status="completed", days_ahead=6, hour=14)
        csrf = self._login(self.pat_a_user)

        # Missing CSRF rejected with 400
        resp_no_csrf = self.client.post(
            f"/patient/appointments/{appt.appointment_id}/review",
            data={"rating": "5", "comment": "Missing CSRF"},
        )
        self.assertEqual(resp_no_csrf.status_code, 400)

        # Valid POST creates review
        resp_ok = self.client.post(
            f"/patient/appointments/{appt.appointment_id}/review",
            data={"csrf_token": csrf, "rating": "5", "comment": "HTTP review works"},
        )
        self.assertEqual(resp_ok.status_code, 302)
        self.assertIsNotNone(Review.query.filter_by(appointment_id=appt.appointment_id).first())


if __name__ == "__main__":
    unittest.main()
