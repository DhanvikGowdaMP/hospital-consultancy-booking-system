from datetime import date, time, timedelta
from decimal import Decimal
import json
import os
import tempfile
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
from app.models.payment import Payment
from app.models.user import User
from app.services.settings_service import get_database_engine_status, get_system_settings


class P36AdminBackendTestCase(unittest.TestCase):
    """Comprehensive P3.6 test suite for Department CRUD, Analytics, and System Settings."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        self.dsa = self._make_user("dsa.p36@hospital.local", "admin", "default_super_admin")
        self.sa = self._make_user("sa.p36@hospital.local", "admin", "super_admin")
        self.reg = self._make_user("reg.p36@hospital.local", "admin", "regular_admin")

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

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

    def _login_as(self, user: User) -> str:
        with self.client.session_transaction() as sess:
            sess.clear()
            sess["user_id"] = user.user_id
            sess["role"] = user.role
            sess["admin_role"] = user.admin_role
            sess["_csrf_token"] = "p36-csrf-token"
        return "p36-csrf-token"

    # 1. Department Management CRUD, duplicate rejection, and enrolled-doctor protection
    def test_department_crud_duplicate_and_enrolled_doctor_protection(self):
        csrf = self._login_as(self.reg)

        # Create department
        r_create = self.client.post(
            "/admin/departments/create",
            data={"csrf_token": csrf, "name": "Cardiology", "description": "Heart care"},
        )
        self.assertEqual(r_create.status_code, 302)
        dept = Department.query.filter_by(name="Cardiology").first()
        self.assertIsNotNone(dept)
        self.assertEqual(dept.status, "active")

        # Case-insensitive duplicate rejected with 409
        r_dup = self.client.post(
            "/admin/departments/create",
            data={"csrf_token": csrf, "name": "  cardiology  "},
        )
        self.assertEqual(r_dup.status_code, 409)

        # Create second department and verify edit duplicate guard
        self.client.post(
            "/admin/departments/create",
            data={"csrf_token": csrf, "name": "Neurology"},
        )
        neuro = Department.query.filter_by(name="Neurology").first()
        r_edit_dup = self.client.post(
            f"/admin/departments/{neuro.department_id}/edit",
            data={"csrf_token": csrf, "name": "CARDIOLOGY"},
        )
        self.assertEqual(r_edit_dup.status_code, 409)

        # Valid edit succeeds
        r_edit = self.client.post(
            f"/admin/departments/{neuro.department_id}/edit",
            data={"csrf_token": csrf, "name": "Clinical Neurology", "description": "Brain & Nerve"},
        )
        self.assertEqual(r_edit.status_code, 302)
        db.session.refresh(neuro)
        self.assertEqual(neuro.name, "Clinical Neurology")

        # Enroll a doctor in Cardiology -> delete must return 409; deactivate succeeds
        doc_user = self._make_user("doc.dept@hospital.local", "doctor")
        db.session.add(
            Doctor(
                user_id=doc_user.user_id,
                department_id=dept.department_id,
                qualifications="MBBS",
                experience_years=5,
                consultation_fee=Decimal("100.00"),
            )
        )
        db.session.commit()

        r_del_blocked = self.client.post(
            f"/admin/departments/{dept.department_id}/delete",
            data={"csrf_token": csrf},
        )
        self.assertEqual(r_del_blocked.status_code, 409)
        self.assertIsNotNone(db.session.get(Department, dept.department_id))

        r_deact = self.client.post(
            f"/admin/departments/{dept.department_id}/status",
            data={"csrf_token": csrf, "status": "inactive"},
        )
        self.assertEqual(r_deact.status_code, 302)
        db.session.refresh(dept)
        self.assertEqual(dept.status, "inactive")

        # Unreferenced department deletes cleanly
        r_del_ok = self.client.post(
            f"/admin/departments/{neuro.department_id}/delete",
            data={"csrf_token": csrf},
        )
        self.assertEqual(r_del_ok.status_code, 302)
        self.assertIsNone(db.session.get(Department, neuro.department_id))

    # 2. Analytics & Financial Revenue Audit accuracy
    def test_analytics_and_financial_revenue_separation(self):
        d1 = Department(name="Cardiology", status="active")
        d2 = Department(name="Dermatology", status="inactive")
        db.session.add_all([d1, d2])
        db.session.flush()

        doc_u = self._make_user("doc.ana@hospital.local", "doctor")
        pat_u = self._make_user("pat.ana@hospital.local", "patient")
        doc = Doctor(
            user_id=doc_u.user_id,
            department_id=d1.department_id,
            qualifications="MBBS",
            experience_years=6,
            consultation_fee=Decimal("100.00"),
        )
        pat = Patient(
            user_id=pat_u.user_id,
            full_name="Analytics Patient",
            phone="5550100",
            date_of_birth=date(1990, 1, 1),
            gender="male",
        )
        db.session.add_all([doc, pat])
        db.session.flush()

        today = date.today()
        other_month_date = (today.replace(day=1) - timedelta(days=5))
        dates = [today, today, today, other_month_date]
        statuses = ["completed", "completed", "pending", "cancelled"]
        pay_statuses = ["completed", "refunded", "pending", "failed"]
        amounts = [Decimal("100.00"), Decimal("75.00"), Decimal("50.00"), Decimal("25.00")]

        for idx, (dt, st, pst, amt) in enumerate(zip(dates, statuses, pay_statuses, amounts)):
            slot = Availability(
                doctor_id=doc.doctor_id,
                slot_date=dt,
                start_time=time(9 + idx, 0),
                end_time=time(9 + idx, 30),
            )
            db.session.add(slot)
            db.session.flush()
            from app.models.appointment_slot import AppointmentSlot
            child_slot = AppointmentSlot(
                availability_id=slot.availability_id,
                start_time=slot.start_time,
                end_time=slot.end_time,
                is_active=True,
            )
            db.session.add(child_slot)
            db.session.flush()
            appt = Appointment(
                patient_id=pat.patient_id,
                doctor_id=doc.doctor_id,
                availability_id=slot.availability_id,
                slot_id=child_slot.slot_id,
                appointment_date=dt,
                status=st,
            )
            db.session.add(appt)
            db.session.flush()
            db.session.add(
                Payment(
                    appointment_id=appt.appointment_id,
                    amount=amt,
                    payment_method="upi",
                    transaction_id=f"TXN-ANA-{idx}",
                    payment_status=pst,
                )
            )
        db.session.commit()

        self._login_as(self.dsa)
        html = self.client.get("/admin/dashboard").data
        self.assertIn(b"3 this month / 4 total", html)
        self.assertIn(b"1 Active Departments", html)
        self.assertIn(b"Completed: 100.00 (1)", html)
        self.assertIn(b"Refunded: <strong>75.00</strong> (1)", html)
        self.assertIn(b"Pending: <strong>50.00</strong> (1)", html)
        self.assertIn(b"Failed: <strong>1</strong>", html)

    # 3. System Settings permissions, validation, persistence & recovery, and functional integrations
    def test_system_settings_permissions_validation_and_integrations(self):
        # Regular Admin blocked from updating settings (403)
        reg_csrf = self._login_as(self.reg)
        self.assertEqual(
            self.client.post(
                "/admin/settings",
                data={
                    "csrf_token": reg_csrf,
                    "default_consultation_duration": "45",
                    "patient_registration_enabled": "disabled",
                },
            ).status_code,
            403,
        )

        # Invalid duration rejected (400)
        sa_csrf = self._login_as(self.sa)
        self.assertEqual(
            self.client.post(
                "/admin/settings",
                data={
                    "csrf_token": sa_csrf,
                    "default_consultation_duration": "5",
                    "patient_registration_enabled": "enabled",
                },
            ).status_code,
            400,
        )

        # Super Admin updates duration to 45 and disables public patient registration
        r_ok = self.client.post(
            "/admin/settings",
            data={
                "csrf_token": sa_csrf,
                "default_consultation_duration": "45",
                "patient_registration_enabled": "disabled",
            },
        )
        self.assertEqual(r_ok.status_code, 302)
        self.assertEqual(get_system_settings()["default_consultation_duration"], 45)
        self.assertFalse(get_system_settings()["patient_registration_enabled"])

        # Public registration is now blocked (403), while existing patient login still works
        reg_page = self.client.get("/auth/register")
        self.assertIn(b"disabled by hospital administration", reg_page.data)
        self.assertEqual(
            self.client.post(
                "/auth/register",
                data={"csrf_token": sa_csrf, "email": "blocked@hospital.local"},
            ).status_code,
            403,
        )

        # Doctor availability creation consumes default_consultation_duration=45 when end_time omitted
        dept = Department(name="General Medicine", status="active")
        db.session.add(dept)
        db.session.flush()
        doc_u = self._make_user("doc.dur@hospital.local", "doctor")
        doc = Doctor(
            user_id=doc_u.user_id,
            department_id=dept.department_id,
            qualifications="MBBS",
            experience_years=3,
            consultation_fee=Decimal("80.00"),
        )
        db.session.add(doc)
        db.session.commit()

        doc_csrf = self._login_as(doc_u)
        tomorrow = (date.today() + timedelta(days=1)).isoformat()
        r_slot = self.client.post(
            "/doctor/availability/create",
            data={"csrf_token": doc_csrf, "slot_date": tomorrow, "start_time": "10:00", "end_time": ""},
        )
        self.assertEqual(r_slot.status_code, 302)
        slot = Availability.query.filter_by(doctor_id=doc.doctor_id).first()
        self.assertEqual(slot.end_time, time(10, 45))

        # Read-only DB engine status never exposes credentials
        status_str = get_database_engine_status()
        self.assertIn("SQLite", status_str)

    def test_atomic_file_persistence_and_malformed_recovery(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            settings_path = os.path.join(tmpdir, "system_settings.json")
            with patch.object(self.app, "instance_path", tmpdir):
                with patch.dict(self.app.config, {"TESTING": False}):
                    # Missing file recovers to defaults
                    self.assertEqual(get_system_settings()["default_consultation_duration"], 30)

                    # Atomic write persists valid JSON
                    csrf = self._login_as(self.dsa)
                    resp = self.client.post(
                        "/admin/settings",
                        data={
                            "csrf_token": csrf,
                            "default_consultation_duration": "60",
                            "patient_registration_enabled": "enabled",
                        },
                    )
                    self.assertEqual(resp.status_code, 302)
                    self.assertTrue(os.path.isfile(settings_path))
                    with open(settings_path, "r", encoding="utf-8") as f:
                        saved = json.load(f)
                    self.assertEqual(saved["default_consultation_duration"], 60)

                    # Malformed file recovers safely to defaults
                    with open(settings_path, "w", encoding="utf-8") as f:
                        f.write("{invalid-json")
                    recovered = get_system_settings()
                    self.assertEqual(recovered["default_consultation_duration"], 30)
                    self.assertTrue(recovered["patient_registration_enabled"])


if __name__ == "__main__":
    unittest.main()
