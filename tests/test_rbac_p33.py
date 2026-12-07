from datetime import date, time
from decimal import Decimal
import json
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import tempfile
import unittest
from unittest.mock import MagicMock, patch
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
from app.models.review import Review
from app.models.user import User
from app.services.audit_service import record_audit_event


def extract_csrf(html_bytes: bytes) -> str:
    match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
    return match.group(1).decode("utf-8") if match else ""


class P33RbacHierarchyTestCase(unittest.TestCase):
    """Comprehensive P3.3 test suite for RBAC, admin hierarchy, financial rules, and audit logging."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        self.dept = Department(name="Cardiology", status="active")
        self.dept2 = Department(name="Neurology", status="active")
        db.session.add_all([self.dept, self.dept2])
        db.session.commit()

        self.dsa = self._make_user("dsa@hospital.local", "admin", "default_super_admin")
        self.sa1 = self._make_user("sa1@hospital.local", "admin", "super_admin")
        self.sa2 = self._make_user("sa2@hospital.local", "admin", "super_admin")
        self.reg1 = self._make_user("reg1@hospital.local", "admin", "regular_admin")

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def _make_user(
        self,
        email: str,
        role: str,
        admin_role: str | None = None,
        status: str = "active",
    ) -> User:
        user = User(
            email=email,
            password_hash=generate_password_hash("StrongPass123"),
            role=role,
            admin_role=admin_role,
            status=status,
            email_verified=True,
        )
        db.session.add(user)
        db.session.commit()
        return user

    def _login_as(self, user: User) -> str:
        with self.client.session_transaction() as sess:
            sess.clear()
            sess["user_id"] = user.user_id
            sess["role"] = user.role
            sess["admin_role"] = user.admin_role
            sess["_csrf_token"] = "test-csrf-token"
        return "test-csrf-token"

    # 1. DSA protection & hierarchy enforcement
    def test_dsa_cannot_be_modified_disabled_demoted_or_deleted(self):
        for actor in (self.sa1, self.reg1, self.dsa):
            csrf = self._login_as(actor)
            r_status = self.client.post(
                f"/admin/admins/{self.dsa.user_id}/status",
                data={"csrf_token": csrf, "status": "inactive"},
            )
            self.assertEqual(r_status.status_code, 403)

            r_role = self.client.post(
                f"/admin/admins/{self.dsa.user_id}/role",
                data={"csrf_token": csrf, "admin_role": "regular_admin"},
            )
            self.assertEqual(r_role.status_code, 403)

            r_del = self.client.post(
                f"/admin/admins/{self.dsa.user_id}/delete",
                data={"csrf_token": csrf},
            )
            self.assertEqual(r_del.status_code, 403)

        db.session.refresh(self.dsa)
        self.assertEqual(self.dsa.admin_role, "default_super_admin")
        self.assertEqual(self.dsa.status, "active")

    def test_dsa_can_manage_super_admins_and_promote_demote(self):
        csrf = self._login_as(self.dsa)

        # Create new Super Admin
        r_create = self.client.post(
            "/admin/admins/create",
            data={
                "csrf_token": csrf,
                "admin_full_name": "Super Admin Three",
                "email": "sa3@hospital.local",
                "password": "StrongPassword123",
                "admin_role": "super_admin",
            },
        )
        self.assertEqual(r_create.status_code, 302)
        sa3 = User.query.filter_by(email="sa3@hospital.local").first()
        self.assertIsNotNone(sa3)
        self.assertEqual(sa3.admin_role, "super_admin")

        # Promote Regular Admin -> Super Admin (DSA only)
        r_prom = self.client.post(
            f"/admin/admins/{self.reg1.user_id}/role",
            data={"csrf_token": csrf, "admin_role": "super_admin"},
        )
        self.assertEqual(r_prom.status_code, 302)
        db.session.refresh(self.reg1)
        self.assertEqual(self.reg1.admin_role, "super_admin")

        # Demote Super Admin -> Regular Admin
        r_dem = self.client.post(
            f"/admin/admins/{self.reg1.user_id}/role",
            data={"csrf_token": csrf, "admin_role": "regular_admin"},
        )
        self.assertEqual(r_dem.status_code, 302)
        db.session.refresh(self.reg1)
        self.assertEqual(self.reg1.admin_role, "regular_admin")

        # Cannot create a second Default Super Admin
        r_second_dsa = self.client.post(
            "/admin/admins/create",
            data={
                "csrf_token": csrf,
                "email": "dsa2@hospital.local",
                "password": "StrongPassword123",
                "admin_role": "default_super_admin",
            },
        )
        self.assertEqual(r_second_dsa.status_code, 403)

    def test_other_super_admin_hierarchy_boundaries(self):
        csrf = self._login_as(self.sa1)

        # Can create Regular Admin
        r_create_reg = self.client.post(
            "/admin/admins/create",
            data={
                "csrf_token": csrf,
                "admin_full_name": "Regular Admin Two",
                "email": "reg2@hospital.local",
                "password": "StrongPassword123",
                "admin_role": "regular_admin",
            },
        )
        self.assertEqual(r_create_reg.status_code, 302)
        reg2 = User.query.filter_by(email="reg2@hospital.local").first()
        self.assertIsNotNone(reg2)

        # Can disable and delete Regular Admin
        r_status = self.client.post(
            f"/admin/admins/{reg2.user_id}/status",
            data={"csrf_token": csrf, "status": "inactive"},
        )
        self.assertEqual(r_status.status_code, 302)
        self.assertTrue(r_status.headers["Location"].endswith("/admin/dashboard"))
        db.session.refresh(reg2)
        self.assertEqual(reg2.status, "inactive")

        r_delete = self.client.post(
            f"/admin/admins/{reg2.user_id}/delete",
            data={"csrf_token": csrf},
        )
        self.assertEqual(r_delete.status_code, 302)
        self.assertTrue(r_delete.headers["Location"].endswith("/admin/dashboard"))
        self.assertIsNone(db.session.get(User, reg2.user_id))

        # Cannot create Super Admin
        self.assertEqual(
            self.client.post(
                "/admin/admins/create",
                data={
                    "csrf_token": csrf,
                    "email": "sa_unauth@hospital.local",
                    "password": "StrongPassword123",
                    "admin_role": "super_admin",
                },
            ).status_code,
            403,
        )

        # Cannot promote Regular Admin to Super Admin
        self.assertEqual(
            self.client.post(
                f"/admin/admins/{self.reg1.user_id}/role",
                data={"csrf_token": csrf, "admin_role": "super_admin"},
            ).status_code,
            403,
        )

        # Cannot modify or delete fellow Super Admin
        self.assertEqual(
            self.client.post(
                f"/admin/admins/{self.sa2.user_id}/status",
                data={"csrf_token": csrf, "status": "inactive"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/admin/admins/{self.sa2.user_id}/delete",
                data={"csrf_token": csrf},
            ).status_code,
            403,
        )

    def test_regular_admin_can_view_admins_but_cannot_modify_any_admin(self):
        csrf = self._login_as(self.reg1)

        # View admins list succeeds
        self.assertEqual(self.client.get("/admin/admins").status_code, 200)

        # All admin mutations return 403
        self.assertEqual(
            self.client.post(
                "/admin/admins/create",
                data={
                    "csrf_token": csrf,
                    "email": "reg_new@hospital.local",
                    "password": "StrongPassword123",
                    "admin_role": "regular_admin",
                },
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/admin/admins/{self.sa1.user_id}/status",
                data={"csrf_token": csrf, "status": "inactive"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/admin/admins/{self.sa1.user_id}/delete",
                data={"csrf_token": csrf},
            ).status_code,
            403,
        )

    # 2. Doctor & Patient management + consultation fee enforcement
    @patch("app.services.mail_service.smtplib.SMTP")
    def test_doctor_management_and_consultation_fee_restrictions(self, mock_smtp):
        mock_smtp.return_value.__enter__.return_value = MagicMock()

        # Regular Admin CANNOT set consultation_fee on creation
        reg_csrf = self._login_as(self.reg1)
        r_fee_create = self.client.post(
            "/admin/doctors/create",
            data={
                "csrf_token": reg_csrf,
                "email": "doc_blocked_fee@hospital.local",
                "department_id": str(self.dept.department_id),
                "qualifications": "MBBS",
                "experience_years": "4",
                "consultation_fee": "250.00",
            },
        )
        self.assertEqual(r_fee_create.status_code, 403)
        self.assertIsNone(User.query.filter_by(email="doc_blocked_fee@hospital.local").first())

        # Regular Admin CAN create doctor without setting consultation_fee (defaults to 0.00)
        r_ok_create = self.client.post(
            "/admin/doctors/create",
            data={
                "csrf_token": reg_csrf,
                "full_name": "Dr. Reg Created",
                "email": "doc_reg_created@hospital.local",
                "department_id": str(self.dept.department_id),
                "qualifications": "MBBS, MD",
                "experience_years": "5",
            },
        )
        self.assertEqual(r_ok_create.status_code, 302)
        doc_user = User.query.filter_by(email="doc_reg_created@hospital.local").first()
        doc = Doctor.query.filter_by(user_id=doc_user.user_id).first()
        self.assertEqual(doc.consultation_fee, Decimal("0.00"))

        # Regular Admin CAN edit non-fee doctor fields
        r_edit_ok = self.client.post(
            f"/admin/doctors/{doc.doctor_id}/edit",
            data={
                "csrf_token": reg_csrf,
                "department_id": str(self.dept2.department_id),
                "qualifications": "MBBS, DM Neurology",
                "experience_years": "7",
            },
        )
        self.assertEqual(r_edit_ok.status_code, 302)
        db.session.refresh(doc)
        self.assertEqual(doc.department_id, self.dept2.department_id)

        # Regular Admin CANNOT modify consultation_fee via edit or fee endpoint
        self.assertEqual(
            self.client.post(
                f"/admin/doctors/{doc.doctor_id}/edit",
                data={"csrf_token": reg_csrf, "consultation_fee": "300.00"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post(
                f"/admin/doctors/{doc.doctor_id}/fee",
                data={"csrf_token": reg_csrf, "consultation_fee": "300.00"},
            ).status_code,
            403,
        )

        # Other Super Admin & DSA CAN update consultation_fee
        sa_csrf = self._login_as(self.sa1)
        r_fee = self.client.post(
            f"/admin/doctors/{doc.doctor_id}/fee",
            data={"csrf_token": sa_csrf, "consultation_fee": "180.00"},
        )
        self.assertEqual(r_fee.status_code, 302)
        self.assertTrue(r_fee.headers["Location"].endswith("/admin/dashboard"))
        db.session.refresh(doc)
        self.assertEqual(doc.consultation_fee, Decimal("180.00"))

    def test_patient_management_all_three_admin_levels(self):
        pat_user = self._make_user("pat.manage@hospital.local", "patient")
        pat = Patient(
            user_id=pat_user.user_id,
            full_name="Original Name",
            phone="5550001",
            date_of_birth=date(1990, 1, 1),
            gender="male",
        )
        db.session.add(pat)
        db.session.commit()

        for admin_actor in (self.reg1, self.sa1, self.dsa):
            csrf = self._login_as(admin_actor)
            r_edit = self.client.post(
                f"/admin/patients/{pat.patient_id}/edit",
                data={"csrf_token": csrf, "full_name": f"Updated by {admin_actor.admin_role}"},
            )
            self.assertEqual(r_edit.status_code, 302)
            r_stat = self.client.post(
                f"/admin/patients/{pat.patient_id}/status",
                data={"csrf_token": csrf, "status": "active"},
            )
            self.assertEqual(r_stat.status_code, 302)

    # 3. Historical data preservation on deletion
    def test_deletion_blocked_when_appointments_payments_or_reviews_exist(self):
        doc_user = self._make_user("doc.hist@hospital.local", "doctor")
        pat_user = self._make_user("pat.hist@hospital.local", "patient")
        doc = Doctor(
            user_id=doc_user.user_id,
            department_id=self.dept.department_id,
            qualifications="MBBS",
            experience_years=5,
            consultation_fee=Decimal("100.00"),
        )
        pat = Patient(
            user_id=pat_user.user_id,
            full_name="History Patient",
            phone="5550002",
            date_of_birth=date(1988, 6, 15),
            gender="female",
        )
        db.session.add_all([doc, pat])
        db.session.flush()

        from app.models.appointment_slot import AppointmentSlot
        slot = Availability(
            doctor_id=doc.doctor_id,
            slot_date=date(2026, 12, 10),
            start_time=time(9, 0),
            end_time=time(9, 30),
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
            patient_id=pat.patient_id,
            doctor_id=doc.doctor_id,
            availability_id=slot.availability_id,
            slot_id=child_slot.slot_id,
            appointment_date=date(2026, 12, 10),
            status="completed",
        )
        db.session.add(appt)
        db.session.flush()

        payment = Payment(
            appointment_id=appt.appointment_id,
            amount=Decimal("100.00"),
            payment_method="upi",
            transaction_id="TXN-HIST-001",
            payment_status="completed",
        )
        review = Review(
            appointment_id=appt.appointment_id,
            patient_id=pat.patient_id,
            doctor_id=doc.doctor_id,
            rating=5,
            comment="Great consultation",
        )
        db.session.add_all([payment, review])
        db.session.commit()

        csrf = self._login_as(self.dsa)
        self.assertEqual(
            self.client.post(f"/admin/doctors/{doc.doctor_id}/delete", data={"csrf_token": csrf}).status_code,
            409,
        )
        self.assertEqual(
            self.client.post(f"/admin/patients/{pat.patient_id}/delete", data={"csrf_token": csrf}).status_code,
            409,
        )

        # Deactivation succeeds and preserves historical records
        self.assertEqual(
            self.client.post(
                f"/admin/doctors/{doc.doctor_id}/status",
                data={"csrf_token": csrf, "status": "inactive"},
            ).status_code,
            302,
        )
        self.assertIsNotNone(db.session.get(Appointment, appt.appointment_id))
        self.assertIsNotNone(db.session.get(Payment, payment.payment_id))
        self.assertIsNotNone(db.session.get(Review, review.review_id))

        # Accounts with no dependent records can be deleted cleanly
        free_doc_user = self._make_user("doc.free@hospital.local", "doctor")
        free_doc = Doctor(
            user_id=free_doc_user.user_id,
            department_id=self.dept.department_id,
            qualifications="MBBS",
            experience_years=1,
            consultation_fee=Decimal("50.00"),
        )
        db.session.add(free_doc)
        db.session.commit()
        r_del_doc = self.client.post(
            f"/admin/doctors/{free_doc.doctor_id}/delete",
            data={"csrf_token": csrf},
        )
        self.assertEqual(r_del_doc.status_code, 302)
        self.assertTrue(r_del_doc.headers["Location"].endswith("/admin/dashboard"))
        self.assertIsNone(db.session.get(Doctor, free_doc.doctor_id))
        self.assertIsNone(db.session.get(User, free_doc_user.user_id))

    # 4. Financial permissions
    def test_financial_permissions_matrix(self):
        doc_user = self._make_user("doc.fin@hospital.local", "doctor")
        pat_user = self._make_user("pat.fin@hospital.local", "patient")
        doc = Doctor(
            user_id=doc_user.user_id,
            department_id=self.dept.department_id,
            qualifications="MBBS",
            experience_years=3,
            consultation_fee=Decimal("120.00"),
        )
        pat = Patient(
            user_id=pat_user.user_id,
            full_name="Fin Patient",
            phone="5550003",
            date_of_birth=date(1991, 4, 20),
            gender="other",
        )
        db.session.add_all([doc, pat])
        db.session.flush()

        payments = []
        for idx in range(3):
            from app.models.appointment_slot import AppointmentSlot
            slot = Availability(
                doctor_id=doc.doctor_id,
                slot_date=date(2026, 12, 11 + idx),
                start_time=time(10, 0),
                end_time=time(10, 30),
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
                patient_id=pat.patient_id,
                doctor_id=doc.doctor_id,
                availability_id=slot.availability_id,
                slot_id=child_slot.slot_id,
                appointment_date=date(2026, 12, 11 + idx),
                status="completed",
            )
            db.session.add(appt)
            db.session.flush()
            p = Payment(
                appointment_id=appt.appointment_id,
                amount=Decimal("120.00"),
                payment_method="credit_card",
                transaction_id=f"TXN-FIN-{idx}",
                payment_status="completed",
            )
            db.session.add(p)
            payments.append(p)
        db.session.commit()

        # All 3 admin levels CAN approve refunds
        for actor, p in zip((self.reg1, self.sa1, self.dsa), payments):
            csrf = self._login_as(actor)
            resp = self.client.post(f"/admin/payments/{p.payment_id}/refund", data={"csrf_token": csrf})
            self.assertEqual(resp.status_code, 302)
            db.session.refresh(p)
            self.assertEqual(p.payment_status, "refunded")

        # Regular Admin CANNOT access payment settings or final financial decisions
        reg_csrf = self._login_as(self.reg1)
        self.assertEqual(
            self.client.post("/admin/financial/payment-settings", data={"csrf_token": reg_csrf}).status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/admin/financial/final-decision", data={"csrf_token": reg_csrf}).status_code,
            403,
        )

        # Super Admin & DSA CAN access payment settings & final financial decisions
        for actor in (self.sa1, self.dsa):
            csrf = self._login_as(actor)
            r_pay_cfg = self.client.post("/admin/financial/payment-settings", data={"csrf_token": csrf})
            self.assertEqual(r_pay_cfg.status_code, 302)
            self.assertTrue(r_pay_cfg.headers["Location"].endswith("/admin/dashboard"))

            r_fin_dec = self.client.post("/admin/financial/final-decision", data={"csrf_token": csrf})
            self.assertEqual(r_fin_dec.status_code, 302)
            self.assertTrue(r_fin_dec.headers["Location"].endswith("/admin/dashboard"))

        records = self.app.extensions["audit_records"]
        self.assertTrue(any(r["action"] == "payment_settings_access" and r["outcome"] == "success" for r in records))
        self.assertTrue(any(r["action"] == "final_financial_decision_access" and r["outcome"] == "success" for r in records))

    # 5. Structured secret-free audit logging & unauthorized/disabled/CSRF checks
    def test_audit_logging_and_secret_redaction(self):
        csrf = self._login_as(self.reg1)
        self.client.post("/admin/financial/payment-settings", data={"csrf_token": csrf})

        records = self.app.extensions["audit_records"]
        self.assertTrue(any(r["action"] == "permission_check:manage_payment_settings" and r["outcome"] == "denied" for r in records))

        entry = record_audit_event(
            actor=self.dsa,
            action="test_redaction",
            outcome="success",
            detail={"password": "SecretValue!", "app_password": "abcd efgh", "note": "safe"},
        )
        self.assertEqual(entry["detail"]["password"], "[REDACTED]")
        self.assertEqual(entry["detail"]["app_password"], "[REDACTED]")
        self.assertEqual(entry["detail"]["note"], "safe")

    def test_unauthorized_routes_disabled_session_and_csrf(self):
        # Unauthenticated redirects to login
        self.assertEqual(self.client.get("/admin/admins").status_code, 302)

        # Patient / Doctor cannot access admin endpoints
        pat = self._make_user("pat.unauth@hospital.local", "patient")
        csrf = self._login_as(pat)
        self.assertEqual(self.client.get("/admin/admins").status_code, 403)
        self.assertEqual(
            self.client.post(f"/admin/payments/1/refund", data={"csrf_token": csrf}).status_code,
            403,
        )

        # Missing CSRF returns 400
        self._login_as(self.dsa)
        self.assertEqual(self.client.post("/admin/financial/payment-settings", data={}).status_code, 400)

        # Disabled admin session invalidated immediately
        self.sa2.status = "inactive"
        db.session.commit()
        self._login_as(self.sa2)
        resp = self.client.get("/admin/dashboard")
        self.assertEqual(resp.status_code, 302)

    def test_admin_creates_patient_and_unauthorized_blocked(self):
        csrf = self._login_as(self.reg1)
        r_ok = self.client.post(
            "/admin/patients/create",
            data={
                "csrf_token": csrf,
                "full_name": "Admin Created Patient",
                "email": "admin.pat@hospital.local",
                "phone": "555-8888",
                "dob": "1994-07-12",
                "gender": "female",
                "password": "StrongPassword123",
            },
        )
        self.assertEqual(r_ok.status_code, 302)
        created_user = User.query.filter_by(email="admin.pat@hospital.local").first()
        self.assertIsNotNone(created_user)
        self.assertEqual(created_user.role, "patient")
        self.assertTrue(created_user.email_verified)

        # Duplicate email rejected
        r_dup = self.client.post(
            "/admin/patients/create",
            data={
                "csrf_token": csrf,
                "full_name": "Dup Patient",
                "email": "admin.pat@hospital.local",
                "phone": "555-8888",
                "dob": "1994-07-12",
                "gender": "female",
                "password": "StrongPassword123",
            },
        )
        self.assertEqual(r_dup.status_code, 409)

        # Patient role blocked
        pat_csrf = self._login_as(created_user)
        r_forbid = self.client.post(
            "/admin/patients/create",
            data={
                "csrf_token": pat_csrf,
                "full_name": "Evil Patient",
                "email": "evil.pat@hospital.local",
                "phone": "555-8888",
                "dob": "1994-07-12",
                "gender": "male",
                "password": "StrongPassword123",
            },
        )
        self.assertEqual(r_forbid.status_code, 403)

    def test_dashboard_ui_permission_gating_for_all_three_admin_roles(self):
        # Seed one doctor, patient, and completed payment to exercise live UI tables
        doc_user = self._make_user("ui.doc@hospital.local", "doctor")
        pat_user = self._make_user("ui.pat@hospital.local", "patient")
        doc = Doctor(
            user_id=doc_user.user_id,
            department_id=self.dept.department_id,
            qualifications="MBBS",
            experience_years=4,
            consultation_fee=Decimal("150.00"),
        )
        pat = Patient(
            user_id=pat_user.user_id,
            full_name="UI Live Patient",
            phone="5550199",
            date_of_birth=date(1992, 2, 2),
            gender="other",
        )
        db.session.add_all([doc, pat])
        db.session.flush()
        slot = Availability(
            doctor_id=doc.doctor_id,
            slot_date=date(2026, 12, 20),
            start_time=time(11, 0),
            end_time=time(11, 30),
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
            appointment_date=date(2026, 12, 20),
            status="completed",
        )
        db.session.add(appt)
        db.session.flush()
        db.session.add(
            Payment(
                appointment_id=appt.appointment_id,
                amount=Decimal("150.00"),
                payment_method="upi",
                transaction_id="TXN-UI-001",
                payment_status="completed",
            )
        )
        db.session.commit()

        # 1. Default Super Admin sees everything including both edit modals & fee field
        self._login_as(self.dsa)
        dsa_html = self.client.get("/admin/dashboard").data
        self.assertIn(b"/admin/admins/create", dsa_html)
        self.assertIn(b"Promote to Super Admin", dsa_html)
        self.assertIn(f"editPatientModal-{pat.patient_id}".encode(), dsa_html)
        self.assertIn(f"/admin/patients/{pat.patient_id}/edit".encode(), dsa_html)
        self.assertIn(f"editDoctorModal-{doc.doctor_id}".encode(), dsa_html)
        self.assertIn(f"/admin/doctors/{doc.doctor_id}/edit".encode(), dsa_html)
        self.assertIn(b'name="consultation_fee"', dsa_html)
        self.assertIn(b"/admin/financial/payment-settings", dsa_html)
        self.assertIn(b"/admin/financial/final-decision", dsa_html)
        self.assertIn(b"Approve Refund", dsa_html)
        self.assertIn(b'name="csrf_token"', dsa_html)

        # 2. Other Super Admin sees Regular Admin provisioning, edit modals & fees, NOT Super Admin promotion
        self._login_as(self.sa1)
        sa_html = self.client.get("/admin/dashboard").data
        self.assertIn(b"/admin/admins/create", sa_html)
        self.assertNotIn(b"Promote to Super Admin", sa_html)
        self.assertIn(f"editPatientModal-{pat.patient_id}".encode(), sa_html)
        self.assertIn(f"editDoctorModal-{doc.doctor_id}".encode(), sa_html)
        self.assertIn(b'name="consultation_fee"', sa_html)
        self.assertIn(b"/admin/financial/payment-settings", sa_html)
        self.assertIn(b"Approve Refund", sa_html)

        # 3. Regular Admin sees View Only for admins, edit modals WITHOUT consultation_fee, no financial settings
        self._login_as(self.reg1)
        reg_html = self.client.get("/admin/dashboard").data
        self.assertIn(b"View Only", reg_html)
        self.assertNotIn(b"/admin/admins/create", reg_html)
        self.assertNotIn(b"Promote to Super Admin", reg_html)
        self.assertIn(f"editPatientModal-{pat.patient_id}".encode(), reg_html)
        self.assertIn(f"/admin/patients/{pat.patient_id}/edit".encode(), reg_html)
        self.assertIn(f"editDoctorModal-{doc.doctor_id}".encode(), reg_html)
        self.assertIn(f"/admin/doctors/{doc.doctor_id}/edit".encode(), reg_html)
        self.assertNotIn(b'name="consultation_fee"', reg_html)
        self.assertNotIn(b"/admin/financial/payment-settings", reg_html)
        self.assertNotIn(b"/admin/financial/final-decision", reg_html)
        self.assertIn(b"/admin/patients/create", reg_html)
        self.assertIn(b"/admin/doctors/create", reg_html)
        self.assertIn(b"Approve Refund", reg_html)

    def test_audit_file_handler_persistence_in_temp_dir(self):
        audit_logger = logging.getLogger("generic_hospital.audit")
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = os.path.join(tmpdir, "security_audit.log")
            handler = RotatingFileHandler(log_path, maxBytes=1024 * 1024, backupCount=2, encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(message)s"))
            audit_logger.addHandler(handler)
            try:
                record_audit_event(
                    actor=self.dsa,
                    action="audit_file_test",
                    outcome="success",
                    target_type="system",
                    detail={"password": "TopSecretPassword", "token": "secret-token", "info": "ok"},
                )
                handler.flush()
            finally:
                audit_logger.removeHandler(handler)
                handler.close()

            with open(log_path, "r", encoding="utf-8") as f:
                lines = [json.loads(line) for line in f.read().splitlines() if line.strip()]

            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["action"], "audit_file_test")
            self.assertEqual(lines[0]["detail"]["password"], "[REDACTED]")
            self.assertEqual(lines[0]["detail"]["token"], "[REDACTED]")
            self.assertEqual(lines[0]["detail"]["info"], "ok")


if __name__ == "__main__":
    unittest.main()
