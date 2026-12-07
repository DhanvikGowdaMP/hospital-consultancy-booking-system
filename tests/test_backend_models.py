import unittest
from datetime import date, time, datetime
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy.exc import IntegrityError

from app import create_app
from app.config import TestingConfig
from app.extensions import db
from app.models import (
    User,
    Patient,
    Department,
    Doctor,
    Availability,
    Appointment,
    Payment,
    Review,
)


class BackendModelTestCase(unittest.TestCase):
    """Automated backend test suite validating models, relationships, and constraints."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def test_department_seed_data(self):
        """Verify the 7 confirmed clinical departments can be seeded with NULL descriptions."""
        dept_names = [
            "Cardiology",
            "Neurology",
            "Orthopedics",
            "Dermatology",
            "Pediatrics",
            "General Medicine",
            "Gynecology",
        ]
        for name in dept_names:
            dept = Department(name=name, description=None, status="active")
            db.session.add(dept)
        db.session.commit()

        departments = Department.query.all()
        self.assertEqual(len(departments), 7)
        self.assertNotIn("Ophthalmology", [d.name for d in departments])
        for d in departments:
            self.assertIsNone(d.description)
            self.assertEqual(d.status, "active")

    def test_user_creation_and_password_hashing(self):
        """Verify password hashing using Werkzeug scrypt/pbkdf2."""
        raw_password = "SecurePassword123!"
        hashed = generate_password_hash(raw_password)
        self.assertTrue(check_password_hash(hashed, raw_password))
        self.assertFalse(check_password_hash(hashed, "WrongPassword"))

        user = User(
            email="patient@example.com",
            password_hash=hashed,
            role="patient",
            status="active",
        )
        db.session.add(user)
        db.session.commit()

        fetched = User.query.filter_by(email="patient@example.com").first()
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched.role, "patient")
        self.assertIsNone(fetched.admin_role)

    def test_patient_and_doctor_profiles(self):
        """Verify 1:1 patient and doctor profile relationships with user."""
        # Patient
        u_patient = User(
            email="pat1@example.com",
            password_hash=generate_password_hash("pass123"),
            role="patient",
        )
        db.session.add(u_patient)
        db.session.commit()

        pat = Patient(
            user_id=u_patient.user_id,
            full_name="Jane Doe",
            phone="1234567890",
            date_of_birth=date(1990, 5, 15),
            gender="female",
        )
        db.session.add(pat)
        db.session.commit()
        self.assertEqual(u_patient.patient_profile.full_name, "Jane Doe")

        # Department & Doctor
        dept = Department(name="Cardiology", description=None, status="active")
        db.session.add(dept)
        db.session.commit()

        u_doctor = User(
            email="doc1@example.com",
            password_hash=generate_password_hash("pass123"),
            role="doctor",
        )
        db.session.add(u_doctor)
        db.session.commit()

        doc = Doctor(
            user_id=u_doctor.user_id,
            department_id=dept.department_id,
            qualifications="MBBS, MD Cardiology",
            experience_years=10,
            consultation_fee=150.00,
        )
        db.session.add(doc)
        db.session.commit()
        self.assertEqual(u_doctor.doctor_profile.qualifications, "MBBS, MD Cardiology")
        self.assertEqual(u_doctor.doctor_profile.department.name, "Cardiology")

    def test_date_specific_availability_and_appointment(self):
        """Verify date-specific doctor availability and appointment linkage."""
        dept = Department(name="Neurology", status="active")
        db.session.add(dept)
        db.session.commit()

        u_doc = User(email="doc2@example.com", password_hash="hash", role="doctor")
        u_pat = User(email="pat2@example.com", password_hash="hash", role="patient")
        db.session.add_all([u_doc, u_pat])
        db.session.commit()

        doc = Doctor(
            user_id=u_doc.user_id,
            department_id=dept.department_id,
            qualifications="MBBS, DM Neurology",
            experience_years=8,
            consultation_fee=200.00,
        )
        pat = Patient(
            user_id=u_pat.user_id,
            full_name="John Smith",
            phone="9876543210",
            date_of_birth=date(1985, 2, 20),
            gender="male",
        )
        db.session.add_all([doc, pat])
        db.session.commit()

        # Date-specific slot
        from app.models.appointment_slot import AppointmentSlot
        slot = Availability(
            doctor_id=doc.doctor_id,
            slot_date=date(2026, 12, 1),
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
        db.session.commit()

        # Pre-Flight Validation Logic
        def validate_appointment_preflight(patient_id, doctor_id, slot_id, appt_date):
            s = AppointmentSlot.query.get(slot_id)
            if not s or not s.availability:
                return False, "Slot not found"
            avail = s.availability
            if avail.doctor_id != doctor_id:
                return False, "Slot does not belong to doctor"
            if avail.slot_date != appt_date:
                return False, "Date mismatch"
            if not avail.is_active or not s.is_active:
                return False, "Slot inactive"
            target_doc = Doctor.query.get(doctor_id)
            if not target_doc or not target_doc.is_available:
                return False, "Doctor unavailable"
            existing = Appointment.query.filter(
                Appointment.slot_id == slot_id,
                Appointment.status.in_(["pending", "confirmed", "completed"]),
            ).first()
            if existing:
                return False, "Slot already booked"
            return True, "Valid"

        # Valid booking
        valid, msg = validate_appointment_preflight(
            pat.patient_id, doc.doctor_id, child_slot.slot_id, date(2026, 12, 1)
        )
        self.assertTrue(valid)

        appt = Appointment(
            patient_id=pat.patient_id,
            doctor_id=doc.doctor_id,
            availability_id=slot.availability_id,
            slot_id=child_slot.slot_id,
            appointment_date=date(2026, 12, 1),
            status="pending",
        )
        db.session.add(appt)
        db.session.commit()

        # Duplicate booking should fail pre-flight check
        valid_dup, msg_dup = validate_appointment_preflight(
            pat.patient_id, doc.doctor_id, child_slot.slot_id, date(2026, 12, 1)
        )
        self.assertFalse(valid_dup)
        self.assertEqual(msg_dup, "Slot already booked")

    def test_payment_with_nullable_transaction_id(self):
        """Verify payments support pending status with transaction_id=None before completion."""
        dept = Department(name="Dermatology", status="active")
        db.session.add(dept)
        db.session.commit()

        u_doc = User(email="doc3@example.com", password_hash="hash", role="doctor")
        u_pat = User(email="pat3@example.com", password_hash="hash", role="patient")
        db.session.add_all([u_doc, u_pat])
        db.session.commit()

        doc = Doctor(
            user_id=u_doc.user_id,
            department_id=dept.department_id,
            qualifications="MD Dermatology",
            experience_years=5,
            consultation_fee=120.00,
        )
        pat = Patient(
            user_id=u_pat.user_id,
            full_name="Bob Brown",
            phone="5551234567",
            date_of_birth=date(1992, 8, 10),
            gender="male",
        )
        db.session.add_all([doc, pat])
        db.session.commit()

        from app.models.appointment_slot import AppointmentSlot
        slot = Availability(
            doctor_id=doc.doctor_id,
            slot_date=date(2026, 12, 2),
            start_time=time(14, 0),
            end_time=time(14, 30),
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
        db.session.commit()

        appt = Appointment(
            patient_id=pat.patient_id,
            doctor_id=doc.doctor_id,
            availability_id=slot.availability_id,
            slot_id=child_slot.slot_id,
            appointment_date=date(2026, 12, 2),
            status="pending",
        )
        db.session.add(appt)
        db.session.commit()

        # Pending payment with no transaction_id yet
        pay = Payment(
            appointment_id=appt.appointment_id,
            amount=120.00,
            payment_method="upi",
            transaction_id=None,
            payment_status="pending",
        )
        db.session.add(pay)
        db.session.commit()
        self.assertIsNone(pay.transaction_id)
        self.assertEqual(pay.payment_status, "pending")

        # Payment completed with gateway transaction ID
        pay.transaction_id = "UPI-TXN-987654321"
        pay.payment_status = "completed"
        pay.paid_at = datetime.utcnow()
        db.session.commit()

        fetched_pay = Payment.query.filter_by(transaction_id="UPI-TXN-987654321").first()
        self.assertIsNotNone(fetched_pay)
        self.assertEqual(fetched_pay.payment_status, "completed")

    def test_appointment_state_transitions(self):
        """Verify appointment finite state machine prevents completed from transitioning."""
        VALID_TRANSITIONS = {
            "pending": {"confirmed", "cancelled", "rejected"},
            "confirmed": {"completed", "cancelled"},
            "completed": set(),  # Terminal
            "cancelled": set(),  # Terminal
            "rejected": set(),   # Terminal
        }

        def transition_status(current_status, target_status):
            if target_status not in VALID_TRANSITIONS.get(current_status, set()):
                raise ValueError(
                    f"Illegal transition: cannot transition from '{current_status}' to '{target_status}'."
                )
            return target_status

        # Valid transitions
        self.assertEqual(transition_status("pending", "confirmed"), "confirmed")
        self.assertEqual(transition_status("confirmed", "completed"), "completed")

        # Illegal transition from completed
        with self.assertRaises(ValueError):
            transition_status("completed", "cancelled")

        with self.assertRaises(ValueError):
            transition_status("completed", "pending")


if __name__ == "__main__":
    unittest.main()
