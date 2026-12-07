"""Export all SQLAlchemy models for the Generic Hospital system."""

from app.models.user import User
from app.models.patient import Patient
from app.models.department import Department
from app.models.doctor import Doctor
from app.models.availability import Availability
from app.models.appointment_slot import AppointmentSlot
from app.models.appointment import Appointment
from app.models.payment import Payment
from app.models.review import Review
from app.models.notification import Notification, NotificationEmailDelivery

__all__ = [
    "User",
    "Patient",
    "Department",
    "Doctor",
    "Availability",
    "AppointmentSlot",
    "Appointment",
    "Payment",
    "Review",
    "Notification",
    "NotificationEmailDelivery",
]
