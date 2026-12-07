"""Tests for branded HTTP error pages (400, 403, 404, 405, 429, 500), 302 redirects, and flash alerts."""

import unittest
from flask import abort

from app import create_app
from app.config import TestingConfig
from app.extensions import db


class UIPolishErrorsAndRedirectsTestCase(unittest.TestCase):
    """Verifies branded error pages, non-leakage, 302 PRG redirects, and clean labels."""

    def setUp(self):
        self.app = create_app(TestingConfig)

        @self.app.route("/_test_403")
        def _trigger_403():
            abort(403)

        @self.app.route("/_test_429")
        def _trigger_429():
            abort(429)

        @self.app.route("/_test_500")
        def _trigger_500():
            raise RuntimeError("Sensitive internal database path C:/secret/db.sqlite")

        self.app.config["PROPAGATE_EXCEPTIONS"] = False
        self.client = self.app.test_client()
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def test_all_six_branded_error_pages(self):
        # 400 Bad Request (missing CSRF on POST)
        r400 = self.client.post("/auth/logout", data={})
        self.assertEqual(r400.status_code, 400)
        self.assertIn(b"Bad Request", r400.data)
        self.assertIn(b"Generic Hospital", r400.data)

        # 403 Access Denied
        r403 = self.client.get("/_test_403")
        self.assertEqual(r403.status_code, 403)
        self.assertIn(b"Access Denied", r403.data)
        self.assertIn(b"permission to access this page", r403.data)

        # 404 Page Not Found
        r404 = self.client.get("/nonexistent-hospital-route")
        self.assertEqual(r404.status_code, 404)
        self.assertIn(b"Page Not Found", r404.data)

        # 405 Method Not Allowed (GET on POST-only logout route)
        r405 = self.client.get("/auth/logout")
        self.assertEqual(r405.status_code, 405)
        self.assertIn(b"Method Not Allowed", r405.data)

        # 429 Too Many Requests
        r429 = self.client.get("/_test_429")
        self.assertEqual(r429.status_code, 429)
        self.assertIn(b"Too Many Requests", r429.data)

        # 500 Internal Server Error (must not leak exception text or paths)
        r500 = self.client.get("/_test_500")
        self.assertEqual(r500.status_code, 500)
        self.assertIn(b"Internal Server Error", r500.data)
        self.assertNotIn(b"RuntimeError", r500.data)
        self.assertNotIn(b"C:/secret/db.sqlite", r500.data)

    def test_post_redirect_flow_preserves_flash_and_avoids_werkzeug_redirect_page(self):
        from datetime import date, time, timedelta
        from decimal import Decimal
        from werkzeug.security import generate_password_hash
        from app.models.department import Department
        from app.models.doctor import Doctor
        from app.models.user import User

        dept = Department(name="Cardiology", status="active")
        db.session.add(dept)
        db.session.commit()

        doc_user = User(
            email="doc.redirect@hospital.local",
            password_hash=generate_password_hash("StrongPass123"),
            role="doctor",
            status="active",
            email_verified=True,
        )
        db.session.add(doc_user)
        db.session.flush()
        doc = Doctor(
            user_id=doc_user.user_id,
            department_id=dept.department_id,
            qualifications="MBBS",
            experience_years=5,
            consultation_fee=Decimal("100.00"),
            is_available=True,
        )
        db.session.add(doc)
        db.session.commit()

        with self.client.session_transaction() as sess:
            sess["user_id"] = doc_user.user_id
            sess["role"] = "doctor"
            sess["_csrf_token"] = "polish-csrf"

        slot_day = (date.today() + timedelta(days=2)).isoformat()
        resp = self.client.post(
            "/doctor/availability/create",
            data={
                "csrf_token": "polish-csrf",
                "slot_date": slot_day,
                "start_time": "10:00",
                "end_time": "10:30",
            },
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 302)
        self.assertTrue(resp.location.endswith("/doctor/dashboard"))

        followed = self.client.post(
            "/doctor/availability/create",
            data={
                "csrf_token": "polish-csrf",
                "slot_date": (date.today() + timedelta(days=3)).isoformat(),
                "start_time": "11:00",
                "end_time": "11:30",
            },
            follow_redirects=True,
        )
        self.assertEqual(followed.status_code, 200)
        self.assertIn(b"Availability window and appointment slots added.", followed.data)
        self.assertNotIn(b"You should be redirected automatically", followed.data)
        self.assertNotIn(b"Phase 2 Prototype", followed.data)
        self.assertNotIn(b"UI Preview", followed.data)


if __name__ == "__main__":
    unittest.main()
