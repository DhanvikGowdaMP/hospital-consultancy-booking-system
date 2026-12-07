import unittest
from app import create_app
from app.config import TestingConfig


class BasicTestCase(unittest.TestCase):
    """Basic test case to verify application factory and health route."""

    def setUp(self):
        self.app = create_app(TestingConfig)
        self.client = self.app.test_client()

    def test_welcome_page(self):
        """Test GET / returns 200 OK and contains welcome text."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Generic Hospital", response.data)
        self.assertIn(b"Operational", response.data)

    def test_accessibility_skip_link_and_main_anchor(self):
        """Test base layout contains accessible skip-to-main-content link and main-content id."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Skip to main content", response.data)
        self.assertIn(b'id="main-content"', response.data)

    def test_all_nine_routes_accessibility(self):
        """Test public routes return 200 OK and protected dashboards require authentication."""
        public_routes = [
            "/",
            "/auth/portal",
            "/auth/login?role=patient",
            "/auth/login?role=doctor",
            "/auth/login?role=admin",
            "/auth/register",
        ]
        for route in public_routes:
            res = self.client.get(route)
            self.assertEqual(res.status_code, 200, f"Route {route} failed with status {res.status_code}")

        protected_routes = [
            "/patient/dashboard",
            "/doctor/dashboard",
            "/admin/dashboard",
        ]
        for route in protected_routes:
            res = self.client.get(route)
            self.assertEqual(res.status_code, 302, f"Protected route {route} should redirect unauthenticated users")


if __name__ == "__main__":
    unittest.main()
