import unittest
from unittest.mock import MagicMock
from scripts.provision_db import validate_password_policy, verify_application_grants


class ProvisioningSecurityTestCase(unittest.TestCase):
    """Tests password policy validation and provisioning safety rules."""

    def test_password_policy_enforcement(self):
        # Too short (< 16 chars)
        with self.assertRaises(ValueError):
            validate_password_policy("Short1!Aa")

        # Contains whitespace
        with self.assertRaises(ValueError):
            validate_password_policy("Invalid Password With Space 123!")

        # Missing symbols
        with self.assertRaises(ValueError):
            validate_password_policy("NoSymbolsAllowed123456789")

        # Missing uppercase
        with self.assertRaises(ValueError):
            validate_password_policy("nouppercasehere12345!@#")

        # Missing lowercase
        with self.assertRaises(ValueError):
            validate_password_policy("NOLOWERCASEHERE12345!@#")

        # Missing digits
        with self.assertRaises(ValueError):
            validate_password_policy("NoDigitsHereAtAll!@#$Abc")

        # Valid strong password
        try:
            validate_password_policy("ValidSecure_Password_2026!#$")
        except ValueError:
            self.fail("validate_password_policy raised ValueError on a valid strong password.")

    def test_grant_verification_pass(self):
        """Verify that verify_application_grants passes when grants match exact DML spec."""
        mock_cursor = MagicMock()
        mock_cursor.fetchall.side_effect = [
            # 1. SHOW GRANTS
            [
                ("GRANT USAGE ON *.* TO `generic_hospital_app`@`localhost`",),
                ("GRANT SELECT, INSERT, UPDATE, DELETE ON `generic_hospital_dev`.* TO `generic_hospital_app`@`localhost`",),
            ],
            # 2. information_schema.user_privileges
            [("USAGE",)],
            # 3. information_schema.schema_privileges
            [
                ("generic_hospital_dev", "SELECT"),
                ("generic_hospital_dev", "INSERT"),
                ("generic_hospital_dev", "UPDATE"),
                ("generic_hospital_dev", "DELETE"),
            ],
        ]
        mock_cursor.fetchone.side_effect = [
            (0,),  # table_privileges count
            (0,),  # column_privileges count
            (0,),  # mysql.procs_priv count
            (0,),  # mysql.role_edges count
        ]

        try:
            verify_application_grants(mock_cursor)
        except AssertionError as e:
            self.fail(f"verify_application_grants raised unexpected AssertionError: {e}")

    def test_grant_verification_fails_on_extra_grant(self):
        """Verify that verify_application_grants rejects extra privileges (e.g. DROP)."""
        mock_cursor = MagicMock()
        mock_cursor.fetchall.return_value = [
            ("GRANT USAGE ON *.* TO `generic_hospital_app`@`localhost`",),
            ("GRANT SELECT, INSERT, UPDATE, DELETE, DROP ON `generic_hospital_dev`.* TO `generic_hospital_app`@`localhost`",),
        ]
        with self.assertRaises(AssertionError):
            verify_application_grants(mock_cursor)


if __name__ == "__main__":
    unittest.main()
