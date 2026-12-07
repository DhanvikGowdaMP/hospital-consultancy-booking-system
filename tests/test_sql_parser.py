import unittest
import re


def robust_split_sql(sql_content: str) -> list[str]:
    """Robust SQL statement parser.

    1. Strips block comments (/* ... */)
    2. Strips line comments (-- ...)
    3. Splits on semicolons strictly outside of quotes and backticks
    """
    cleaned = re.sub(r"/\*.*?\*/", "", sql_content, flags=re.DOTALL)
    lines = [re.sub(r"--.*$", "", line) for line in cleaned.splitlines()]
    no_comments = "\n".join(lines)

    statements = []
    current = []
    in_single_quote = False
    in_double_quote = False
    in_backtick = False

    i = 0
    n = len(no_comments)
    while i < n:
        ch = no_comments[i]
        if ch == "\\" and i + 1 < n and (in_single_quote or in_double_quote):
            current.append(ch)
            current.append(no_comments[i + 1])
            i += 2
            continue

        if ch == "'" and not in_double_quote and not in_backtick:
            in_single_quote = not in_single_quote
        elif ch == '"' and not in_single_quote and not in_backtick:
            in_double_quote = not in_double_quote
        elif ch == "`" and not in_single_quote and not in_double_quote:
            in_backtick = not in_backtick
        elif ch == ";" and not in_single_quote and not in_double_quote and not in_backtick:
            stmt = "".join(current).strip()
            if stmt:
                statements.append(stmt)
            current = []
            i += 1
            continue

        current.append(ch)
        i += 1

    remainder = "".join(current).strip()
    if remainder:
        statements.append(remainder)

    return statements


class SqlParserTestCase(unittest.TestCase):
    def test_schema_sql_parsing(self):
        with open("scripts/schema.sql", "r", encoding="utf-8") as f:
            content = f.read()

        statements = robust_split_sql(content)
        # Should be 14 complete statements including P3.7 appointment_slots and P3.9 notifications tables
        self.assertEqual(len(statements), 14)

        # Verify statements start with expected keywords
        expected_prefixes = [
            "CREATE DATABASE IF NOT EXISTS generic_hospital_dev",
            "USE generic_hospital_dev",
            "CREATE TABLE IF NOT EXISTS users",
            "CREATE TABLE IF NOT EXISTS departments",
            "CREATE TABLE IF NOT EXISTS patients",
            "CREATE TABLE IF NOT EXISTS doctors",
            "CREATE TABLE IF NOT EXISTS availability",
            "CREATE TABLE IF NOT EXISTS appointment_slots",
            "CREATE TABLE IF NOT EXISTS appointments",
            "CREATE TABLE IF NOT EXISTS payments",
            "CREATE TABLE IF NOT EXISTS reviews",
            "CREATE TABLE IF NOT EXISTS notifications",
            "CREATE TABLE IF NOT EXISTS notification_email_deliveries",
            "INSERT INTO departments",
        ]
        for idx, prefix in enumerate(expected_prefixes):
            self.assertTrue(
                statements[idx].startswith(prefix),
                f"Statement {idx+1} does not start with {prefix}: {statements[idx][:50]}"
            )

        # Verify appointments table statement is complete and ends with ENGINE=InnoDB
        appt_stmt = statements[8]
        self.assertIn("CREATE TABLE IF NOT EXISTS appointments", appt_stmt)
        self.assertIn("active_slot_id INT GENERATED ALWAYS AS", appt_stmt)
        self.assertIn("UNIQUE KEY uq_active_slot (active_slot_id)", appt_stmt)
        self.assertTrue(appt_stmt.endswith("COLLATE=utf8mb4_unicode_ci"))


if __name__ == "__main__":
    unittest.main()
