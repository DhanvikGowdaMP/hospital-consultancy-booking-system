"""Read-only-safe final verification script for Phase 3, Task P3.1.

Verifies:
1. .env configuration (without modifying .env or exposing secrets/URLs).
2. Direct PyMySQL connection as generic_hospital_app to generic_hospital_dev.
3. Flask-SQLAlchemy connection via create_app(DevelopmentConfig) and Department ORM query.
4. Exactly 8 approved tables and 7 approved department seed records.
5. Existence, timing, target tables, and guard clauses of all 3 security triggers.
6. Exact least-privilege grants for generic_hospital_app.
7. Default Super Admin trigger enforcement on an existing DSA (or SKIPPED if none exists).
8. Complete automated test suite (reporting passed, failed, and skipped counts).
"""

import getpass
import os
import re
import sys
import unittest
import pymysql
from dotenv import load_dotenv

# Ensure project root is on sys.path when invoked as `python scripts/verify_p31.py`
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

PLACEHOLDER_PASSWORDS = {
    "",
    "your_mysql_password",
    "replace_with_generic_hospital_app_password",
}

EXPECTED_TABLES = {
    "users",
    "departments",
    "patients",
    "doctors",
    "availability",
    "appointments",
    "payments",
    "reviews",
}

EXPECTED_DEPARTMENTS = [
    (1, "Cardiology"),
    (2, "Neurology"),
    (3, "Orthopedics"),
    (4, "Dermatology"),
    (5, "Pediatrics"),
    (6, "General Medicine"),
    (7, "Gynecology"),
]


def record_result(results: list, name: str, status: str, detail: str) -> None:
    """Records and prints a single check outcome (PASS, FAIL, or SKIPPED)."""
    results.append((name, status, detail))
    print(f"  [{status}] {name}: {detail}")


def check_env_configuration(results: list) -> tuple[bool, dict]:
    """Check 1: Load and validate .env configuration without exposing secrets."""
    print("\n" + "=" * 70)
    print("1. Environment Configuration (.env)")
    print("=" * 70)

    env_path = os.path.join(PROJECT_ROOT, ".env")
    if not os.path.isfile(env_path):
        record_result(results, "Environment Configuration", "FAIL", ".env file not found.")
        return False, {}

    load_dotenv(dotenv_path=env_path, override=True)

    host = os.getenv("DB_HOST", "")
    port_raw = os.getenv("DB_PORT", "")
    db_name = os.getenv("DB_NAME", "")
    db_user = os.getenv("DB_USER", "")
    db_password = os.getenv("DB_PASSWORD", "")

    print(f"  DB_HOST     : {host}")
    print(f"  DB_PORT     : {port_raw}")
    print(f"  DB_NAME     : {db_name}")
    print(f"  DB_USER     : {db_user}")
    pwd_configured = bool(db_password) and db_password not in PLACEHOLDER_PASSWORDS
    print(f"  DB_PASSWORD : {'[CONFIGURED]' if pwd_configured else '[NOT CONFIGURED / PLACEHOLDER]'}")

    issues = []
    if not host:
        issues.append("DB_HOST is missing")
    try:
        port = int(port_raw)
    except ValueError:
        issues.append("DB_PORT is not a valid integer")
        port = 3306
    if db_name != "generic_hospital_dev":
        issues.append(f"DB_NAME expected 'generic_hospital_dev', got '{db_name}'")
    if db_user != "generic_hospital_app":
        issues.append(f"DB_USER expected 'generic_hospital_app', got '{db_user}'")
    if not pwd_configured:
        issues.append("DB_PASSWORD is missing or still set to a placeholder")

    if issues:
        record_result(results, "Environment Configuration", "FAIL", "; ".join(issues))
        return False, {}

    record_result(
        results,
        "Environment Configuration",
        "PASS",
        "DB_HOST, DB_PORT, DB_NAME, DB_USER, and DB_PASSWORD are validly configured.",
    )
    return True, {
        "host": host,
        "port": port,
        "db_name": db_name,
        "db_user": db_user,
        "db_password": db_password,
    }


def check_direct_mysql(results: list, cfg: dict):
    """Check 2: Direct PyMySQL connection using generic_hospital_app."""
    print("\n" + "=" * 70)
    print("2. Direct MySQL Connection (PyMySQL)")
    print("=" * 70)

    try:
        conn = pymysql.connect(
            host=cfg["host"],
            port=cfg["port"],
            user=cfg["db_user"],
            password=cfg["db_password"],
            database=cfg["db_name"],
            charset="utf8mb4",
            autocommit=False,
        )
        with conn.cursor() as cur:
            cur.execute("SELECT CURRENT_USER(), DATABASE(), VERSION();")
            current_user, current_db, version = cur.fetchone()
        print(f"  Authenticated User : {current_user}")
        print(f"  Selected Database  : {current_db}")
        print(f"  MySQL Version      : {version}")

        if current_user != "generic_hospital_app@localhost" or current_db != "generic_hospital_dev":
            record_result(
                results,
                "Direct MySQL Connection",
                "FAIL",
                f"Unexpected identity/database: user={current_user}, db={current_db}",
            )
            conn.close()
            return None

        record_result(
            results,
            "Direct MySQL Connection",
            "PASS",
            f"Connected as {current_user} to {current_db} (MySQL {version}).",
        )
        return conn
    except Exception as exc:
        record_result(
            results,
            "Direct MySQL Connection",
            "FAIL",
            f"Connection failed ({type(exc).__name__}).",
        )
        return None


def check_flask_sqlalchemy(results: list) -> None:
    """Check 3: Flask-SQLAlchemy connection using create_app(DevelopmentConfig)."""
    print("\n" + "=" * 70)
    print("3. Flask-SQLAlchemy Connection (DevelopmentConfig)")
    print("=" * 70)

    try:
        from app import create_app
        from app.config import DevelopmentConfig
        from app.extensions import db
        from app.models import Department

        flask_app = create_app(DevelopmentConfig)
        with flask_app.app_context():
            row = db.session.execute(db.text("SELECT CURRENT_USER(), DATABASE()")).fetchone()
            departments = Department.query.order_by(Department.department_id.asc()).all()
            db.session.remove()
            db.engine.dispose()

        if not row or row[0] != "generic_hospital_app@localhost" or row[1] != "generic_hospital_dev":
            record_result(
                results,
                "Flask-SQLAlchemy Connection",
                "FAIL",
                f"Unexpected session context: {row}",
            )
            return

        if len(departments) != 7:
            record_result(
                results,
                "Flask-SQLAlchemy Connection",
                "FAIL",
                f"Department ORM query returned {len(departments)} rows, expected 7.",
            )
            return

        record_result(
            results,
            "Flask-SQLAlchemy Connection",
            "PASS",
            f"db.session connected as {row[0]} to {row[1]}; Department ORM returned {len(departments)} rows.",
        )
    except Exception as exc:
        record_result(
            results,
            "Flask-SQLAlchemy Connection",
            "FAIL",
            f"Flask-SQLAlchemy check failed ({type(exc).__name__}: {exc}).",
        )


def check_schema_and_seeds(results: list, conn) -> None:
    """Check 4: Verify 8 approved tables and 7 approved department records."""
    print("\n" + "=" * 70)
    print("4. Database Schema & Department Seeds")
    print("=" * 70)

    try:
        with conn.cursor() as cur:
            cur.execute("SHOW FULL TABLES WHERE Table_type = 'BASE TABLE';")
            tables = {row[0] for row in cur.fetchall()}
            print(f"  Base Tables ({len(tables)}): {sorted(tables)}")

            if tables != EXPECTED_TABLES:
                missing = sorted(EXPECTED_TABLES - tables)
                extra = sorted(tables - EXPECTED_TABLES)
                record_result(
                    results,
                    "Database Schema (8 Tables)",
                    "FAIL",
                    f"Table mismatch. Missing={missing}, Extra={extra}",
                )
            else:
                record_result(
                    results,
                    "Database Schema (8 Tables)",
                    "PASS",
                    "All 8 approved base tables present.",
                )

            cur.execute(
                "SELECT department_id, name, description, status "
                "FROM departments ORDER BY department_id ASC;"
            )
            dept_rows = cur.fetchall()
            print(f"  Departments ({len(dept_rows)}):")
            for dept_id, name, desc, status in dept_rows:
                print(f"    - department_id={dept_id}, name={name}, description={desc}, status={status}")

            if len(dept_rows) != 7:
                record_result(
                    results,
                    "Department Seed Records (7)",
                    "FAIL",
                    f"Expected 7 departments, found {len(dept_rows)}.",
                )
                return

            seed_errors = []
            for (exp_id, exp_name), (act_id, act_name, act_desc, act_status) in zip(
                EXPECTED_DEPARTMENTS, dept_rows
            ):
                if act_id != exp_id or act_name != exp_name:
                    seed_errors.append(f"expected ({exp_id}, {exp_name}), got ({act_id}, {act_name})")
                if act_desc is not None:
                    seed_errors.append(f"department '{act_name}' description is not NULL")
                if act_status != "active":
                    seed_errors.append(f"department '{act_name}' status is '{act_status}', expected 'active'")

            if seed_errors:
                record_result(
                    results,
                    "Department Seed Records (7)",
                    "FAIL",
                    "; ".join(seed_errors),
                )
            else:
                record_result(
                    results,
                    "Department Seed Records (7)",
                    "PASS",
                    "All 7 approved departments verified with NULL descriptions and active status.",
                )
    except Exception as exc:
        record_result(results, "Database Schema & Seeds", "FAIL", f"Query error: {exc}")


def prompt_dba_credentials() -> tuple[str, str] | None:
    """Optionally prompts for read-only DBA credentials using hidden password input."""
    if not sys.stdin or not sys.stdin.isatty():
        return None

    try:
        answer = input(
            "\nOptional: Supply DBA credentials for read-only trigger metadata check? [y/N]: "
        ).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return None

    if answer not in {"y", "yes"}:
        return None

    try:
        dba_user = input("Enter DBA MySQL user (default: root): ").strip() or "root"
        dba_password = getpass.getpass("Enter DBA MySQL password: ")
    except (EOFError, KeyboardInterrupt):
        return None

    return dba_user, dba_password


def check_security_triggers(results: list, cfg: dict, dba_creds: tuple[str, str] | None) -> None:
    """Check 5: Verify existence, timing, target tables, and guard conditions of all 3 triggers
    using an optional read-only DBA connection (generic_hospital_app lacks TRIGGER privilege).
    """
    print("\n" + "=" * 70)
    print("5. Security Triggers (Read-Only DBA Metadata Check)")
    print("=" * 70)

    if dba_creds is None:
        record_result(
            results,
            "Security Triggers (3)",
            "SKIPPED",
            "SKIPPED – DBA credentials not supplied (generic_hospital_app intentionally lacks TRIGGER privilege).",
        )
        return

    dba_user, dba_password = dba_creds
    expected_specs = {
        "trg_protect_dsa_delete": {
            "timing": "BEFORE",
            "event": "DELETE",
            "table": "users",
            "fragments": ["OLD.admin_role = 'default_super_admin'", "SQLSTATE '45000'"],
        },
        "trg_protect_dsa_update": {
            "timing": "BEFORE",
            "event": "UPDATE",
            "table": "users",
            "fragments": [
                "OLD.admin_role = 'default_super_admin'",
                "CURRENT_USER() = 'generic_hospital_app@localhost'",
                "OLD.password_hash <> NEW.password_hash",
                "OLD.email <> NEW.email",
                "SQLSTATE '45000'",
            ],
        },
        "trg_protect_completed_appointment": {
            "timing": "BEFORE",
            "event": "UPDATE",
            "table": "appointments",
            "fragments": [
                "OLD.status = 'completed'",
                "OLD.availability_id <> NEW.availability_id",
                "OLD.appointment_date <> NEW.appointment_date",
                "SQLSTATE '45000'",
            ],
        },
    }

    dba_conn = None
    try:
        dba_conn = pymysql.connect(
            host=cfg["host"],
            port=cfg["port"],
            user=dba_user,
            password=dba_password,
            database=cfg["db_name"],
            charset="utf8mb4",
            autocommit=False,
        )
        with dba_conn.cursor() as cur:
            cur.execute(
                """
                SELECT TRIGGER_NAME, ACTION_TIMING, EVENT_MANIPULATION,
                       EVENT_OBJECT_TABLE, ACTION_STATEMENT
                FROM information_schema.TRIGGERS
                WHERE TRIGGER_SCHEMA = 'generic_hospital_dev';
                """
            )
            rows = cur.fetchall()
            dba_conn.rollback()

        found = {
            r[0]: {
                "timing": r[1],
                "event": r[2],
                "table": r[3],
                "statement": r[4] or "",
            }
            for r in rows
        }

        issues = []
        for trg_name, spec in expected_specs.items():
            if trg_name not in found:
                issues.append(f"missing {trg_name}")
                continue
            actual = found[trg_name]
            print(f"  - {trg_name}: {actual['timing']} {actual['event']} ON {actual['table']}")
            if (
                actual["timing"] != spec["timing"]
                or actual["event"] != spec["event"]
                or actual["table"] != spec["table"]
            ):
                issues.append(
                    f"{trg_name} metadata mismatch: {actual['timing']} {actual['event']} ON {actual['table']}"
                )
            for frag in spec["fragments"]:
                if frag not in actual["statement"]:
                    issues.append(f"{trg_name} missing expected condition '{frag}'")

        if issues:
            record_result(results, "Security Triggers (3)", "FAIL", "; ".join(issues))
        else:
            record_result(
                results,
                "Security Triggers (3)",
                "PASS",
                "All 3 triggers verified via read-only DBA check with expected timing, target tables, and security conditions.",
            )
    except Exception as exc:
        record_result(
            results,
            "Security Triggers (3)",
            "FAIL",
            f"DBA trigger metadata check error ({type(exc).__name__}).",
        )
    finally:
        if dba_conn is not None:
            try:
                dba_conn.rollback()
            finally:
                dba_conn.close()


def check_application_privileges(results: list, conn) -> None:
    """Check 6: Verify exact least-privilege grants for generic_hospital_app."""
    print("\n" + "=" * 70)
    print("6. Application Account Privileges")
    print("=" * 70)

    expected_grants = {
        "GRANT USAGE ON *.* TO generic_hospital_app@localhost",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON generic_hospital_dev.* TO generic_hospital_app@localhost",
    }

    try:
        with conn.cursor() as cur:
            cur.execute("SHOW GRANTS FOR CURRENT_USER();")
            raw_grants = [row[0].strip() for row in cur.fetchall()]
            normalized_grants = [re.sub(r'[`"]', "", re.sub(r"\s+", " ", g)) for g in raw_grants]
            for g in normalized_grants:
                print(f"  - {g}")

            if set(normalized_grants) != expected_grants or len(normalized_grants) != 2:
                record_result(
                    results,
                    "Application Account Privileges",
                    "FAIL",
                    f"Unexpected SHOW GRANTS output: {normalized_grants}",
                )
                return

            if any("WITH GRANT OPTION" in g.upper() for g in raw_grants):
                record_result(
                    results,
                    "Application Account Privileges",
                    "FAIL",
                    "WITH GRANT OPTION is present.",
                )
                return

            cur.execute(
                """
                SELECT PRIVILEGE_TYPE
                FROM information_schema.user_privileges
                WHERE GRANTEE = "'generic_hospital_app'@'localhost'";
                """
            )
            global_privs = {r[0].upper() for r in cur.fetchall()}
            if global_privs != {"USAGE"}:
                record_result(
                    results,
                    "Application Account Privileges",
                    "FAIL",
                    f"Unexpected global privileges: {sorted(global_privs)}",
                )
                return

            cur.execute(
                """
                SELECT TABLE_SCHEMA, PRIVILEGE_TYPE
                FROM information_schema.schema_privileges
                WHERE GRANTEE = "'generic_hospital_app'@'localhost'";
                """
            )
            schema_privs = cur.fetchall()
            schemas = {s for s, _ in schema_privs}
            privs = {p.upper() for _, p in schema_privs}
            if schemas != {"generic_hospital_dev"} or privs != {"SELECT", "INSERT", "UPDATE", "DELETE"}:
                record_result(
                    results,
                    "Application Account Privileges",
                    "FAIL",
                    f"Unexpected schema privileges: {schema_privs}",
                )
                return

            for meta_table in ("table_privileges", "column_privileges"):
                cur.execute(
                    f"""
                    SELECT COUNT(*)
                    FROM information_schema.{meta_table}
                    WHERE GRANTEE = "'generic_hospital_app'@'localhost'";
                    """
                )
                count = cur.fetchone()[0]
                if count != 0:
                    record_result(
                        results,
                        "Application Account Privileges",
                        "FAIL",
                        f"Unexpected rows in information_schema.{meta_table}: count={count}",
                    )
                    return

        record_result(
            results,
            "Application Account Privileges",
            "PASS",
            "Strictly SELECT, INSERT, UPDATE, DELETE on generic_hospital_dev.* with no extra privileges.",
        )
    except Exception as exc:
        record_result(results, "Application Account Privileges", "FAIL", f"Privilege check error: {exc}")


def check_dsa_protection(results: list, cfg: dict) -> None:
    """Check 7: Verify DSA protection on an existing DSA without creating/modifying records."""
    print("\n" + "=" * 70)
    print("7. Default Super Admin Protection (Non-Destructive)")
    print("=" * 70)

    conn = None
    try:
        conn = pymysql.connect(
            host=cfg["host"],
            port=cfg["port"],
            user=cfg["db_user"],
            password=cfg["db_password"],
            database=cfg["db_name"],
            charset="utf8mb4",
            autocommit=False,
        )
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT user_id, email, role, admin_role, status, default_sa_marker
                FROM users
                WHERE role = 'admin' AND admin_role = 'default_super_admin';
                """
            )
            dsa = cur.fetchone()

            if not dsa:
                print("  No existing Default Super Admin found in users table.")
                record_result(
                    results,
                    "DSA Protection (Live Enforcement)",
                    "SKIPPED",
                    "No existing Default Super Admin record exists (not bootstrapped; no temporary user created).",
                )
                return

            dsa_user_id = dsa[0]
            print(
                f"  Found existing DSA: user_id={dsa[0]}, role={dsa[2]}, "
                f"admin_role={dsa[3]}, status={dsa[4]}, default_sa_marker={dsa[5]}"
            )

            tests = [
                (
                    "DSA Password Update Block",
                    "UPDATE users SET password_hash = %s WHERE user_id = %s;",
                    ("__verify_p31_blocked_hash__", dsa_user_id),
                    "Runtime application account cannot modify Default Super Admin password",
                ),
                (
                    "DSA Email Update Block",
                    "UPDATE users SET email = %s WHERE user_id = %s;",
                    ("blocked_verify_p31@invalid.local", dsa_user_id),
                    "Runtime application account cannot modify Default Super Admin email",
                ),
                (
                    "DSA Delete Block",
                    "DELETE FROM users WHERE user_id = %s;",
                    (dsa_user_id,),
                    "Deletion of the Default Super Admin is strictly prohibited",
                ),
            ]

            for test_name, sql, params, expected_msg in tests:
                try:
                    cur.execute(sql, params)
                    conn.rollback()
                    record_result(
                        results,
                        test_name,
                        "FAIL",
                        "Statement was not blocked by trigger; rolled back.",
                    )
                except pymysql.err.OperationalError as exc:
                    conn.rollback()
                    err_code = exc.args[0] if exc.args else None
                    err_msg = str(exc)
                    if err_code == 1644 and expected_msg in err_msg:
                        record_result(results, test_name, "PASS", f"Blocked with SQLSTATE 45000: {err_msg}")
                    else:
                        record_result(results, test_name, "FAIL", f"Unexpected OperationalError: {err_msg}")
    except Exception as exc:
        if conn:
            conn.rollback()
        record_result(results, "DSA Protection (Live Enforcement)", "FAIL", f"Error during check: {exc}")
    finally:
        if conn:
            try:
                conn.rollback()
            finally:
                conn.close()


def check_automated_tests(results: list) -> None:
    """Check 8: Run the complete automated test suite and report passed, failed, skipped."""
    print("\n" + "=" * 70)
    print("8. Automated Test Suite")
    print("=" * 70)

    suite = unittest.TestLoader().discover(os.path.join(PROJECT_ROOT, "tests"))
    runner = unittest.TextTestRunner(verbosity=2)
    test_result = runner.run(suite)

    total = test_result.testsRun
    failed = len(test_result.failures) + len(test_result.errors)
    skipped = len(test_result.skipped)
    passed = total - failed - skipped

    summary = f"total={total}, passed={passed}, failed={failed}, skipped={skipped}"
    if test_result.wasSuccessful():
        record_result(results, "Automated Test Suite", "PASS", summary)
    else:
        record_result(results, "Automated Test Suite", "FAIL", summary)


def main() -> int:
    results = []
    env_ok, cfg = check_env_configuration(results)

    conn = None
    if env_ok:
        conn = check_direct_mysql(results, cfg)
        check_flask_sqlalchemy(results)
        if conn is not None:
            check_schema_and_seeds(results, conn)
            check_application_privileges(results, conn)
            conn.close()
            dba_creds = prompt_dba_credentials()
            check_security_triggers(results, cfg, dba_creds)
            check_dsa_protection(results, cfg)
        else:
            record_result(results, "Database Schema (8 Tables)", "SKIPPED", "Direct MySQL connection unavailable.")
            record_result(results, "Department Seed Records (7)", "SKIPPED", "Direct MySQL connection unavailable.")
            record_result(results, "Security Triggers (3)", "SKIPPED", "Direct MySQL connection unavailable.")
            record_result(results, "Application Account Privileges", "SKIPPED", "Direct MySQL connection unavailable.")
            record_result(results, "DSA Protection (Live Enforcement)", "SKIPPED", "Direct MySQL connection unavailable.")
    else:
        record_result(results, "Direct MySQL Connection", "SKIPPED", ".env configuration invalid.")
        record_result(results, "Flask-SQLAlchemy Connection", "SKIPPED", ".env configuration invalid.")
        record_result(results, "Database Schema (8 Tables)", "SKIPPED", ".env configuration invalid.")
        record_result(results, "Department Seed Records (7)", "SKIPPED", ".env configuration invalid.")
        record_result(results, "Security Triggers (3)", "SKIPPED", ".env configuration invalid.")
        record_result(results, "Application Account Privileges", "SKIPPED", ".env configuration invalid.")
        record_result(results, "DSA Protection (Live Enforcement)", "SKIPPED", ".env configuration invalid.")

    check_automated_tests(results)

    print("\n" + "=" * 70)
    print("P3.1 FINAL VERIFICATION SUMMARY")
    print("=" * 70)
    for name, status, detail in results:
        print(f"  [{status:7s}] {name} -> {detail}")

    has_failure = any(status == "FAIL" for _, status, _ in results)
    return 1 if has_failure else 0


if __name__ == "__main__":
    sys.exit(main())
