"""Database provisioning and privilege audit utility for generic_hospital_dev.

This utility runs with administrative/DBA credentials to:
1. Validate policy on generic_hospital_app credentials locally before any action.
2. Create generic_hospital_dev database with utf8mb4 encoding.
3. Provision/synchronize generic_hospital_app account idempotently.
4. Enforce least privilege (REVOKE ALL + GRANT SELECT, INSERT, UPDATE, DELETE).
5. Exhaustively verify grants and metadata tables.
6. Apply schema.sql and create database-level security triggers.
"""

import getpass
import os
import re
import sys
import pymysql


def validate_password_policy(password: str) -> None:
    """Validates that password meets length and complexity requirements."""
    if not password or len(password) < 16:
        raise ValueError("Password policy violation: Must be at least 16 characters in length.")
    if any(c.isspace() for c in password):
        raise ValueError("Password policy violation: Whitespace characters are prohibited.")
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)
    if not (has_upper and has_lower and has_digit and has_symbol):
        raise ValueError(
            "Password policy violation: Must include uppercase, lowercase, digits, and symbols."
        )


def verify_application_grants(cursor) -> None:
    """
    Exhaustively verifies that 'generic_hospital_app'@'localhost' has strictly
    SELECT, INSERT, UPDATE, DELETE on generic_hospital_dev.* and zero other privileges.
    Executed strictly via the DBA administrative connection.
    """
    cursor.execute("SHOW GRANTS FOR 'generic_hospital_app'@'localhost';")
    raw_grants = [row[0].strip() for row in cursor.fetchall()]

    # Normalize whitespace and backticks for exact matching
    normalized_grants = [re.sub(r'[`"]', '', re.sub(r'\s+', ' ', g)) for g in raw_grants]

    expected_grant_1 = "GRANT USAGE ON *.* TO generic_hospital_app@localhost"
    expected_grant_2 = "GRANT SELECT, INSERT, UPDATE, DELETE ON generic_hospital_dev.* TO generic_hospital_app@localhost"

    if len(normalized_grants) != 2:
        raise AssertionError(
            f"Exact grant verification failed. Expected exactly 2 grant lines, found {len(normalized_grants)}: {normalized_grants}"
        )

    for g in normalized_grants:
        if g not in (expected_grant_1, expected_grant_2):
            raise AssertionError(f"Unexpected grant detected: '{g}'. Expected only exact approved grants.")

    # Explicitly reject WITH GRANT OPTION
    for raw in raw_grants:
        if "WITH GRANT OPTION" in raw.upper():
            raise AssertionError("Security violation: 'WITH GRANT OPTION' detected on application account.")

    # Verify global privileges in information_schema.user_privileges
    cursor.execute("""
        SELECT PRIVILEGE_TYPE 
        FROM information_schema.user_privileges 
        WHERE GRANTEE = \"'generic_hospital_app'@'localhost'\";
    """)
    global_privs = [row[0].upper() for row in cursor.fetchall()]
    unexpected_global = [p for p in global_privs if p != "USAGE"]
    if unexpected_global:
        raise AssertionError(f"Security violation: Unexpected global privileges detected: {unexpected_global}")

    # Verify schema-level privileges in information_schema.schema_privileges
    cursor.execute("""
        SELECT TABLE_SCHEMA, PRIVILEGE_TYPE 
        FROM information_schema.schema_privileges 
        WHERE GRANTEE = \"'generic_hospital_app'@'localhost'\";
    """)
    schema_privs = cursor.fetchall()
    allowed_privs = {"SELECT", "INSERT", "UPDATE", "DELETE"}

    for schema, priv in schema_privs:
        if schema != "generic_hospital_dev":
            raise AssertionError(f"Security violation: Access to unauthorized schema '{schema}' detected.")
        if priv.upper() not in allowed_privs:
            raise AssertionError(f"Security violation: Unauthorized privilege '{priv}' on schema '{schema}'.")

    if len(schema_privs) != 4:
        raise AssertionError(f"Expected exactly 4 schema privileges (SELECT, INSERT, UPDATE, DELETE), found: {schema_privs}")

    # Verify NO table-level or column-level grants exist in information_schema
    for meta_table in ("table_privileges", "column_privileges"):
        cursor.execute(f"""
            SELECT COUNT(*) 
            FROM information_schema.{meta_table} 
            WHERE GRANTEE = \"'generic_hospital_app'@'localhost'\";
        """)
        count = cursor.fetchone()[0]
        if count != 0:
            raise AssertionError(f"Security violation: Unexpected entries in information_schema.{meta_table}: count={count}")

    # Verify NO stored routine privileges exist in mysql.procs_priv
    cursor.execute("""
        SELECT COUNT(*) 
        FROM mysql.procs_priv 
        WHERE User = 'generic_hospital_app' AND Host = 'localhost';
    """)
    proc_count = cursor.fetchone()[0]
    if proc_count != 0:
        raise AssertionError(f"Security violation: Unexpected entries in mysql.procs_priv: count={proc_count}")

    # Verify NO granted roles exist
    cursor.execute("""
        SELECT COUNT(*) 
        FROM mysql.role_edges 
        WHERE TO_USER = 'generic_hospital_app' AND TO_HOST = 'localhost';
    """)
    role_count = cursor.fetchone()[0]
    if role_count != 0:
        raise AssertionError(f"Security violation: Unexpected role grants detected: count={role_count}")


def create_security_triggers(cursor) -> None:
    """Creates the mandatory Default Super Admin and Completed Appointment triggers."""
    # 1. DSA Delete Protection Trigger
    cursor.execute("DROP TRIGGER IF EXISTS trg_protect_dsa_delete;")
    cursor.execute("""
        CREATE TRIGGER trg_protect_dsa_delete
        BEFORE DELETE ON users
        FOR EACH ROW
        BEGIN
          IF OLD.admin_role = 'default_super_admin' THEN
            SIGNAL SQLSTATE '45000'
              SET MESSAGE_TEXT = 'Security Violation: Deletion of the Default Super Admin is strictly prohibited.';
          END IF;
        END;
    """)

    # 2. DSA Identity and Credential Protection Trigger (Zero-Downtime, CURRENT_USER aware)
    cursor.execute("DROP TRIGGER IF EXISTS trg_protect_dsa_update;")
    cursor.execute("""
        CREATE TRIGGER trg_protect_dsa_update
        BEFORE UPDATE ON users
        FOR EACH ROW
        BEGIN
          -- Common Invariants for ALL users (including DBA)
          IF OLD.admin_role = 'default_super_admin' AND (NEW.admin_role IS NULL OR NEW.admin_role <> 'default_super_admin') THEN
            SIGNAL SQLSTATE '45000'
              SET MESSAGE_TEXT = 'Security Violation: Demoting or removing the Default Super Admin role is strictly prohibited.';
          END IF;

          IF OLD.admin_role = 'default_super_admin' AND NEW.role <> 'admin' THEN
            SIGNAL SQLSTATE '45000'
              SET MESSAGE_TEXT = 'Security Violation: The Default Super Admin base role must remain admin.';
          END IF;

          IF OLD.admin_role = 'default_super_admin' AND NEW.status <> 'active' THEN
            SIGNAL SQLSTATE '45000'
              SET MESSAGE_TEXT = 'Security Violation: Deactivating or suspending the Default Super Admin is strictly prohibited.';
          END IF;

          IF OLD.admin_role = 'default_super_admin' AND OLD.user_id <> NEW.user_id THEN
            SIGNAL SQLSTATE '45000'
              SET MESSAGE_TEXT = 'Security Violation: Altering the Default Super Admin primary key is prohibited.';
          END IF;

          -- Credential & Identity Lockdown for Runtime Application User
          IF CURRENT_USER() = 'generic_hospital_app@localhost' THEN
            IF OLD.admin_role = 'default_super_admin' AND OLD.password_hash <> NEW.password_hash THEN
              SIGNAL SQLSTATE '45000'
                SET MESSAGE_TEXT = 'Security Violation: Runtime application account cannot modify Default Super Admin password.';
            END IF;

            IF OLD.admin_role = 'default_super_admin' AND OLD.email <> NEW.email THEN
              SIGNAL SQLSTATE '45000'
                SET MESSAGE_TEXT = 'Security Violation: Runtime application account cannot modify Default Super Admin email.';
            END IF;
          END IF;
        END;
    """)

    # 3. Completed Appointment Protection Trigger
    cursor.execute("DROP TRIGGER IF EXISTS trg_protect_completed_appointment;")
    cursor.execute("""
        CREATE TRIGGER trg_protect_completed_appointment
        BEFORE UPDATE ON appointments
        FOR EACH ROW
        BEGIN
          IF OLD.status = 'completed' AND NEW.status <> 'completed' THEN
            SIGNAL SQLSTATE '45000'
              SET MESSAGE_TEXT = 'Security Violation: Completed appointments are terminal and cannot be transitioned to any other status.';
          END IF;

          IF OLD.status = 'completed' AND (OLD.availability_id <> NEW.availability_id OR OLD.appointment_date <> NEW.appointment_date) THEN
            SIGNAL SQLSTATE '45000'
              SET MESSAGE_TEXT = 'Security Violation: Slot association for completed appointments cannot be modified.';
          END IF;
        END;
    """)


def split_sql_statements(sql_content: str) -> list[str]:
    """
    Robustly parses SQL content into individual executable statements:
    1. Strips block comments (/* ... */)
    2. Strips line comments (-- ...)
    3. Splits on semicolons strictly outside quotes and backticks
    """
    cleaned = re.sub(r"/\*.*?\*/", "", sql_content, flags=re.DOTALL)
    lines = [re.sub(r"--.*$", "", line) for line in cleaned.splitlines()]
    no_comments = "\n".join(lines)

    statements = []
    current = []
    in_single = False
    in_double = False
    in_backtick = False

    i = 0
    n = len(no_comments)
    while i < n:
        ch = no_comments[i]
        if ch == "\\" and i + 1 < n and (in_single or in_double):
            current.append(ch)
            current.append(no_comments[i + 1])
            i += 2
            continue

        if ch == "'" and not in_double and not in_backtick:
            in_single = not in_single
        elif ch == '"' and not in_single and not in_backtick:
            in_double = not in_double
        elif ch == "`" and not in_single and not in_double:
            in_backtick = not in_backtick
        elif ch == ";" and not in_single and not in_double and not in_backtick:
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


def execute_schema_sql(cursor, sql_path: str) -> None:
    """Executes schema statements from an external SQL file with diagnostic logging."""
    with open(sql_path, "r", encoding="utf-8") as f:
        sql_content = f.read()

    statements = split_sql_statements(sql_content)
    print(f"[+] Found {len(statements)} executable statements in schema.sql.")

    for idx, stmt in enumerate(statements, 1):
        first_line = stmt.splitlines()[0] if stmt.splitlines() else "EMPTY"
        print(f"    [{idx}/{len(statements)}] Executing: {first_line[:65]}...")
        try:
            cursor.execute(stmt)
        except Exception as exc:
            print(f"[-] Execution failed on Statement #{idx} (length {len(stmt)}, {len(stmt.splitlines())} lines):")
            for line_num, l in enumerate(stmt.splitlines(), 1):
                print(f"        {line_num:2d}: {l}")
            raise exc


def run_provisioning(dba_user: str, dba_password: str, app_password: str, host: str = "localhost", port: int = 3306) -> bool:
    """Executes the complete provisioning sequence."""
    validate_password_policy(app_password)

    conn = pymysql.connect(
        host=host,
        port=port,
        user=dba_user,
        password=dba_password,
        autocommit=True
    )

    try:
        with conn.cursor() as cursor:
            print("[+] Step 1: Creating database generic_hospital_dev...")
            cursor.execute("CREATE DATABASE IF NOT EXISTS generic_hospital_dev CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")

            print("[+] Step 2: Provisioning generic_hospital_app user safely...")
            cursor.execute("CREATE USER IF NOT EXISTS 'generic_hospital_app'@'localhost';")
            # Parameterized driver execution prevents injection and handles special characters
            cursor.execute("ALTER USER 'generic_hospital_app'@'localhost' IDENTIFIED BY %s;", (app_password,))

            print("[+] Step 3: Configuring least-privilege permissions...")
            cursor.execute("REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'generic_hospital_app'@'localhost';")
            cursor.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON generic_hospital_dev.* TO 'generic_hospital_app'@'localhost';")
            cursor.execute("FLUSH PRIVILEGES;")

            print("[+] Step 4: Exhaustively verifying application account grants...")
            verify_application_grants(cursor)

            print("[+] Step 5: Applying schema DDL and department seeds...")
            schema_file = os.path.join(os.path.dirname(__file__), "schema.sql")
            execute_schema_sql(cursor, schema_file)

            print("[+] Step 6: Installing mandatory database triggers...")
            create_security_triggers(cursor)

            print("[+] Provisioning completed successfully.")
            return True
    finally:
        conn.close()


if __name__ == "__main__":
    print("=== Generic Hospital - Database Provisioning Utility ===")
    dba_user_input = input("Enter administrative MySQL user (e.g., root): ").strip() or "root"
    dba_pwd_input = getpass.getpass("Enter administrative MySQL password: ")
    app_pwd_input = getpass.getpass("Enter new password for generic_hospital_app (min 16 chars): ")
    app_pwd_confirm = getpass.getpass("Confirm password for generic_hospital_app: ")

    if app_pwd_input != app_pwd_confirm:
        print("[-] Error: Passwords do not match. Aborting.")
        sys.exit(1)

    try:
        run_provisioning(dba_user_input, dba_pwd_input, app_pwd_input)
        print("\nSUCCESS: Database generic_hospital_dev and user generic_hospital_app are provisioned.")
        print("Action required: Set DB_PASSWORD in your local untracked .env file.")
    except Exception as exc:
        print(f"[-] Provisioning failed: {exc}")
        sys.exit(1)
