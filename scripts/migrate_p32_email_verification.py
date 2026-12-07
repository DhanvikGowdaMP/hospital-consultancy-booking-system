"""Reversible DBA migration for P3.2 email verification columns on `users`.

Adds:
  - email_verified TINYINT(1) NOT NULL DEFAULT 0
  - email_verification_token_version INT UNSIGNED NOT NULL DEFAULT 0

Migration rules:
  - Inspects existing `users` schema and row count first.
  - Backfills any pre-existing `users` rows (created before email verification)
    with email_verified = 1 and email_verification_token_version = 0.
  - New records default to email_verified = 0 (FALSE) and version = 0.
  - Must be executed strictly by a DBA account (e.g., root@localhost),
    never by generic_hospital_app.
"""

import getpass
import sys
import pymysql


def get_dba_connection(dba_user: str, dba_password: str, host: str = "localhost", port: int = 3306):
    """Establishes an administrative MySQL connection to generic_hospital_dev."""
    return pymysql.connect(
        host=host,
        port=port,
        user=dba_user,
        password=dba_password,
        database="generic_hospital_dev",
        charset="utf8mb4",
        autocommit=False,
    )


def upgrade(dba_user: str, dba_password: str, host: str = "localhost", port: int = 3306) -> None:
    """Applies the P3.2 email verification schema migration."""
    conn = get_dba_connection(dba_user, dba_password, host=host, port=port)
    try:
        with conn.cursor() as cur:
            cur.execute("DESCRIBE users;")
            existing_cols = {row[0] for row in cur.fetchall()}
            cur.execute("SELECT COUNT(*) FROM users;")
            existing_count = cur.fetchone()[0]
            print(f"[+] Pre-migration check: users row count = {existing_count}")

            if "email_verified" not in existing_cols:
                # Temporarily add with DEFAULT 1 if existing rows exist, then set DEFAULT 0 for new rows,
                # so existing users (including any bootstrapped DSA) are preserved as verified without
                # issuing an UPDATE on the DSA row that could touch protected columns.
                cur.execute(
                    """
                    ALTER TABLE users
                      ADD COLUMN email_verified TINYINT(1) NOT NULL DEFAULT 1 AFTER status;
                    """
                )
                cur.execute(
                    """
                    ALTER TABLE users
                      ALTER COLUMN email_verified SET DEFAULT 0;
                    """
                )
                print("[+] Added users.email_verified TINYINT(1) NOT NULL DEFAULT 0 (existing rows backfilled to 1).")
            else:
                print("[=] Column users.email_verified already exists; skipping add.")

            if "email_verification_token_version" not in existing_cols:
                cur.execute(
                    """
                    ALTER TABLE users
                      ADD COLUMN email_verification_token_version INT UNSIGNED NOT NULL DEFAULT 0
                      AFTER email_verified;
                    """
                )
                print("[+] Added users.email_verification_token_version INT UNSIGNED NOT NULL DEFAULT 0.")
            else:
                print("[=] Column users.email_verification_token_version already exists; skipping add.")

            cur.execute("DESCRIBE users;")
            final_cols = [row[0] for row in cur.fetchall()]
            print(f"[+] Post-migration users columns: {final_cols}")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def downgrade(dba_user: str, dba_password: str, host: str = "localhost", port: int = 3306) -> None:
    """Reverts the P3.2 email verification schema migration."""
    conn = get_dba_connection(dba_user, dba_password, host=host, port=port)
    try:
        with conn.cursor() as cur:
            cur.execute("DESCRIBE users;")
            existing_cols = {row[0] for row in cur.fetchall()}

            if "email_verification_token_version" in existing_cols:
                cur.execute("ALTER TABLE users DROP COLUMN email_verification_token_version;")
                print("[+] Dropped users.email_verification_token_version.")
            if "email_verified" in existing_cols:
                cur.execute("ALTER TABLE users DROP COLUMN email_verified;")
                print("[+] Dropped users.email_verified.")
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    print("=== Generic Hospital - P3.2 DBA Migration (users email_verified) ===")
    action = input("Select action [upgrade/downgrade] (default: upgrade): ").strip().lower() or "upgrade"
    if action not in {"upgrade", "downgrade"}:
        print("[-] Invalid action. Use 'upgrade' or 'downgrade'.")
        sys.exit(1)

    dba_user_input = input("Enter administrative MySQL user (default: root): ").strip() or "root"
    dba_pwd_input = getpass.getpass("Enter administrative MySQL password: ")

    try:
        if action == "upgrade":
            upgrade(dba_user_input, dba_pwd_input)
        else:
            downgrade(dba_user_input, dba_pwd_input)
        print(f"[+] Migration '{action}' completed successfully.")
    except Exception as exc:
        print(f"[-] Migration failed: {exc}")
        sys.exit(1)
