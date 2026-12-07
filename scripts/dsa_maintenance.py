"""Default Super Admin (DSA) bootstrap and maintenance utility.

Provides transaction-safe, local owner-controlled maintenance procedures:
1. One-time bootstrap of the initial Default Super Admin (refuses if one exists).
2. Local DSA password rotation and recovery.
3. Local DSA email modification maintenance procedure.

All routines connect via the local administrative/DBA identity ('root'@'localhost')
to ensure trg_protect_dsa_update remains active throughout maintenance.
"""

import getpass
import re
import sys
import pymysql
from werkzeug.security import generate_password_hash, check_password_hash


def get_dba_connection(dba_user: str = "root", dba_password: str = "", host: str = "localhost", port: int = 3306):
    """Establishes an administrative MySQL connection."""
    return pymysql.connect(
        host=host,
        port=port,
        user=dba_user,
        password=dba_password,
        database="generic_hospital_dev",
        autocommit=False
    )


def bootstrap_dsa(
    dba_user: str,
    dba_password: str,
    dsa_email: str,
    dsa_password: str,
    dsa_full_name: str = "Default Super Administrator",
) -> bool:
    """
    One-time bootstrap procedure to create the first Default Super Admin.
    Aborts if a Default Super Admin already exists.
    """
    if not dsa_email or "@" not in dsa_email:
        raise ValueError("Invalid email format.")
    cleaned_name = (dsa_full_name or "").strip()
    if not cleaned_name or len(cleaned_name) > 100:
        raise ValueError("DSA full name must be between 1 and 100 characters.")
    if not dsa_password or len(dsa_password) < 12:
        raise ValueError("DSA password must be at least 12 characters.")

    conn = get_dba_connection(dba_user, dba_password)
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM users WHERE admin_role = 'default_super_admin';")
            count = cursor.fetchone()[0]
            if count > 0:
                raise RuntimeError("Bootstrap refused: A Default Super Admin already exists in generic_hospital_dev.")

            pwd_hash = generate_password_hash(dsa_password)
            cursor.execute("""
                INSERT INTO users (
                    email, password_hash, role, admin_role, admin_full_name, status,
                    email_verified, email_verification_token_version
                )
                VALUES (%s, %s, 'admin', 'default_super_admin', %s, 'active', 1, 0);
            """, (dsa_email, pwd_hash, cleaned_name))
            conn.commit()
            print(f"[+] Default Super Admin successfully bootstrapped: {dsa_email}")
            return True
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def reset_dsa_password(dba_user: str, dba_password: str, new_password: str, current_password: str = None) -> bool:
    """
    Local DSA password rotation / recovery procedure.
    Uses root@localhost connection so trg_protect_dsa_update remains active and permits the update.
    """
    if not new_password or len(new_password) < 12:
        raise ValueError("New password must be at least 12 characters.")

    conn = get_dba_connection(dba_user, dba_password)
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT user_id, password_hash FROM users WHERE admin_role = 'default_super_admin';")
            row = cursor.fetchone()
            if not row:
                raise RuntimeError("No Default Super Admin found to update.")

            user_id, existing_hash = row

            # If current_password is provided (rotation mode), verify it
            if current_password is not None:
                if not check_password_hash(existing_hash, current_password):
                    raise PermissionError("Authentication failed: Current password is incorrect.")

            new_hash = generate_password_hash(new_password)
            cursor.execute("""
                UPDATE users 
                SET password_hash = %s, updated_at = NOW() 
                WHERE admin_role = 'default_super_admin';
            """, (new_hash,))
            conn.commit()
            print("[+] Default Super Admin password successfully updated.")
            return True
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def update_dsa_email(dba_user: str, dba_password: str, new_email: str, current_password: str) -> bool:
    """
    Local DSA email maintenance procedure.
    Uses root@localhost connection so trg_protect_dsa_update permits the update.
    """
    if not new_email or "@" not in new_email:
        raise ValueError("Invalid email format.")

    conn = get_dba_connection(dba_user, dba_password)
    try:
        with conn.cursor() as cursor:
            cursor.execute("SELECT user_id, email, password_hash FROM users WHERE admin_role = 'default_super_admin';")
            row = cursor.fetchone()
            if not row:
                raise RuntimeError("No Default Super Admin found.")

            user_id, existing_email, existing_hash = row

            if not check_password_hash(existing_hash, current_password):
                raise PermissionError("Authentication failed: Current Default Super Admin password is required.")

            # Ensure new email is not in use
            cursor.execute("SELECT user_id FROM users WHERE email = %s AND user_id <> %s;", (new_email, user_id))
            if cursor.fetchone():
                raise ValueError("Target email address is already in use.")

            cursor.execute("""
                UPDATE users 
                SET email = %s, updated_at = NOW() 
                WHERE admin_role = 'default_super_admin';
            """, (new_email,))
            conn.commit()
            print(f"[+] Default Super Admin email successfully updated from {existing_email} to {new_email}.")
            return True
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    print("=== Default Super Admin Maintenance Utility ===")
    print("1. Bootstrap Initial Default Super Admin")
    print("2. Rotate Default Super Admin Password")
    print("3. Update Default Super Admin Email")
    choice = input("Select an option (1-3): ").strip()

    dba_user = input("Enter administrative MySQL user (default: root): ").strip() or "root"
    dba_pwd = getpass.getpass("Enter administrative MySQL password: ")

    try:
        if choice == "1":
            email = input("Enter Default Super Admin email: ").strip()
            pwd = getpass.getpass("Enter Default Super Admin password: ")
            pwd_confirm = getpass.getpass("Confirm password: ")
            if pwd != pwd_confirm:
                print("[-] Passwords do not match.")
                sys.exit(1)
            bootstrap_dsa(dba_user, dba_pwd, email, pwd)

        elif choice == "2":
            cur_pwd = getpass.getpass("Enter current Default Super Admin password (leave empty if recovery mode): ")
            new_pwd = getpass.getpass("Enter new Default Super Admin password: ")
            new_pwd_confirm = getpass.getpass("Confirm new password: ")
            if new_pwd != new_pwd_confirm:
                print("[-] Passwords do not match.")
                sys.exit(1)
            reset_dsa_password(dba_user, dba_pwd, new_pwd, cur_pwd if cur_pwd else None)

        elif choice == "3":
            new_email = input("Enter new Default Super Admin email: ").strip()
            cur_pwd = getpass.getpass("Enter current Default Super Admin password: ")
            update_dsa_email(dba_user, dba_pwd, new_email, cur_pwd)

        else:
            print("[-] Invalid choice.")
    except Exception as err:
        print(f"[-] Operation failed: {err}")
        sys.exit(1)
