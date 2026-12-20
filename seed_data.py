from getpass import getpass
from werkzeug.security import generate_password_hash
import pyotp

from database import connect
from crypto_utils import encrypt

accounts = [
    ("customer1", "customer"),
    ("officer1", "officer"),
    ("auditor1", "auditor"),
    ("admin1", "admin")
]

db = connect()

if db.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
    db.close()
    raise SystemExit("Accounts already exist. No changes made.")

used_passwords = set()

try:
    for username, role in accounts:
        while True:
            password = getpass(f"Password for {username}: ")
            confirm = getpass("Confirm password: ")

            if len(password) < 14:
                print("Use at least 14 characters.")
            elif password != confirm:
                print("Passwords do not match.")
            elif password in used_passwords:
                print("Use a different password.")
            else:
                break

        used_passwords.add(password)

        password_hash = generate_password_hash(
            password,
            method="scrypt:65536:8:2"
        )

        cursor = db.execute(
            """
            INSERT INTO users
            (username, password_hash, role)
            VALUES (?, ?, ?)
            """,
            (username, password_hash, role)
        )

        user_id = cursor.lastrowid
        secret = pyotp.random_base32()

        db.execute(
            "UPDATE users SET mfa_secret_enc = ? WHERE id = ?",
            (encrypt(secret, f"mfa:{user_id}", "mfa"), user_id)
        )

        if role == "customer":
            db.execute(
                """
                INSERT INTO customers
                (user_id, name_enc, cnic_enc, income_enc)
                VALUES (?, ?, ?, ?)
                """,
                (
                    user_id,
                    encrypt("Demo Customer", f"customer:{user_id}:name"),
                    encrypt("DEMO-ID-001", f"customer:{user_id}:cnic"),
                    encrypt("85000", f"customer:{user_id}:income")
                )
            )

        print("[PASS] Created", username, "-", role)

    db.commit()
    print("[PASS] All accounts and demo customer initialized.")

except:
    db.rollback()
    raise

finally:
    db.close()
