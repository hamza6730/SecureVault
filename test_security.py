import sqlite3
import tempfile
import secrets
from pathlib import Path

import database
from app import app
from audit import verify_chain

BASE = "https://localhost"

def check(name, condition):
    print("[PASS]" if condition else "[FAIL]", name)

with tempfile.TemporaryDirectory() as folder:

    original = database.connect()
    test_path = Path(folder) / "test.db"

    copy = sqlite3.connect(test_path)
    original.backup(copy)
    copy.close()
    original.close()

    database.DB_PATH = test_path
    app.config["TESTING"] = True

    db = database.connect()

    uid = db.execute(
        "SELECT id FROM users WHERE username = 'customer1'"
    ).fetchone()[0]

    before = db.execute(
        "SELECT COUNT(*) FROM loans"
    ).fetchone()[0]

    db.close()

    client = app.test_client()

    print("=== APPLICATION SECURITY TESTS ===")

    response = client.get("/customer", base_url=BASE)

    check(
        "Unauthenticated access redirected",
        response.status_code == 302
        and "/login" in response.headers.get("Location", "")
    )

    # Establish a test-only customer session.
    csrf = secrets.token_urlsafe(32)

    with client.session_transaction(base_url=BASE) as session:
        session["uid"] = uid
        session["_csrf"] = csrf

    response = client.get("/customer", base_url=BASE)

    check(
        "Authorized customer access",
        response.status_code == 200
    )

    response = client.get("/officer", base_url=BASE)

    check(
        "Unauthorized officer access blocked",
        response.status_code == 403
    )

    response = client.post(
        "/customer",
        base_url=BASE,
        data={"amount": "35000", "purpose": "Test"}
    )

    check(
        "Missing CSRF token rejected",
        response.status_code == 400
    )

    response = client.post(
        "/customer",
        base_url=BASE,
        data={
            "amount": "-5000",
            "purpose": "Invalid test",
            "csrf": csrf
        }
    )

    check(
        "Negative loan amount rejected",
        response.status_code == 400
    )

    response = client.post(
        "/customer",
        base_url=BASE,
        data={
            "amount": "1000001",
            "purpose": "Invalid test",
            "csrf": csrf
        }
    )

    check(
        "Excessive loan amount rejected",
        response.status_code == 400
    )

    cookie_name = app.config["SESSION_COOKIE_NAME"]
    cookie = client.get_cookie(cookie_name)

    original_value = cookie.value
    payload, signature = original_value.rsplit(".", 1)

    character = "A" if signature[0] != "A" else "B"
    modified = payload + "." + character + signature[1:]

    client.set_cookie(
        cookie_name,
        modified,
        domain="localhost",
        secure=True
    )

    response = client.get("/customer", base_url=BASE)

    check(
        "Modified signed session rejected",
        response.status_code == 302
    )

    db = database.connect()

    after = db.execute(
        "SELECT COUNT(*) FROM loans"
    ).fetchone()[0]

    check("Invalid loans did not enter database", before == after)

    valid, count, bad_id = verify_chain(db)

    check("Audit log remains valid", valid)

    print("Database integrity:",
          db.execute("PRAGMA integrity_check").fetchone()[0])

    db.close()

print("[OK] Tests performed on temporary database copy")
