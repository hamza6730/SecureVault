import time
import hmac
import pyotp
import secrets

from contextlib import closing
from functools import wraps

from flask import (
    Blueprint, request, session, redirect,
    url_for, render_template, abort
)

from werkzeug.security import (
    check_password_hash, generate_password_hash
)

from database import connect
from crypto_utils import decrypt
from audit import append_event

auth = Blueprint("auth", __name__)

DUMMY_HASH = generate_password_hash(
    secrets.token_hex(32),
    method="scrypt:65536:8:2"
)

def current_user():
    uid = session.get("uid")
    if not uid:
        return None

    with closing(connect()) as db:
        return db.execute(
            "SELECT id, username, role FROM users WHERE id = ?",
            (uid,)
        ).fetchone()

def record_failure(db, user):
    attempts = user["failed_attempts"] + 1
    locked_until = 0

    if attempts >= 5:
        locked_until = int(time.time()) + 60
        attempts = 0

    db.execute("""
        UPDATE users
        SET failed_attempts = ?, locked_until = ?
        WHERE id = ?
    """, (attempts, locked_until, user["id"]))

    return locked_until

def require_role(*roles):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            user = current_user()

            if user is None:
                return redirect(url_for("auth.login"))

            if user["role"] not in roles:
                with closing(connect()) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    append_event(
                        db, user["id"], "ACCESS_DENIED",
                        request.path, "Role not permitted"
                    )
                abort(403)

            return func(*args, **kwargs)
        return wrapper
    return decorator

@auth.route("/login", methods=["GET", "POST"])
def login():
    if current_user():
        return redirect(url_for("dashboard"))

    if request.method != "POST":
        return render_template("auth.html", stage="login")

    session.pop("pending_uid", None)
    session.pop("pending_until", None)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    now = int(time.time())

    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")

        user = db.execute(
            "SELECT * FROM users WHERE username = ?",
            (username,)
        ).fetchone()

        stored_hash = user["password_hash"] if user else DUMMY_HASH

        valid = (
            len(password) <= 256
            and check_password_hash(stored_hash, password)
        )

        locked = user and user["locked_until"] > now

        if not user or not valid or locked:
            if user and not locked:
                record_failure(db, user)

            append_event(
                db, user["id"] if user else None,
                "LOGIN_REJECTED", "account",
                "Invalid credentials or account locked"
            )

            return render_template(
                "auth.html",
                stage="login",
                error="Login failed. Check credentials or retry later."
            ), 401

        append_event(
            db, user["id"], "PASSWORD_VERIFIED",
            username, "MFA required"
        )

        uid = user["id"]

    session.clear()
    session["pending_uid"] = uid
    session["pending_until"] = now + 300

    return redirect(url_for("auth.mfa"))

@auth.route("/mfa", methods=["GET", "POST"])
def mfa():
    uid = session.get("pending_uid")
    now = int(time.time())

    if not uid or now >= session.get("pending_until", 0):
        session.clear()
        return redirect(url_for("auth.login"))

    if request.method != "POST":
        return render_template("auth.html", stage="mfa")

    code = request.form.get("code", "").strip()

    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")

        user = db.execute(
            "SELECT * FROM users WHERE id = ?",
            (uid,)
        ).fetchone()

        if not user or user["locked_until"] > now:
            session.clear()
            return redirect(url_for("auth.login"))

        secret = decrypt(
            user["mfa_secret_enc"],
            f"mfa:{uid}",
            "mfa"
        )

        step = now // 30
        expected = pyotp.TOTP(secret).at(step * 30)

        valid = (
            len(code) == 6
            and code.isascii()
            and code.isdigit()
            and hmac.compare_digest(code, expected)
            and step > user["last_totp_step"]
        )

        if not valid:
            locked_until = record_failure(db, user)

            append_event(
                db, uid, "MFA_REJECTED",
                user["username"], "Invalid or reused code"
            )

            if locked_until:
                session.clear()
                return redirect(url_for("auth.login"))

            return render_template(
                "auth.html", stage="mfa",
                error="Invalid or reused code. Try a fresh code."
            ), 401

        db.execute("""
            UPDATE users
            SET last_totp_step = ?,
                failed_attempts = 0,
                locked_until = 0
            WHERE id = ?
        """, (step, uid))

        append_event(
            db, uid, "LOGIN_SUCCESS",
            user["username"], "Password and MFA verified"
        )

    session.clear()
    session["uid"] = uid
    session.permanent = True

    return redirect(url_for("dashboard"))

@auth.route("/logout", methods=["POST"])
def logout():
    user = current_user()

    if user:
        with closing(connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            append_event(
                db, user["id"], "LOGOUT",
                user["username"]
            )

    session.clear()
    return redirect(url_for("auth.login"))
