from contextlib import closing

from flask import (
    Blueprint, request, render_template,
    redirect, url_for, abort
)

from database import connect
from auth import current_user, require_role
from crypto_utils import decrypt
from audit import append_event, verify_chain

loans = Blueprint("loans", __name__)

@loans.route("/customer", methods=["GET", "POST"])
@require_role("customer")
def customer():
    user = current_user()
    uid = user["id"]

    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")

        record = db.execute(
            "SELECT * FROM customers WHERE user_id = ?",
            (uid,)
        ).fetchone()

        if not record:
            abort(404)

        if request.method == "POST":
            raw = request.form.get("amount", "").strip()
            purpose = request.form.get("purpose", "").strip()

            if (
                not raw.isascii()
                or not raw.isdigit()
                or len(raw) > 7
                or not 1000 <= int(raw) <= 1000000
                or not 1 <= len(purpose) <= 120
            ):
                append_event(
                    db, uid, "INVALID_INPUT",
                    "loan", "Loan validation failed"
                )
                return "Invalid loan amount or purpose", 400

            officer = db.execute("""
                SELECT id FROM users
                WHERE role = 'officer'
                ORDER BY id LIMIT 1
            """).fetchone()

            if not officer:
                return "No loan officer available", 503

            cursor = db.execute("""
                INSERT INTO loans
                (customer_id, officer_id, amount, purpose)
                VALUES (?, ?, ?, ?)
            """, (
                record["id"],
                officer["id"],
                int(raw),
                purpose
            ))

            append_event(
                db, uid, "LOAN_SUBMITTED",
                f"loan:{cursor.lastrowid}",
                "Status: Pending"
            )

            return redirect(url_for("loans.customer"))

        profile = {
            "name": decrypt(
                record["name_enc"],
                f"customer:{uid}:name"
            ),
            "cnic": decrypt(
                record["cnic_enc"],
                f"customer:{uid}:cnic"
            ),
            "income": decrypt(
                record["income_enc"],
                f"customer:{uid}:income"
            )
        }

        rows = db.execute("""
            SELECT id, amount, purpose, status
            FROM loans WHERE customer_id = ?
            ORDER BY id DESC
        """, (record["id"],)).fetchall()

        append_event(
            db, uid, "CUSTOMER_VIEW",
            f"customer:{record['id']}",
            "Own profile and loans accessed"
        )

    return render_template(
        "roles.html", user=user,
        profile=profile, rows=rows
    )

@loans.route("/officer")
@require_role("officer")
def officer():
    user = current_user()

    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")

        records = db.execute("""
            SELECT l.id, l.amount, l.purpose, l.status,
                   c.user_id, c.name_enc, c.income_enc
            FROM loans l
            JOIN customers c ON c.id = l.customer_id
            WHERE l.officer_id = ?
            ORDER BY l.id DESC
        """, (user["id"],)).fetchall()

        rows = []

        for record in records:
            uid = record["user_id"]

            rows.append({
                "id": record["id"],
                "name": decrypt(
                    record["name_enc"],
                    f"customer:{uid}:name"
                ),
                "income": decrypt(
                    record["income_enc"],
                    f"customer:{uid}:income"
                ),
                "amount": record["amount"],
                "purpose": record["purpose"],
                "status": record["status"]
            })

            append_event(
                db, user["id"], "OFFICER_VIEW",
                f"loan:{record['id']}",
                "Assigned loan accessed"
            )

    return render_template(
        "roles.html", user=user, rows=rows
    )

@loans.route("/officer/loans/<int:loan_id>/decision",
             methods=["POST"])
@require_role("officer")
def decision(loan_id):
    user = current_user()
    status = request.form.get("status")

    if status not in ("Approved", "Rejected"):
        abort(400)

    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")

        updated = db.execute("""
            UPDATE loans
            SET status = ?
            WHERE id = ?
            AND officer_id = ?
            AND status = 'Pending'
        """, (status, loan_id, user["id"]))

        if updated.rowcount != 1:
            append_event(
                db, user["id"], "DECISION_DENIED",
                f"loan:{loan_id}",
                "Not assigned or not pending"
            )
            return "Decision not permitted", 403

        append_event(
            db, user["id"], "LOAN_DECISION",
            f"loan:{loan_id}", status
        )

    return redirect(url_for("loans.officer"))

@loans.route("/auditor")
@require_role("auditor")
def auditor():
    user = current_user()

    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")

        append_event(
            db, user["id"], "AUDIT_VIEW",
            "audit_logs", "Audit reviewed"
        )

        valid, count, bad_id = verify_chain(db)

        rows = db.execute("""
            SELECT id, timestamp, actor_id,
                   action, target, details
            FROM audit_logs ORDER BY id DESC
        """).fetchall()

    return render_template(
        "roles.html", user=user, rows=rows,
        valid=valid, count=count, bad_id=bad_id
    )

@loans.route("/admin")
@require_role("admin")
def admin():
    user = current_user()

    with closing(connect()) as db, db:
        db.execute("BEGIN IMMEDIATE")

        rows = db.execute("""
            SELECT username, role
            FROM users ORDER BY id
        """).fetchall()

        total_loans = db.execute(
            "SELECT COUNT(*) FROM loans"
        ).fetchone()[0]

        append_event(
            db, user["id"], "ADMIN_VIEW",
            "system", "Account metadata reviewed"
        )

    return render_template(
        "roles.html", user=user,
        rows=rows, total_loans=total_loans
    )
