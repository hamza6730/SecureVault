import hashlib
import hmac
import json
from datetime import datetime, timezone

from crypto_utils import read_key

GENESIS = "0" * 64

def calculate_hash(entry_id, timestamp, actor_id,
                   action, target, details, previous_hash):

    payload = json.dumps(
        [entry_id, timestamp, actor_id, action,
         target, details, previous_hash],
        separators=(",", ":")
    ).encode()

    return hmac.new(
        read_key("audit"),
        payload,
        hashlib.sha256
    ).hexdigest()

def append_event(db, actor_id, action, target, details=""):
    if not db.in_transaction:
        raise RuntimeError("Audit writing requires a transaction")

    previous = db.execute("""
        SELECT id, entry_hash FROM audit_logs
        ORDER BY id DESC LIMIT 1
    """).fetchone()

    previous_hash = previous["entry_hash"] if previous else GENESIS
    entry_id = previous["id"] + 1 if previous else 1

    timestamp = datetime.now(timezone.utc).isoformat()

    digest = calculate_hash(
        entry_id, timestamp, actor_id,
        action, target, details, previous_hash
    )

    db.execute("""
        INSERT INTO audit_logs
        (id, timestamp, actor_id, action,
         target, details, previous_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        entry_id, timestamp, actor_id, action,
        target, details, previous_hash, digest
    ))

def verify_chain(db):
    previous_hash = GENESIS
    count = 0

    for row in db.execute(
        "SELECT * FROM audit_logs ORDER BY id"
    ):
        expected = calculate_hash(
            row["id"],
            row["timestamp"],
            row["actor_id"],
            row["action"],
            row["target"],
            row["details"],
            previous_hash
        )

        if (
            row["id"] != count + 1
            or row["previous_hash"] != previous_hash
            or not hmac.compare_digest(
                row["entry_hash"], expected
            )
        ):
            return False, count, row["id"]

        previous_hash = row["entry_hash"]
        count += 1

    return True, count, None
