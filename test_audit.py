import sqlite3
from database import connect
from audit import append_event, verify_chain

original = connect()

# Work on a temporary copy, not the real database.
db = sqlite3.connect(":memory:")
db.row_factory = sqlite3.Row
original.backup(db)

db.execute("BEGIN IMMEDIATE")

append_event(db, 1, "LOGIN", "customer1", "Demo login")
append_event(db, 2, "APPROVE", "demo-loan", "Demo approval")

db.commit()

valid, count, bad_id = verify_chain(db)

print("=== AUDIT INTEGRITY TEST ===")
print("Audit entries:", count)

if valid:
    print("[PASS] Audit chain verified")
else:
    print("[FAIL] Audit chain invalid")

print("\n=== SIMULATED TAMPERING ===")

last_id = db.execute(
    "SELECT MAX(id) FROM audit_logs"
).fetchone()[0]

db.execute(
    "UPDATE audit_logs SET details = ? WHERE id = ?",
    ("Unauthorized modification", last_id)
)

db.commit()

valid, count, bad_id = verify_chain(db)

if not valid:
    print("[PASS] Tampering detected in log:", bad_id)
else:
    print("[FAIL] Tampering not detected")

print("\n=== ORIGINAL DATABASE ===")

print("Database integrity:",
      original.execute("PRAGMA integrity_check").fetchone()[0])

print("Original audit entries:",
      original.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0])

db.close()
original.close()
