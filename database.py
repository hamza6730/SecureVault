import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "securevault.db"

def connect():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    return db

def init_db():
    db = connect()

    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (
                role IN ('customer', 'officer',
                         'auditor', 'admin')
            ),
            mfa_secret_enc BLOB,
            last_totp_step INTEGER DEFAULT -1,
            failed_attempts INTEGER DEFAULT 0,
            locked_until INTEGER DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS customers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER UNIQUE NOT NULL,
            name_enc BLOB NOT NULL,
            cnic_enc BLOB NOT NULL,
            income_enc BLOB NOT NULL,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS loans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_id INTEGER NOT NULL,
            officer_id INTEGER,
            amount INTEGER NOT NULL CHECK (amount > 0),
            purpose TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Pending'
                CHECK (status IN (
                    'Pending', 'Approved', 'Rejected'
                )),
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (customer_id)
                REFERENCES customers(id),
            FOREIGN KEY (officer_id)
                REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            actor_id INTEGER,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            details TEXT NOT NULL,
            previous_hash TEXT NOT NULL,
            entry_hash TEXT NOT NULL
        );
    """)

    db.commit()

    print("[PASS] SecureVault database initialized")

    tables = db.execute("""
        SELECT name FROM sqlite_master
        WHERE type = 'table'
        AND name NOT LIKE 'sqlite_%'
        ORDER BY name
    """).fetchall()

    for table in tables:
        print("[TABLE]", table["name"])

    result = db.execute(
        "PRAGMA integrity_check"
    ).fetchone()[0]

    print("Database integrity:", result)
    db.close()

if __name__ == "__main__":
    init_db()
