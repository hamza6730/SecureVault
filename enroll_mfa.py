import sys
import pyotp
import qrcode

from pathlib import Path
from getpass import getpass
from werkzeug.security import check_password_hash
from database import connect
from crypto_utils import decrypt

username = sys.argv[1]

db = connect()

user = db.execute(
    "SELECT * FROM users WHERE username = ?",
    (username,)
).fetchone()

if not user:
    db.close()
    raise SystemExit("Account not found")

password = getpass("Account password: ")

if not check_password_hash(user["password_hash"], password):
    db.close()
    raise SystemExit("Incorrect password")

secret = decrypt(
    user["mfa_secret_enc"],
    f"mfa:{user['id']}",
    "mfa"
)

uri = pyotp.TOTP(secret).provisioning_uri(
    name=username,
    issuer_name="SecureVault Sherus Lab"
)

path = Path("keys") / f"{username}-enrollment.png"

qrcode.make(uri).save(path)
path.chmod(0o600)

print("[PASS] Private enrollment QR created")

db.close()
