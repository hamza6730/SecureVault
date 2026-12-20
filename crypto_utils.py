import os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_DIR = Path(__file__).resolve().parent / "keys"

KEY_NAMES = ("records", "mfa", "audit", "session")

def init_keys():
    KEY_DIR.mkdir(mode=0o700, exist_ok=True)

    paths = [KEY_DIR / (name + ".key") for name in KEY_NAMES]

    if any(p.exists() for p in paths):
        if not all(p.exists() for p in paths):
            raise RuntimeError("Incomplete key set. Do not regenerate keys.")
        print("[OK] Existing keys preserved")
        return

    for path in paths:
        with path.open("xb") as file:
            file.write(os.urandom(32))
        path.chmod(0o600)
        print("[PASS] Generated:", path.name)

def read_key(name):
    if name not in KEY_NAMES:
        raise ValueError("Unknown key")

    key = (KEY_DIR / (name + ".key")).read_bytes()

    if len(key) != 32:
        raise ValueError("Invalid key length")

    return key

def encrypt(value, context, key_name="records"):
    nonce = os.urandom(12)
    cipher = AESGCM(read_key(key_name))

    encrypted = cipher.encrypt(
        nonce,
        str(value).encode(),
        context.encode()
    )

    return nonce + encrypted

def decrypt(value, context, key_name="records"):
    nonce = value[:12]
    ciphertext = value[12:]

    cipher = AESGCM(read_key(key_name))

    return cipher.decrypt(
        nonce,
        ciphertext,
        context.encode()
    ).decode()

if __name__ == "__main__":
    os.umask(0o077)
    init_keys()
