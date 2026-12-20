from database import connect
from crypto_utils import decrypt, encrypt
from cryptography.exceptions import InvalidTag

db = connect()

print("=== PASSWORD STORAGE ===")

for user in db.execute("SELECT * FROM users"):
    algorithm = user["password_hash"].split("$")[0]
    print(user["username"], "|", user["role"], "|", algorithm)

customer = db.execute("SELECT * FROM customers").fetchone()
uid = customer["user_id"]

print("\n=== ENCRYPTED DATABASE VALUES ===")

for column in ("name_enc", "cnic_enc", "income_enc"):
    print(column, ":", customer[column].hex())

print("\n=== DECRYPTED DEMO VALUES ===")

print("Name:", decrypt(customer["name_enc"], f"customer:{uid}:name"))
print("CNIC:", decrypt(customer["cnic_enc"], f"customer:{uid}:cnic"))
print("Income:", decrypt(customer["income_enc"], f"customer:{uid}:income"))

print("\n=== TAMPERING TEST ===")

original = encrypt("Test record", "demo-test")
modified = original[:-1] + bytes([original[-1] ^ 1])

try:
    decrypt(modified, "demo-test")
    print("[FAIL] Modified ciphertext accepted")
except InvalidTag:
    print("[PASS] Modified ciphertext rejected")

db.close()
