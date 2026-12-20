import subprocess
import json
import os

TARGET = "192.168.1.18"
EXPECTED_MAC = os.environ.get("SECUREVAULT_EXPECTED_MAC", "").strip().lower()
if not EXPECTED_MAC:
    raise SystemExit("Set SECUREVAULT_EXPECTED_MAC to your verified lab client MAC.")

def inspect(label, observed):
    print("\n===", label, "===")
    print("IP address:", TARGET)
    print("Expected MAC:", EXPECTED_MAC)
    print("Observed MAC:", observed)

    if not observed:
        print("[UNKNOWN] No cached MAC available")
    elif observed.lower() == EXPECTED_MAC:
        print("[PASS] Network identity matches baseline")
    else:
        print("[ALERT] Unexpected IP-to-MAC change detected")
        print("Possible ARP spoofing indicator")

result = subprocess.check_output(
    ["ip", "-j", "neigh", "show",
     "to", TARGET, "dev", "wlan0"],
    text=True
)

entries = json.loads(result)
observed = entries[0].get("lladdr") if entries else None

inspect("NORMAL NETWORK OBSERVATION", observed)

inspect(
    "OFFLINE SIMULATED ARP SPOOFING",
    "02:00:00:00:00:01"
)

print("\n[OK] No spoofed packets transmitted")
print("[OK] No ARP tables modified")
