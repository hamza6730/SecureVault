# SecureVault — Micro-Finance Security Lab

Academic project for CSC232 Information Security, BS Artificial Intelligence, COMSATS University Islamabad (Fall 2026).

## Project team

- Hamza Shahid
- Minhaj ul Siraj
- Syeda Dua e Farwa

## Overview

SecureVault is a fictional micro-finance web application built with Python, Flask and SQLite to demonstrate defense in depth. The four roles are customer (submit and view own loans), officer (review assigned loans), auditor (verify audit events), and administrator (view account/system metadata).

The implementation includes scrypt password hashing, time-based one-time passwords (TOTP), role and record checks, AES-256-GCM field encryption, HMAC-linked audit logs, CSRF tokens, signed session cookies, HTTPS with TLS 1.2 or later, and restricted application ports using nftables. The original lab used a Kali Linux server and two Windows client laptops on an authorized local network. An offline ARP mismatch demonstration compares a verified client MAC address with an intentionally synthetic value.

This is an academic prototype using only fictional records, not a production banking system or a guarantee of security.

## Source files

| File | Purpose |
| --- | --- |
| app.py | Flask application, secure sessions, CSRF and headers |
| auth.py | Login, TOTP, lockout and authorization |
| loan_routes.py | Customer, officer, auditor and admin workflows |
| database.py | SQLite schema and connection |
| crypto_utils.py | Key generation and authenticated encryption |
| audit.py | HMAC-linked audit entries and chain verification |
| seed_data.py | Interactive creation of fictional demo accounts |
| enroll_mfa.py | Private TOTP enrollment QR codes |
| run_network.py | HTTPS server for the original authorized lab LAN |
| securevault.nft | Lab-specific application-port filtering |
| detect_arp.py | Neighbor-cache baseline check and offline mismatch |
| test_crypto.py, test_audit.py, test_security.py | Local security checks |
| templates/, static/ | Browser interface |
| requirements.txt | Original pinned Python dependencies |

## Fresh local lab setup (Linux)

Clone the repository, open its directory, and use a fresh virtual environment:

```bash
umask 077
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python crypto_utils.py
python database.py
python seed_data.py
```

The seed script prompts for a distinct password of at least 14 characters per demo account. On a fresh installation, enroll each account using its own password and the corresponding private QR code:

```bash
python enroll_mfa.py customer1
python enroll_mfa.py officer1
python enroll_mfa.py auditor1
python enroll_mfa.py admin1
```

Keep all generated keys, enrollment QR files and database files local. Never regenerate encryption keys over an existing database.

### Local HTTPS

The server expects `tls/server.crt` and `tls/server.key`. For a fresh loopback-only demonstration, generate a new local lab certificate and key:

```bash
mkdir -p tls
chmod 700 tls
openssl req -x509 -newkey rsa:3072 -nodes -days 30 \
  -keyout tls/server.key -out tls/server.crt \
  -subj "/CN=SecureVault Local Lab" \
  -addext "subjectAltName=IP:127.0.0.1,DNS:localhost"
chmod 600 tls/server.key
python app.py
```

Use `https://127.0.0.1:5443` after verifying and configuring trust for your own lab certificate. Do not bypass certificate warnings or install an unverified certificate. Remove temporary lab trust after the exercise. For the original multi-device setup, use a lab CA and server certificate with the actual server IP in the SAN, and update the binding and allowlisted IPv4 addresses to match the authorized lab before applying firewall rules. Do not expose the Flask development server to the public Internet.

The network configuration files retain the original private lab IPv4 addresses as examples; these will need adaptation on new networks. The public copy of `detect_arp.py` reads the trusted client MAC from the local environment variable `SECUREVAULT_EXPECTED_MAC` rather than embedding the original device identifier. Obtain the verified baseline from your own lab endpoint, update the target and interface as needed, then run the detector locally. It does not transmit forged ARP packets.

### Laboratory checks

After initializing the demo accounts, run:

```bash
python test_crypto.py
python test_audit.py
python test_security.py
```

The last two tests operate on temporary database copies. The original demonstration and its results are documented separately in the group's annotated report.

## Privacy and source distribution

The repository includes source code only. Generated keys, TLS files, databases, enrollment QR codes, evidence screenshots and real device identifiers are excluded. Do not commit actual credentials or real customer data. The original requirements pins are retained from the submitted lab source; a fresh installation may require the matching Python environment or package index.
