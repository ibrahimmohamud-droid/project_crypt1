# SecureChatPKI

**Project maintainer:** Manna Ibrahim

SecureChatPKI is a Flask-based university cryptography project that simulates a
PKI-backed secure messaging platform. It is built for demonstration and learning:
the app intentionally displays ciphertext, signatures, hashes, certificate
status, and security events so the cryptographic flow is visible.

> **In one sentence:** SecureChatPKI lets learners send protected messages while
> observing the certificates, encryption, signatures, integrity checks, and
> security alerts working behind the scenes.

## What This Project Demonstrates

Most messaging apps hide their cryptography. SecureChatPKI turns it into an
interactive learning experience. Users can create identities, exchange encrypted
and signed messages, inspect the resulting cryptographic data, and deliberately
run common attack scenarios to see how the system responds.

## Features

- User registration and login with password hashing.
- Local Certificate Authority that issues X.509 certificates.
- RSA user identity keys and CA-signed certificates.
- AES-256-GCM encrypted messages.
- RSA-OAEP wrapping of per-message AES keys.
- RSA-PSS digital signatures for sender authentication.
- SHA-256 message digest and certificate fingerprints.
- Dashboard with public key, certificate status, chat, message history, and logs.
- Attack demos for tampering, invalid signatures, expired certificates, revoked
  certificates, and replay detection.
- SQLite persistence for users, certificates, messages, and security logs.

## Why These Algorithms Are Used

- **AES-256-GCM**: fast symmetric encryption with built-in authentication, used
  for message confidentiality and tamper detection.
- **RSA-OAEP**: public-key encryption used to protect each random AES message key
  for the recipient.
- **RSA-PSS**: modern RSA signature padding used to authenticate the sender.
- **SHA-256**: widely used cryptographic hash for fingerprints and integrity
  demonstrations.
- **X.509 certificates**: standard certificate format for binding an identity to
  a public key through a trusted issuer.

## Local Setup

### Requirements

- Python 3.10 or newer
- `pip`

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
flask --app app init-db
flask --app app run
```

The application also creates missing database tables automatically at startup,
so `init-db` is optional for a fresh local demonstration.

Then open `http://127.0.0.1:5000`.

Create at least two accounts so one user can send encrypted messages to another.

## Run the Tests

```bash
pytest -q
```

## Technology Stack

- **Backend:** Python, Flask, SQLAlchemy
- **Frontend:** Jinja, Bootstrap, custom CSS
- **Database:** SQLite
- **Cryptography:** Python `cryptography` package

## System Documentation

For a detailed explanation of registration, certificate issuance, message
encryption and verification, attack demonstrations, limitations, development
challenges, and recommended improvements, read
[System Working, Limitations, and Challenges](docs/SYSTEM_WORKING_AND_LIMITATIONS.md).

## Project Layout

```text
SecureChatPKI/
├── app.py
├── config.py
├── crypto/
├── routes/
├── services/
├── database/
├── templates/
├── static/
├── certificates/
├── logs/
├── tests/
└── docs/
```

## Important Note

This is an educational simulation, not a production messenger. In a commercial
end-to-end encrypted system, private keys should remain exclusively on user
devices. This project stores encrypted private keys server-side so the
cryptographic operations can be demonstrated clearly in a single Flask app.
