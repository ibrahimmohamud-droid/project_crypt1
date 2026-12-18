# SecureChatPKI System Working Limitations and Challenges

## Purpose and Scope

SecureChatPKI is an educational secure-messaging web application. It demonstrates
how a Public Key Infrastructure (PKI), authenticated encryption, digital
signatures, hashing, and security logging can work together. The application is
intended for laboratory work, classroom demonstrations, and local experimentation.
It is not a production messenger and should not be used to protect real sensitive
communications.

## System Overview

The system is a Flask application with five main layers:

| Layer | Main components | Responsibility |
| --- | --- | --- |
| Web interface | `templates/`, `static/` | Registration, login, messaging, certificate status, database inspection, and attack demonstrations |
| Routes | `routes/` | Validates requests and coordinates authentication, messaging, certificate actions, and demonstrations |
| Cryptography | `crypto/pki.py`, `crypto/messaging.py` | Creates keys and certificates, encrypts and decrypts messages, and signs and verifies messages |
| Data | `database/` | Stores users, certificates, encrypted messages, and security events in SQLite |
| Services | `services/` | Provides login protection and security event logging |

At startup, `app.py` creates the Flask application, loads configuration, connects
SQLAlchemy, registers the route groups, and loads the signed-in user for each
request.

## Registration and Identity Creation

When a user registers, the system performs the following operations:

1. It validates the username, email, and minimum password length.
2. It hashes the password through Werkzeug before storing it.
3. It creates or loads a local Certificate Authority.
4. It generates a 2048-bit RSA key pair for the user.
5. It encrypts the user's private key with the Flask application secret and
   stores it in the database.
6. It creates an X.509 certificate containing the user's public key and identity.
7. The local Certificate Authority signs the certificate with SHA-256 and records
   the certificate metadata and fingerprint.
8. It writes registration, key-generation, and certificate-issuance events to the
   security log.

The local Certificate Authority creates its own RSA private key and self-signed
certificate the first time the application needs them. These files are generated
inside `certificates/` and are excluded from Git.

## Login and Session Handling

The user submits a username and password. The application compares the submitted
password with the stored password hash. After a successful login, Flask stores the
user ID in a signed session cookie. Protected routes use `login_required` and the
request hook in `app.py` to determine the current user.

Sessions are HTTP-only, use `SameSite=Lax`, and last for one hour. Production mode
also marks the cookie as secure, which requires HTTPS.

## Message Sending Flow

The following flow runs whenever one user sends a message to another:

1. **Certificate validation:** The application checks that both users have a
   certificate, that it is within its validity period, that it is not marked as
   revoked, and that its signature verifies against the local CA certificate.
2. **Message identification:** The application creates a unique UUID for the
   message and calculates a SHA-256 digest of the plaintext.
3. **Symmetric encryption:** It creates a fresh random 256-bit AES key and a
   96-bit nonce. AES-256-GCM encrypts the message. The message UUID is supplied as
   additional authenticated data, binding the ciphertext to that identifier.
4. **Key wrapping:** RSA-OAEP with SHA-256 encrypts the AES key once for the
   recipient and once for the sender. This lets both participants open their copy
   without storing the AES key in plaintext.
5. **Digital signature:** The sender signs the message UUID, ciphertext, and
   plaintext hash using RSA-PSS with SHA-256.
6. **Storage:** The database stores the ciphertext, encrypted AES keys, nonce,
   authentication tag, signature, digest, sender, recipient, and UUID. It does not
   store the message body as plaintext.
7. **Logging:** A message-sent event is recorded.

## Message Reading and Verification Flow

Only the sender or recipient is allowed to decrypt a stored message. The system
selects that user's wrapped AES key, unlocks the user's RSA private key, and uses
RSA-OAEP to recover the AES key. AES-GCM then authenticates and decrypts the
ciphertext using the stored nonce, tag, and message UUID.

After decryption, the application recalculates the SHA-256 digest and verifies the
sender's RSA-PSS signature. The dashboard reports the plaintext, integrity result,
signature result, and current certificate status. A decryption event is also
recorded in the security log.

## Security Demonstrations

The security-test page provides controlled demonstrations:

- **Ciphertext tampering:** Flips a ciphertext bit. AES-GCM authentication should
  reject the altered data.
- **Invalid signature:** Replaces the signature with random bytes. RSA-PSS
  verification should reject it.
- **Expired certificate:** Creates a temporary expired certificate record and
  confirms that date validation rejects it.
- **Revoked certificate:** Creates a temporary certificate marked as revoked and
  confirms that revocation validation rejects it.
- **Replay attempt:** Checks whether a message UUID already exists and reports a
  duplicate as a replay.

These demonstrations do not modify the original message or certificate. They are
designed to make detection behavior visible without damaging normal project data.

## Data Stored by the Application

| Data | Protection and purpose |
| --- | --- |
| Password | Stored as a one-way Werkzeug password hash |
| User private key | Encrypted with the application `SECRET_KEY`, then stored in SQLite |
| User public key | Stored as PEM text and included in the user's certificate |
| CA private key | Stored locally as an unencrypted PEM file for demonstration |
| Message body | Stored as AES-GCM ciphertext, never as plaintext |
| AES message key | Wrapped separately for sender and recipient with RSA-OAEP |
| Signature | Stored for sender authentication and integrity verification |
| Security events | Stored in the database for inspection and demonstrations |

## Current Limitations

1. **It is not true end-to-end encryption.** The server stores encrypted user
   private keys and also holds the application secret that unlocks them. A server
   compromise could therefore expose both keys and messages.
2. **The CA private key is unencrypted.** Anyone who obtains the generated
   `ca_private_key.pem` file could issue trusted certificates in this local system.
3. **Development secrets are unsafe for deployment.** The default `SECRET_KEY`
   exists only for local use. Production requires a strong random environment
   value that is backed up and rotated carefully.
4. **Certificate history is not bound to each message.** Signature verification
   uses the sender's latest certificate. After certificate reissue, old messages
   may fail signature verification even though they were valid when sent.
5. **Revocation is simplified.** The project uses a database flag rather than a
   Certificate Revocation List or Online Certificate Status Protocol service.
6. **Replay protection is a demonstration.** The page recognizes an existing UUID,
   but there is no separate network message-ingestion API that rejects duplicates
   transactionally.
7. **No CSRF protection is implemented.** State-changing form submissions should
   use CSRF tokens before any internet deployment.
8. **No rate limiting or account lockout exists.** Login attempts and expensive
   key-generation operations could be abused.
9. **SQLite limits concurrent use.** It is suitable for a demonstration but not a
   busy multi-user deployment.
10. **The database viewer exposes sensitive learning data.** Every authenticated
    user can inspect system records. A production application would require
    administrator authorization and data minimization.
11. **Metadata remains visible.** Sender, recipient, time, message size, UUID, and
    certificate metadata are available to the server even though message content
    is encrypted.
12. **The stored plaintext hash may leak information.** An attacker with database
    access could test guesses for short or predictable messages against the hash.
13. **Input validation is basic.** Email syntax, password strength, message size,
    and username rules need stronger enforcement.
14. **Automated coverage is limited.** Current tests validate certificate issuance,
    encrypted round trips, tampering, and invalid signatures, but not every route,
    browser interaction, authorization boundary, or failure case.
15. **Single-machine trust model.** The local CA, application, keys, and database
    run on one machine, so the design does not model distributed trust or secure
    client-side key storage.

## Possible Challenges Faced During Development

### Key and Certificate Management

Generating, storing, loading, reissuing, revoking, and validating keys and
certificates requires consistent formats and timestamps. Losing the CA key or
changing the application secret makes existing encrypted key material unusable.

### Hybrid Encryption Design

RSA should not encrypt full messages. Combining AES-GCM for the message with
RSA-OAEP for the small AES key solves that limitation but introduces several
fields that must remain synchronized: ciphertext, tag, nonce, wrapped keys, UUID,
hash, and signature.

### Correct Signature Scope

Both signing and verification must construct exactly the same byte sequence. A
change to the UUID, ciphertext encoding, hash, certificate selection, or field
order causes verification to fail. Certificate rotation makes this harder unless
each message records the certificate used for signing.

### Database Transactions

Registration creates a user, keys, a certificate, and logs as one operation.
Messaging creates encrypted data and logs together. Partial commits could leave
inconsistent records, so failures should roll back the complete transaction.

### Time Handling

Certificate validity depends on accurate UTC timestamps. Mixing timezone-aware
and timezone-naive values can cause incorrect expiry decisions or runtime errors.

### Security Versus Demonstration Clarity

The project intentionally exposes ciphertext, hashes, database records, and attack
results so students can learn from them. Those choices improve visibility but
would expose too much information in a real messaging service.

### Environment and Dependency Setup

Virtual environments are machine-specific and should never be committed. Team
members must recreate the environment from `requirements.txt`, initialize their
own database, and generate their own local CA files.

### Collaborative Development

Both contributors may change models, routes, templates, and cryptographic payloads
at the same time. Small interface changes can break several layers. Short-lived
branches, focused commits, pull-request review, and running tests before merging
reduce these conflicts.

## Recommended Improvements

For a stronger future version, the team should:

1. Store private keys only on client devices and perform encryption and signing in
   the client.
2. Protect the CA key with a passphrase or external key-management service.
3. Store the exact signing certificate ID or fingerprint on each message.
4. Add Flask-WTF CSRF protection, rate limiting, stronger validation, security
   headers, HTTPS enforcement, and role-based access control.
5. Replace SQLite with PostgreSQL for multi-user deployment.
6. Implement formal certificate revocation and certificate-chain validation.
7. Remove or restrict the database viewer outside demonstration mode.
8. Avoid storing a plaintext digest unless it is necessary for the lesson.
9. Add route, authorization, negative-path, concurrency, and browser tests.
10. Use continuous integration to run tests automatically on every pull request.

## Running and Verifying the Project

From the project directory:

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
flask --app app init-db
flask --app app run
```

Open `http://127.0.0.1:5000`, register two users, send a message between them, and
inspect the dashboard and security-test page. Run the automated checks with:

```bash
pytest -q
```

Generated databases, certificates, logs, caches, environment files, and virtual
environments are intentionally excluded by `.gitignore` and must not be pushed to
GitHub.
