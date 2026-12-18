# Cryptographic Design

## Registration

When a user registers, SecureChatPKI:

1. Hashes the user's password with Werkzeug's password hashing helpers.
2. Generates a 2048-bit RSA key pair.
3. Encrypts the private key before storing it.
4. Creates an X.509 certificate binding the username and email to the public key.
5. Signs that certificate with the local SecureChatPKI Certificate Authority.

## Sending a Message

For every message:

1. The sender and recipient certificates are validated.
2. A random 256-bit AES key is generated.
3. AES-GCM encrypts the plaintext with a fresh nonce.
4. RSA-OAEP encrypts the AES key to the recipient's public key.
5. SHA-256 hashes the plaintext for integrity demonstration.
6. RSA-PSS signs the message UUID, ciphertext, and plaintext hash.
7. Ciphertext, encrypted key, nonce, tag, signature, and hash are saved.

## Receiving a Message

The app:

1. Decrypts the AES key with the recipient private key.
2. Decrypts and authenticates the ciphertext with AES-GCM.
3. Recomputes the SHA-256 hash.
4. Verifies the sender signature using the sender certificate public key.
5. Records the result in the security log.

## Attack Demonstrations

- Tampered message detection: AES-GCM rejects modified ciphertext.
- Invalid signature detection: RSA-PSS rejects a forged signature.
- Expired certificate detection: certificate validity dates are checked.
- Revoked certificate detection: revoked certificates are blocked.
- Replay prevention: message UUIDs are unique and duplicate UUIDs are rejected.
