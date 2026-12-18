PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username VARCHAR(80) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    public_key_pem TEXT,
    encrypted_private_key_pem TEXT,
    is_active BOOLEAN NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL,
    last_login_at DATETIME
);

CREATE INDEX IF NOT EXISTS ix_users_username ON users (username);
CREATE INDEX IF NOT EXISTS ix_users_email ON users (email);

CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    serial_number VARCHAR(128) NOT NULL UNIQUE,
    subject VARCHAR(255) NOT NULL,
    issuer VARCHAR(255) NOT NULL,
    certificate_pem TEXT NOT NULL,
    fingerprint_sha256 VARCHAR(128) NOT NULL,
    valid_from DATETIME NOT NULL,
    valid_until DATETIME NOT NULL,
    is_revoked BOOLEAN NOT NULL DEFAULT 0,
    revoked_at DATETIME,
    created_at DATETIME NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE INDEX IF NOT EXISTS ix_certificates_user_id ON certificates (user_id);
CREATE INDEX IF NOT EXISTS ix_certificates_fingerprint_sha256 ON certificates (fingerprint_sha256);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY,
    sender_id INTEGER NOT NULL,
    recipient_id INTEGER NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    encrypted_key_b64 TEXT NOT NULL,
    sender_encrypted_key_b64 TEXT,
    nonce_b64 VARCHAR(128) NOT NULL,
    tag_b64 VARCHAR(128) NOT NULL,
    signature_b64 TEXT NOT NULL,
    plaintext_sha256 VARCHAR(64) NOT NULL,
    message_uuid VARCHAR(36) NOT NULL UNIQUE,
    is_tampered BOOLEAN NOT NULL DEFAULT 0,
    is_replay BOOLEAN NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL,
    read_at DATETIME,
    FOREIGN KEY(sender_id) REFERENCES users (id),
    FOREIGN KEY(recipient_id) REFERENCES users (id)
);

CREATE INDEX IF NOT EXISTS ix_messages_sender_id ON messages (sender_id);
CREATE INDEX IF NOT EXISTS ix_messages_recipient_id ON messages (recipient_id);
CREATE INDEX IF NOT EXISTS ix_messages_message_uuid ON messages (message_uuid);

CREATE TABLE IF NOT EXISTS security_logs (
    id INTEGER PRIMARY KEY,
    user_id INTEGER,
    event_type VARCHAR(80) NOT NULL,
    severity VARCHAR(20) NOT NULL DEFAULT 'INFO',
    description TEXT NOT NULL,
    ip_address VARCHAR(45),
    user_agent VARCHAR(255),
    created_at DATETIME NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users (id)
);

CREATE INDEX IF NOT EXISTS ix_security_logs_user_id ON security_logs (user_id);
CREATE INDEX IF NOT EXISTS ix_security_logs_event_type ON security_logs (event_type);
