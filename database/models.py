"""Database models for SecureChatPKI."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship
from werkzeug.security import check_password_hash, generate_password_hash

from database import db


def utc_now() -> datetime:
    """Return a UTC timestamp compatible with SQLite."""

    return datetime.now(UTC).replace(tzinfo=None)


class User(db.Model):
    """Registered application user with password and RSA identity material."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    # Private keys should be encrypted before this field is populated by the
    # PKI module. The public key can be shared and embedded in a certificate.
    public_key_pem: Mapped[str | None] = mapped_column(Text, nullable=True)
    encrypted_private_key_pem: Mapped[str | None] = mapped_column(Text, nullable=True)

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    certificates: Mapped[list["Certificate"]] = relationship(
        back_populates="user",
        cascade="all, delete-orphan",
    )
    sent_messages: Mapped[list["Message"]] = relationship(
        foreign_keys="Message.sender_id",
        back_populates="sender",
    )
    received_messages: Mapped[list["Message"]] = relationship(
        foreign_keys="Message.recipient_id",
        back_populates="recipient",
    )

    def set_password(self, password: str) -> None:
        """Hash a password using Werkzeug's modern password hashing defaults."""

        self.password_hash = generate_password_hash(password)

    def verify_password(self, password: str) -> bool:
        """Check a plaintext password against the stored password hash."""

        return check_password_hash(self.password_hash, password)

    def __repr__(self) -> str:
        return f"<User {self.username}>"


class Certificate(db.Model):
    """X.509 certificate issued by the local demonstration CA."""

    __tablename__ = "certificates"
    __table_args__ = (UniqueConstraint("serial_number", name="uq_certificate_serial_number"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)

    serial_number: Mapped[str] = mapped_column(String(128), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    issuer: Mapped[str] = mapped_column(String(255), nullable=False)
    certificate_pem: Mapped[str] = mapped_column(Text, nullable=False)
    fingerprint_sha256: Mapped[str] = mapped_column(String(128), nullable=False, index=True)

    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    valid_until: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    user: Mapped[User] = relationship(back_populates="certificates")

    @property
    def is_expired(self) -> bool:
        return utc_now() > self.valid_until

    @property
    def is_valid_for_use(self) -> bool:
        return not self.is_revoked and not self.is_expired and self.valid_from <= utc_now()

    def revoke(self) -> None:
        self.is_revoked = True
        self.revoked_at = utc_now()

    def __repr__(self) -> str:
        return f"<Certificate serial={self.serial_number} subject={self.subject}>"


class Message(db.Model):
    """Encrypted message and its verification metadata."""

    __tablename__ = "messages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)
    recipient_id: Mapped[int] = mapped_column(ForeignKey("users.id"), nullable=False, index=True)

    # AES-256 ciphertext is stored for demonstration. The AES key itself will be
    # encrypted for the recipient with RSA in the communication module.
    ciphertext_b64: Mapped[str] = mapped_column(Text, nullable=False)
    encrypted_key_b64: Mapped[str] = mapped_column(Text, nullable=False)
    sender_encrypted_key_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    nonce_b64: Mapped[str] = mapped_column(String(128), nullable=False)
    tag_b64: Mapped[str] = mapped_column(String(128), nullable=False)

    signature_b64: Mapped[str] = mapped_column(Text, nullable=False)
    plaintext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    message_uuid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False, index=True)

    is_tampered: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_replay: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    read_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    sender: Mapped[User] = relationship(foreign_keys=[sender_id], back_populates="sent_messages")
    recipient: Mapped[User] = relationship(foreign_keys=[recipient_id], back_populates="received_messages")

    def __repr__(self) -> str:
        return f"<Message {self.message_uuid} from={self.sender_id} to={self.recipient_id}>"


class SecurityLog(db.Model):
    """Audit trail for authentication, PKI, messaging, and attack demos."""

    __tablename__ = "security_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(20), default="INFO", nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    user: Mapped[User | None] = relationship()

    def __repr__(self) -> str:
        return f"<SecurityLog {self.event_type} severity={self.severity}>"
