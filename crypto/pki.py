"""Local certificate authority and X.509 certificate utilities."""

from __future__ import annotations

import hashlib
from datetime import timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
from flask import current_app

from database import db
from database.models import Certificate, User, utc_now
from services.log_service import SecurityLogger


CA_NAME = "SecureChatPKI Local Certificate Authority"


class PKIService:
    """Manage the demonstration CA, user RSA keys, and certificates."""

    @staticmethod
    def ensure_ca() -> tuple[rsa.RSAPrivateKey, x509.Certificate]:
        """Create or load the local CA.

        RSA is used here because it is a familiar public-key primitive for
        signing certificates and exchanging small secrets in PKI demonstrations.
        """

        cert_dir = Path(current_app.config["CERTIFICATE_DIR"])
        cert_dir.mkdir(parents=True, exist_ok=True)
        key_path = cert_dir / "ca_private_key.pem"
        cert_path = cert_dir / "ca_certificate.pem"

        if key_path.exists() and cert_path.exists():
            private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
            return private_key, certificate

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=current_app.config["RSA_KEY_SIZE"],
        )
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "KE"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureChatPKI University Lab"),
                x509.NameAttribute(NameOID.COMMON_NAME, CA_NAME),
            ]
        )
        now = utc_now()
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=True,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(private_key=private_key, algorithm=hashes.SHA256())
        )

        key_path.write_bytes(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        return private_key, certificate

    @staticmethod
    def generate_user_identity(user: User) -> Certificate:
        """Generate a user RSA key pair and issue a CA-signed X.509 certificate."""

        ca_key, ca_cert = PKIService.ensure_ca()
        user_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=current_app.config["RSA_KEY_SIZE"],
        )

        password = current_app.config["SECRET_KEY"].encode("utf-8")
        public_key_pem = user_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        encrypted_private_key_pem = user_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password),
        )

        now = utc_now()
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureChatPKI Users"),
                x509.NameAttribute(NameOID.COMMON_NAME, user.username),
                x509.NameAttribute(NameOID.EMAIL_ADDRESS, user.email),
            ]
        )
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(user_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=False,
                    key_encipherment=True,
                    content_commitment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(private_key=ca_key, algorithm=hashes.SHA256())
        )

        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
        fingerprint = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()

        user.public_key_pem = public_key_pem.decode("utf-8")
        user.encrypted_private_key_pem = encrypted_private_key_pem.decode("utf-8")

        certificate = Certificate(
            user=user,
            serial_number=str(cert.serial_number),
            subject=cert.subject.rfc4514_string(),
            issuer=cert.issuer.rfc4514_string(),
            certificate_pem=cert_pem,
            fingerprint_sha256=fingerprint,
            valid_from=cert.not_valid_before_utc.replace(tzinfo=None),
            valid_until=cert.not_valid_after_utc.replace(tzinfo=None),
        )
        db.session.add(certificate)
        SecurityLogger.log("KEY_GENERATED", f"Generated RSA identity key pair for {user.username}", user.id)
        SecurityLogger.log("CERT_ISSUED", f"Issued X.509 certificate {certificate.serial_number}", user.id)
        return certificate

    @staticmethod
    def load_private_key(user: User) -> rsa.RSAPrivateKey:
        if not user.encrypted_private_key_pem:
            raise ValueError("User does not have a private key.")
        return serialization.load_pem_private_key(
            user.encrypted_private_key_pem.encode("utf-8"),
            password=current_app.config["SECRET_KEY"].encode("utf-8"),
        )

    @staticmethod
    def latest_certificate(user: User) -> Certificate | None:
        # Simulated attacks use temporary ORM objects that must never be saved.
        # A certificate lookup should not cause SQLAlchemy to autoflush them.
        with db.session.no_autoflush:
            return (
                Certificate.query.filter_by(user_id=user.id)
                .order_by(Certificate.created_at.desc())
                .first()
            )

    @staticmethod
    def validate_certificate(certificate: Certificate | None) -> tuple[bool, str]:
        """Validate certificate dates, revocation flag, and CA signature."""

        if certificate is None:
            return False, "No certificate found."
        if certificate.is_revoked:
            return False, "Certificate has been revoked."
        if certificate.is_expired:
            return False, "Certificate has expired."
        if certificate.valid_from > utc_now():
            return False, "Certificate is not valid yet."

        _, ca_cert = PKIService.ensure_ca()
        cert = x509.load_pem_x509_certificate(certificate.certificate_pem.encode("utf-8"))
        try:
            ca_cert.public_key().verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm,
            )
        except Exception:
            return False, "Certificate signature is not trusted by the local CA."

        return True, "Certificate is valid and trusted."

    @staticmethod
    def certificate_public_key(certificate: Certificate):
        cert = x509.load_pem_x509_certificate(certificate.certificate_pem.encode("utf-8"))
        return cert.public_key()
