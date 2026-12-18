"""Authenticated encryption and digital signature helpers."""

from __future__ import annotations

import base64
import hashlib
import os
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from crypto.pki import PKIService
from database import db
from database.models import Message, User
from services.log_service import SecurityLogger


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64decode(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


class MessageCryptoService:
    """Encrypt, decrypt, sign, and verify messages."""

    @staticmethod
    def send_message(sender: User, recipient: User, plaintext: str) -> Message:
        sender_cert = PKIService.latest_certificate(sender)
        recipient_cert = PKIService.latest_certificate(recipient)

        sender_ok, sender_status = PKIService.validate_certificate(sender_cert)
        recipient_ok, recipient_status = PKIService.validate_certificate(recipient_cert)
        if not sender_ok:
            raise ValueError(f"Sender certificate rejected: {sender_status}")
        if not recipient_ok:
            raise ValueError(f"Recipient certificate rejected: {recipient_status}")

        message_uuid = str(uuid.uuid4())
        plaintext_bytes = plaintext.encode("utf-8")
        plaintext_hash = hashlib.sha256(plaintext_bytes).hexdigest()

        # AES-GCM gives confidentiality and authenticated encryption for the
        # message body. A fresh 256-bit AES key and nonce are generated per send.
        aes_key = os.urandom(32)
        nonce = os.urandom(12)
        aad = message_uuid.encode("utf-8")
        ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext_bytes, aad)
        encrypted_payload, tag = ciphertext[:-16], ciphertext[-16:]

        recipient_public_key = PKIService.certificate_public_key(recipient_cert)
        encrypted_key = recipient_public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        sender_public_key = PKIService.certificate_public_key(sender_cert)
        sender_encrypted_key = sender_public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        signing_key = PKIService.load_private_key(sender)
        signed_data = MessageCryptoService._signature_payload(
            message_uuid,
            b64encode(encrypted_payload),
            plaintext_hash,
        )
        signature = signing_key.sign(
            signed_data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )

        message = Message(
            sender=sender,
            recipient=recipient,
            ciphertext_b64=b64encode(encrypted_payload),
            encrypted_key_b64=b64encode(encrypted_key),
            sender_encrypted_key_b64=b64encode(sender_encrypted_key),
            nonce_b64=b64encode(nonce),
            tag_b64=b64encode(tag),
            signature_b64=b64encode(signature),
            plaintext_sha256=plaintext_hash,
            message_uuid=message_uuid,
        )
        db.session.add(message)
        SecurityLogger.log("MESSAGE_SENT", f"Encrypted message sent to {recipient.username}", sender.id)
        return message

    @staticmethod
    def decrypt_for_user(message: Message, user: User) -> dict[str, str | bool]:
        if user.id not in {message.sender_id, message.recipient_id}:
            raise PermissionError("This message is not part of the current user's conversation.")

        if user.id == message.recipient_id:
            key_owner = message.recipient
            encrypted_key_b64 = message.encrypted_key_b64
        elif user.id == message.sender_id and message.sender_encrypted_key_b64:
            key_owner = message.sender
            encrypted_key_b64 = message.sender_encrypted_key_b64
        else:
            raise PermissionError("This message is not decryptable by the current user.")

        private_key = PKIService.load_private_key(key_owner)
        aes_key = private_key.decrypt(
            b64decode(encrypted_key_b64),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        ciphertext_with_tag = b64decode(message.ciphertext_b64) + b64decode(message.tag_b64)
        plaintext = AESGCM(aes_key).decrypt(
            b64decode(message.nonce_b64),
            ciphertext_with_tag,
            message.message_uuid.encode("utf-8"),
        )
        plaintext_text = plaintext.decode("utf-8")
        integrity_ok = hashlib.sha256(plaintext).hexdigest() == message.plaintext_sha256
        signature_ok = MessageCryptoService.verify_signature(message)

        SecurityLogger.log(
            "MESSAGE_DECRYPTED",
            f"Message {message.message_uuid} decrypted; signature ok={signature_ok}",
            user.id,
        )
        return {
            "plaintext": plaintext_text,
            "integrity_ok": integrity_ok,
            "signature_ok": signature_ok,
            "certificate_status": PKIService.validate_certificate(PKIService.latest_certificate(message.sender))[1],
        }

    @staticmethod
    def verify_signature(message: Message) -> bool:
        sender_cert = PKIService.latest_certificate(message.sender)
        cert_ok, _ = PKIService.validate_certificate(sender_cert)
        if not cert_ok:
            SecurityLogger.log("SIGNATURE_CHECK_FAILED", "Sender certificate was not valid.", message.sender_id, "WARNING")
            return False

        public_key = PKIService.certificate_public_key(sender_cert)
        signed_data = MessageCryptoService._signature_payload(
            message.message_uuid,
            message.ciphertext_b64,
            message.plaintext_sha256,
        )
        try:
            public_key.verify(
                b64decode(message.signature_b64),
                signed_data,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )
        except InvalidSignature:
            SecurityLogger.log("SIGNATURE_CHECK_FAILED", "Invalid digital signature detected.", message.sender_id, "CRITICAL")
            return False

        SecurityLogger.log("SIGNATURE_VERIFIED", "Message digital signature verified.", message.sender_id)
        return True

    @staticmethod
    def simulate_tamper(message: Message) -> tuple[bool, str]:
        tampered = MessageCryptoService._clone_message_dict(message)
        raw = bytearray(b64decode(tampered["ciphertext_b64"]))
        if raw:
            raw[0] ^= 1
        tampered["ciphertext_b64"] = b64encode(bytes(raw))
        try:
            fake = Message(**tampered)
            MessageCryptoService.decrypt_for_user(fake, message.recipient)
        except Exception:
            SecurityLogger.log("TAMPER_DETECTED", "AES-GCM rejected a modified ciphertext.", message.recipient_id, "CRITICAL")
            return True, "Tampering detected: modified ciphertext failed authenticated decryption."
        return False, "Tampering was not detected."

    @staticmethod
    def simulate_invalid_signature(message: Message) -> tuple[bool, str]:
        tampered = MessageCryptoService._clone_message_dict(message)
        tampered["signature_b64"] = b64encode(os.urandom(128))
        fake = Message(**tampered)
        detected = not MessageCryptoService.verify_signature(fake)
        if detected:
            SecurityLogger.log("INVALID_SIGNATURE_DETECTED", "Forged signature was rejected.", message.recipient_id, "CRITICAL")
            return True, "Invalid signature detected: sender authentication failed."
        return False, "Invalid signature was not detected."

    @staticmethod
    def _clone_message_dict(message: Message) -> dict:
        return {
            "sender": message.sender,
            "recipient": message.recipient,
            "ciphertext_b64": message.ciphertext_b64,
            "encrypted_key_b64": message.encrypted_key_b64,
            "sender_encrypted_key_b64": message.sender_encrypted_key_b64,
            "nonce_b64": message.nonce_b64,
            "tag_b64": message.tag_b64,
            "signature_b64": message.signature_b64,
            "plaintext_sha256": message.plaintext_sha256,
            "message_uuid": str(uuid.uuid4()),
        }

    @staticmethod
    def _signature_payload(message_uuid: str, ciphertext_b64: str, plaintext_hash: str) -> bytes:
        return f"{message_uuid}:{ciphertext_b64}:{plaintext_hash}".encode("utf-8")
