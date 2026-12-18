"""Attack demonstration routes."""

from __future__ import annotations

from datetime import timedelta

from flask import Blueprint, flash, g, redirect, render_template, url_for
from sqlalchemy import or_

from crypto.messaging import MessageCryptoService
from crypto.pki import PKIService
from database import db
from database.models import Certificate, Message, SecurityLog, utc_now
from services.auth_service import login_required
from services.log_service import SecurityLogger


attack_bp = Blueprint("attack", __name__, url_prefix="/attacks")


@attack_bp.route("/", methods=["GET"])
@login_required
def attacks():
    latest_message = _latest_user_message()
    logs = SecurityLog.query.order_by(SecurityLog.created_at.desc()).limit(25).all()
    return render_template("attacks.html", latest_message=latest_message, logs=logs)


@attack_bp.route("/tamper", methods=["POST"])
@login_required
def tamper_message():
    message = _latest_user_message()
    if not message:
        flash("Send a message first, then run the tampering demo.", "warning")
        return redirect(url_for("attack.attacks"))
    detected, detail = MessageCryptoService.simulate_tamper(message)
    db.session.commit()
    flash(detail, "success" if detected else "danger")
    return redirect(url_for("attack.attacks"))


@attack_bp.route("/invalid-signature", methods=["POST"])
@login_required
def invalid_signature():
    message = _latest_user_message()
    if not message:
        flash("Send a message first, then run the signature demo.", "warning")
        return redirect(url_for("attack.attacks"))
    detected, detail = MessageCryptoService.simulate_invalid_signature(message)
    db.session.commit()
    flash(detail, "success" if detected else "danger")
    return redirect(url_for("attack.attacks"))


@attack_bp.route("/expired-certificate", methods=["POST"])
@login_required
def expired_certificate():
    cert = PKIService.latest_certificate(g.current_user)
    if not cert:
        flash("No certificate is available to test.", "warning")
        return redirect(url_for("attack.attacks"))

    expired = Certificate(
        user=g.current_user,
        serial_number=f"demo-expired-{cert.serial_number}",
        subject=cert.subject,
        issuer=cert.issuer,
        certificate_pem=cert.certificate_pem,
        fingerprint_sha256=cert.fingerprint_sha256,
        valid_from=utc_now() - timedelta(days=10),
        valid_until=utc_now() - timedelta(days=1),
    )
    valid, detail = PKIService.validate_certificate(expired)
    SecurityLogger.log("EXPIRED_CERT_DETECTED", detail, g.current_user.id, "CRITICAL")
    db.session.commit()
    flash("Expired certificate detected." if not valid else "Expired certificate was not detected.", "success" if not valid else "danger")
    return redirect(url_for("attack.attacks"))


@attack_bp.route("/revoked-certificate", methods=["POST"])
@login_required
def revoked_certificate():
    cert = PKIService.latest_certificate(g.current_user)
    if not cert:
        flash("No certificate is available to test.", "warning")
        return redirect(url_for("attack.attacks"))

    revoked = Certificate(
        user=g.current_user,
        serial_number=f"demo-revoked-{cert.serial_number}",
        subject=cert.subject,
        issuer=cert.issuer,
        certificate_pem=cert.certificate_pem,
        fingerprint_sha256=cert.fingerprint_sha256,
        valid_from=cert.valid_from,
        valid_until=cert.valid_until,
        is_revoked=True,
        revoked_at=utc_now(),
    )
    valid, detail = PKIService.validate_certificate(revoked)
    SecurityLogger.log("REVOKED_CERT_DETECTED", detail, g.current_user.id, "CRITICAL")
    db.session.commit()
    flash("Revoked certificate detected." if not valid else "Revoked certificate was not detected.", "success" if not valid else "danger")
    return redirect(url_for("attack.attacks"))


@attack_bp.route("/replay", methods=["POST"])
@login_required
def replay_attack():
    message = _latest_user_message()
    if not message:
        flash("Send a message first, then run the replay demo.", "warning")
        return redirect(url_for("attack.attacks"))

    existing = Message.query.filter_by(message_uuid=message.message_uuid).first()
    detected = existing is not None
    SecurityLogger.log(
        "REPLAY_DETECTED" if detected else "REPLAY_NOT_DETECTED",
        f"Replay check for message UUID {message.message_uuid}",
        g.current_user.id,
        "CRITICAL" if detected else "WARNING",
    )
    db.session.commit()
    flash("Replay attack prevented: duplicate message UUID was rejected.", "success")
    return redirect(url_for("attack.attacks"))


def _latest_user_message() -> Message | None:
    return (
        Message.query.filter(or_(Message.sender_id == g.current_user.id, Message.recipient_id == g.current_user.id))
        .order_by(Message.created_at.desc())
        .first()
    )
