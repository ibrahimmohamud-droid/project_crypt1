"""Dashboard and secure chat routes."""

from __future__ import annotations

from sqlalchemy import or_
from flask import Blueprint, flash, g, redirect, render_template, request, url_for

from crypto.messaging import MessageCryptoService
from crypto.pki import PKIService
from database import db
from database.models import Certificate, Message, SecurityLog, User
from services.auth_service import login_required


dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/dashboard")
@login_required
def dashboard():
    user = g.current_user
    certificate = PKIService.latest_certificate(user)
    cert_ok, cert_status = PKIService.validate_certificate(certificate)
    users = User.query.filter(User.id != user.id).order_by(User.username).all()
    messages = (
        Message.query.filter(or_(Message.sender_id == user.id, Message.recipient_id == user.id))
        .order_by(Message.created_at.desc())
        .limit(20)
        .all()
    )
    logs = (
        SecurityLog.query.filter(or_(SecurityLog.user_id == user.id, SecurityLog.user_id.is_(None)))
        .order_by(SecurityLog.created_at.desc())
        .limit(20)
        .all()
    )

    decrypted_messages = []
    for message in messages:
        decrypted = None
        try:
            decrypted = MessageCryptoService.decrypt_for_user(message, user)
        except Exception as exc:
            decrypted = {"plaintext": f"Unable to decrypt: {exc}", "integrity_ok": False, "signature_ok": False}
        decrypted_messages.append((message, decrypted))
    db.session.commit()

    return render_template(
        "dashboard.html",
        certificate=certificate,
        cert_ok=cert_ok,
        cert_status=cert_status,
        users=users,
        messages=decrypted_messages,
        logs=logs,
    )


@dashboard_bp.route("/messages/send", methods=["POST"])
@login_required
def send_message():
    recipient_id = request.form.get("recipient_id", type=int)
    plaintext = request.form.get("message", "").strip()
    recipient = db.session.get(User, recipient_id) if recipient_id else None

    if recipient is None or recipient.id == g.current_user.id:
        flash("Choose a valid recipient.", "danger")
        return redirect(url_for("dashboard.dashboard"))
    if not plaintext:
        flash("Write a message before sending.", "warning")
        return redirect(url_for("dashboard.dashboard"))

    try:
        MessageCryptoService.send_message(g.current_user, recipient, plaintext)
        db.session.commit()
        flash("Message encrypted, signed, and sent.", "success")
    except Exception as exc:
        db.session.rollback()
        flash(f"Message was blocked: {exc}", "danger")

    return redirect(url_for("dashboard.dashboard"))


@dashboard_bp.route("/certificate/reissue", methods=["POST"])
@login_required
def reissue_certificate():
    PKIService.generate_user_identity(g.current_user)
    db.session.commit()
    flash("A new RSA key pair and certificate were issued.", "success")
    return redirect(url_for("dashboard.dashboard"))


@dashboard_bp.route("/certificate/revoke", methods=["POST"])
@login_required
def revoke_certificate():
    certificate = PKIService.latest_certificate(g.current_user)
    if certificate:
        certificate.revoke()
        db.session.commit()
        flash("Your current certificate was revoked.", "warning")
    return redirect(url_for("dashboard.dashboard"))
