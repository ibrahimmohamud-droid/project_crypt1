"""Read-only database viewer for local project demonstrations."""

from __future__ import annotations

from flask import Blueprint, render_template

from database.models import Certificate, Message, SecurityLog, User
from services.auth_service import login_required


db_viewer_bp = Blueprint("db_viewer", __name__, url_prefix="/database")


@db_viewer_bp.route("/")
@login_required
def database_view():
    """Show the current SQLite records in a browser-friendly format.

    This route is intentionally read-only and masks sensitive fields so the
    project can demonstrate persistence without exposing secret material.
    """

    users = User.query.order_by(User.created_at.desc()).all()
    certificates = Certificate.query.order_by(Certificate.created_at.desc()).all()
    messages = Message.query.order_by(Message.created_at.desc()).all()
    logs = SecurityLog.query.order_by(SecurityLog.created_at.desc()).limit(100).all()
    return render_template(
        "database.html",
        users=users,
        certificates=certificates,
        messages=messages,
        logs=logs,
    )
