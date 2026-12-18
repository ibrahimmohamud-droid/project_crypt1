"""Security audit logging helpers."""

from __future__ import annotations

from flask import has_request_context, request

from database import db
from database.models import SecurityLog


class SecurityLogger:
    """Centralized audit logger for user-visible security events."""

    @staticmethod
    def log(
        event_type: str,
        description: str,
        user_id: int | None = None,
        severity: str = "INFO",
    ) -> SecurityLog:
        ip_address = None
        user_agent = None
        if has_request_context():
            ip_address = request.headers.get("X-Forwarded-For", request.remote_addr)
            user_agent = request.headers.get("User-Agent", "")[:255]

        entry = SecurityLog(
            user_id=user_id,
            event_type=event_type,
            severity=severity,
            description=description,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        db.session.add(entry)
        return entry
