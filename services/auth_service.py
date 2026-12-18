"""Authentication helpers."""

from __future__ import annotations

from functools import wraps

from flask import flash, g, redirect, url_for


def login_required(view):
    """Require an authenticated user before entering a view."""

    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if g.get("current_user") is None:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped_view
