"""Registration, login, and logout routes."""

from __future__ import annotations

from flask import Blueprint, flash, redirect, render_template, request, session, url_for

from crypto.pki import PKIService
from database import db
from database.models import User, utc_now
from services.log_service import SecurityLogger


auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or len(password) < 8:
            flash("Use a username, email, and a password of at least 8 characters.", "danger")
            return render_template("auth/register.html")

        if User.query.filter((User.username == username) | (User.email == email)).first():
            flash("That username or email is already registered.", "danger")
            return render_template("auth/register.html")

        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.flush()
        PKIService.generate_user_identity(user)
        SecurityLogger.log("USER_REGISTERED", f"New user registered: {username}", user.id)
        db.session.commit()

        flash("Account created. Your RSA keys and X.509 certificate were issued.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = User.query.filter_by(username=username).first()

        if user is None or not user.verify_password(password):
            SecurityLogger.log("LOGIN_FAILED", f"Failed login for username '{username}'", severity="WARNING")
            db.session.commit()
            flash("Invalid username or password.", "danger")
            return render_template("auth/login.html")

        session.clear()
        session["user_id"] = user.id
        session.permanent = True
        user.last_login_at = utc_now()
        SecurityLogger.log("LOGIN_SUCCESS", f"User logged in: {user.username}", user.id)
        db.session.commit()
        return redirect(url_for("dashboard.dashboard"))

    return render_template("auth/login.html")


@auth_bp.route("/logout")
def logout():
    user_id = session.get("user_id")
    if user_id:
        SecurityLogger.log("LOGOUT", "User logged out.", user_id)
        db.session.commit()
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("index"))
