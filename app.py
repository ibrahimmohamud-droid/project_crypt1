"""Flask entry point for SecureChatPKI."""

from __future__ import annotations

import os

from flask import Flask, g, render_template, session

from config import config_by_name
from database import db


def create_app(config_name: str | None = None) -> Flask:
    """Create and configure the Flask application."""

    selected_config = config_name or os.environ.get("FLASK_ENV", "development")
    app = Flask(__name__)
    app.config.from_object(config_by_name.get(selected_config, config_by_name["development"]))

    db.init_app(app)

    # This educational project does not use a migration service. Create any
    # missing SQLite tables automatically so a fresh clone is ready to use
    # immediately after its dependencies are installed.
    with app.app_context():
        from database import models  # noqa: F401 - registers the ORM models.

        db.create_all()

    register_blueprints(app)
    register_error_handlers(app)
    register_cli_commands(app)
    register_request_hooks(app)

    @app.route("/")
    def index():
        return render_template("index.html")

    return app


def register_blueprints(app: Flask) -> None:
    """Register application route groups."""

    from routes.attack import attack_bp
    from routes.auth import auth_bp
    from routes.db_viewer import db_viewer_bp
    from routes.dashboard import dashboard_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(attack_bp)
    app.register_blueprint(db_viewer_bp)


def register_request_hooks(app: Flask) -> None:
    """Load the current user into Flask's request context."""

    from database.models import User

    @app.before_request
    def load_current_user() -> None:
        user_id = session.get("user_id")
        g.current_user = db.session.get(User, user_id) if user_id else None

    @app.context_processor
    def inject_current_user() -> dict:
        return {"current_user": g.get("current_user")}


def register_error_handlers(app: Flask) -> None:
    """Register simple, user-friendly error pages."""

    @app.errorhandler(404)
    def not_found(error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        return render_template("errors/500.html"), 500


def register_cli_commands(app: Flask) -> None:
    """Register maintenance commands for local development."""

    @app.cli.command("init-db")
    def init_db() -> None:
        """Create all database tables."""

        from database import models  # noqa: F401 - imported so models are registered.
        from crypto.pki import PKIService

        PKIService.ensure_ca()
        db.create_all()
        app.logger.info("Database tables created.")


app = create_app()


if __name__ == "__main__":
    app.run()
