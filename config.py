"""Application configuration for SecureChatPKI.

The defaults are suitable for local development and demonstrations. Sensitive
values can be overridden with environment variables when deploying or testing.
"""

from __future__ import annotations

import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent


class Config:
    """Base Flask configuration shared by all environments."""

    SECRET_KEY = os.environ.get("SECRET_KEY", "dev-change-this-secret-key")
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{BASE_DIR / 'database' / 'securechatpki.sqlite3'}",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PERMANENT_SESSION_LIFETIME = 3600

    CERTIFICATE_DIR = BASE_DIR / "certificates"
    LOG_DIR = BASE_DIR / "logs"

    # RSA is used for identity keys, certificate signatures, and exchanging
    # symmetric message keys in this educational PKI simulation.
    RSA_KEY_SIZE = 2048

    # AES-256 is used for message confidentiality because it is fast,
    # standardized, and appropriate for encrypting message payloads.
    AES_KEY_SIZE_BYTES = 32

    # SHA-256 is used for message integrity hashes and certificate fingerprints.
    HASH_ALGORITHM = "SHA-256"


class DevelopmentConfig(Config):
    DEBUG = True


class TestingConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False


class ProductionConfig(Config):
    DEBUG = False
    SESSION_COOKIE_SECURE = True


config_by_name = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}
