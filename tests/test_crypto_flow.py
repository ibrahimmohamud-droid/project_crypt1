from app import create_app
from crypto.messaging import MessageCryptoService
from crypto.pki import PKIService
from database import db
from database.models import User


def make_app():
    app = create_app("testing")
    app.config["SECRET_KEY"] = "test-secret-key-with-enough-length"
    with app.app_context():
        db.create_all()
        PKIService.ensure_ca()
    return app


def create_user(username, email):
    user = User(username=username, email=email)
    user.set_password("password123")
    db.session.add(user)
    db.session.flush()
    PKIService.generate_user_identity(user)
    return user


def test_certificate_issue_and_validate():
    app = make_app()
    with app.app_context():
        alice = create_user("alice", "alice@example.com")
        db.session.commit()

        cert = PKIService.latest_certificate(alice)
        valid, detail = PKIService.validate_certificate(cert)

        assert valid is True
        assert "valid" in detail.lower()


def test_registration_creates_user_and_certificate():
    app = make_app()

    with app.test_client() as client:
        response = client.post(
            "/auth/register",
            data={
                "username": "registration-test",
                "email": "registration@example.test",
                "password": "strong-test-password",
            },
            follow_redirects=False,
        )

    assert response.status_code == 302
    assert response.headers["Location"].endswith("/auth/login")

    with app.app_context():
        user = User.query.filter_by(username="registration-test").one()
        certificate = PKIService.latest_certificate(user)
        assert certificate is not None


def test_secure_message_round_trip_and_attack_detection():
    app = make_app()
    with app.app_context():
        alice = create_user("alice", "alice@example.com")
        bob = create_user("bob", "bob@example.com")
        db.session.commit()

        message = MessageCryptoService.send_message(alice, bob, "hello from alice")
        db.session.commit()

        decrypted = MessageCryptoService.decrypt_for_user(message, bob)
        sender_copy = MessageCryptoService.decrypt_for_user(message, alice)
        tampered, _ = MessageCryptoService.simulate_tamper(message)
        bad_signature, _ = MessageCryptoService.simulate_invalid_signature(message)

        assert decrypted["plaintext"] == "hello from alice"
        assert sender_copy["plaintext"] == "hello from alice"
        assert decrypted["integrity_ok"] is True
        assert decrypted["signature_ok"] is True
        assert tampered is True
        assert bad_signature is True
