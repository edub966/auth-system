"""End-to-end checks of the auth lifecycle against an in-memory database."""

import pytest

from app import check_secrets, create_app
from app.extensions import db
from app.models import User
from config import Config

PASSWORD = "Secure123!"


@pytest.fixture
def app():
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "RATELIMIT_ENABLED": False,
        "SECRET_KEY": "test-secret",
        "JWT_SECRET_KEY": "test-jwt-secret-that-is-long-enough-for-hs256",
    })
    yield app
    with app.app_context():
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def register(client, email="user@example.com", password=PASSWORD):
    return client.post("/auth/register", json={"email": email, "password": password})


def login(client, email="user@example.com", password=PASSWORD):
    return client.post("/auth/login", json={"email": email, "password": password})


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def test_secret_key_is_a_string():
    assert isinstance(Config.SECRET_KEY, str)


def test_production_requires_real_secrets():
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        check_secrets({"APP_ENV": "production", "SECRET_KEY": Config.SECRET_KEY,
                       "JWT_SECRET_KEY": "x" * 40})
    check_secrets({"APP_ENV": "production", "SECRET_KEY": "s" * 40, "JWT_SECRET_KEY": "j" * 40})
    check_secrets({"APP_ENV": "development", "SECRET_KEY": Config.SECRET_KEY,
                   "JWT_SECRET_KEY": Config.JWT_SECRET_KEY})


def test_index_serves_demo_ui(client):
    res = client.get("/")
    assert res.status_code == 200
    assert b"<html" in res.data.lower()


def test_register_validation_and_duplicates(client):
    assert register(client, password="short").status_code == 400
    assert register(client, email="not-an-email").status_code == 400
    assert register(client).status_code == 201
    assert register(client, email="USER@example.com ").status_code == 409


def test_login_sets_httponly_refresh_cookie(client):
    register(client)
    assert login(client, password="Wrong123!").status_code == 401
    res = login(client)
    assert res.status_code == 200
    assert res.get_json()["role"] == "user"
    cookie = res.headers["Set-Cookie"]
    assert cookie.startswith("refresh_token=") and "HttpOnly" in cookie


def test_protected_and_admin_routes(client, app):
    register(client)
    token = login(client).get_json()["access_token"]
    assert client.get("/api/dashboard").status_code == 401
    res = client.get("/api/dashboard", headers=bearer(token))
    assert res.status_code == 200 and res.get_json()["role"] == "user"
    assert client.get("/api/admin/users", headers=bearer(token)).status_code == 403

    with app.app_context():
        User.query.filter_by(email="user@example.com").first().role = "admin"
        db.session.commit()
    admin_token = login(client).get_json()["access_token"]
    res = client.get("/api/admin/users", headers=bearer(admin_token))
    assert res.status_code == 200 and res.get_json()[0]["email"] == "user@example.com"


def test_refresh_issues_working_access_token(client):
    register(client)
    login(client)
    res = client.post("/auth/refresh")
    assert res.status_code == 200
    new_token = res.get_json()["access_token"]
    assert client.get("/api/dashboard", headers=bearer(new_token)).status_code == 200


def test_refresh_rejects_access_token_in_cookie(client):
    register(client)
    access = login(client).get_json()["access_token"]
    client.set_cookie("refresh_token", access)
    assert client.post("/auth/refresh").status_code == 401


def test_logout_revokes_access_and_refresh_tokens(client):
    register(client)
    access = login(client).get_json()["access_token"]
    refresh_cookie = client.get_cookie("refresh_token").value

    res = client.delete("/auth/logout", headers=bearer(access))
    assert res.status_code == 200
    assert client.get("/api/dashboard", headers=bearer(access)).status_code == 401

    # Re-presenting the old refresh cookie after logout must fail.
    client.set_cookie("refresh_token", refresh_cookie)
    assert client.post("/auth/refresh").status_code == 401


def test_refresh_without_cookie(client):
    assert client.post("/auth/refresh").status_code == 401


def test_login_is_rate_limited():
    app = create_app({"TESTING": True, "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                      "RATELIMIT_ENABLED": True,
                      "JWT_SECRET_KEY": "test-jwt-secret-that-is-long-enough-for-hs256"})
    client = app.test_client()
    codes = [login(client, password="Wrong123!").status_code for _ in range(6)]
    assert codes[:5] == [401] * 5 and codes[5] == 429
