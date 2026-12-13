import pytest

from app.main import create_app, issue_token, verify_token

SECRET = "test-secret-key-for-unit-tests-only"
PW = "correct-horse-battery"


@pytest.fixture()
def client():
    app = create_app(":memory:", secret=SECRET)
    return app.test_client()


def register(client, user="alice", pw=PW):
    return client.post("/register", json={"username": user, "password": pw})


def login(client, user="alice", pw=PW):
    return client.post("/login", json={"username": user, "password": pw})


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def test_refuses_to_start_without_secret(monkeypatch):
    monkeypatch.setattr("app.main.SECRET_KEY", None)
    with pytest.raises(RuntimeError):
        create_app(":memory:")


def test_register_and_login(client):
    assert register(client).status_code == 201
    r = login(client)
    assert r.status_code == 200
    assert "token" in r.get_json()


def test_weak_password_rejected(client):
    assert register(client, pw="short").status_code == 400


def test_bad_username_rejected(client):
    assert register(client, user="bad user!; DROP TABLE users").status_code == 400


def test_sql_injection_in_login_is_inert(client):
    register(client)
    r = login(client, user="alice' OR '1'='1", pw="x")
    assert r.status_code == 401


def test_wrong_password_generic_error(client):
    register(client)
    r1 = login(client, pw="wrong-password-123")
    r2 = login(client, user="nobody", pw="wrong-password-123")
    assert r1.status_code == r2.status_code == 401
    assert r1.get_json() == r2.get_json()  # no username enumeration


def test_account_lockout(client):
    register(client)
    for _ in range(5):
        login(client, pw="wrong-password-123")
    r = login(client)  # correct password but locked
    assert r.status_code == 423


def test_rate_limit(client):
    codes = [login(client, user="x", pw="y").status_code for _ in range(12)]
    assert 429 in codes


def test_notes_require_auth(client):
    assert client.post("/notes", json={"body": "hi"}).status_code == 401


def test_idor_blocked(client):
    register(client, "alice")
    register(client, "bob")
    ta = login(client, "alice").get_json()["token"]
    tb = login(client, "bob").get_json()["token"]
    note_id = client.post("/notes", json={"body": "secret"}, headers=auth(ta)).get_json()["id"]
    assert client.get(f"/notes/{note_id}", headers=auth(ta)).status_code == 200
    assert client.get(f"/notes/{note_id}", headers=auth(tb)).status_code == 404


def test_tampered_token_rejected():
    token = issue_token("alice", SECRET)
    payload, sig = token.split(".")
    assert verify_token(f"{payload}.{sig[:-2]}AA", SECRET) is None
    assert verify_token(token, "other-secret") is None


def test_expired_token_rejected(monkeypatch):
    token = issue_token("alice", SECRET)
    monkeypatch.setattr("app.main.time.time", lambda: 10**11)
    assert verify_token(token, SECRET) is None


def test_security_headers(client):
    r = client.get("/health")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
    assert "Strict-Transport-Security" in r.headers
