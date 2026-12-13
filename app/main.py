"""SecureShip API: a small Flask service built with security controls first.

Controls implemented (see docs/THREAT_MODEL.md for mapping):
  - Password hashing with scrypt (werkzeug)
  - Signed, short-lived JWT-style tokens (HMAC-SHA256, stdlib only)
  - Per-IP rate limiting on login (brute-force / credential-stuffing defence)
  - Account lockout after repeated failures
  - Strict input validation
  - Security headers on every response
  - Structured JSON security-event logging consumed by the detection pipeline
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import sys
import time
from collections import defaultdict, deque

from flask import Flask, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

SECRET_KEY = os.environ.get("SECURESHIP_SECRET")
TOKEN_TTL_SECONDS = 900
MAX_FAILED_LOGINS = 5
LOCKOUT_SECONDS = 300
RATE_LIMIT_WINDOW = 60
RATE_LIMIT_MAX = 10
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_]{3,32}$")

_rate_buckets = defaultdict(deque)


def _security_logger() -> logging.Logger:
    logger = logging.getLogger("secureship.security")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
    return logger


def log_event(event: str, **fields) -> None:
    record = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": event,
        "src_ip": request.remote_addr if request else None,
        **fields,
    }
    _security_logger().info(json.dumps(record, sort_keys=True))


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue_token(username: str, secret: str) -> str:
    payload = _b64(json.dumps({"sub": username, "exp": int(time.time()) + TOKEN_TTL_SECONDS}).encode())
    sig = _b64(hmac.new(secret.encode(), payload.encode(), hashlib.sha256).digest())
    return f"{payload}.{sig}"


def verify_token(token: str, secret: str):
    try:
        payload, sig = token.split(".")
        expected = _b64(hmac.new(secret.encode(), payload.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(_unb64(payload))
        if data["exp"] < time.time():
            return None
        return data
    except (ValueError, KeyError, json.JSONDecodeError):
        return None


def create_app(db_path: str = ":memory:", secret: str | None = None) -> Flask:
    app = Flask(__name__)
    app.config["SECRET"] = secret or SECRET_KEY
    if not app.config["SECRET"]:
        raise RuntimeError("SECURESHIP_SECRET must be set; refusing to start with no signing key")
    app.config["DB_PATH"] = db_path
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    _rate_buckets.clear()

    shared_conn = sqlite3.connect(db_path, check_same_thread=False)
    shared_conn.row_factory = sqlite3.Row
    shared_conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            pw_hash TEXT NOT NULL,
            failed INTEGER NOT NULL DEFAULT 0,
            locked_until REAL NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner TEXT NOT NULL,
            body TEXT NOT NULL
        );
        """
    )
    app.config["DB"] = shared_conn

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return resp

    def rate_limited(ip: str) -> bool:
        now = time.time()
        bucket = _rate_buckets[ip]
        while bucket and bucket[0] < now - RATE_LIMIT_WINDOW:
            bucket.popleft()
        if len(bucket) >= RATE_LIMIT_MAX:
            return True
        bucket.append(now)
        return False

    def require_auth():
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        return verify_token(header[7:], app.config["SECRET"])

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.post("/register")
    def register():
        body = request.get_json(silent=True) or {}
        username, password = body.get("username", ""), body.get("password", "")
        if not isinstance(username, str) or not USERNAME_RE.match(username):
            return jsonify(error="invalid username"), 400
        if not isinstance(password, str) or len(password) < 12:
            return jsonify(error="password must be at least 12 characters"), 400
        db = app.config["DB"]
        try:
            db.execute(
                "INSERT INTO users (username, pw_hash) VALUES (?, ?)",
                (username, generate_password_hash(password, method="scrypt")),
            )
            db.commit()
        except sqlite3.IntegrityError:
            return jsonify(error="username unavailable"), 409
        log_event("user_registered", user=username)
        return jsonify(status="created"), 201

    @app.post("/login")
    def login():
        ip = request.remote_addr or "unknown"
        if rate_limited(ip):
            log_event("rate_limit_exceeded", endpoint="/login")
            return jsonify(error="too many requests"), 429

        body = request.get_json(silent=True) or {}
        username, password = body.get("username", ""), body.get("password", "")
        if not isinstance(username, str) or not isinstance(password, str):
            return jsonify(error="invalid credentials"), 401

        db = app.config["DB"]
        row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if row and row["locked_until"] > time.time():
            log_event("login_blocked_locked", user=username)
            return jsonify(error="account temporarily locked"), 423

        # Constant-ish work whether or not the user exists, to blunt username enumeration timing.
        dummy = "scrypt:32768:8:1$x$" + "0" * 128
        ok = check_password_hash(row["pw_hash"] if row else dummy, password)

        if row and ok:
            db.execute("UPDATE users SET failed = 0, locked_until = 0 WHERE username = ?", (username,))
            db.commit()
            log_event("login_success", user=username)
            return jsonify(token=issue_token(username, app.config["SECRET"]))

        if row:
            failed = row["failed"] + 1
            locked_until = time.time() + LOCKOUT_SECONDS if failed >= MAX_FAILED_LOGINS else 0
            db.execute(
                "UPDATE users SET failed = ?, locked_until = ? WHERE username = ?",
                (failed, locked_until, username),
            )
            db.commit()
            if locked_until:
                log_event("account_locked", user=username)
        log_event("login_failure", user=username[:64])
        return jsonify(error="invalid credentials"), 401

    @app.post("/notes")
    def create_note():
        claims = require_auth()
        if not claims:
            log_event("unauthorized_access", endpoint="/notes")
            return jsonify(error="unauthorized"), 401
        body = request.get_json(silent=True) or {}
        text = body.get("body", "")
        if not isinstance(text, str) or not (1 <= len(text) <= 2000):
            return jsonify(error="body must be 1-2000 characters"), 400
        db = app.config["DB"]
        cur = db.execute("INSERT INTO notes (owner, body) VALUES (?, ?)", (claims["sub"], text))
        db.commit()
        return jsonify(id=cur.lastrowid), 201

    @app.get("/notes/<int:note_id>")
    def get_note(note_id: int):
        claims = require_auth()
        if not claims:
            log_event("unauthorized_access", endpoint="/notes/<id>")
            return jsonify(error="unauthorized"), 401
        db = app.config["DB"]
        row = db.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
        # Authorisation check on the object itself (prevents IDOR / BOLA).
        if not row or row["owner"] != claims["sub"]:
            if row:
                log_event("idor_attempt", user=claims["sub"], note_id=note_id)
            return jsonify(error="not found"), 404
        return jsonify(id=row["id"], body=row["body"])

    return app


if __name__ == "__main__":
    create_app(os.environ.get("SECURESHIP_DB", "secureship.db")).run(host="127.0.0.1", port=8080)
