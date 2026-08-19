"""
Secure Flask REST API — Remediated Version
Addresses: SQL Injection, Broken Access Control, Hardcoded Secrets, Insecure Password Hashing
"""

import os
import sqlite3
import functools

from flask import Flask, request, jsonify, g
from dotenv import load_dotenv

from hash_password import hash_password, verify_password

# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------
load_dotenv()  # Load environment variables from .env (never committed to VCS)

app = Flask(__name__)

# Secrets loaded from environment — NEVER hardcoded in source
DB_PATH     = os.environ.get("DB_PATH", "users.db")
ADMIN_TOKEN = os.environ.get("ADMIN_API_KEY")        # required; no fallback


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------
def get_db() -> sqlite3.Connection:
    """Return a per-request SQLite connection stored on Flask's 'g' object."""
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create tables if they don't already exist."""
    with app.app_context():
        db = get_db()
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT    NOT NULL UNIQUE,
                password TEXT    NOT NULL
            )
            """
        )
        db.commit()


# ---------------------------------------------------------------------------
# Authentication middleware (decorator)
# ---------------------------------------------------------------------------
def require_admin_token(f):
    """
    Decorator that enforces a valid Bearer / X-API-Key token on admin routes.

    REMEDIATION — Broken Access Control:
    Previously /admin was exposed with no authentication whatsoever.
    Now every request must supply the ADMIN_API_KEY from the environment.
    """
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        # Accept token via Authorization header OR X-API-Key header
        auth_header = request.headers.get("Authorization", "")
        api_key_header = request.headers.get("X-API-Key", "")

        provided_token = ""
        if auth_header.startswith("Bearer "):
            provided_token = auth_header.split(" ", 1)[1].strip()
        elif api_key_header:
            provided_token = api_key_header.strip()

        if not ADMIN_TOKEN:
            # Fail closed: if the env var is missing, deny all access
            return jsonify({"error": "Server misconfiguration — admin key not set"}), 500

        # Constant-time comparison to prevent timing attacks
        import hmac
        if not hmac.compare_digest(provided_token, ADMIN_TOKEN):
            return jsonify({"error": "Unauthorized"}), 401

        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/register", methods=["POST"])
def register():
    """
    Register a new user.

    REMEDIATION — SQL Injection:
    User-supplied 'username' is bound via a parameterised query ('?'),
    so it is treated as data, never as executable SQL.
    """
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    hashed = hash_password(password)  # Argon2id — salted, slow, memory-hard

    db = get_db()
    try:
        # ✅ SECURE: parameterised query — username is a bound parameter, not interpolated
        db.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (username, hashed),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "Username already exists"}), 409

    return jsonify({"message": f"User '{username}' registered successfully"}), 201


@app.route("/login", methods=["POST"])
def login():
    """
    Authenticate an existing user.

    REMEDIATION — SQL Injection:
    The SELECT uses a bound parameter ('?') rather than f-string / % interpolation.
    """
    data = request.get_json(silent=True) or {}
    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    db = get_db()
    # ✅ SECURE: parameterised query
    row = db.execute(
        "SELECT password FROM users WHERE username = ?",
        (username,),
    ).fetchone()

    if row is None or not verify_password(password, row["password"]):
        # Generic message — don't reveal whether username exists
        return jsonify({"error": "Invalid credentials"}), 401

    return jsonify({"message": "Login successful"}), 200


# ---------------------------------------------------------------------------
# Admin route — protected by require_admin_token decorator
# ---------------------------------------------------------------------------

@app.route("/admin", methods=["GET"])
@require_admin_token  # ✅ SECURE: access control enforced
def admin_panel():
    """
    Administrative endpoint — lists all registered usernames.

    REMEDIATION — Broken Access Control:
    Previously this route was accessible without any credentials.
    The @require_admin_token decorator now validates the ADMIN_API_KEY
    environment variable against the request's Authorization / X-API-Key header.
    """
    db = get_db()
    rows = db.execute("SELECT id, username FROM users").fetchall()
    users = [{"id": r["id"], "username": r["username"]} for r in rows]
    return jsonify({"users": users}), 200


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(debug=debug_mode)
