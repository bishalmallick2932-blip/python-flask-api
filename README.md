# Secure Flask REST API

A Python Flask REST API with all common security weaknesses remediated, produced as a submission for the *Secure Application Development and Applied Cryptography* assignment.

---

## Table of Contents

1. [Project Structure](#1-project-structure)
2. [STRIDE Threat Model](#2-stride-threat-model)
3. [OWASP Top 10 Remediations](#3-owasp-top-10-remediations)
4. [Secure Password Hashing](#4-secure-password-hashing)
5. [Secret Management](#5-secret-management)
6. [CI/CD Security Gate](#6-cicd-security-gate)
7. [Supply Chain Security](#7-supply-chain-security)
8. [Running Locally](#8-running-locally)

---

## 1. Project Structure

```
.
├── app.py                          # Flask application (remediated)
├── hash_password.py                # Argon2id hashing & verification
├── requirements.txt                # Pinned dependencies
├── .env.example                    # Environment variable template (no secrets)
├── .gitignore                      # Excludes .env and generated files
└── .github/
    └── workflows/
        └── security.yml            # GitHub Actions security gate
```

---

## 2. STRIDE Threat Model


| STRIDE Category            | Threat                                                                                                                              | Targeted Component                                  | Mitigation                                                                                                                                                                  |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Spoofing**               | An attacker forges a login request with a stolen username and guesses a weak password, impersonating a legitimate user.             | `/login` endpoint                                   | Enforce Argon2id password hashing (slow, salted) and implement account lockout / rate-limiting after N failed attempts.                                                     |
| **Tampering**              | An attacker intercepts an HTTP response in transit and modifies account data (e.g., changes `"role": "user"` to `"role": "admin"`). | API response data in transit                        | Enforce HTTPS/TLS (e.g., via NGINX + Let's Encrypt) for all traffic so responses cannot be read or altered in transit.                                                      |
| **Repudiation**            | A malicious admin deletes user records and then denies performing the action because no audit log exists.                           | `/admin` endpoint and the database write operations | Implement an immutable audit log (e.g., append-only table or SIEM integration) that records actor, action, timestamp, and IP for every admin operation.                     |
| **Information Disclosure** | A detailed stack trace or SQL error message is returned to the client, leaking the database schema, table names, or file paths.     | Flask error handlers / database connection          | Disable `FLASK_DEBUG` in production; use generic error messages client-side; log detailed errors server-side only.                                                          |
| **Denial of Service**      | An attacker floods the `/register` endpoint with requests, exhausting database connections or compute resources.                    | `/register` endpoint                                | Apply request-rate limiting (e.g., Flask-Limiter or an API gateway), set connection pool limits, and use a web application firewall (WAF).                                  |
| **Elevation of Privilege** | An unauthenticated user accesses the `/admin` route (previously unprotected) and retrieves all usernames or deletes records.        | `/admin` endpoint                                   | Enforce `@require_admin_token` middleware that validates a long, random `ADMIN_API_KEY` loaded from the environment using constant-time comparison (`hmac.compare_digest`). |


---

## 3. OWASP Top 10 Remediations

### 3.1 Injection — SQL Injection (A05:2025)

#### Why the insecure pattern is exploitable

Direct string interpolation embeds user-supplied input verbatim into the SQL query. An attacker can supply a crafted username such as `' OR '1'='1` to bypass the `WHERE` clause entirely, or use `'; DROP TABLE users; --` to destroy data. Because the database engine parses the interpolated string as both data *and* SQL syntax, it cannot distinguish the attacker's injected tokens from legitimate query logic.

#### Insecure pattern

```python
# ❌ INSECURE — raw string concatenation (f-string / % operator)
username = request.json["username"]
password = request.json["password"]

# Attacker input: username = "' OR '1'='1"
query = "SELECT password FROM users WHERE username = '" + username + "'"
row = db.execute(query).fetchone()
# → Executes: SELECT password FROM users WHERE username = '' OR '1'='1'
# → Returns the first row regardless of the supplied password
```

#### Remediated pattern

```python
# ✅ SECURE — parameterised query (prepared statement)
username = request.json["username"]
password = request.json["password"]

# The '?' placeholder is bound by the DB driver, never interpolated
row = db.execute(
    "SELECT password FROM users WHERE username = ?",
    (username,),        # passed as a separate data tuple
).fetchone()
# → The driver sends the query and the parameter in separate protocol frames.
#   No matter what 'username' contains, it is treated as a literal string value.
```

#### How the fix closes the vulnerability

Parameterised queries (prepared statements) separate *code* from *data* at the protocol level. The SQL template is compiled first; user input is then bound as a typed parameter, so the database engine never parses it as SQL syntax. Even a value like `'; DROP TABLE users; --` is treated as a harmless string literal.

---

### 3.2 Broken Access Control (A01:2025)

#### Why the insecure pattern is exploitable

An unauthenticated route accepts every incoming request without checking the caller's identity. Any client — including an anonymous attacker — can call `GET /admin` and receive the full list of registered usernames (or trigger privileged operations). There is no credential gate, so enumeration and data exfiltration require zero effort.

#### Insecure pattern

```python
# ❌ INSECURE — no authentication on admin route
@app.route("/admin", methods=["GET"])
def admin_panel():
    rows = db.execute("SELECT id, username FROM users").fetchall()
    return jsonify({"users": [dict(r) for r in rows]}), 200
# → curl http://localhost:5000/admin  →  HTTP 200 with full user list
```

#### Remediated pattern

```python
# ✅ SECURE — @require_admin_token decorator validates ADMIN_API_KEY
import hmac, os, functools
from flask import request, jsonify

def require_admin_token(f):
    @functools.wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        api_key_header = request.headers.get("X-API-Key", "")
        provided_token = ""
        if auth_header.startswith("Bearer "):
            provided_token = auth_header.split(" ", 1)[1].strip()
        elif api_key_header:
            provided_token = api_key_header.strip()

        ADMIN_TOKEN = os.environ.get("ADMIN_API_KEY")
        if not ADMIN_TOKEN:
            return jsonify({"error": "Server misconfiguration"}), 500
        # Constant-time comparison prevents timing side-channel leaks
        if not hmac.compare_digest(provided_token, ADMIN_TOKEN):
            return jsonify({"error": "Unauthorized"}), 401
        return f(*args, **kwargs)
    return decorated

@app.route("/admin", methods=["GET"])
@require_admin_token                   # ← access control gate
def admin_panel():
    rows = db.execute("SELECT id, username FROM users").fetchall()
    return jsonify({"users": [dict(r) for r in rows]}), 200
# → curl http://localhost:5000/admin            →  401 Unauthorized
# → curl -H "X-API-Key: <valid-key>" ...       →  200 OK
```

#### How the fix closes the vulnerability

The decorator intercepts every request before the handler executes. It reads the `ADMIN_API_KEY` from the environment at runtime and compares it against the caller's header using `hmac.compare_digest`, which runs in constant time and prevents timing-oracle attacks. Any request without a matching key receives `401 Unauthorized` before any database access occurs.

---

## 4. Secure Password Hashing

### Implementation

The functions `hash_password` and `verify_password` are in `[hash_password.py](hash_password.py)` and use **Argon2id** via the `argon2-cffi` library.

```python
from argon2 import PasswordHasher

_hasher = PasswordHasher(
    time_cost=2,        # 2 passes
    memory_cost=65536,  # 64 MiB RAM required per hash
    parallelism=2,      # 2 threads
    hash_len=32,        # 256-bit output
    salt_len=16,        # 128-bit cryptographically random salt (auto-generated)
)

def hash_password(plain_text: str) -> str:
    """Generate a unique Argon2id hash with an embedded random salt."""
    return _hasher.hash(plain_text)

def verify_password(plain_text: str, stored_hash: str) -> bool:
    """Verify plain_text against a stored Argon2id hash."""
    try:
        _hasher.verify(stored_hash, plain_text)
        return True
    except Exception:
        return False
```

### Example output — two hashes of the same password are always different

```
=== Argon2id Unique-Salt Demo ===

Input password : 'SuperSecret@123'

Hash 1:
  $argon2id$v=19$m=65536,t=2,p=2$Era46siIRrkCbWu8L4Z75A$Lsz3se+PpqUvYFsBGovMUaaj/KfmnPaU9E8O9cWPyyU

Hash 2:
  $argon2id$v=19$m=65536,t=2,p=2$0wMsQI1c0f05d6LfNVM6EA$YUPdgpVh+An7RrU82xTiUhTHDc579dHXkTpcAaAUFp8

Hashes are different : True
Hash 1 verifies OK   : True
Hash 2 verifies OK   : True
Wrong password check : False
```

> **Note:** The salt segments (`Era46siIRrkCbWu8L4Z75A` and `0wMsQI1c0f05d6LfNVM6EA`) differ between the two calls, proving that a fresh 128-bit random salt is generated on every invocation.

### Why MD5 is unsuitable for password storage


| Weakness            | MD5                                                                                                                                     | Argon2id                                                                                                                                                 |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Speed**           | ~10 billion MD5 hashes/second on a modern GPU (e.g., RTX 4090), making brute-force trivially fast                                       | ~10 hashes/second per core due to tunable time and memory cost — four to five orders of magnitude slower                                                 |
| **Collisions**      | Cryptographically broken: two different inputs can produce the same 128-bit digest (Wang et al., 2004), enabling hash-collision attacks | Based on BLAKE2 compression; no known practical collisions in the 256-bit output                                                                         |
| **Rainbow tables**  | Unsalted MD5 hashes can be looked up instantly in precomputed rainbow-table databases covering billions of common passwords             | Each Argon2id hash embeds a unique 128-bit salt; rainbow tables become infeasible because a separate table would be needed for every possible salt value |
| **Memory hardness** | Not memory-hard — cheap to parallelise across thousands of GPU cores or custom ASICs                                                    | Requires ~64 MiB of RAM per hash computation, making large-scale parallel attacks extremely expensive                                                    |


**In summary:** MD5 was designed for fast checksumming, not password storage. Its speed, collision vulnerability, and amenability to GPU parallelism make it catastrophically unsuitable as a password KDF. Argon2id was purpose-built for password hashing: it is intentionally slow, memory-hard, resistant to GPU/ASIC acceleration, and uses a per-hash unique salt — precisely addressing each of MD5's weaknesses.

---

## 5. Secret Management

### The problem with hardcoded secrets

#### Insecure pattern — secrets in source code

```python
# ❌ INSECURE — credentials committed to version control
app.config["SECRET_KEY"] = "mysecretkey123"
ADMIN_API_KEY = "admin-pass-hardcoded"
DATABASE_URL  = "postgresql://admin:P@ssw0rd@prod-db.internal/appdb"
```

#### Remediated pattern — secrets from environment variables

```python
# ✅ SECURE — loaded from environment (populated by .env locally, secrets manager in CI/CD)
import os
from dotenv import load_dotenv

load_dotenv()   # reads .env file if present; no-op in CI where vars are injected directly

ADMIN_API_KEY = os.environ.get("ADMIN_API_KEY")   # None if missing → /admin fails closed with HTTP 500
DB_PATH       = os.environ.get("DB_PATH", "users.db")
```

### .env.example

```dotenv
# Copy to .env and fill in real values — NEVER commit .env
FLASK_DEBUG=false
DB_PATH=users.db
ADMIN_API_KEY=your-very-long-random-admin-key-here
```

### .gitignore entry

```gitignore
# !! IMPORTANT: NEVER commit the real .env — only .env.example
.env
```

### Why hardcoding secrets is dangerous

Hardcoded credentials become part of the repository's permanent Git history. Even if a secret is removed in a later commit, `git log` and tools like `git-secrets` or `truffleHog` can recover it from earlier commits — making it trivially accessible to anyone with read access, whether the repo is public or private. Furthermore, key-rotation best practices (30–90 day rotation windows per NIST SP 800-57 and most compliance frameworks) are impossible to implement when a secret is baked into source: rotating the key requires a code change, a PR review, a new deployment, and manual removal from history — a process that is error-prone and often skipped. Environment variables decouple the secret's lifecycle from the code's lifecycle, enabling seamless rotation via a secrets manager (AWS Secrets Manager, HashiCorp Vault, GCP Secret Manager) with zero code changes.

---

## 6. CI/CD Security Gate

### Workflow YAML (`.github/workflows/security.yml`)

```yaml
name: Security Gate

on:
  push:
    branches: [ "main" ]
  pull_request:
    branches: [ "main" ]

jobs:
  sast:
    name: SAST (Bandit + Semgrep)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
          cache: "pip"

      - name: Install dependencies
        run: |
          python -m pip install --upgrade pip
          pip install -r requirements.txt

      # Bandit: fail on any Medium or High finding (-ll flag)
      - name: Run Bandit (SAST)
        run: bandit -r . -ll --exclude ./.venv,./venv -f txt

      # Semgrep: additional Python ruleset (optional, for extra credit)
      - name: Run Semgrep (p/python ruleset)
        uses: returntocorp/semgrep-action@v1
        with:
          config: p/python
        env:
          SEMGREP_APP_TOKEN: ${{ secrets.SEMGREP_APP_TOKEN }}

  sca:
    name: SCA — Dependency Vulnerability Scan
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install pip-audit
      - name: Audit dependencies for known CVEs
        run: pip-audit -r requirements.txt --strict
```

### What "Shift Left Security" means

"Shift Left Security" refers to the practice of moving security testing and validation as early (as far *left*) in the software development lifecycle as possible — from the traditional post-deployment or QA phase to the development and CI phases. Instead of discovering vulnerabilities after code is in production, security checks run automatically on every commit and pull request, giving developers immediate feedback while the code context is fresh and the cost of fixing issues is lowest.

This CI/CD gate implements Shift Left Security in three concrete ways:

1. **Bandit** performs SAST on every push/PR, catching hardcoded secrets, use of insecure functions (`md5`, `subprocess.shell=True`), and other Python-specific issues *before* any code merges.
2. **Semgrep** applies community-curated security rules covering injection, crypto misuse, and dangerous API calls.
3. **pip-audit** (SCA step) checks every dependency against the OSV and PyPI advisory databases, blocking merges if a dependency with a known CVE is introduced.

Because the workflow is configured to fail (exit non-zero) on any Medium or High finding, no vulnerable code can be merged to `main` without explicit human review — turning security from a periodic audit into a continuous, automated gate.

---

## 7. Supply Chain Security

### Software Supply Chain Attacks, SBOMs, and SCA

A **software supply chain attack** targets the packages, installers, or build tools a project consumes rather than the application source itself. In a Python project, `pip install` pulls artefacts from PyPI; if an attacker hijacks a maintainer account, publishes a typosquatted name, or injects a malicious release, that code runs at install or import time on developer machines, CI runners, and production hosts. A concrete risk is credential theft: the 2022 `ctx` incident shipped trojanised packages that exfiltrated AWS access keys from the host environment.

A **Software Bill of Materials (SBOM)** is a machine-readable inventory of every component in a build. It typically records package name and version, ecosystem (PyPI), license, cryptographic hashes, known CVE identifiers, and the upstream source URL, commonly serialised as CycloneDX or SPDX.

**Software Composition Analysis (SCA)** tooling such as `pip-audit` resolves the full dependency graph — including transitive libraries not listed in `requirements.txt` — and matches each version against advisory databases (OSV, NVD, PyPI). If Flask pulls in a vulnerable Werkzeug release, SCA flags it even though Werkzeug is not a direct pin. Integrating SCA in CI (the `sca` job in this repository) blocks the merge before a known-vulnerable or compromised component reaches production.

---

## 8. Running Locally

`users.db` is created automatically on first start. Do not commit `.env`.

```bash
cd python-project

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
# paste the output into ADMIN_API_KEY in .env

python app.py                      # http://127.0.0.1:5000
```

Optional:

```bash
python hash_password.py            # unique-salt demo
bandit -r . -ll --exclude ./.venv  # SAST (fails on Medium/High)
```

### Try the API

```bash
# Register
curl -s -X POST http://127.0.0.1:5000/register \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"CorrectHorse@1"}'

# Login
curl -s -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"CorrectHorse@1"}'

# Admin (use the same key as ADMIN_API_KEY in .env)
curl -s http://127.0.0.1:5000/admin -H "X-API-Key: YOUR_ADMIN_API_KEY"
```


| Method | Path        | Auth                                   | Description         |
| ------ | ----------- | -------------------------------------- | ------------------- |
| `POST` | `/register` | No                                     | Create a user       |
| `POST` | `/login`    | No                                     | Authenticate a user |
| `GET`  | `/admin`    | `X-API-Key` or `Authorization: Bearer` | List usernames      |


