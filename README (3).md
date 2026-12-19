# Secure Login System

A small Flask web app demonstrating secure authentication practices: Argon2id password hashing, account lockout, rate limiting, CSRF protection, hardened sessions and an audit log.

## Features

| Area | Implementation |
|---|---|
| Password storage | Argon2id (`argon2-cffi`), automatic rehash when parameters change |
| Password policy | 12+ chars, upper, lower, digit, symbol, not common, no username |
| Brute-force defence | Account lockout (5 failures -> 15 min) + per-IP rate limit (20 / 5 min) |
| User enumeration | Generic error messages + dummy-hash verification for unknown users |
| SQL injection | Parameterised queries only |
| CSRF | Per-session token validated on every POST |
| Sessions | HttpOnly, SameSite=Lax, optional Secure flag, 15-min idle timeout, session reset on login (anti-fixation) |
| Headers | CSP, X-Frame-Options, nosniff, no-referrer, no-store |
| Auditing | `audit_log` table: register, login success/fail, lockout, logout |

## Project structure

```
secure-login/
├── app.py
├── requirements.txt
├── README.md
└── templates/  (base, login, register, dashboard, error)
```

## Setup

```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
export SECRET_KEY="$(python -c 'import secrets;print(secrets.token_hex(32))')"
python app.py
```

Open http://127.0.0.1:5000, register, then log in.

### Environment variables

- `SECRET_KEY` - required in production (a random key is generated per run otherwise, which logs everyone out on restart).
- `COOKIE_SECURE=1` - set when serving over HTTPS.
- `DB_PATH` - SQLite file location (default `users.db`).

## Viewing the audit log

```bash
sqlite3 users.db "SELECT * FROM audit_log ORDER BY id DESC LIMIT 20;"
```

## Production notes

- Run behind HTTPS (e.g. Nginx) with a WSGI server such as Gunicorn - never `app.run()`.
- The in-memory rate limiter is per-process; use Redis (Flask-Limiter) with multiple workers.
- If behind a proxy, configure `ProxyFix` so `request.remote_addr` is the real client IP.
- Possible extensions: TOTP 2FA, email verification, password reset with expiring tokens, breached-password check (HIBP k-anonymity API).

## Disclaimer

Built for learning. Have a security review before protecting real user data.
