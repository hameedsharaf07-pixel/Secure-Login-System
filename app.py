"""Secure Login System - Flask + SQLite + Argon2id.

Features: strong password hashing, password policy, account lockout,
IP rate limiting, CSRF protection, session hardening, security headers,
audit log, and generic error messages to prevent user enumeration.
"""
import os
import re
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from functools import wraps

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)

DB_PATH = os.environ.get("DB_PATH", "users.db")
MAX_FAILED = 5                 # failed attempts before lockout
LOCK_MINUTES = 15              # lockout duration
IP_LIMIT, IP_WINDOW = 20, 300  # max login POSTs per IP per 5 minutes
IDLE_TIMEOUT = 15 * 60         # seconds

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(seconds=IDLE_TIMEOUT),
    MAX_CONTENT_LENGTH=16 * 1024,
)

ph = PasswordHasher()  # Argon2id with library defaults
DUMMY_HASH = ph.hash("dummy-password-for-timing")
COMMON = {"password", "123456", "qwerty", "letmein", "welcome", "admin",
          "iloveyou", "abc123", "password1", "changeme"}
_hits = defaultdict(deque)


# ---------- database ----------
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    conn = g.pop("db", None)
    if conn:
        conn.close()


def init_db():
    with sqlite3.connect(DB_PATH) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit_log(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL, event TEXT NOT NULL,
            username TEXT, ip TEXT);
        """)


def log(event, username=None):
    db().execute("INSERT INTO audit_log(ts,event,username,ip) VALUES(?,?,?,?)",
                 (now().isoformat(), event, username, request.remote_addr))
    db().commit()


def now():
    return datetime.now(timezone.utc)


# ---------- security helpers ----------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect():
    if request.method == "POST":
        sent = request.form.get("csrf", "")
        if not secrets.compare_digest(sent, session.get("csrf", "")):
            abort(400, "Invalid CSRF token")
    if "uid" in session:
        last = session.get("last_seen", time.time())
        if time.time() - last > IDLE_TIMEOUT:
            session.clear()
            flash("Session expired. Please log in again.")
            return redirect(url_for("login"))
        session["last_seen"] = time.time()


@app.after_request
def headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "frame-ancestors 'none'; form-action 'self'")
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def rate_limited(ip):
    q, t = _hits[ip], time.time()
    while q and t - q[0] > IP_WINDOW:
        q.popleft()
    q.append(t)
    return len(q) > IP_LIMIT


def password_problems(pw, username):
    errs = []
    if len(pw) < 12:
        errs.append("at least 12 characters")
    if not re.search(r"[a-z]", pw):
        errs.append("a lowercase letter")
    if not re.search(r"[A-Z]", pw):
        errs.append("an uppercase letter")
    if not re.search(r"\d", pw):
        errs.append("a digit")
    if not re.search(r"[^\w\s]", pw):
        errs.append("a symbol")
    if pw.lower() in COMMON or username.lower() in pw.lower():
        errs.append("to not be common or contain your username")
    return errs


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if "uid" not in session:
            return redirect(url_for("login"))
        return f(*a, **kw)
    return wrapper


# ---------- routes ----------
@app.route("/")
def index():
    return redirect(url_for("dashboard" if "uid" in session else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        if not re.fullmatch(r"[A-Za-z0-9_]{3,30}", username):
            flash("Username: 3-30 letters, digits or underscores.")
            return render_template("register.html")
        problems = password_problems(pw, username)
        if problems:
            flash("Password needs: " + ", ".join(problems) + ".")
            return render_template("register.html")
        try:
            db().execute(
                "INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                (username, ph.hash(pw), now().isoformat()))
            db().commit()
        except sqlite3.IntegrityError:
            flash("That username is unavailable.")
            return render_template("register.html")
        log("register", username)
        flash("Account created. Please log in.")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if rate_limited(request.remote_addr):
            abort(429, "Too many attempts. Try again later.")
        username = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        user = db().execute("SELECT * FROM users WHERE username=?",
                            (username,)).fetchone()
        generic = "Invalid username or password."

        if user and user["locked_until"] and \
                datetime.fromisoformat(user["locked_until"]) > now():
            log("login_blocked_locked", username)
            flash("Account temporarily locked. Try again later.")
            return render_template("login.html")

        stored = user["password_hash"] if user else DUMMY_HASH  # constant-ish time
        try:
            ph.verify(stored, pw)
            ok = user is not None
        except (VerifyMismatchError, InvalidHashError):
            ok = False

        if not ok:
            if user:
                fails = user["failed_attempts"] + 1
                locked = None
                if fails >= MAX_FAILED:
                    locked = (now() + timedelta(minutes=LOCK_MINUTES)).isoformat()
                    fails = 0
                    log("account_locked", username)
                db().execute("UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?",
                             (fails, locked, user["id"]))
                db().commit()
            log("login_failed", username)
            flash(generic)
            return render_template("login.html")

        if ph.check_needs_rehash(user["password_hash"]):
            db().execute("UPDATE users SET password_hash=? WHERE id=?",
                         (ph.hash(pw), user["id"]))
        db().execute("UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?",
                     (user["id"],))
        db().commit()
        session.clear()                      # prevent session fixation
        session.permanent = True
        session.update(uid=user["id"], user=user["username"],
                       last_seen=time.time())
        log("login_success", username)
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=session["user"])


@app.route("/logout", methods=["POST"])
def logout():
    log("logout", session.get("user"))
    session.clear()
    return redirect(url_for("login"))


@app.errorhandler(400)
@app.errorhandler(429)
def err(e):
    return render_template("error.html", msg=e.description), e.code


init_db()
if __name__ == "__main__":
    app.run(debug=False)
