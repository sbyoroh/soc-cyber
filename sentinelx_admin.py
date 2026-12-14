"""Local console authentication with multi-user accounts and role-based access."""
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone

import streamlit as st

IDLE_SECONDS = 30 * 60
ATTEMPT_LIMIT = 5
LOCK_SECONDS = 5 * 60
ITERATIONS = 600_000

ROLES = ("admin", "analyst", "viewer")
ROLE_LABELS = {
    "admin": "Administrator",
    "analyst": "Security analyst",
    "viewer": "Viewer (read-only)",
}
PERMISSIONS = {
    "admin": frozenset({
        "events:read",
        "sessions:read",
        "blacklist:manage",
        "whitelist:manage",
        "mfa:test",
        "simulation:run",
        "users:manage",
    }),
    "analyst": frozenset({
        "events:read",
        "sessions:read",
        "blacklist:manage",
        "whitelist:manage",
        "mfa:test",
        "simulation:run",
    }),
    "viewer": frozenset({
        "events:read",
        "sessions:read",
    }),
}

USERS_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'admin'
        CHECK(role IN ('admin', 'analyst', 'viewer')),
    salt BLOB NOT NULL,
    digest BLOB NOT NULL,
    failures INTEGER NOT NULL DEFAULT 0,
    until REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
)
"""


def credential_path():
    override = os.getenv("SENTINELX_ANALYST_DB")
    if override:
        return Path(override)
    home = Path(os.getenv("LOCALAPPDATA") or Path.home() / ".local" / "share")
    return home / "SentinelX" / "analyst.sqlite3"


def connect(path):
    return sqlite3.connect(path, timeout=5)


def _now_iso():
    return datetime.now(timezone.utc).isoformat()


def _ensure_schema(db):
    db.execute(USERS_SCHEMA)
    legacy = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='analyst'"
    ).fetchone()
    if legacy:
        row = db.execute(
            "SELECT name, salt, digest, failures, until FROM analyst WHERE id=1"
        ).fetchone()
        if row:
            db.execute(
                "INSERT OR IGNORE INTO users(name, role, salt, digest, failures, until, created_at) "
                "VALUES (?, 'admin', ?, ?, ?, ?, ?)",
                (row[0], row[1], row[2], row[3], row[4], _now_iso()),
            )
        db.execute("DROP TABLE analyst")


def has_account(path):
    if not path.is_file():
        return False
    with closing(connect(path)) as db:
        users = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'"
        ).fetchone()
        if users and db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            return True
        legacy = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='analyst'"
        ).fetchone()
        return bool(legacy and db.execute("SELECT 1 FROM analyst WHERE id=1").fetchone())


def derive(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)


def _validate_credentials(name, password):
    name = name.strip()
    if not 1 <= len(name) <= 64 or not 12 <= len(password) <= 256:
        raise ValueError("Use a username of 1–64 characters and a password of 12–256 characters.")
    return name


def _validate_role(role):
    if role not in ROLES:
        raise ValueError("Unknown role.")
    return role


def enroll(path, name, password, role="admin"):
    name = _validate_credentials(name, password)
    role = _validate_role(role)
    path.parent.mkdir(parents=True, exist_ok=True)
    salt = secrets.token_bytes(24)
    digest = derive(password, salt)
    with closing(connect(path)) as db, db:
        _ensure_schema(db)
        try:
            db.execute(
                "INSERT INTO users(name, role, salt, digest, created_at) VALUES (?, ?, ?, ?, ?)",
                (name, role, salt, digest, _now_iso()),
            )
        except sqlite3.IntegrityError as error:
            raise ValueError("An account with that username already exists.") from error


def verify(path, name, password):
    if not 0 < len(password) <= 256 or not path.is_file():
        return False
    name = name.strip()
    if not 1 <= len(name) <= 64:
        return False
    with closing(connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _ensure_schema(db)
        row = db.execute(
            "SELECT id, name, salt, digest, failures, until FROM users WHERE name=?",
            (name,),
        ).fetchone()
        now = time.time()
        if not row or row[5] > now:
            return False
        matches = hmac.compare_digest(derive(password, row[2]), row[3])
        valid = matches and hmac.compare_digest(name.encode(), row[1].encode())
        failures = 0 if valid else (1 if row[5] else row[4] + 1)
        until = now + LOCK_SECONDS if failures >= ATTEMPT_LIMIT else 0
        db.execute(
            "UPDATE users SET failures=?, until=? WHERE id=?",
            (failures, until, row[0]),
        )
        return valid


def get_user(path, name):
    if not path.is_file():
        return None
    with closing(connect(path)) as db, db:
        exists = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'"
        ).fetchone()
        if not exists:
            _ensure_schema(db)
        row = db.execute(
            "SELECT name, role, created_at, until FROM users WHERE name=?",
            (name.strip(),),
        ).fetchone()
    if not row:
        return None
    return {
        "username": row[0],
        "role": row[1],
        "created_at": row[2],
        "locked": row[3] > time.time(),
    }


def list_users(path):
    if not path.is_file():
        return []
    with closing(connect(path)) as db, db:
        exists = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'"
        ).fetchone()
        if not exists:
            _ensure_schema(db)
        rows = db.execute(
            "SELECT name, role, created_at, until FROM users ORDER BY name"
        ).fetchall()
    now = time.time()
    return [
        {
            "username": row[0],
            "role": row[1],
            "created_at": row[2],
            "locked": row[3] > now,
        }
        for row in rows
    ]


def _admin_count(db, exclude_id=None):
    if exclude_id is None:
        return db.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0]
    return db.execute(
        "SELECT COUNT(*) FROM users WHERE role='admin' AND id<>?",
        (exclude_id,),
    ).fetchone()[0]


def set_role(path, name, role):
    _validate_role(role)
    with closing(connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _ensure_schema(db)
        row = db.execute(
            "SELECT id, role FROM users WHERE name=?",
            (name.strip(),),
        ).fetchone()
        if not row:
            raise ValueError("Account not found.")
        if row[1] == "admin" and role != "admin" and _admin_count(db, row[0]) < 1:
            raise ValueError("SentinelX must keep at least one administrator.")
        db.execute("UPDATE users SET role=? WHERE id=?", (role, row[0]))
        return True


def reset_password(path, name, password):
    if not 12 <= len(password) <= 256:
        raise ValueError("Use a password of 12–256 characters.")
    salt = secrets.token_bytes(24)
    digest = derive(password, salt)
    with closing(connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _ensure_schema(db)
        changed = db.execute(
            "UPDATE users SET salt=?, digest=?, failures=0, until=0 WHERE name=?",
            (salt, digest, name.strip()),
        ).rowcount
        if not changed:
            raise ValueError("Account not found.")
        return True


def delete_user(path, name):
    with closing(connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        _ensure_schema(db)
        row = db.execute(
            "SELECT id, role FROM users WHERE name=?",
            (name.strip(),),
        ).fetchone()
        if not row:
            raise ValueError("Account not found.")
        if row[1] == "admin" and _admin_count(db, row[0]) < 1:
            raise ValueError("SentinelX must keep at least one administrator.")
        db.execute("DELETE FROM users WHERE id=?", (row[0],))
        return True


def authenticate(path, name, password):
    if not verify(path, name, password):
        return None
    return get_user(path, name)


def clear_session():
    for name in list(st.session_state):
        del st.session_state[name]


def signed_in():
    return bool(st.session_state.get("analyst_name")) and time.monotonic() < st.session_state.get("analyst_until", 0)


def current_user():
    if not signed_in():
        return None
    role = st.session_state.get("analyst_role")
    if role not in ROLES:
        return None
    return {"username": st.session_state.get("analyst_name"), "role": role}


def can(permission):
    user = current_user()
    if not user:
        return False
    return permission in PERMISSIONS.get(user["role"], frozenset())


def setup_code_file(path):
    """Keep one-time administrator enrollment proof in the host user profile."""
    path.parent.mkdir(parents=True, exist_ok=True)
    code_file = path.with_suffix(".setup")
    try:
        with os.fdopen(os.open(code_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="ascii") as handle:
            handle.write(secrets.token_urlsafe(24))
    except FileExistsError:
        pass
    return code_file


def gate():
    if signed_in():
        try:
            user = get_user(credential_path(), st.session_state.get("analyst_name", ""))
        except (OSError, sqlite3.Error):
            user = None
        if user and user["role"] in ROLES:
            st.session_state.analyst_name = user["username"]
            st.session_state.analyst_role = user["role"]
            st.session_state.analyst_until = time.monotonic() + IDLE_SECONDS
            return
        clear_session()
    if st.session_state.get("analyst_name"):
        clear_session()
    path = credential_path()
    with st.container(key="analyst_login"):
        st.html('<div class="sx-brand"><span class="sx-mark">S</span>SentinelX</div>')
        st.caption("Intelligent Detection. Adaptive Defense.")
        try:
            exists = has_account(path)
            st.title("Console sign in")
            proof = None
            if not exists:
                proof = setup_code_file(path)
                st.info("Enter the one-time setup code from your Windows user profile to create the SentinelX administrator.")
                st.code(str(proof), language=None)
            with st.form("analyst_access", clear_on_submit=True):
                name = st.text_input("Username",max_chars=64,autocomplete="username")
                password = st.text_input("Password",type="password",max_chars=256,
                                         autocomplete="current-password" if exists else "new-password")
                if not exists:
                    if proof:
                        code = st.text_input("Local setup code", type="password", max_chars=80)
                    confirmation = st.text_input("Confirm password",type="password",max_chars=256,
                                                 help="Use 12 or more characters.")
                submitted = st.form_submit_button("Sign in" if exists else "Create administrator account",type="primary")
            if submitted:
                if not exists:
                    if proof:
                        expected = proof.read_text(encoding="ascii").strip()
                        if not expected or not hmac.compare_digest(expected.encode(),code.strip().encode()):
                            raise ValueError("Enter the setup code from this device.")
                    if password != confirmation:
                        raise ValueError("The passwords must match.")
                    enroll(path,name,password,"admin")
                    path.with_suffix(".setup").unlink(missing_ok=True)
                user = authenticate(path, name, password)
                if user:
                    clear_session()
                    st.session_state.analyst_name = user["username"]
                    st.session_state.analyst_role = user["role"]
                    st.session_state.analyst_until = time.monotonic()+IDLE_SECONDS
                    st.rerun()
                st.error("Sign-in unsuccessful. After five failed attempts, try again in five minutes.")
        except ValueError as error:
            st.error(str(error))
        except (OSError,sqlite3.Error):
            st.error("Analyst storage is unavailable. Check local access and reload.")
    st.stop()


def guard_fragment():
    if not signed_in():
        clear_session()
        st.rerun()
