"""Local analyst authentication for the SentinelX Streamlit console."""
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
import time
from contextlib import closing

import streamlit as st

IDLE_SECONDS = 30 * 60
ATTEMPT_LIMIT = 5
LOCK_SECONDS = 5 * 60
ITERATIONS = 600_000


def credential_path():
    override = os.getenv("SENTINELX_ANALYST_DB")
    if override:
        return Path(override)
    home = Path(os.getenv("LOCALAPPDATA") or Path.home() / ".local" / "share")
    return home / "SentinelX" / "analyst.sqlite3"


def connect(path):
    return sqlite3.connect(path, timeout=5)


def has_account(path):
    if not path.is_file():
        return False
    with closing(connect(path)) as db:
        exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='analyst'").fetchone()
        return bool(exists and db.execute("SELECT 1 FROM analyst WHERE id=1").fetchone())


def derive(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS)


def enroll(path, name, password):
    name = name.strip()
    if not 1 <= len(name) <= 64 or not 12 <= len(password) <= 256:
        raise ValueError("Use a username of 1–64 characters and a password of 12–256 characters.")
    path.parent.mkdir(parents=True, exist_ok=True)
    salt = secrets.token_bytes(24)
    digest = derive(password, salt)
    with closing(connect(path)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS analyst(
            id INTEGER PRIMARY KEY CHECK(id=1), name TEXT NOT NULL,
            salt BLOB NOT NULL, digest BLOB NOT NULL,
            failures INTEGER NOT NULL DEFAULT 0, until REAL NOT NULL DEFAULT 0)""")
        db.execute("INSERT INTO analyst(id,name,salt,digest) VALUES(1,?,?,?)",(name,salt,digest))


def verify(path, name, password):
    if not 0 < len(password) <= 256 or not path.is_file():
        return False
    with closing(connect(path)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT name,salt,digest,failures,until FROM analyst WHERE id=1").fetchone()
        now = time.time()
        if not row or row[4] > now:
            return False
        matches = hmac.compare_digest(derive(password,row[1]),row[2])
        valid = matches and hmac.compare_digest(name.strip().encode(),row[0].encode())
        failures = 0 if valid else (1 if row[4] else row[3]+1)
        until = now + LOCK_SECONDS if failures >= ATTEMPT_LIMIT else 0
        db.execute("UPDATE analyst SET failures=?,until=? WHERE id=1",(failures,until))
        return valid


def clear_session():
    for name in list(st.session_state):
        del st.session_state[name]


def signed_in():
    return bool(st.session_state.get("analyst_name")) and time.monotonic() < st.session_state.get("analyst_until",0)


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
        st.session_state.analyst_until = time.monotonic() + IDLE_SECONDS
        return
    if st.session_state.get("analyst_name"):
        clear_session()
    path = credential_path()
    with st.container(key="analyst_login"):
        st.html('<div class="sx-brand"><span class="sx-mark">S</span>SentinelX</div>')
        st.caption("Intelligent Detection. Adaptive Defense.")
        try:
            exists = has_account(path)
            st.title("Administrator sign in")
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
                    enroll(path,name,password)
                    path.with_suffix(".setup").unlink(missing_ok=True)
                if verify(path,name,password):
                    clear_session()
                    st.session_state.analyst_name = name.strip()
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
