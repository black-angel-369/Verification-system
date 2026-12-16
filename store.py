"""Standalone SQLite storage for verification accounts and API sessions."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Dict, List, Optional

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
SCRYPT_N = 16384


def validate_targets(raw: str) -> List[str]:
    entries = sorted(set(item.strip().lower() for item in raw.split(",") if item.strip()))
    if not entries:
        raise ValueError("Enter at least one approved domain or IP range.")
    for entry in entries:
        try:
            network = __import__("ipaddress").ip_network(entry, strict=False)
            minimum = 16 if network.version == 4 else 48
            if network.prefixlen < minimum:
                raise ValueError(f"{entry} is too broad; use /{minimum} or a narrower range.")
        except ValueError as exc:
            if "too broad" in str(exc):
                raise
            domain = entry.removeprefix("*.").rstrip(".")
            if not DOMAIN_RE.fullmatch(domain):
                raise ValueError(f"{entry} is not a valid domain or IP range.") from exc
    return entries


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("Passwords must contain at least 12 characters.")
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=8, p=1, dklen=32)
    return "scrypt${}${}".format(base64.urlsafe_b64encode(salt).decode(),
                                  base64.urlsafe_b64encode(digest).decode())


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, salt, expected = encoded.split("$", 2)
        if algorithm != "scrypt":
            return False
        digest = hashlib.scrypt(password.encode(), salt=base64.urlsafe_b64decode(salt),
                                n=SCRYPT_N, r=8, p=1, dklen=32)
        return hmac.compare_digest(digest, base64.urlsafe_b64decode(expected))
    except (ValueError, TypeError, UnicodeError):
        return False


class VerificationStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    is_admin INTEGER NOT NULL DEFAULT 0,
                    active INTEGER NOT NULL DEFAULT 1,
                    expires_at REAL,
                    allowed_targets TEXT NOT NULL DEFAULT '[]',
                    created_at REAL NOT NULL
                )
            """)
            db.execute("""
                CREATE TABLE IF NOT EXISTS access_tokens (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    expires_at REAL NOT NULL
                )
            """)
            db.execute("PRAGMA foreign_keys=ON")

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @staticmethod
    def _public(row: sqlite3.Row) -> Dict:
        return {
            "id": row["id"], "username": row["username"], "is_admin": bool(row["is_admin"]),
            "active": bool(row["active"]), "expires_at": row["expires_at"],
            "allowed_targets": json.loads(row["allowed_targets"]), "created_at": row["created_at"],
        }

    def ensure_admin(self, username: str, password: str, allowed_targets: List[str]) -> Dict:
        username = username.strip()
        if not USERNAME_RE.fullmatch(username):
            raise ValueError("Admin username must be 3-64 letters, numbers, dots, underscores, or hyphens.")
        targets = validate_targets(",".join(allowed_targets)) if allowed_targets else []
        with self._connect() as db:
            row = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            if row:
                if not row["is_admin"]:
                    raise ValueError("Configured admin username belongs to a subscriber account.")
                return self._public(row)
            password_hash = hash_password(password)
            cursor = db.execute(
                "INSERT INTO users (username, password_hash, is_admin, active, expires_at, allowed_targets, created_at) "
                "VALUES (?, ?, 1, 1, NULL, ?, ?)",
                (username, password_hash, json.dumps(targets), time.time()),
            )
            return self._public(db.execute("SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone())

    def create_user(self, username: str, password: str, expires_at: float, targets: List[str]) -> Dict:
        username = username.strip()
        if not USERNAME_RE.fullmatch(username):
            raise ValueError("Username must be 3-64 letters, numbers, dots, underscores, or hyphens.")
        password_hash = hash_password(password)
        with self._connect() as db:
            cursor = db.execute(
                "INSERT INTO users (username, password_hash, expires_at, allowed_targets, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (username, password_hash, expires_at, json.dumps(validate_targets(",".join(targets))), time.time()),
            )
            return self._public(db.execute("SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)).fetchone())

    def check_credentials(self, username: str, password: str) -> Optional[Dict]:
        with self._connect() as db:
            row = db.execute("SELECT * FROM users WHERE username = ?", (username.strip(),)).fetchone()
        return self._public(row) if row and verify_password(password, row["password_hash"]) else None

    def get_user(self, user_id: int) -> Optional[Dict]:
        with self._connect() as db:
            row = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._public(row) if row else None

    def get_by_token(self, token: str) -> Optional[Dict]:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self._connect() as db:
            row = db.execute(
                "SELECT users.* FROM users JOIN access_tokens ON users.id = access_tokens.user_id "
                "WHERE access_tokens.token_hash = ? AND access_tokens.expires_at > ?",
                (token_hash, time.time()),
            ).fetchone()
        return self._public(row) if row else None

    def issue_token(self, user_id: int, ttl_seconds: int = 86400) -> str:
        token = secrets.token_urlsafe(48)
        with self._connect() as db:
            db.execute("INSERT INTO access_tokens VALUES (?, ?, ?)",
                       (hashlib.sha256(token.encode()).hexdigest(), user_id, time.time() + ttl_seconds))
        return token

    def revoke_token(self, token: str) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM access_tokens WHERE token_hash = ?",
                       (hashlib.sha256(token.encode()).hexdigest(),))

    def list_users(self) -> List[Dict]:
        with self._connect() as db:
            rows = db.execute("SELECT * FROM users ORDER BY username COLLATE NOCASE").fetchall()
        return [self._public(row) for row in rows]

    def update_user(self, user_id: int, active: bool, expires_at: float, targets: List[str]) -> bool:
        with self._connect() as db:
            cursor = db.execute("UPDATE users SET active = ?, expires_at = ?, allowed_targets = ? WHERE id = ? AND is_admin = 0",
                                (int(active), expires_at, json.dumps(validate_targets(",".join(targets))), user_id))
        return cursor.rowcount == 1

    def delete_user(self, user_id: int) -> bool:
        with self._connect() as db:
            cursor = db.execute("DELETE FROM users WHERE id = ? AND is_admin = 0", (user_id,))
        return cursor.rowcount == 1


def subscription_active(user: Dict, now: Optional[float] = None) -> bool:
    return bool(user["active"] and (user["is_admin"] or
                user["expires_at"] is not None and user["expires_at"] >= (time.time() if now is None else now)))