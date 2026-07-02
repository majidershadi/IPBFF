"""User account storage.

There is a single account type: every user is an **admin** who can manage the
blocklist and manage other accounts (create, reset password, enable/disable,
delete). The first admin is seeded from environment variables on first run
(see ``seed_admin``); there is no interactive bootstrap token.

Lockout protection: the last remaining *active* account can never be deleted
or disabled.
"""

from __future__ import annotations

import json
import os
import stat
import threading
from dataclasses import dataclass
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

from feed import utc_now


class UserError(Exception):
    """Raised for user-facing user-management errors (safe to display)."""


@dataclass(frozen=True)
class User:
    username: str
    must_change_password: bool = False
    disabled: bool = False


class UserStore:
    """Thread-safe JSON-backed user store with atomic writes."""

    def __init__(self, users_path: Path):
        self._path = users_path
        self._lock = threading.RLock()

    # ----------------------------------------------------------------- IO ---
    def _load(self) -> dict:
        if not self._path.exists():
            return {"users": {}}
        with self._path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        data.setdefault("users", {})
        return data

    def _save(self, data: dict) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(self._path.suffix + ".tmp")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp, self._path)
        try:
            os.chmod(self._path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass  # Best effort on filesystems without POSIX perms.

    @staticmethod
    def _record_to_user(username: str, rec: dict) -> User:
        return User(
            username=username,
            must_change_password=bool(rec.get("must_change_password", False)),
            disabled=bool(rec.get("disabled", False)),
        )

    # -------------------------------------------------------------- queries ---
    def count(self) -> int:
        with self._lock:
            return len(self._load()["users"])

    def has_users(self) -> bool:
        return self.count() > 0

    def list_users(self) -> list[dict]:
        """Return user metadata (no password hashes), sorted by username."""
        with self._lock:
            users = self._load()["users"]
        return [
            {
                "username": name,
                "created_at": rec.get("created_at", ""),
                "created_by": rec.get("created_by", ""),
                "must_change_password": bool(rec.get("must_change_password", False)),
                "disabled": bool(rec.get("disabled", False)),
            }
            for name, rec in sorted(users.items())
        ]

    def get(self, username: str) -> User | None:
        with self._lock:
            rec = self._load()["users"].get(username)
        return self._record_to_user(username, rec) if rec else None

    def verify_credentials(self, username: str, password: str) -> User | None:
        """Return the User on a correct password, else None.

        Always runs a hash comparison to blunt username-enumeration timing
        attacks, and refuses disabled accounts.
        """
        with self._lock:
            rec = self._load()["users"].get(username)
        stored = rec.get("password_hash", "") if rec else ""
        ok = check_password_hash(stored or generate_password_hash("x"), password)
        if not ok or rec is None or rec.get("disabled"):
            return None
        return self._record_to_user(username, rec)

    def verify_password(self, username: str, password: str) -> bool:
        with self._lock:
            rec = self._load()["users"].get(username)
        if not rec:
            return False
        return check_password_hash(rec.get("password_hash", ""), password)

    def _count_active(self, users: dict) -> int:
        return sum(1 for r in users.values() if not r.get("disabled"))

    def _would_remove_last_active(self, users: dict, username: str) -> bool:
        """True if removing/disabling ``username`` leaves zero active accounts."""
        rec = users.get(username)
        if rec is None or rec.get("disabled"):
            return False  # Already inactive; removing it changes nothing active.
        return self._count_active(users) <= 1

    # ------------------------------------------------------------- mutation ---
    @staticmethod
    def _normalize_username(username: str) -> str:
        return username.strip()

    def _validate_new_username(self, username: str) -> None:
        if not username:
            raise UserError("Username is required.")
        if not username.replace("_", "").replace("-", "").replace(".", "").isalnum():
            raise UserError(
                "Username may contain only letters, digits, '.', '_' and '-'."
            )

    def create_user(
        self,
        username: str,
        password: str,
        *,
        created_by: str,
        must_change_password: bool = True,
    ) -> None:
        username = self._normalize_username(username)
        self._validate_new_username(username)
        with self._lock:
            data = self._load()
            if username in data["users"]:
                raise UserError("A user with that name already exists.")
            data["users"][username] = {
                "password_hash": generate_password_hash(password),
                "created_at": utc_now(),
                "created_by": created_by,
                "must_change_password": must_change_password,
                "disabled": False,
            }
            self._save(data)

    def set_password(
        self, username: str, password: str, *, must_change_password: bool = False
    ) -> None:
        with self._lock:
            data = self._load()
            if username not in data["users"]:
                raise UserError("No such user.")
            rec = data["users"][username]
            rec["password_hash"] = generate_password_hash(password)
            rec["must_change_password"] = must_change_password
            self._save(data)

    def set_disabled(self, username: str, disabled: bool) -> None:
        with self._lock:
            data = self._load()
            users = data["users"]
            if username not in users:
                raise UserError("No such user.")
            if disabled and self._would_remove_last_active(users, username):
                raise UserError("Cannot disable the last active account.")
            users[username]["disabled"] = disabled
            self._save(data)

    def delete_user(self, username: str) -> None:
        with self._lock:
            data = self._load()
            users = data["users"]
            if username not in users:
                raise UserError("No such user.")
            if self._would_remove_last_active(users, username):
                raise UserError("Cannot delete the last active account.")
            del users[username]
            self._save(data)

    # --------------------------------------------------------- bootstrap ---
    def seed_admin(
        self,
        username: str,
        *,
        password: str | None = None,
        password_hash: str | None = None,
        must_change_password: bool = True,
    ) -> bool:
        """Create the first admin if (and only if) no users exist.

        Idempotent: returns True if a user was created, False if accounts
        already exist (so it is safe to call on every boot, including in
        multi-worker / container restart scenarios).
        """
        if not password and not password_hash:
            raise UserError("seed_admin requires a password or password hash.")
        username = self._normalize_username(username)
        self._validate_new_username(username)
        with self._lock:
            data = self._load()
            if data["users"]:
                return False
            data["users"][username] = {
                "password_hash": password_hash or generate_password_hash(password),
                "created_at": utc_now(),
                "created_by": "bootstrap",
                "must_change_password": must_change_password,
                "disabled": False,
            }
            self._save(data)
            return True
