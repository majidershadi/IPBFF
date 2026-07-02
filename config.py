"""Application configuration.

All values are read from environment variables so the app stays
12-factor friendly and no secrets need to live in the source tree.
"""

from __future__ import annotations

import os
import secrets
import sys
from datetime import timedelta
from pathlib import Path


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_path(name: str, default: str) -> Path:
    return Path(os.environ.get(name, default)).resolve()


class Config:
    """Runtime configuration assembled from the environment."""

    # --- Flask / session ---
    SECRET_KEY: str = os.environ.get("BL_SECRET_KEY", "")

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    # Set BL_COOKIE_SECURE=1 when serving over HTTPS (recommended in prod).
    SESSION_COOKIE_SECURE = _env_bool("BL_COOKIE_SECURE", False)
    PERMANENT_SESSION_LIFETIME = timedelta(
        hours=int(os.environ.get("BL_SESSION_HOURS", "8"))
    )

    # --- Data files ---
    # The threat feed FortiGate downloads (one entry per line).
    FEED_PATH: Path = _env_path("BL_FEED_PATH", "./ip-blocklist.txt")
    # Append-only audit trail (who/what/when).
    AUDIT_LOG: Path = _env_path("BL_AUDIT_LOG", "./blacklist-audit.log")
    # JSON user database (usernames, password hashes).
    USERS_PATH: Path = _env_path("BL_USERS_PATH", "./users.json")

    # --- First-run bootstrap (env-var seeding, Docker-friendly) ---
    # On first run (no users) the first admin is created from these.
    # Provide either a plaintext password or a pre-computed Werkzeug hash
    # (the hash is preferred when using a secret manager).
    BOOTSTRAP_ADMIN_USER: str = os.environ.get("BL_ADMIN_USER", "admin")
    BOOTSTRAP_ADMIN_PASSWORD: str = os.environ.get("BL_ADMIN_PASSWORD", "")
    BOOTSTRAP_ADMIN_PASSWORD_HASH: str = os.environ.get("BL_ADMIN_PASSWORD_HASH", "")
    # Force the seeded admin to change its password at first login.
    BOOTSTRAP_FORCE_PASSWORD_CHANGE: bool = _env_bool(
        "BL_ADMIN_FORCE_PASSWORD_CHANGE", True
    )

    # --- Policy ---
    MIN_PASSWORD_LENGTH: int = int(os.environ.get("BL_MIN_PASSWORD_LEN", "10"))
    MIN_USERNAME_LENGTH: int = int(os.environ.get("BL_MIN_USERNAME_LEN", "3"))

    @classmethod
    def resolve_secret_key(cls) -> str:
        """Return a usable secret key, generating an ephemeral one if unset.

        An ephemeral key means sessions are invalidated on every restart, so
        we warn loudly: production deployments must set BL_SECRET_KEY.
        """
        if cls.SECRET_KEY:
            return cls.SECRET_KEY
        print(
            "[WARN] BL_SECRET_KEY is not set; generating a temporary key. "
            "Sessions will be invalidated on restart. Set BL_SECRET_KEY in "
            "production.",
            file=sys.stderr,
        )
        return secrets.token_hex(32)
