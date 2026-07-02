#!/usr/bin/env python3
"""FortiGate IP blocklist manager (web GUI).

- Maintains a plain-text threat feed file (one IP / CIDR / range per line).
- Users add/remove entries via the GUI; they never edit the file directly.
- Every account is a full admin and can also manage other accounts.
- FortiGate pulls the feed file over HTTP/HTTPS (configured on the FortiGate).

First run: if no users exist, the first admin is seeded from the
BL_ADMIN_USER / BL_ADMIN_PASSWORD (or BL_ADMIN_PASSWORD_HASH) environment
variables (idempotent), then login is available at /login.

SECURITY NOTES:
- Always set BL_SECRET_KEY in production (otherwise sessions reset on restart).
- Serve over HTTPS and set BL_COOKIE_SECURE=1.
- Restrict direct access to the feed file so ONLY the FortiGate can fetch it
  (see nginx-example.conf).
"""

from __future__ import annotations

import os
import sys

from flask import Flask, redirect, render_template, url_for

from config import Config
from feed import FeedManager
from security import init_security
from users import UserError, UserStore
from views import register_blueprints


def create_app(config: type[Config] = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config)
    app.secret_key = config.resolve_secret_key()

    # Attach the service singletons.
    app.extensions["feed_manager"] = FeedManager(config.FEED_PATH, config.AUDIT_LOG)
    app.extensions["user_store"] = UserStore(config.USERS_PATH)

    _seed_admin_from_env(app, config)
    init_security(app)
    register_blueprints(app)
    _register_error_handlers(app)
    return app


def _seed_admin_from_env(app: Flask, config: type[Config]) -> None:
    """Create the first admin from env vars on first run (idempotent)."""
    store: UserStore = app.extensions["user_store"]
    if store.has_users():
        return
    if not config.BOOTSTRAP_ADMIN_PASSWORD and not config.BOOTSTRAP_ADMIN_PASSWORD_HASH:
        print(
            "[WARN] No users exist and no bootstrap credentials are set. "
            "Set BL_ADMIN_USER and BL_ADMIN_PASSWORD (or BL_ADMIN_PASSWORD_HASH) "
            "to seed the first admin, then restart.",
            file=sys.stderr,
        )
        return
    try:
        created = store.seed_admin(
            config.BOOTSTRAP_ADMIN_USER,
            password=config.BOOTSTRAP_ADMIN_PASSWORD or None,
            password_hash=config.BOOTSTRAP_ADMIN_PASSWORD_HASH or None,
            must_change_password=config.BOOTSTRAP_FORCE_PASSWORD_CHANGE,
        )
    except UserError as exc:
        print(f"[ERROR] Could not seed admin: {exc}", file=sys.stderr)
        return
    if created:
        print(
            f"[INFO] Seeded first admin '{config.BOOTSTRAP_ADMIN_USER}' "
            f"(must_change_password={config.BOOTSTRAP_FORCE_PASSWORD_CHANGE}).",
            file=sys.stderr,
        )


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(400)
    def bad_request(_):
        return render_template("error.html", code=400, message="Bad request."), 400

    @app.errorhandler(403)
    def forbidden(_):
        return (
            render_template(
                "error.html", code=403,
                message="You do not have permission to view this page.",
            ),
            403,
        )

    @app.errorhandler(404)
    def not_found(_):
        return render_template("error.html", code=404, message="Not found."), 404


def _cli(app: Flask, argv: list[str]) -> int:
    """Tiny CLI for operational tasks. Returns a process exit code."""
    cmd = argv[0]
    store: UserStore = app.extensions["user_store"]

    if cmd == "hash-password":
        # Generate a hash for BL_ADMIN_PASSWORD_HASH (secret-manager friendly).
        import getpass

        from werkzeug.security import generate_password_hash

        pw = getpass.getpass("Password: ")
        if pw != getpass.getpass("Confirm:  "):
            print("Passwords do not match.", file=sys.stderr)
            return 1
        print(generate_password_hash(pw))
        return 0

    if cmd == "list-users":
        for u in store.list_users():
            flags = []
            if u["disabled"]:
                flags.append("disabled")
            if u["must_change_password"]:
                flags.append("must-change-pw")
            suffix = f" [{', '.join(flags)}]" if flags else ""
            print(f"{u['username']:<20} created={u['created_at']}{suffix}")
        return 0

    print(f"Unknown command: {cmd}", file=sys.stderr)
    print("Commands: hash-password | list-users", file=sys.stderr)
    return 2


app = create_app()


if __name__ == "__main__":
    if len(sys.argv) > 1:
        sys.exit(_cli(app, sys.argv[1:]))

    host = os.environ.get("BL_BIND", "127.0.0.1")
    port = int(os.environ.get("BL_PORT", "5000"))
    app.run(host=host, port=port, debug=False)
