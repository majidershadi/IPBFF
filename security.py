"""Authentication/authorization decorators and CSRF protection."""

from __future__ import annotations

import secrets
from functools import wraps

from flask import (
    abort,
    current_app,
    flash,
    redirect,
    request,
    session,
    url_for,
)

_CSRF_SESSION_KEY = "_csrf_token"

# Endpoints reachable while a user is flagged must_change_password.
_PASSWORD_CHANGE_EXEMPT = {
    "account.change_password",
    "auth.logout",
    "static",
}


def current_user() -> dict | None:
    """Return the logged-in user's session info, or None."""
    if not session.get("logged_in"):
        return None
    return {
        "username": session.get("user", "?"),
        "must_change_password": session.get("must_change_password", False),
    }


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


# --------------------------------------------------------------------- CSRF ---
def generate_csrf_token() -> str:
    token = session.get(_CSRF_SESSION_KEY)
    if not token:
        token = secrets.token_urlsafe(32)
        session[_CSRF_SESSION_KEY] = token
    return token


def _csrf_protect() -> None:
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return
    sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    expected = session.get(_CSRF_SESSION_KEY, "")
    if not expected or not secrets.compare_digest(str(sent), str(expected)):
        flash("Security check failed (CSRF). Please try again.", "err")
        abort(400)


def _force_password_change() -> None:
    """Redirect users flagged must_change_password to the change form."""
    if not session.get("must_change_password"):
        return
    if request.endpoint in _PASSWORD_CHANGE_EXEMPT:
        return
    if request.method == "GET":
        flash("Please change your password before continuing.", "err")
    return redirect(url_for("account.change_password"))


def init_security(app) -> None:
    """Wire CSRF, the forced-password-change gate, and template helpers."""
    app.before_request(_csrf_protect)
    app.before_request(_force_password_change)
    app.jinja_env.globals["csrf_token"] = generate_csrf_token
    app.jinja_env.globals["current_user"] = current_user


def client_ip() -> str:
    """Best-effort client IP, honoring a single X-Forwarded-For hop."""
    fwd = request.headers.get("X-Forwarded-For", "")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.remote_addr or "unknown"


def validate_password(password: str) -> None:
    """Raise ValueError if the password fails the configured policy."""
    min_len = current_app.config["MIN_PASSWORD_LENGTH"]
    if len(password) < min_len:
        raise ValueError(f"Password must be at least {min_len} characters.")
