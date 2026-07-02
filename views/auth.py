"""Login / logout."""

from __future__ import annotations

from urllib.parse import urlparse

from flask import (
    Blueprint,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from security import client_ip
from services import get_feed_manager, get_user_store

auth_bp = Blueprint("auth", __name__)


def _safe_next(target: str | None) -> str:
    """Only allow same-site relative redirects to avoid open-redirect abuse."""
    if not target:
        return url_for("feed.index")
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc or not target.startswith("/"):
        return url_for("feed.index")
    return target


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    store = get_user_store()
    # No accounts exist (bootstrap env vars were not provided). Refuse login
    # and explain how to seed the first admin.
    if not store.has_users():
        flash(
            "No accounts exist yet. Set BL_ADMIN_USER and BL_ADMIN_PASSWORD "
            "(or BL_ADMIN_PASSWORD_HASH) and restart to seed the first admin.",
            "err",
        )
        return render_template("login.html", bootstrap_needed=True)

    if request.method == "POST":
        username = request.form.get("user", "")
        password = request.form.get("pw", "")
        user = store.verify_credentials(username, password)
        if user is not None:
            session.clear()
            session.permanent = True
            session["logged_in"] = True
            session["user"] = user.username
            session["must_change_password"] = user.must_change_password
            get_feed_manager().audit(
                user=user.username, src=client_ip(), action="LOGIN", value="-"
            )
            flash("Logged in.", "ok")
            if user.must_change_password:
                return redirect(url_for("account.change_password"))
            return redirect(_safe_next(request.args.get("next")))
        flash("Invalid credentials.", "err")

    return render_template("login.html", bootstrap_needed=False)


@auth_bp.route("/logout")
def logout():
    user = session.get("user", "?")
    if session.get("logged_in"):
        get_feed_manager().audit(
            user=user, src=client_ip(), action="LOGOUT", value="-"
        )
    session.clear()
    flash("Logged out.", "ok")
    return redirect(url_for("auth.login"))
