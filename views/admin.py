"""Account administration. Every logged-in user is an admin and may manage
other accounts (create, reset password, enable/disable, delete)."""

from __future__ import annotations

from flask import (
    Blueprint,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from security import client_ip, login_required, validate_password
from services import get_feed_manager, get_user_store
from users import UserError

admin_bp = Blueprint("admin", __name__, url_prefix="/users")


@admin_bp.route("/", methods=["GET"])
@login_required
def list_users():
    return render_template("users.html", users=get_user_store().list_users())


@admin_bp.route("/create", methods=["POST"])
@login_required
def create_user():
    store = get_user_store()
    username = request.form.get("user", "").strip()
    password = request.form.get("pw", "")
    confirm = request.form.get("pw_confirm", "")
    must_change = request.form.get("must_change") is not None

    try:
        if password != confirm:
            raise ValueError("Passwords do not match.")
        validate_password(password)
        store.create_user(
            username, password,
            created_by=session["user"],
            must_change_password=must_change,
        )
    except (ValueError, UserError) as exc:
        flash(str(exc), "err")
        return redirect(url_for("admin.list_users"))

    get_feed_manager().audit(
        user=session["user"], src=client_ip(),
        action="USER_CREATE", value=username,
    )
    flash(f"Created user {username}.", "ok")
    return redirect(url_for("admin.list_users"))


@admin_bp.route("/reset-password", methods=["POST"])
@login_required
def reset_password():
    store = get_user_store()
    username = request.form.get("user", "").strip()
    password = request.form.get("pw", "")
    confirm = request.form.get("pw_confirm", "")

    try:
        if password != confirm:
            raise ValueError("Passwords do not match.")
        validate_password(password)
        # Admin-set password: require the user to rotate it at next login.
        store.set_password(username, password, must_change_password=True)
    except (ValueError, UserError) as exc:
        flash(str(exc), "err")
        return redirect(url_for("admin.list_users"))

    get_feed_manager().audit(
        user=session["user"], src=client_ip(),
        action="USER_RESET_PW", value=username,
    )
    flash(f"Password reset for {username}.", "ok")
    return redirect(url_for("admin.list_users"))


@admin_bp.route("/set-disabled", methods=["POST"])
@login_required
def set_disabled():
    store = get_user_store()
    username = request.form.get("user", "").strip()
    disabled = request.form.get("disabled") == "1"

    if username == session.get("user") and disabled:
        flash("You cannot disable your own account.", "err")
        return redirect(url_for("admin.list_users"))

    try:
        store.set_disabled(username, disabled)
    except UserError as exc:
        flash(str(exc), "err")
        return redirect(url_for("admin.list_users"))

    get_feed_manager().audit(
        user=session["user"], src=client_ip(),
        action="USER_DISABLE" if disabled else "USER_ENABLE", value=username,
    )
    flash(f"{'Disabled' if disabled else 'Enabled'} user {username}.", "ok")
    return redirect(url_for("admin.list_users"))


@admin_bp.route("/delete", methods=["POST"])
@login_required
def delete_user():
    store = get_user_store()
    username = request.form.get("user", "").strip()

    if username == session.get("user"):
        flash("You cannot delete your own account.", "err")
        return redirect(url_for("admin.list_users"))

    try:
        store.delete_user(username)
    except UserError as exc:
        flash(str(exc), "err")
        return redirect(url_for("admin.list_users"))

    get_feed_manager().audit(
        user=session["user"], src=client_ip(),
        action="USER_DELETE", value=username,
    )
    flash(f"Deleted user {username}.", "ok")
    return redirect(url_for("admin.list_users"))
