"""Self-service account management (change own password)."""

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

account_bp = Blueprint("account", __name__, url_prefix="/account")


@account_bp.route("/password", methods=["GET", "POST"])
@login_required
def change_password():
    store = get_user_store()
    username = session["user"]
    forced = bool(session.get("must_change_password"))

    if request.method == "POST":
        current = request.form.get("current_pw", "")
        new = request.form.get("pw", "")
        confirm = request.form.get("pw_confirm", "")

        try:
            if not store.verify_password(username, current):
                raise ValueError("Current password is incorrect.")
            if new != confirm:
                raise ValueError("New passwords do not match.")
            if new == current:
                raise ValueError("New password must differ from the current one.")
            validate_password(new)
            store.set_password(username, new)  # clears must_change_password
        except (ValueError, UserError) as exc:
            flash(str(exc), "err")
            return render_template("change_password.html", forced=forced)

        session["must_change_password"] = False
        get_feed_manager().audit(
            user=username, src=client_ip(),
            action="USER_CHANGE_OWN_PW", value="-",
        )
        flash("Password changed.", "ok")
        return redirect(url_for("feed.index"))

    return render_template("change_password.html", forced=forced)
