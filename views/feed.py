"""Blocklist feed management (any logged-in user)."""

from __future__ import annotations

from flask import (
    Blueprint,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

from feed import validate_entry
from security import client_ip, login_required
from services import get_feed_manager

feed_bp = Blueprint("feed", __name__)


@feed_bp.route("/", methods=["GET"])
@login_required
def index():
    fm = get_feed_manager()
    return render_template(
        "index.html",
        entries=fm.read_entries(),
        feed_path=str(fm.feed_path),
    )


@feed_bp.route("/add", methods=["POST"])
@login_required
def add():
    fm = get_feed_manager()
    ok, result = validate_entry(request.form.get("entry", ""))
    if not ok:
        flash(result, "err")
        return redirect(url_for("feed.index"))

    if not fm.add_entry(result):
        flash("Already exists.", "err")
        return redirect(url_for("feed.index"))

    fm.audit(user=session["user"], src=client_ip(), action="ADD", value=result)
    flash(f"Added {result}.", "ok")
    return redirect(url_for("feed.index"))


@feed_bp.route("/delete", methods=["POST"])
@login_required
def delete():
    fm = get_feed_manager()
    to_delete = request.form.getlist("del")
    if not to_delete:
        flash("Nothing selected.", "err")
        return redirect(url_for("feed.index"))

    removed = fm.delete_entries(to_delete)
    for value in to_delete:
        fm.audit(user=session["user"], src=client_ip(), action="DEL", value=value)
    flash(f"Deleted {removed} item(s).", "ok")
    return redirect(url_for("feed.index"))


@feed_bp.route("/download", methods=["GET"])
@login_required
def download():
    """Download a backup copy of the feed file."""
    fm = get_feed_manager()
    if not fm.feed_path.exists():
        flash("Feed file does not exist yet.", "err")
        return redirect(url_for("feed.index"))
    return send_file(
        fm.feed_path, as_attachment=True, download_name=fm.feed_path.name
    )
