"""Blueprint registry."""

from __future__ import annotations

from flask import Flask

from views.account import account_bp
from views.admin import admin_bp
from views.auth import auth_bp
from views.feed import feed_bp


def register_blueprints(app: Flask) -> None:
    app.register_blueprint(auth_bp)
    app.register_blueprint(account_bp)
    app.register_blueprint(feed_bp)
    app.register_blueprint(admin_bp)
