"""Accessors for the singletons attached to the Flask app."""

from __future__ import annotations

from flask import current_app

from feed import FeedManager
from users import UserStore


def get_user_store() -> UserStore:
    return current_app.extensions["user_store"]


def get_feed_manager() -> FeedManager:
    return current_app.extensions["feed_manager"]
