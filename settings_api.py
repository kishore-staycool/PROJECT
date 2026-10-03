# Placeholder: settings_api.py
"""Settings API endpoints.

This module provides Flask blueprint for user settings management.
"""

from __future__ import annotations

import logging
from typing import Any, Callable

from flask import Blueprint, jsonify, request

logger = logging.getLogger(__name__)


def create_settings_blueprint(require_auth: Callable) -> Blueprint:
    """Create the settings API blueprint."""

    bp = Blueprint("settings", __name__, url_prefix="/api/settings")

    @bp.route("", methods=["GET", "PUT"])
    @require_auth
    def settings():
        from flask import g
        from auth_store import auth_store

        user_id = g.current_user["user_id"]

        if request.method == "GET":
            prefs = auth_store.get_notification_preferences(user_id)
            return jsonify(preferences=prefs)

        # PUT: update preferences
        payload = request.get_json(silent=True) or {}
        auth_store.update_notification_preferences(user_id, payload)
        prefs = auth_store.get_notification_preferences(user_id)
        return jsonify(preferences=prefs)

    return bp