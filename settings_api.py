# Placeholder: settings_api.py
"""Settings API endpoints.

This module provides Flask blueprint for user settings management.
"""

from __future__ import annotations

import logging
from typing import Callable

from flask import Blueprint, g, jsonify, request

logger = logging.getLogger(__name__)


def create_settings_blueprint(require_auth: Callable, auth_store_provider: Callable) -> Blueprint:
    """Create the settings API blueprint.

    ``auth_store_provider`` returns the application's AuthStore. It is injected
    by app.py because the previous ``from auth_store import auth_store`` named
    a module that does not exist, so every /api/settings request raised
    ImportError (HTTP 500).
    """

    bp = Blueprint("settings", __name__, url_prefix="/api/settings")

    @bp.route("", methods=["GET", "PUT"])
    @require_auth
    def settings():
        auth_store = auth_store_provider()
        user_id = g.current_user["user_id"]

        if request.method == "GET":
            prefs = auth_store.get_notification_preferences(user_id)
            return jsonify(preferences=prefs)

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify(error="request body must be a JSON object"), 400
        try:
            auth_store.update_notification_preferences(user_id, payload)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        prefs = auth_store.get_notification_preferences(user_id)
        return jsonify(preferences=prefs)

    return bp