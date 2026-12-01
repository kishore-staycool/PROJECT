"""Runtime observer API for CHIPI.

Provides authenticated runtime status, health, and explicit start/stop control.
All returned values are read from the actual AIIDPSApplication instance.
"""
from __future__ import annotations

from typing import Any, Callable

from flask import Blueprint, jsonify


def create_runtime_observer_blueprint(
    require_auth: Callable,
    ids_app: Any,
    event_bus: Any = None,
    auth_store: Any = None,
    require_admin: Callable | None = None,
) -> Blueprint:
    """``require_admin`` guards start/stop (shared by every tenant, S8); it defaults to require_auth."""
    blueprint = Blueprint("runtime_observer", __name__, url_prefix="/api/runtime")
    require_admin = require_admin or require_auth

    @blueprint.get("/health")
    @require_auth
    def health():
        return jsonify(ids_app.health)

    @blueprint.get("/status")
    @require_auth
    def status():
        health_data = ids_app.health
        return jsonify(
            state=health_data.get("state"),
            running=bool(getattr(ids_app, "running", False)),
            sniffer_running=health_data.get("sniffer_running", False),
            selected_interface=health_data.get("selected_interface"),
        )

    @blueprint.post("/start")
    @require_admin
    def start():
        ids_app.user_stopped = False
        started = bool(ids_app.start())
        response = ids_app.health
        response["started"] = started
        if not started:
            return jsonify(response), 503
        return jsonify(response)

    @blueprint.post("/stop")
    @require_admin
    def stop():
        ids_app.user_stopped = True  # S19: endpoint changes must not undo this
        ids_app.stop()
        response = ids_app.health
        response["stopped"] = True
        return jsonify(response)

    @blueprint.get("/metrics")
    @require_auth
    def metrics():
        return jsonify(ids_app.health)

    return blueprint