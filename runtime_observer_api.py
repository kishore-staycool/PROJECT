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
) -> Blueprint:
    blueprint = Blueprint("runtime_observer", __name__, url_prefix="/api/runtime")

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
    @require_auth
    def start():
        started = bool(ids_app.start())
        response = ids_app.health
        response["started"] = started
        if not started:
            return jsonify(response), 503
        return jsonify(response)

    @blueprint.post("/stop")
    @require_auth
    def stop():
        ids_app.stop()
        response = ids_app.health
        response["stopped"] = True
        return jsonify(response)

    @blueprint.get("/metrics")
    @require_auth
    def metrics():
        return jsonify(ids_app.health)

    return blueprint