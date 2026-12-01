"""Authenticated, user-scoped capture-session API.

The application owns authentication and sets ``g.current_user``.  Every
operation below derives ``user_id`` exclusively from the authenticated
session, never from client input.  Both the legacy ``/api/capture/*`` routes
and the newer ``/api/capture-sessions/*`` routes are exposed so the existing
dashboard and newer clients use the same implementation.
"""

from __future__ import annotations

import logging
from io import BytesIO

from flask import Blueprint, g, jsonify, request, send_file

import capture_session

# Files up to this size are buffered (no open handle left on Windows, so a
# concurrent delete still works); larger ones are streamed.
STREAM_DOWNLOAD_THRESHOLD_BYTES = 32 * 1024 * 1024

logger = logging.getLogger(__name__)


def create_capture_session_blueprint(require_auth, context_provider=None):
    """Create the authenticated capture-session API blueprint.

    ``context_provider`` is an optional zero-argument callable returning a dict
    describing the live runtime (capture_interface, interface_ips,
    sniffer_running).  It is used only for logging and start-time warnings.
    """
    blueprint = Blueprint("capture_session_api", __name__)

    @blueprint.post("/api/capture/start")
    @blueprint.post("/api/capture-sessions/start")
    @require_auth
    def start_capture():
        """Start a new capture session for the authenticated user."""
        user_id = g.current_user["user_id"]
        context = {}
        if context_provider is not None:
            try:
                context = context_provider() or {}
            except Exception:
                logger.exception("capture.session.context_unavailable")
        try:
            session = capture_session.start_session(user_id, context)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 409

        warnings = []
        if context and context.get("sniffer_running") is False:
            warnings.append(
                "The packet sniffer is not running, so this session will record no packets "
                "until the IDPS runtime is running."
            )
            logger.warning("capture.session.sniffer_not_running session_id=%s", session["session_id"])
        return jsonify({"session": session, "warnings": warnings}), 201

    @blueprint.post("/api/capture/stop")
    @blueprint.post("/api/capture-sessions/stop")
    @require_auth
    def stop_capture():
        """Stop the authenticated user's active capture session."""
        user_id = g.current_user["user_id"]
        session_id = capture_session.get_active_session_id(user_id)
        if session_id is None:
            return jsonify({"error": "no active capture session"}), 404

        try:
            # IMPORTANT: capture_session.stop_session() takes user_id first.
            # Use a named session_id argument so argument order can never be
            # accidentally reversed.
            session = capture_session.stop_session(
                user_id,
                session_id=session_id,
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 409
        except Exception:  # stop_session is not expected to raise
            logger.exception("capture.session.stop_failed session_id=%s", session_id)
            return jsonify({"error": "stop failed (see the CHIPI log)"}), 500

        if session is None:
            return jsonify({"error": "no active capture session"}), 404

        # The session itself is stopped and persisted.  Export problems are
        # reported explicitly instead of failing the request.
        errors = {k: session.get(f"{k}_error") for k in ("docx", "xlsx") if session.get(f"{k}_error")}
        return jsonify({
            "session": session,
            "export": {"status": session.get("export_status"), "errors": errors},
        }), 200

    @blueprint.post("/api/capture/sessions/<path:session_id>/exports")
    @blueprint.post("/api/capture-sessions/<path:session_id>/exports")
    @require_auth
    def regenerate_exports(session_id):
        """Retry DOCX/XLSX generation for one of the user's finished sessions."""
        user_id = g.current_user["user_id"]
        try:
            session = capture_session.regenerate_exports(user_id, session_id)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 409
        if session is None:
            return jsonify({"error": "session not found"}), 404
        errors = {k: session.get(f"{k}_error") for k in ("docx", "xlsx") if session.get(f"{k}_error")}
        return jsonify({
            "session": session,
            "export": {"status": session.get("export_status"), "errors": errors},
        }), 200

    @blueprint.get("/api/capture/active")
    @blueprint.get("/api/capture-sessions/active")
    @require_auth
    def active_capture():
        """Return the authenticated user's active capture session, if any."""
        user_id = g.current_user["user_id"]
        session_id = capture_session.get_active_session_id(user_id)
        if session_id is None:
            return jsonify({"session": None})
        return jsonify({"session": capture_session.get_session(user_id, session_id)})

    @blueprint.get("/api/capture/sessions")
    @blueprint.get("/api/capture-sessions")
    @require_auth
    def list_sessions():
        """List capture sessions belonging to the authenticated user."""
        return jsonify({"sessions": capture_session.list_sessions(g.current_user["user_id"])})

    @blueprint.get("/api/capture/sessions/<path:session_id>")
    @blueprint.get("/api/capture-sessions/<path:session_id>")
    @require_auth
    def get_session(session_id):
        """Return one session belonging to the authenticated user."""
        user_id = g.current_user["user_id"]
        session = capture_session.get_session(user_id, session_id)
        if session is None:
            return jsonify({"error": "session not found"}), 404
        return jsonify({"session": session})

    @blueprint.get("/api/capture/sessions/<path:session_id>/packets")
    @blueprint.get("/api/capture-sessions/<path:session_id>/packets")
    @require_auth
    def get_packets(session_id):
        """Return persisted packets for one authenticated user's session."""
        user_id = g.current_user["user_id"]
        if capture_session.get_session(user_id, session_id) is None:
            return jsonify({"error": "session not found"}), 404

        limit = request.args.get("limit", default=500, type=int)
        offset = request.args.get("offset", default=0, type=int)
        limit = max(1, min(limit, 5000))
        offset = max(0, offset)
        return jsonify({
            "packets": capture_session.get_packets(
                user_id, session_id, limit=limit, offset=offset
            )
        })

    @blueprint.get("/api/capture/sessions/<path:session_id>/flows")
    @blueprint.get("/api/capture-sessions/<path:session_id>/flows")
    @require_auth
    def get_flows(session_id):
        """Return flow summaries derived from persisted session packets."""
        user_id = g.current_user["user_id"]
        if capture_session.get_session(user_id, session_id) is None:
            return jsonify({"error": "session not found"}), 404
        return jsonify({"flows": capture_session.get_flow_summary(user_id, session_id)})

    @blueprint.get("/api/capture/sessions/<path:session_id>/download/<kind>")
    @blueprint.get("/api/capture-sessions/<path:session_id>/download/<kind>")
    @require_auth
    def download_session_file(session_id, kind):
        """Download an evidence/export file belonging to the user's session."""
        user_id = g.current_user["user_id"]
        path = capture_session.resolve_download_path(user_id, session_id, kind)
        if path is None:
            # Keep all unauthorized/nonexistent/invalid-file cases identical.
            return jsonify({"error": "file not found"}), 404
        download_name = f"{session_id}-{path.name}"
        if path.stat().st_size > STREAM_DOWNLOAD_THRESHOLD_BYTES:
            # Large captures are streamed from disk instead of being read
            # into memory in full for every download.
            return send_file(path, as_attachment=True, download_name=download_name, conditional=False)
        return send_file(
            BytesIO(path.read_bytes()),
            as_attachment=True,
            download_name=download_name,
        )

    @blueprint.delete("/api/capture/sessions/<path:session_id>")
    @blueprint.delete("/api/capture-sessions/<path:session_id>")
    @require_auth
    def delete_session(session_id):
        """Delete a completed/incomplete session owned by the user."""
        user_id = g.current_user["user_id"]
        try:
            deleted = capture_session.delete_session(user_id, session_id)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 409
        if not deleted:
            return jsonify({"error": "session not found"}), 404
        return jsonify({"deleted": True})

    return blueprint