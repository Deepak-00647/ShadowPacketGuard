"""Capture control endpoints (start/pause/resume/stop/status)."""
from flask import Blueprint, jsonify, request, current_app
from flask_login import login_required

capture_bp = Blueprint("capture", __name__, url_prefix="/api/capture")


def _engine():
    return current_app.extensions["netscope_capture_engine"]


def _hosted_agent_required():
    if current_app.config.get("HOSTED_MODE"):
        return jsonify({
            "ok": False,
            "code": "LOCAL_AGENT_REQUIRED",
            "message": "Hosted capture is not enabled yet. Install and pair a local capture agent for this account.",
        }), 409
    return None


@capture_bp.route("/interfaces")
@login_required
def interfaces():
    blocked = _hosted_agent_required()
    if blocked:
        return blocked
    return jsonify({"interfaces": _engine().list_interfaces()})


@capture_bp.route("/start", methods=["POST"])
@login_required
def start():
    blocked = _hosted_agent_required()
    if blocked:
        return blocked
    data = request.get_json(silent=True) or {}
    interface = data.get("interface")
    if not interface:
        return jsonify({"ok": False, "message": "interface is required"}), 400
    ok, msg = _engine().start(interface)
    return jsonify({"ok": ok, "message": msg, "status": _engine().status()})


@capture_bp.route("/pause", methods=["POST"])
@login_required
def pause():
    blocked = _hosted_agent_required()
    if blocked:
        return blocked
    ok, msg = _engine().pause()
    return jsonify({"ok": ok, "message": msg, "status": _engine().status()})


@capture_bp.route("/resume", methods=["POST"])
@login_required
def resume():
    blocked = _hosted_agent_required()
    if blocked:
        return blocked
    ok, msg = _engine().resume()
    return jsonify({"ok": ok, "message": msg, "status": _engine().status()})


@capture_bp.route("/stop", methods=["POST"])
@login_required
def stop():
    blocked = _hosted_agent_required()
    if blocked:
        return blocked
    ok, msg = _engine().stop()
    return jsonify({"ok": ok, "message": msg, "status": _engine().status()})


@capture_bp.route("/status")
@login_required
def status():
    blocked = _hosted_agent_required()
    if blocked:
        return blocked
    return jsonify(_engine().status())
