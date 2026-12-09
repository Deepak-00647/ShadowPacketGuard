"""JSON data endpoints powering the dashboard's AJAX/Chart.js views."""
from flask import Blueprint, jsonify, request, current_app
from flask_login import login_required, current_user

from models import db, Packet, Alert, CaptureRun
from services.packet_filter import PacketFilter
from services.statistics import StatisticsService

api_bp = Blueprint("api", __name__, url_prefix="/api")


def _engine():
    return current_app.extensions["netscope_capture_engine"]


def _session_id():
    """Resolve only a session owned by the signed-in user in hosted mode."""
    sid = request.args.get("session_id")
    if current_app.config.get("HOSTED_MODE"):
        if sid:
            owned = CaptureRun.query.filter_by(
                session_id=sid, user_id=current_user.id
            ).first()
            return sid if owned else ""
        latest = CaptureRun.query.filter_by(
            user_id=current_user.id
        ).order_by(CaptureRun.started_at.desc()).first()
        return latest.session_id if latest else None

    if sid:
        return sid
    engine = _engine()
    if engine.session.session_id:
        return engine.session.session_id
    last = db.session.query(Packet.session_id).order_by(Packet.id.desc()).first()
    return last[0] if last else None


@api_bp.route("/packets")
@login_required
def packets():
    sid = _session_id()
    page = max(int(request.args.get("page", 1)), 1)
    per_page = min(max(int(request.args.get("per_page", 50)), 1), 200)

    if not current_app.config.get("HOSTED_MODE"):
        try:
            _engine().storage.flush()
        except Exception as exc:
            current_app.logger.warning("Packet flush before /packets failed: %s", exc)

    query = db.session.query(Packet)
    if current_app.config.get("HOSTED_MODE"):
        query = query.filter(Packet.owner_id == current_user.id)
    if sid is not None:
        query = query.filter(Packet.session_id == sid)
    query = PacketFilter.apply(query, request.args).order_by(Packet.id.desc())

    total = query.count()
    rows = query.offset((page - 1) * per_page).limit(per_page).all()
    return jsonify({
        "session_id": sid or None,
        "page": page,
        "per_page": per_page,
        "total": total,
        "packets": [p.to_dict() for p in rows],
    })


@api_bp.route("/alerts")
@login_required
def alerts():
    sid = _session_id()
    query = db.session.query(Alert)
    if current_app.config.get("HOSTED_MODE"):
        query = query.filter(Alert.owner_id == current_user.id)
    if sid is not None:
        query = query.filter(Alert.session_id == sid)
    severity = request.args.get("severity")
    if severity and severity.upper() != "ALL":
        query = query.filter(Alert.severity == severity.capitalize())
    rows = query.order_by(Alert.id.desc()).limit(500).all()
    return jsonify({"session_id": sid or None, "alerts": [a.to_dict() for a in rows]})


@api_bp.route("/stats")
@login_required
def stats():
    sid = _session_id()
    if not sid:
        return jsonify({
            "summary": {
                "total_packets": 0,
                "average_packet_size": 0,
                "total_bytes": 0,
                "packets_per_second": 0,
                "bandwidth_bytes_per_second": 0,
            },
            "protocol_distribution": [],
            "top_source_ips": [],
            "top_destination_ips": [],
            "top_ports": [],
            "packet_rate_timeseries": [],
            "session_id": None,
        })

    if not current_app.config.get("HOSTED_MODE"):
        try:
            _engine().storage.flush()
        except Exception as exc:
            current_app.logger.warning("Packet flush before /stats failed: %s", exc)

    # In hosted mode, _session_id() first verifies ownership through CaptureRun.
    # Session IDs are unguessable and globally unique; this check prevents a
    # client from asking the aggregate service for another user's session.
    return jsonify({
        "session_id": sid,
        "summary": StatisticsService.summary(sid),
        "protocol_distribution": StatisticsService.protocol_distribution(sid),
        "top_source_ips": StatisticsService.top_source_ips(sid),
        "top_destination_ips": StatisticsService.top_destination_ips(sid),
        "top_ports": StatisticsService.top_ports(sid),
        "packet_rate_timeseries": StatisticsService.packet_rate_timeseries(sid),
    })
