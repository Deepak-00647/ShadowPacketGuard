"""Report generation and download endpoints."""
import os
from flask import Blueprint, jsonify, request, current_app, send_from_directory
from flask_login import login_required, current_user

from models import db, Report, Alert, Packet, CaptureRun

reports_bp = Blueprint("reports_api", __name__, url_prefix="/api/reports")


def _owned_session(session_id):
    if not current_app.config.get("HOSTED_MODE"):
        return True
    return CaptureRun.query.filter_by(
        session_id=session_id, user_id=current_user.id
    ).first() is not None


@reports_bp.route("/generate", methods=["POST"])
@login_required
def generate():
    data = request.get_json(silent=True) or {}
    sid = data.get("session_id")
    if not sid and not current_app.config.get("HOSTED_MODE"):
        engine = current_app.extensions["netscope_capture_engine"]
        sid = engine.session.session_id

    if not sid or not _owned_session(sid):
        return jsonify({"ok": False, "message": "No capture session available for this account."}), 404

    generator = current_app.extensions["netscope_report_generator"]
    filepath = generator.generate(sid)
    filename = os.path.basename(filepath)

    packet_query = db.session.query(Packet).filter(Packet.session_id == sid)
    alert_query = db.session.query(Alert).filter(Alert.session_id == sid)
    if current_app.config.get("HOSTED_MODE"):
        packet_query = packet_query.filter(Packet.owner_id == current_user.id)
        alert_query = alert_query.filter(Alert.owner_id == current_user.id)

    report = Report(
        session_id=sid,
        generated_by=current_user.id,
        owner_id=current_user.id,
        filename=filename,
        packet_count=packet_query.count(),
        alert_count=alert_query.count(),
    )
    db.session.add(report)
    db.session.commit()
    return jsonify({"ok": True, "report": report.to_dict()})


@reports_bp.route("/list")
@login_required
def list_reports():
    query = db.session.query(Report)
    if current_app.config.get("HOSTED_MODE"):
        query = query.filter(Report.owner_id == current_user.id)
    rows = query.order_by(Report.id.desc()).all()
    return jsonify({"reports": [r.to_dict() for r in rows]})


@reports_bp.route("/download/<int:report_id>")
@login_required
def download(report_id):
    query = db.session.query(Report).filter(Report.id == report_id)
    if current_app.config.get("HOSTED_MODE"):
        query = query.filter(Report.owner_id == current_user.id)
    report = query.first_or_404()
    report_dir = current_app.config["REPORT_DIR"]
    return send_from_directory(report_dir, report.filename, as_attachment=True)
