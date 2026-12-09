"""Capture sessions reported by authenticated endpoint agents."""
from datetime import datetime, timezone
from . import db


class CaptureRun(db.Model):
    __tablename__ = "capture_runs"

    id = db.Column(db.Integer, primary_key=True)
    session_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    agent_id = db.Column(db.Integer, db.ForeignKey("capture_agents.id"), nullable=False, index=True)
    interface = db.Column(db.String(128), nullable=False)
    status = db.Column(db.String(20), nullable=False, default="running")
    started_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    last_packet_at = db.Column(db.DateTime, nullable=True)
    stopped_at = db.Column(db.DateTime, nullable=True)
