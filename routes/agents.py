"""Signed-in user's agent pairing and revocation controls."""
import hashlib
import secrets
import string
from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request
from flask_login import login_required, current_user

from models import db, Agent, AgentPairing
from extensions import limiter

agents_bp = Blueprint("agents", __name__, url_prefix="/api/agents")


def _hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


@agents_bp.post("/pairing")
@limiter.limit("5 per minute")
@login_required
def create_pairing():
    active_count = Agent.query.filter_by(user_id=current_user.id, revoked_at=None).count()
    if active_count >= 10:
        return jsonify({"ok": False, "message": "Revoke an unused device before pairing another one."}), 400

    alphabet = string.ascii_uppercase + string.digits
    code = "".join(secrets.choice(alphabet) for _ in range(8))
    pairing = AgentPairing(
        user_id=current_user.id,
        code_hash=_hash(code),
        expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
    )
    db.session.add(pairing)
    db.session.commit()
    return jsonify({
        "ok": True,
        "pairing_code": code,
        "expires_in_seconds": 300,
        "message": "Enter this one-time code in your local capture agent. It is shown only once.",
    }), 201


@agents_bp.get("")
@login_required
def list_agents():
    rows = Agent.query.filter_by(user_id=current_user.id).order_by(Agent.created_at.desc()).all()
    return jsonify({"agents": [{
        "id": row.id,
        "name": row.name,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "last_seen_at": row.last_seen_at.isoformat() if row.last_seen_at else None,
        "revoked": row.revoked_at is not None,
    } for row in rows]})


@agents_bp.post("/<int:agent_id>/revoke")
@login_required
def revoke_agent(agent_id):
    agent = Agent.query.filter_by(id=agent_id, user_id=current_user.id).first()
    if not agent:
        return jsonify({"ok": False, "message": "Agent not found."}), 404
    if agent.revoked_at is None:
        agent.revoked_at = datetime.now(timezone.utc)
        db.session.commit()
    return jsonify({"ok": True, "agent_id": agent.id, "revoked": True})
