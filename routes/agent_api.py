"""Machine-to-machine API used by each user's local capture agent."""
import hashlib
import ipaddress
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone

from flask import Blueprint, jsonify, request, current_app
from models import db, Agent, AgentPairing, CaptureRun, Packet, Alert
from services.threat_detection import ThreatDetector
from extensions import limiter

agent_api_bp = Blueprint("agent_api", __name__, url_prefix="/api/agent")
DETECTOR_LOCK = threading.RLock()

SESSION_RE = re.compile(r"^[a-f0-9]{16,64}$")
MAC_RE = re.compile(r"^[0-9a-fA-F:.-]{11,17}$")
ALLOWED_PROTOCOLS = {
    "ARP", "IP", "TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS",
    "DHCP", "SSH", "FTP", "FTP-DATA", "TELNET", "SMTP", "POP3",
    "IMAP", "RDP", "UNKNOWN",
}


def _hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _authenticated_agent():
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token or len(token) > 256:
        return None
    agent = Agent.query.filter_by(token_hash=_hash(token), revoked_at=None).first()
    if agent:
        agent.last_seen_at = datetime.now(timezone.utc)
        db.session.commit()
    return agent


def _parse_timestamp(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("timestamp must be an ISO-8601 string")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    parsed = _utc(parsed)
    now = datetime.now(timezone.utc)
    if parsed > now + timedelta(minutes=5) or parsed < now - timedelta(days=1):
        raise ValueError("timestamp is outside the accepted time window")
    return parsed


def _validate_packet(item):
    if not isinstance(item, dict):
        raise ValueError("each packet must be an object")

    protocol = str(item.get("protocol") or "UNKNOWN").upper()
    if protocol not in ALLOWED_PROTOCOLS:
        protocol = "UNKNOWN"

    def ip_value(key):
        value = item.get(key)
        if value in (None, ""):
            return None
        if not isinstance(value, str) or len(value) > 45:
            raise ValueError(f"{key} is invalid")
        return str(ipaddress.ip_address(value))

    def int_value(key, minimum, maximum):
        value = item.get(key)
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
            raise ValueError(f"{key} is out of range")
        return value

    def mac_value(key):
        value = item.get(key)
        if value in (None, ""):
            return None
        if not isinstance(value, str) or not MAC_RE.fullmatch(value):
            raise ValueError(f"{key} is invalid")
        return value

    return {
        "timestamp": _parse_timestamp(item.get("timestamp")),
        "interface": str(item.get("interface") or "unknown")[:128],
        "protocol": protocol,
        "src_ip": ip_value("src_ip"),
        "dst_ip": ip_value("dst_ip"),
        "src_mac": mac_value("src_mac"),
        "dst_mac": mac_value("dst_mac"),
        "src_port": int_value("src_port", 0, 65535),
        "dst_port": int_value("dst_port", 0, 65535),
        "packet_size": int_value("packet_size", 0, 1_000_000),
        "ttl": int_value("ttl", 0, 255),
        "tcp_flags": str(item.get("tcp_flags") or "")[:20] or None,
        "payload_length": int_value("payload_length", 0, 1_000_000),
    }


@agent_api_bp.post("/claim")
@limiter.limit("10 per minute")
def claim_agent():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"ok": False, "message": "JSON object required."}), 400
    code = str(data.get("pairing_code") or "").strip().upper()
    name = str(data.get("agent_name") or "My device").strip()[:100]
    if not re.fullmatch(r"[A-Z0-9]{8}", code):
        return jsonify({"ok": False, "message": "A valid 8-character pairing code is required."}), 400

    pairing = AgentPairing.query.filter_by(code_hash=_hash(code), used_at=None).first()
    now = datetime.now(timezone.utc)
    if not pairing or _utc(pairing.expires_at) < now:
        return jsonify({"ok": False, "message": "Pairing code is invalid or expired."}), 401

    # Atomically consume the one-time code so two simultaneous claims cannot
    # create two agents from the same pairing secret.
    claimed = AgentPairing.query.filter_by(id=pairing.id, used_at=None).update(
        {AgentPairing.used_at: now}, synchronize_session=False
    )
    if claimed != 1:
        db.session.rollback()
        return jsonify({"ok": False, "message": "Pairing code has already been used."}), 409

    raw_token = secrets.token_urlsafe(40)
    agent = Agent(
        user_id=pairing.user_id,
        name=name or "My device",
        token_hash=_hash(raw_token),
    )
    db.session.add(agent)
    db.session.commit()

    # The raw credential is returned once and is never stored in plaintext.
    return jsonify({
        "ok": True,
        "agent_id": agent.id,
        "agent_name": agent.name,
        "token": raw_token,
        "message": "Save this token securely. It cannot be retrieved again.",
    }), 201


@agent_api_bp.post("/ingest")
@limiter.limit("180 per minute")
def ingest_packets():
    agent = _authenticated_agent()
    if not agent:
        return jsonify({"ok": False, "message": "Invalid or revoked agent credential."}), 401

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"ok": False, "message": "JSON object required."}), 400
    session_id = str(data.get("session_id") or "")
    interface = str(data.get("interface") or "").strip()
    items = data.get("packets")

    if not SESSION_RE.fullmatch(session_id):
        return jsonify({"ok": False, "message": "session_id must be 16-64 lowercase hexadecimal characters."}), 400
    if not interface or len(interface) > 128:
        return jsonify({"ok": False, "message": "A valid interface name is required."}), 400
    if not isinstance(items, list) or not 1 <= len(items) <= 100:
        return jsonify({"ok": False, "message": "packets must contain between 1 and 100 metadata records."}), 400

    run = CaptureRun.query.filter_by(session_id=session_id).first()
    if run and (run.user_id != agent.user_id or run.agent_id != agent.id):
        return jsonify({"ok": False, "message": "Session does not belong to this agent."}), 403
    if not run:
        run = CaptureRun(
            session_id=session_id,
            user_id=agent.user_id,
            agent_id=agent.id,
            interface=interface,
            status="running",
        )
        db.session.add(run)

    try:
        rows = []
        normalized_records = []
        for item in items:
            record = _validate_packet(item)
            record.update({
                "owner_id": agent.user_id,
                "agent_id": agent.id,
                "session_id": session_id,
                "interface": interface,
            })
            rows.append(Packet(**record))
            normalized_records.append(record)
    except (ValueError, TypeError) as exc:
        db.session.rollback()
        return jsonify({"ok": False, "message": str(exc)}), 400

    # Keep heuristic state separate per endpoint agent. Alerts are persisted
    # under the same authenticated owner and capture session as the packets.
    detector_states = current_app.extensions.setdefault("agent_threat_detector_states", {})
    owner_id = agent.user_id
    agent_id = agent.id
    with DETECTOR_LOCK:
        state = detector_states.get(agent_id)
        if state is None:
            state = {"session_id": session_id}

            def on_alert(alert_type, severity, source_ip, description):
                db.session.add(Alert(
                    owner_id=owner_id,
                    agent_id=agent_id,
                    session_id=state["session_id"],
                    alert_type=alert_type,
                    severity=severity,
                    source_ip=source_ip,
                    description=description,
                ))

            state["detector"] = ThreatDetector(current_app.config, on_alert)
            detector_states[agent_id] = state
        state["session_id"] = session_id
        for record in normalized_records:
            state["detector"].process(record)

    db.session.add_all(rows)
    run.last_packet_at = datetime.now(timezone.utc)
    run.status = "running"
    db.session.commit()
    return jsonify({"ok": True, "accepted": len(rows), "session_id": session_id}), 202


@agent_api_bp.post("/session/stop")
@limiter.limit("30 per minute")
def stop_agent_session():
    agent = _authenticated_agent()
    if not agent:
        return jsonify({"ok": False, "message": "Invalid or revoked agent credential."}), 401
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"ok": False, "message": "JSON object required."}), 400
    session_id = str(data.get("session_id") or "")
    run = CaptureRun.query.filter_by(
        session_id=session_id, user_id=agent.user_id, agent_id=agent.id
    ).first()
    if not run:
        return jsonify({"ok": False, "message": "Capture session not found."}), 404
    run.status = "stopped"
    run.stopped_at = datetime.now(timezone.utc)
    db.session.commit()
    return jsonify({"ok": True, "session_id": session_id, "status": "stopped"})
