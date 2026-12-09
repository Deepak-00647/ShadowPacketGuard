import hashlib
from datetime import datetime, timezone, timedelta

import pytest

from app import create_app
from config import Config
from models import db, User, Agent, AgentPairing, CaptureRun, Packet, Alert, Report


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-only-secret-key"
    WTF_CSRF_ENABLED = False
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    SQLALCHEMY_ENGINE_OPTIONS = {"connect_args": {"check_same_thread": False}}
    HOSTED_MODE = True
    ENABLE_LOCAL_CAPTURE = False
    LOG_DIR = "/tmp/shadowpacketguard-test-logs"
    REPORT_DIR = "/tmp/shadowpacketguard-test-reports"


@pytest.fixture()
def app():
    test_app = create_app(TestConfig)
    with test_app.app_context():
        db.drop_all()
        db.create_all()
    yield test_app
    with test_app.app_context():
        db.session.remove()
        db.drop_all()


def make_user(username):
    user = User(username=username, email=f"{username}@example.test", role="user")
    user.set_password("test-password-123")
    db.session.add(user)
    db.session.flush()
    return user


def test_tenant_isolation_for_packets_alerts_and_reports(app):
    with app.app_context():
        owner = make_user("owner")
        other = make_user("other")
        own_agent = Agent(user_id=owner.id, name="Owner PC", token_hash=hashlib.sha256(b"owner-token").hexdigest())
        other_agent = Agent(user_id=other.id, name="Other PC", token_hash=hashlib.sha256(b"other-token").hexdigest())
        db.session.add_all([own_agent, other_agent])
        db.session.flush()
        own_run = CaptureRun(session_id="a" * 32, user_id=owner.id, agent_id=own_agent.id, interface="eth0")
        other_run = CaptureRun(session_id="b" * 32, user_id=other.id, agent_id=other_agent.id, interface="eth0")
        db.session.add_all([own_run, other_run])
        db.session.flush()
        db.session.add_all([
            Packet(owner_id=owner.id, session_id=own_run.session_id, protocol="TCP", packet_size=60),
            Packet(owner_id=other.id, session_id=other_run.session_id, protocol="TCP", packet_size=60),
            Alert(owner_id=owner.id, session_id=own_run.session_id, alert_type="OWN", severity="Low"),
            Alert(owner_id=other.id, session_id=other_run.session_id, alert_type="OTHER", severity="High"),
            Report(owner_id=owner.id, generated_by=owner.id, session_id=own_run.session_id, filename="own.pdf"),
            Report(owner_id=other.id, generated_by=other.id, session_id=other_run.session_id, filename="other.pdf"),
        ])
        db.session.commit()
        owner_id = owner.id
        other_session = other_run.session_id

    client = app.test_client()
    with client.session_transaction() as session:
        session["_user_id"] = str(owner_id)
        session["_fresh"] = True

    packets = client.get(f"/api/packets?session_id={other_session}").get_json()
    alerts = client.get(f"/api/alerts?session_id={other_session}").get_json()
    reports = client.get("/api/reports/list").get_json()

    assert packets["packets"] == []
    assert alerts["alerts"] == []
    assert [row["filename"] for row in reports["reports"]] == ["own.pdf"]
    assert client.post("/api/reports/generate", json={"session_id": other_session}).status_code == 404


def test_agent_ingest_assigns_owner_and_runs_existing_detection(app):
    token = "test-agent-secret"
    with app.app_context():
        owner = make_user("agentowner")
        agent = Agent(
            user_id=owner.id,
            name="Test PC",
            token_hash=hashlib.sha256(token.encode()).hexdigest(),
        )
        db.session.add(agent)
        db.session.commit()
        owner_id = owner.id
        agent_id = agent.id

    client = app.test_client()
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    response = client.post(
        "/api/agent/ingest",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "session_id": "c" * 32,
            "interface": "Ethernet",
            "packets": [{
                "timestamp": now,
                "interface": "Ethernet",
                "protocol": "TCP",
                "src_ip": "10.0.0.5",
                "dst_ip": "10.0.0.1",
                "src_port": 50000,
                "dst_port": 445,
                "packet_size": 60,
                "ttl": 64,
                "tcp_flags": "S",
                "payload_length": 0,
            }],
        },
    )

    assert response.status_code == 202
    with app.app_context():
        packet = Packet.query.one()
        alert = Alert.query.filter_by(alert_type="SUSPICIOUS_PORT").one()
        run = CaptureRun.query.one()
        assert packet.owner_id == owner_id
        assert packet.agent_id == agent_id
        assert alert.owner_id == owner_id
        assert alert.agent_id == agent_id
        assert alert.session_id == run.session_id


def test_pairing_code_is_single_use_and_token_is_hashed(app):
    client = app.test_client()
    with app.app_context():
        user = make_user("pairuser")
        user_id = user.id
        db.session.commit()

    with client.session_transaction() as session:
        session["_user_id"] = str(user_id)
        session["_fresh"] = True

    pairing_response = client.post("/api/agents/pairing", json={})
    assert pairing_response.status_code == 201
    code = pairing_response.get_json()["pairing_code"]

    claim = client.post("/api/agent/claim", json={
        "pairing_code": code,
        "agent_name": "My PC",
    })
    assert claim.status_code == 201
    token = claim.get_json()["token"]

    with app.app_context():
        agent = Agent.query.one()
        assert agent.token_hash == hashlib.sha256(token.encode()).hexdigest()
        assert agent.token_hash != token

    second_claim = client.post("/api/agent/claim", json={
        "pairing_code": code,
        "agent_name": "Second PC",
    })
    assert second_claim.status_code == 401


def test_revoked_agent_cannot_ingest(app):
    token = "revoked-agent-secret"
    with app.app_context():
        owner = make_user("revokedowner")
        agent = Agent(
            user_id=owner.id,
            name="Revoked PC",
            token_hash=hashlib.sha256(token.encode()).hexdigest(),
            revoked_at=datetime.now(timezone.utc),
        )
        db.session.add(agent)
        db.session.commit()

    response = app.test_client().post(
        "/api/agent/ingest",
        headers={"Authorization": f"Bearer {token}"},
        json={"session_id": "d" * 32, "interface": "Ethernet", "packets": [{}]},
    )
    assert response.status_code == 401
