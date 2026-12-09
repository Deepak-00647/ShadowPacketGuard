# Render and Multi-User Capture Architecture

## Deployment status

This document defines the target architecture for a public, multi-user deployment. The current application is **not yet safe to expose publicly as a multi-tenant capture service**. Do not connect a public Render service to production users until the tenant-isolation and agent work below is complete and tested.

The current codebase has one application-wide Scapy capture engine and packet/alert queries that are not consistently scoped to the signed-in user. A hosted Flask process cannot capture traffic from every visitor's private network interface. The Render container can only observe its own network environment.

## Target architecture

1. Users register and authenticate on the hosted Flask dashboard.
2. A user creates a capture-agent pairing request while signed in.
3. A small agent installed on that user's own Windows computer captures metadata from an interface the user explicitly selects.
4. The agent authenticates to the hosted ingestion API using a revocable, per-agent credential.
5. The API validates and rate-limits incoming batches, associates every record with the authenticated user, agent, and capture session, and stores metadata only.
6. The dashboard queries data using the authenticated user's identity. A user must never be able to read another user's packets, alerts, sessions, or reports by changing an ID in a URL or request.
7. The user can revoke an agent and stop its future ingestion.

## Security requirements before public launch

- Add an Agent model with owner, credential hash, creation time, last-seen time, and revocation state.
- Store only a hash of agent credentials. Show the raw pairing secret once.
- Use short-lived, one-time pairing codes and rotateable agent credentials.
- Add an explicit CaptureSession model linked to both user and agent.
- Add owner and agent foreign keys to packet, alert, and report records. Backfill or safely handle existing local records.
- Apply owner filters to every dashboard, API, report generation, report listing, and report download query. Never trust a client-supplied owner ID.
- Validate batch size, field types, timestamp range, IP address format, protocol length, and numeric bounds.
- Enforce per-agent request and packet limits; reject revoked agents.
- Send metadata only. Do not transmit raw packet payloads or credentials in packet records.
- Add database migrations before changing production schemas; `db.create_all()` is not a migration strategy.
- Add automated tests for cross-account access, invalid/revoked credentials, malformed batches, replayed pairing codes, and report ownership.
- Use PostgreSQL in hosted production. Keep local SQLite support for development.
- Keep local Scapy capture disabled in the hosted web process. The user's own agent performs capture.

## Render service shape (after the security gates pass)

- Web service: Flask dashboard, authentication, agent pairing, ingestion API, and dashboard APIs.
- PostgreSQL: persistent users, agents, sessions, packet metadata, alerts, and report records.
- Agent: separate Windows process/service running on each participating user's computer.
- Health endpoint: `GET /health`.
- Web process: Gunicorn bound to `0.0.0.0:$PORT`.

A Render background worker is not a substitute for the endpoint agent: it cannot sniff a user's private Wi-Fi/Ethernet interface. A single agent on the project owner's computer also cannot capture other users' networks.

## Current preparatory changes

- Production configuration can read Render's `DATABASE_URL` and normalizes the legacy `postgres://` prefix.
- Production mode requires a configured `SECRET_KEY` and PostgreSQL.
- A health endpoint is available at `/health`.
- Gunicorn and the PostgreSQL driver are included in requirements.
- Hosted capture routes reject attempts to capture the Render container's interfaces.

These changes are deployment foundations only; they do not mean the public multi-user agent architecture is complete.
