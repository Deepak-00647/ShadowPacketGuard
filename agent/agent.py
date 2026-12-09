#!/usr/bin/env python3
"""ShadowPacketGuard Windows endpoint capture agent.

Captures packet metadata locally and sends bounded batches to the hosted API.
Raw packet payloads are never transmitted.
"""
import argparse
import json
import os
import queue
import re
import secrets
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import requests
from scapy.all import AsyncSniffer, get_if_list

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
from services.packet_parser import PacketParser  # noqa: E402

CONFIG_DIR = Path.home() / ".shadowpacketguard"
CONFIG_FILE = CONFIG_DIR / "agent.json"
BATCH_SIZE = 50
FLUSH_INTERVAL = 1.0
MAX_QUEUE_SIZE = 5000


def server_url(value):
    value = value.rstrip("/")
    parsed = urlparse(value)
    local = parsed.hostname in {"localhost", "127.0.0.1"}
    if parsed.scheme != "https" and not (local and parsed.scheme == "http"):
        raise ValueError("Use an https:// server URL (http is allowed only for localhost).")
    if not parsed.netloc:
        raise ValueError("Invalid server URL.")
    return value


def load_config():
    if not CONFIG_FILE.exists():
        raise RuntimeError("Agent is not paired. Run the pair command first.")
    data = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    if not data.get("server_url") or not data.get("token"):
        raise RuntimeError("Agent configuration is incomplete.")
    return data


def save_config(data):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(CONFIG_FILE, 0o600)
    except OSError:
        pass
    print(f"Agent credentials saved to: {CONFIG_FILE}")
    print("Keep this file private. Revoke the device from the dashboard if it is exposed.")


def request_json(url, payload, token=None):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    response = requests.post(url, json=payload, headers=headers, timeout=15)
    if response.status_code == 401:
        raise RuntimeError("Agent credential rejected. Re-pair this device or check whether it was revoked.")
    response.raise_for_status()
    return response.json()


def pair(args):
    base = server_url(args.server)
    if not re.fullmatch(r"[A-Za-z0-9]{8}", args.code.strip()):
        raise ValueError("Pairing code must contain exactly 8 letters or digits.")
    result = request_json(
        f"{base}/api/agent/claim",
        {"pairing_code": args.code.strip().upper(), "agent_name": args.name},
    )
    save_config({
        "server_url": base,
        "agent_id": result["agent_id"],
        "agent_name": result["agent_name"],
        "token": result["token"],
    })
    print(f"Paired successfully as {result['agent_name']} (agent #{result['agent_id']}).")


def list_interfaces():
    print("Available network interfaces:")
    for interface in get_if_list():
        print(f" - {interface}")


def capture(args):
    config = load_config()
    interface = args.interface.strip()
    if not interface:
        raise ValueError("An interface name is required.")

    session_id = secrets.token_hex(16)
    parser = PacketParser()
    packet_queue = queue.Queue(maxsize=MAX_QUEUE_SIZE)
    dropped = 0

    def on_packet(raw_packet):
        nonlocal dropped
        record = parser.parse(raw_packet, interface)
        if record is None:
            return
        # The API accepts metadata only. Never enqueue or transmit raw bytes.
        record["timestamp"] = record["timestamp"].isoformat().replace("+00:00", "Z")
        try:
            packet_queue.put_nowait(record)
        except queue.Full:
            dropped += 1

    sniffer = AsyncSniffer(iface=interface, prn=on_packet, store=False)
    print(f"Starting capture on {interface}. Press Ctrl+C to stop.")
    print("Only normalized packet metadata will be sent; raw payloads are not uploaded.")
    sniffer.start()
    pending = []
    last_flush = time.monotonic()
    sent = 0

    def flush():
        nonlocal sent, pending, last_flush
        if not pending:
            return
        payload = {
            "session_id": session_id,
            "interface": interface,
            "packets": pending,
        }
        result = request_json(
            f"{config['server_url']}/api/agent/ingest",
            payload,
            token=config["token"],
        )
        sent += int(result.get("accepted", 0))
        pending = []
        last_flush = time.monotonic()

    try:
        while True:
            try:
                pending.append(packet_queue.get(timeout=0.2))
            except queue.Empty:
                pass

            # Drain the queue quickly instead of processing only one packet
            # per polling interval; this keeps up with normal live traffic.
            while len(pending) < BATCH_SIZE:
                try:
                    pending.append(packet_queue.get_nowait())
                except queue.Empty:
                    break

            if len(pending) >= BATCH_SIZE or (
                pending and time.monotonic() - last_flush >= FLUSH_INTERVAL
            ):
                flush()
                print(f"Uploaded metadata records: {sent}", end="\r")
    except KeyboardInterrupt:
        print("\nStopping capture...")
    finally:
        try:
            sniffer.stop()
        except Exception:
            pass

        # Drain records already received by the callback before the final batch.
        while True:
            try:
                pending.append(packet_queue.get_nowait())
            except queue.Empty:
                break
            if len(pending) >= 100:
                flush()

        if pending:
            flush()

        try:
            request_json(
                f"{config['server_url']}/api/agent/session/stop",
                {"session_id": session_id},
                token=config["token"],
            )
        except Exception as exc:
            print(f"Warning: could not mark the session stopped: {exc}")

        print(f"Capture finished. Uploaded {sent} packet metadata records.")
        if dropped:
            print(f"Warning: {dropped} records were dropped because the local queue was full.")


def build_parser():
    parser = argparse.ArgumentParser(description="ShadowPacketGuard endpoint capture agent")
    sub = parser.add_subparsers(dest="command", required=True)

    pair_parser = sub.add_parser("pair", help="Pair this computer with a dashboard account")
    pair_parser.add_argument("--server", required=True, help="Dashboard base URL, e.g. https://your-app.onrender.com")
    pair_parser.add_argument("--code", required=True, help="One-time code from Capture Agents page")
    pair_parser.add_argument("--name", default=os.environ.get("COMPUTERNAME", "Windows device"))
    pair_parser.set_defaults(func=pair)

    sub.add_parser("interfaces", help="List local interfaces visible to Scapy")

    capture_parser = sub.add_parser("capture", help="Start a local metadata capture")
    capture_parser.add_argument("--interface", required=True, help="Exact interface name from interfaces command")
    capture_parser.set_defaults(func=capture)
    return parser


if __name__ == "__main__":
    cli = build_parser()
    arguments = cli.parse_args()
    try:
        if arguments.command == "interfaces":
            list_interfaces()
        else:
            arguments.func(arguments)
    except KeyboardInterrupt:
        print("\nCancelled.")
        sys.exit(130)
    except Exception as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)
