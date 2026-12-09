# ShadowPacketGuard Endpoint Agent (Windows)

The endpoint agent runs on each user's own computer. It captures packet metadata from an interface selected by that user and uploads small HTTPS batches to the user's ShadowPacketGuard account.

**It does not upload raw packet payloads.** Only normalized fields such as timestamp, protocol, IP/MAC addresses, ports, packet size, TTL, TCP flags, and payload length are sent.

## Requirements

- Windows 10/11
- Python 3.10 or newer
- Npcap installed (use the official Npcap installer)
- Run the terminal as Administrator for live interface capture
- A deployed ShadowPacketGuard dashboard using HTTPS

## Install

From the repository root:

```powershell
py -m pip install -r agent/requirements.txt
```

## Pair this computer

1. Sign in to the dashboard.
2. Open **Capture Agents** and generate a one-time pairing code.
3. In PowerShell, run:

```powershell
py agent/agent.py pair --server https://YOUR-APP.onrender.com --code ABCD1234 --name "My Windows PC"
```

The agent credential is saved under your Windows user profile in `.shadowpacketguard/agent.json`. Keep it private. The dashboard stores only the hash of this credential.

## Choose an interface

```powershell
py agent/agent.py interfaces
```

Use the exact interface name displayed.

## Start capture

Open PowerShell as Administrator, then run:

```powershell
py agent/agent.py capture --interface "YOUR-INTERFACE-NAME"
```

Press Ctrl+C to stop. The agent uploads batches during capture and marks the session stopped when it exits normally.

## Security notes

- Capture only networks and devices you own or are explicitly authorized to monitor.
- Keep the agent credential file private.
- Revoke a lost or compromised device from **Capture Agents**.
- Do not expose or upload packet payloads, passwords, session cookies, or other application content.
- The agent requires an active network connection to send records to the hosted service. If the connection is unavailable, records may remain queued only temporarily and the local process does not provide durable offline storage.
