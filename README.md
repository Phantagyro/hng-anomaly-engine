# HNG Anomaly Detection Engine

A self-hosted HTTP traffic anomaly detection prototype for Linux servers. It monitors Nginx access logs, estimates traffic patterns and can apply temporary IP-level firewall responses.

> **Status:** Early-stage prototype. Do not deploy on an internet-facing production server without reviewing the security model, testing in an isolated environment and configuring an authenticated dashboard proxy.

## Architecture

Internet → Host reverse proxy → Docker Nginx → application
                                      ↓
                              JSON access logs
                                      ↓
                              Detector daemon
                              ↙      ↓       ↘
                         Firewall  Alerts  Dashboard

The detector reads Nginx JSON access logs and uses rolling traffic windows and statistical baselines to identify unusual request patterns. Per-IP anomalies can trigger a firewall response. Global anomalies currently generate alerts only.

## Security notes

- Docker publishes the Nginx service on `127.0.0.1:8081`; configure the host reverse proxy to reach that local address.
- The Docker bridge uses the explicit `172.30.0.0/24` subnet. Nginx trusts forwarded client-IP headers only from its gateway, `172.30.0.1`. If you change the subnet or proxy topology, update both configurations.
- The dashboard binds to `127.0.0.1:8080`. Keep it behind an authenticated TLS reverse proxy or a private access network. Do not expose port 8080 publicly.
- Firewall changes are placed in the dedicated `HNG_ANOMALY` chain rather than inserted directly into the host `INPUT` chain.
- The detector requires `NET_ADMIN` to manage firewall rules. Run it only on a host you control and test firewall behavior in a disposable VM first.

## Setup

### Prerequisites

- Ubuntu 22.04/24.04 VPS
- Docker Engine and Docker Compose
- A host reverse proxy configured to forward requests to `127.0.0.1:8081`
- Slack incoming webhook (optional)

### Installation

```bash
git clone https://github.com/Phantagyro/hng-anomaly-engine
cd hng-anomaly-engine

cat > .env <<'ENVEOF'
SLACK_WEBHOOK_URL=your_slack_webhook_url_here
ENVEOF

docker compose up --build -d
docker compose ps
```

Configure your host reverse proxy to send application traffic to `http://127.0.0.1:8081`. It must preserve the original client address in the `X-Forwarded-For` header. The Docker Nginx configuration trusts that header only when the TCP peer is the configured Docker bridge gateway.

For the dashboard, configure a separate authenticated reverse-proxy location to `http://127.0.0.1:8080`. Do not publish the dashboard port to the public internet.

### Verify

```bash
docker compose ps
docker compose logs detector --tail=50
curl -I http://127.0.0.1:8081
curl -I http://127.0.0.1:8080
```

The dashboard endpoint should only be reachable locally unless you have configured a protected proxy.

## Running unit tests

The unit tests use Python's standard library and mock firewall commands. From the repository root:

```bash
cd detector
python -m unittest discover -s tests -v
```

These tests do not modify the host firewall or replace integration tests in a disposable Linux VM.

## Detection and baseline behavior

- The global baseline uses a rolling per-second request count. Quiet seconds are included as zero-count samples instead of being omitted.
- Each source IP is compared with its own request-rate baseline. Its mean and variance include quiet seconds during the time it has been observed.
- Error surges use the ratio of error responses to requests, compared with the global error-response ratio. A minimum request count avoids tightening thresholds from one or two requests.
- Per-IP baseline state is capped and expires after inactivity. This bounds baseline memory, but it is not a complete substitute for broader state-management controls.

The default baseline window is 30 minutes and the configured minimum warm-up is 10 observed seconds. The detector remains a prototype: alerts are not proof of an attack and the current global anomaly path does not mitigate distributed denial-of-service traffic.

## Runtime reliability

- Active ban schedules and repeat-ban counts are written atomically to `/var/lib/detector/ban_state.json`.
- Docker Compose mounts that path on the persistent `detector-state` volume. Do not remove that volume when recreating the detector container.
- On startup, saved active bans are reconciled with the dedicated firewall chain. Temporary bans retain their original expiry; permanent bans remain active.
- Failed unban operations keep their persisted schedule and are retried. The detector clears its flagged state only after the firewall reports a successful unban.
- Detector request windows are capped at 10,000 tracked IPs and expire after one hour without activity by default. Active firewall bans are capped at 1,000 new entries.
- Firewall and audit work runs on a bounded event queue after the detector releases its lock. Slack delivery uses a separate bounded queue.
- The log monitor restarts `tail -F` iteratively and skips malformed or oversized log entries rather than recursively restarting or terminating the daemon.

The limits above are configurable in `detector/config.yaml`. When changing the persistent state path, update the Docker volume mount as well.

## Firewall behavior

The detector creates and manages a dedicated `HNG_ANOMALY` iptables chain. It does not own the rest of the host firewall. Review the chain and the host's firewall policy before enabling automatic blocking.

## Development status

This is an active prototype. The current development branch adds persistent ban recovery, bounded runtime queues, per-IP state expiry, an iterative log monitor and a Python unit-test workflow. Live firewall, Docker and reverse-proxy integration tests are still required before production use.

## Technical write-up

[Building a Real-Time DDoS Detection Engine from Scratch](https://medium.com/@1phantagyro/building-a-real-time-ddos-detection-engine-from-scratch-7c9cf9651813)
