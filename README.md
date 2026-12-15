# SDN-Based Dynamic Firewall with Security Event Logger

A reactive firewall built on Software-Defined Networking. A Ryu controller watches TCP control traffic from an OpenFlow 1.3 switch (Open vSwitch in Mininet), detects abusive sources with three sliding-window rules, and quarantines them by installing a high-priority `DROP` flow. Every decision is written to a central event log and streamed to a live web dashboard.

Built for a Computer Networks course project at PES University.

![Architecture](docs/figures/architecture.png)

## Highlights

- **Three independent blocking rules** (`SYN_RATE`, `RAPID_RECONNECT`, `HALF_OPEN`), each with its own threshold and window, adjustable live from the dashboard.
- **Reactive OpenFlow control:** TCP control packets go to the controller for state tracking; bulk traffic is switched normally. Offenders get a priority-100 `DROP` flow with automatic expiry and a manual unblock path.
- **Packet-loss monitor (observation only):** compares packets in at switch ingress with packets out at the server port. It warns but never blocks, because OpenFlow aggregate counters cannot attribute loss to one source.
- **Security event logger:** one typed JSON schema end to end, stored in SQLite and JSONL, exposed through a REST API.
- **Two run modes:** a pure-Python simulator that runs anywhere, and a live Mininet mode on Ubuntu/WSL2.
- **Real-time dashboard:** topology canvas, per-rule rolling telemetry with a threshold line, incident log, pipeline health strip.

## Detection rules

A source IP is quarantined when **any** enabled rule fires. Defaults come from [`config.yaml`](config.yaml).

| Rule | What it counts | Default |
|------|----------------|---------|
| `SYN_RATE` | TCP SYNs from one source in a rolling window | more than 10 in 5 s |
| `RAPID_RECONNECT` | Connections from one source to the same dst IP:port, even if each completes normally | more than 15 in 10 s |
| `HALF_OPEN` | Handshakes where a SYN was seen but no completing ACK or RST followed | more than 5 in 10 s |

The rules are independent. A client making 1.7 connections per second reaches 17 connections in 10 s and trips `RAPID_RECONNECT`, yet never exceeds 10 SYNs in any 5 s slice, so `SYN_RATE` stays quiet.

Block duration (default 30 s), flow priorities and the loss-warning threshold are also in `config.yaml`.

## Architecture

```mermaid
flowchart TD
    subgraph DP["Data plane (Mininet / Open vSwitch)"]
        H2["h2 10.0.0.2"] --> S1["OVS s1 (OpenFlow 1.3)"]
        H3["h3 10.0.0.3 (attacker)"] --> S1
        H4["h4 10.0.0.4"] --> S1
        S1 --> H1["h1 10.0.0.1:9999 echo server"]
    end
    subgraph CP["Control plane (Ryu)"]
        C0["firewall_controller.py"] <--> DET["detector.py"]
        C0 <--> MON["stats / loss monitor"]
    end
    subgraph MP["Management plane"]
        LOG["logger_service.py"] --> DB[("SQLite + JSONL")]
        WEB["web_server.py"] <--> UI["Dashboard (HTML / Canvas / Chart.js)"]
    end
    S1 <-->|"OpenFlow :6653"| C0
    C0 -->|"POST /event"| LOG
    WEB <-->|"REST :8082"| LOG
```

## Quick start

### Option A: simulator mode (Windows, macOS, Linux; no Mininet needed)

```bash
python -m venv venv && source venv/bin/activate     # Windows: venv\Scripts\activate
pip install -r requirements.txt
python web_server.py --http-port 8082 --ws-port 8083
```

Open <http://localhost:8082>.

### Option B: live Mininet mode (Ubuntu or WSL2 Ubuntu)

```bash
sudo apt install mininet openvswitch-switch
pip install -r requirements-live.txt
sudo bash scripts/run_live_demo.sh      # end-to-end scripted demo
# or start the pieces yourself:
sudo bash scripts/run_all.sh
sudo bash scripts/run_attack_demo.sh    # attack from h3
sudo bash scripts/stop_all.sh           # stop everything and clean up Mininet
```

Ryu pins old dependencies, so use a Python version it supports (a dedicated venv is recommended). If no block events appear in live mode, run `scripts/diagnose_live.sh` to check the controller, switch connection and flow table.

### Ports

| Service | Port |
|---------|------|
| OpenFlow (switch to controller) | 6653 |
| Controller REST API | 8080 |
| Event logger | 8081 |
| Dashboard HTTP | 8082 |
| Dashboard WebSocket | 8083 |
| Echo server (h1) | 9999 |

## Event schema

Every layer (controller, detector, logger, simulator, web server, frontend) uses one JSON shape:

```json
{
  "type": "security_event",
  "event_type": "BLOCK",
  "rule_name": "SYN_RATE",
  "src_ip": "10.0.0.3",
  "dst_ip": "10.0.0.1",
  "dst_port": 9999,
  "action": "DROP",
  "reason": "SYN_RATE breach: 11 SYNs in 5.0s window (limit: 10)",
  "observed": 11,
  "limit": 10,
  "rule_id": "flow_drop_10_0_0_3_syn_rate_1700000000",
  "source": "controller",
  "timestamp": "2026-11-15 15:30:00"
}
```

Other event types include `AUTO_UNBLOCK`, `MANUAL_UNBLOCK` and the informational `LOSS_WARNING` from the monitor.

## Manual control API

| Endpoint | Body | Effect |
|----------|------|--------|
| `POST /api/block` | `{"src_ip": "10.0.0.3"}` | Quarantine a host immediately |
| `POST /api/unblock` | `{"src_ip": "10.0.0.3"}` | Delete its `DROP` flow, cancel the recovery timer, clear its detector history |
| `POST /api/unblock_all` | none | Remove every priority-100 drop flow |
| `POST /api/mode` | mode name | Switch between simulator and live mode |

## Repository layout

```
.
├── config.yaml              # thresholds, windows, IPs, ports
├── detector.py              # sliding-window detection engine (3 rules)
├── firewall_controller.py   # Ryu OpenFlow 1.3 app + REST API
├── logger_service.py        # event logger (REST, SQLite, JSONL)
├── web_server.py            # dashboard server, WebSocket stream
├── simulator.py             # OpenFlow-style simulator, no Mininet needed
├── topology.py              # Mininet topology (s1, h1-h4, remote controller)
├── tcp_server.py            # threaded echo server on h1
├── tcp_client.py            # traffic generator: normal, attack, reconnect, half-open
├── frontend/                # dashboard (index.html, style.css, app.js)
├── scripts/                 # run_all, run_live_demo, run_attack_demo, stop_all, cleanup, diagnose_live
├── tests/                   # unit, integration and browser tests
├── tools/                   # report generator
└── docs/                    # report (PDF), demo script, Wireshark guide, literature mapping, figures
```

## Tests

```bash
pip install -r requirements-dev.txt
playwright install chromium
python -m unittest discover -s tests -p "test_*.py"
```

The suite covers each detection rule and its rolling window, logger persistence, controller packet-in handling, idempotent block/unblock, and the TCP client/server. `test_mininet_live.py` needs a working Mininet setup and is skipped elsewhere. The Playwright tests drive the dashboard in a real browser and need Chromium plus network access for the Chart.js CDN script.

## Limitations

- **Single switch, single server.** The topology is one OVS switch with one protected service. Detection state is kept in the controller's memory, so it is lost on restart.
- **Controller overhead.** SYN, ACK and RST packets are sent to the controller for state tracking, which limits throughput under heavy load. A production design would push counting into the data plane (for example P4 or OVS meters).
- **Source IP based.** Quarantine is by source IPv4 address, so spoofed or NATed sources are out of scope.
- **Asymmetric paths** can hide the completing ACK and inflate `HALF_OPEN` counts.
- **Loss is observation only.** The monitor never blocks, by design.
- **Simulator vs live.** The simulator reproduces the controller logic for development; behaviour in live mode depends on the OVS and Ryu versions installed.
- Dashboard loads Chart.js from a CDN, so it needs internet access.

## Documentation

- [Project report (PDF)](docs/Project_Report.pdf)
- [Demo script](docs/demo_script.md)
- [Wireshark guide](docs/wireshark-guide.md)
- [Literature survey mapping](docs/literature-survey-mapping.md)

## Team

Computer Networks course project, PES University, Bengaluru.

- Aryan Dubey
- Bisesh Acharya
- Ananya

## License

MIT, see [LICENSE](LICENSE).
