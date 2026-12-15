# SDN Dynamic Firewall: Complete Demonstration Script

This script is tailored for live project evaluation, lab demonstrations, and viva presentations. It guides you step-by-step through presenting all three blocking criteria, live sliders, the observational packet loss monitor, and the non-overlapping decision flowchart.

---

## 1. Pre-Demo Setup

### Option A: Windows / macOS / Linux (Simulator Mode)
1. Open PowerShell or Terminal in the repository directory:
   ```bash
   py -3.13 web_server.py --http-port 8082 --ws-port 8083
   ```
2. Open your browser to: **`http://localhost:8082`**
3. Verify that the WebSocket indicator in the top right shows a green pulsing dot (`Live Stream Active`).

### Option B: Ubuntu / WSL2 (Mininet + Ryu Controller)
```bash
sudo bash scripts/run_all.sh
```

---

## 2. Live Step-by-Step Demonstration

### Step 1: Normal Traffic Baseline & Topology Overview (1.5 minutes)
- **Action**: Observe the dashboard upon initial load.
- **Key Talking Points**:
  1. **Top Header**: Highlight project title, problem statement card, and team details visible immediately with zero scrolling.
  2. **Non-Overlapping Topology**: Point to the enlarged canvas with muted sage green packet dots traversing from legitimate hosts `h2` and `h4` through switch `s1` to server `h1`.
  3. **Visual Polish**: Point out that all node labels (name and IP) and link names feature opaque background pills, ensuring lines never cross through text.
  4. **Multi-Tenant Isolation**: Show that normal clients communicate smoothly without interference.

---

### Step 2: Demonstrating Rule 1: SYN_RATE (1.5 minutes)
- **Action**: In the **Blocking Criteria** section, navigate to **Card 1 (SYN_RATE)**. Click **⚡ Trigger SYN Burst Attack**.
- **What to point at**:
  1. **Live Gauge**: The gauge bar surges past the red limit line, and the status badge transitions from `STATUS: OK` to `STATUS: BREACH`.
  2. **Top Alert Banner**: Pulsing banner appears: `QUARANTINE ENFORCED: Dynamic Priority 100 DROP Rule Active`.
  3. **Switch Flow Table**: Priority 100 DROP rule is dynamically installed with `rule_name: SYN_RATE` and packet counters incrementing at wire speed.
  4. **Live Sliders**: Demonstrate dragging the **SYN Threshold slider** down to 5 or up to 20; observe the live limit line shift dynamically and confirm success feedback.

---

### Step 3: Demonstrating Rule 2: RAPID_RECONNECT (2 minutes)
- **Action**: In **Card 2 (RAPID_RECONNECT)**, click **⚡ Trigger Rapid Reconnects**.
- **Crucial Viva Talking Point**:
  > *"Notice that during this test, host h3 completes 17 connections in 10 seconds. In any 5-second slice, it only has 8.5 SYNs, which is strictly below the SYN_RATE limit (10). Therefore, SYN_RATE does NOT fire, but RAPID_RECONNECT successfully detects the connection cycling and blocks the host!"*
- **What to point at**:
  1. **RAPID_RECONNECT Gauge**: Rises to 17 / 15 conns and turns red.
  2. **Security Incident Log**: A new event card appears with badge `RAPID_RECONNECT`, recording observed value 17 against limit 15.
  3. **Live Sliders**: Adjust the Reconnect Threshold slider (1–100) or Reconnect Window slider (1–60s) live without server restart.

---

### Step 4: Demonstrating Rule 3: HALF_OPEN (1.5 minutes)
- **Action**: In **Card 3 (HALF_OPEN)**, click **⚡ Trigger Half-Open Probes**.
- **What to point at**:
  1. **Mini Diagram**: Point out the mini animated diagram illustrating SYN $\to$ SYN-ACK $\to$ missing final ACK.
  2. **Live Gauge**: Rises to 7 / 5 uncompleted handshakes.
  3. **Quarantine Badge**: Host `h3` is quarantined with countdown timer `QUARANTINE [HALF_OPEN]: 30s`.
  4. **Wire Trace Table**: Rows show flags `HALF_OPEN_SYN` with SDN action `OVS DROP`.

---

### Step 5: Demonstrating the Packet Loss Monitor (2 minutes)
- **Action**: Scroll to **Section 3: Packet Loss Monitor (Monitoring Only)**.
- **Key Viva Defense Points**:
  > *"This panel strictly observes and computes sent, received, and lost packets. It NEVER blocks traffic or installs drop rules. Why? Because packet loss can arise from legitimate network congestion, buffer overflows, or link flaps; it cannot be attributed to a single source IP; and blocking on packet loss would amplify congestion into total network denial-of-service."*
- **What to point at**:
  1. **Grouped Bar Chart**: Point out the three bars per client:
     - Blue: Packets Sent (counted at ingress).
     - Green: Packets Received at Server.
     - Red: Packets Dropped by Firewall (intentional drops, clearly labeled).
  2. **Loss Table**: Review the breakdown: Sent, Received, Total Lost, Loss %, Dropped by Firewall, and Other Network Loss.
  3. **Loss Warning Slider**: Drag the warning threshold slider (0–50%) and observe the live threshold recalculation.

---

### Step 6: Decision Flowchart & Automatic Recovery (1.5 minutes)
- **Action**: Scroll to **Section 4: Decision Flow**.
- **What to point at**:
  1. Click **▶ Play Flow Animation**: The stepper animates through all 13 stages with soft, muted borders and low-opacity glow highlights.
  2. Point out the spacious grid layout with 60px gaps and zero text overlap.
  3. Toggle between **⬇ Flowchart (Top-Down)** and **➡ Tree View (Left-Right)**.
  4. **Automatic Recovery**: Point out Stage 13 as the 30-second block expires:
     - The DROP rule is purged from Open vSwitch.
     - An `AUTO_UNBLOCK` event is logged.
     - Host `h3` traffic turns green and flows smoothly again.

---

### Step 7: True Rolling Telemetry Graph & Criterion Switching (Task 3A) (2 minutes)
- **Action**: Scroll to **Section 5: Real-Time Telemetry & Rate Monitoring**.
- **Key Viva Talking Point**:
  > *"Notice that unlike naive per-bucket rate counters that peaked at only 3-4 packets and never reached the threshold, our telemetry chart plots the exact rolling sliding-window metric used by the detector. Every 500ms sample counts packets over the full window duration ($T = \text{window\_seconds}$). As a result, the attacker's line visibly and decisively crosses the dashed threshold line right as the block triggers!"*
- **What to point at**:
  1. **Dynamic Y-Axis Title**: Point to the Y-axis label reading `"SYNs in the last 5.0 s"`. Show how moving the window slider dynamically updates this axis label to match the exact active window.
  2. **Dynamic Threshold Line**: Move the SYN Threshold slider (e.g. from 10 to 6) and show the dashed red threshold line shifting in real time.
  3. **Breach Callout Marker**: Trigger an attack and point to the callout label: `BLOCKED: 11th SYN in 5.0 s` pinned to the peak breach coordinate.
  4. **Quarantine Shaded Region**: Point out the shaded background region marking the exact duration of the active quarantine.
  5. **Criterion Tabs**: Click the **RAPID_RECONNECT** and **HALF_OPEN** tabs to show how each criterion tracks its own independent rolling metric and threshold line.

---

### Step 8: Manual Unblock & Administrator Override (Task 3B) (2 minutes)
- **Action**: Trigger an attack on host `h3` to quarantine it, then demonstrate manual unblock capabilities.
- **Key Viva Talking Point**:
  > *"Automatic recovery is essential for hands-off network resilience, but real network administrators need immediate control. Our manual unblock feature issues an OpenFlow `OFPFC_DELETE` command directly to the switch datapath, cancels the automatic recovery timer, and purges the host's detector history so it is not immediately re-quarantined by residual packet timestamps."*
- **What to point at**:
  1. **Multiple Unblock Entry Points**:
     - Click **🔓 Unblock h3** directly on Card 1 (or Cards 2 & 3).
     - Or click the blocked **h3** node on the topology canvas.
     - Or click the **Unblock** action button on the active block card in the Security Incident Log.
     - Or click **🔓 Unblock All** in the sticky top navigation bar.
  2. **Confirmation Modal**: Show the large centered modal dialog:
     `"Unblock 10.0.0.3? It will be allowed to send traffic again."`
     Click **Confirm Unblock**.
  3. **Instant Mitigation Teardown**:
     - The Priority 100 `DROP` flow disappears instantly from the Flow Table.
     - Host `h3` returns to `NORMAL` state immediately without waiting for the 30s countdown.
  4. **Distinct Incident Logging**: Show the new event logged with a distinctive steel blue badge: `MANUAL_UNBLOCK` (`source: "dashboard"`, remaining seconds shown), clearly distinguished from timer-driven `AUTO_UNBLOCK`.
  5. **Re-block Verification**: Trigger another attack on `h3` to demonstrate that manual unblock cleanly allows re-blocking if malicious activity resumes.
  6. **Manual Block Override**: Click **⛔ Block h3** to show manual quarantine without requiring traffic violation.

---

### Step 9: Demonstrating Live Mininet Mode & Pipeline Health Strip (Ubuntu / Mininet) (2.5 minutes)
- **Action**: Switch the dashboard to **Live Mininet** mode and demonstrate live pipeline synchronization.
- **Key Talking Points**:
  > *"Our architecture features dual-mode execution with real-time pipeline telemetry. In Live Mininet mode, every packet is a real Linux kernel socket datagram passing through Open vSwitch `s1`, evaluated by the Ryu controller, logged to SQLite/JSONL, and streamed to the dashboard over WebSocket."*
- **What to point at**:
  1. **Pipeline Health Strip**:
     - Located beneath the navigation bar with five active status pills:
       - `Switch s1: Connected` (verifies OpenFlow 1.3 switch datapath).
       - `Ryu Controller: Connected` (verifies REST API :8080 and OpenFlow :6653).
       - `Logger Service: Reachable` (verifies SQLite/JSONL logger :8081).
       - `WebSocket: Connected` (verifies real-time event streaming :8083).
       - `Last Event: Xs ago` (live elapsed seconds counter).
     - Show the graceful degradation alert banner if any service is temporarily stopped.
  2. **Automated Live Script**: Run the automated end-to-end script on Ubuntu:
     ```bash
     sudo bash scripts/run_live_demo.sh
     ```
     - It tests environment prerequisites (Linux, root, mininet, ovs-ofctl, ryu-manager).
     - Waits for health endpoints to confirm all components are online.
     - Runs normal traffic from `h2` inside Mininet namespace (`mnexec`).
     - Launches attack from `h3` using full argument flags (`--server-ip 10.0.0.1 --server-port 9999 --mode attack`).
     - Dumps flows using `sudo ovs-ofctl -O OpenFlow13 dump-flows s1`, showing the Priority 100 DROP flow.
     - Performs manual unblock via `POST /api/unblock {"src_ip": "10.0.0.3"}` and confirms the DROP flow is deleted from OVS datapath.
  3. **Graceful Teardown**:
     ```bash
     sudo bash scripts/stop_all.sh
     ```
     - Shows all background processes and Mininet namespaces cleanly stopped.
