/**
 * app.js
 * Frontend application logic for SDN Dynamic Firewall Dashboard.
 * 
 * Includes:
 * - Three Blocking Criteria Demonstration Cards & Live Sliders
 * - Packet Loss Monitor (Monitoring Only) Chart & Stats Table
 * - Non-overlapping Topology Canvas with Masked Node Labels & Link Badges
 * - Muted Low-Saturation SVG Decision Flowchart with Step-Through Animation
 * - Per-Client Connection Rate Telemetry Chart
 * - Real-time WebSocket streaming (:8083) and REST client
 */

// ==============================================================================
// 1. Global State
// ==============================================================================
const STATE = {
  ws: null,
  mode: "simulation", // "simulation" | "live"
  threshold: 10,
  window: 5.0,
  blockDuration: 30.0,
  blockedHosts: {}, // src_ip -> { remaining_seconds, reason, rule_id, rule_name, observed_value, limit }
  rates: {},
  rollingCounts: {
    SYN_RATE: { "10.0.0.2": 0, "10.0.0.3": 0, "10.0.0.4": 0 },
    RAPID_RECONNECT: { "10.0.0.2": 0, "10.0.0.3": 0, "10.0.0.4": 0 },
    HALF_OPEN: { "10.0.0.2": 0, "10.0.0.3": 0, "10.0.0.4": 0 }
  },
  selectedCriterion: "SYN_RATE",
  activeBreachMarkers: [],
  confirmModalCallback: null,
  flows: [],
  securityEvents: [],
  packetTimeline: [],
  filterEventType: "ALL",

  // 3 Blocking Criteria Configurations & Metrics
  rulesConfig: {
    SYN_RATE: { threshold: 10, window_seconds: 5.0 },
    RAPID_RECONNECT: { threshold: 15, window_seconds: 10.0 },
    HALF_OPEN: { threshold: 5, window_seconds: 10.0 },
    block_duration: 30.0
  },
  ruleMetrics: {}, // host_id -> { SYN_RATE, RAPID_RECONNECT, HALF_OPEN }

  // Packet Loss Telemetry
  lossStats: {
    warning_percent: 5.0,
    clients: {}
  },

  // Decision Flow State
  flowCurrentStep: 1,
  flowAutoPlay: false,
  flowPlayTimer: null,
  flowViewMode: "topdown",

  // 13 Decision Flow Stages
  stages: [
    {
      step: 1,
      nodeId: "node-1",
      linkId: "link-1-2",
      title: "Stage 1: Client Transmits TCP Packet",
      desc: "A client application (normal host h2 or attacker h3) transmits a TCP packet towards server h1 (10.0.0.1:9999). The frame enters Open vSwitch s1 at its physical ingress port.",
      activeLink: "h3-s1",
      packetColor: "#B8A47C",
      glowClass: "active-glow"
    },
    {
      step: 2,
      nodeId: "node-2",
      linkId: "link-2-3",
      title: "Stage 2: Open vSwitch Checks Flow Table",
      desc: "Open vSwitch parses packet headers (Ethernet, IPv4, TCP). It evaluates them against installed flow entries in priority order: Priority 100 (DROP) -> Priority 10 (FWD) -> Priority 0 (Table-Miss).",
      activeLink: null,
      glowClass: "active-glow"
    },
    {
      step: 3,
      nodeId: "node-3",
      linkId: "link-3-5",
      title: "Stage 3: Flow Table Lookup Decision",
      desc: "OVS evaluates whether an active flow rule matches the packet. If an established rule exists, execution jumps to Fast-Path (Stage 4). If NO match is found, it triggers a Table-Miss (Stage 5).",
      activeLink: null,
      glowClass: "active-glow"
    },
    {
      step: 4,
      nodeId: "node-4",
      linkId: "link-3-4",
      title: "Stage 4: Fast Path Datapath Execution",
      desc: "The packet hits an established OVS kernel flow. If Priority 100 DROP: discarded instantly at wire speed with 0 controller CPU load. If Priority 10 FWD: switched directly to server h1.",
      activeLink: "s1-h1",
      packetColor: "#6FA88A",
      glowClass: "active-allow-glow"
    },
    {
      step: 5,
      nodeId: "node-5",
      linkId: "link-5-6",
      title: "Stage 5: Packet-In Dispatched to Ryu Controller",
      desc: "Because no match was found in the OVS flow table, the Priority 0 table-miss rule sends an OpenFlow OFPT_PACKET_IN message containing the raw frame over TCP port 6653 to Ryu controller (c0).",
      activeLink: "s1-c0",
      packetColor: "#7C97B8",
      glowClass: "active-glow"
    },
    {
      step: 6,
      nodeId: "node-6",
      linkId: "link-6-7",
      title: "Stage 6: Stateful Multi-Rule Sliding Window Evaluation",
      desc: "The controller's detection engine (detector.py) inspects the packet against all 3 active criteria: SYN_RATE (flood bursts), RAPID_RECONNECT (port cycling), and HALF_OPEN (incomplete handshakes).",
      activeLink: null,
      glowClass: "active-glow"
    },
    {
      step: 7,
      nodeId: "node-7",
      linkId: "link-7-9",
      title: "Stage 7: Security Policy Violation Check",
      desc: "Has ANY active criterion breached its configured threshold? If all 3 criteria are safe -> Stage 8. If ANY criterion fires -> Stage 9.",
      activeLink: null,
      glowClass: "active-drop-glow"
    },
    {
      step: 8,
      nodeId: "node-8",
      linkId: "link-7-8",
      title: "Stage 8: Normal Traffic Allowed (Priority 10 Flow Added)",
      desc: "Traffic is legitimate. Ryu learns the source MAC, installs a bidirectional Priority 10 forwarding rule on OVS, and emits an OFPPacketOut to deliver the frame to echo server h1.",
      activeLink: "s1-h1",
      packetColor: "#6FA88A",
      glowClass: "active-allow-glow"
    },
    {
      step: 9,
      nodeId: "node-9",
      linkId: "link-9-10",
      title: "Stage 9: Attack Detected! Dynamic DROP Flow Installed",
      desc: "Security breach! Ryu crafts an OpenFlow OFPFlowMod message: Match(ipv4_src=attacker_ip, ip_proto=6), Action=[] (DROP), Priority=100, hard_timeout=30s, and pushes it to OVS.",
      activeLink: "c0-s1",
      packetColor: "#B87878",
      glowClass: "active-drop-glow"
    },
    {
      step: 10,
      nodeId: "node-10",
      linkId: "link-10-11",
      title: "Stage 10: Attack Traffic Dropped at Wire Speed in Kernel",
      desc: "Open vSwitch datapath installs the Priority 100 DROP flow in kernel cache. All subsequent packets from this source IP are discarded at line rate with zero controller load.",
      activeLink: null,
      glowClass: "active-drop-glow"
    },
    {
      step: 11,
      nodeId: "node-11",
      linkId: "link-11-12",
      title: "Stage 11: Centralized Logger Ingests Incident",
      desc: "The controller sends an asynchronous HTTP POST request to logger_service.py (:8081). The incident is saved to SQLite and JSONL with rule name, observed value, and limit.",
      activeLink: "c0-logger",
      packetColor: "#7C97B8",
      glowClass: "active-glow"
    },
    {
      step: 12,
      nodeId: "node-12",
      linkId: "link-12-13",
      title: "Stage 12: Real-Time Security Dashboard Updated",
      desc: "The web server broadcasts a WebSocket event on port 8083. The dashboard lights up red, updates flow counters, adjusts the telemetry chart, and triggers the quarantine countdown.",
      activeLink: null,
      glowClass: "active-glow"
    },
    {
      step: 13,
      nodeId: "node-13",
      linkId: null,
      title: "Stage 13: Automatic Recovery After Timeout (30s Elapsed)",
      desc: "When the 30-second block duration expires, the hard_timeout automatically purges the flow rule from OVS, Ryu sends an UNBLOCK event to the logger, and host communication is restored.",
      activeLink: null,
      glowClass: "active-allow-glow"
    }
  ]
};

// ==============================================================================
// 2. DOM Element References
// ==============================================================================
const dom = {
  wsIndicator: document.getElementById("ws-indicator"),
  wsStatus: document.getElementById("ws-status"),
  modeSimBtn: document.getElementById("mode-sim-btn"),
  modeLiveBtn: document.getElementById("mode-live-btn"),

  // Pipeline Health Strip Elements
  healthContainer: document.getElementById("pipeline-health-container"),
  healthModeBadge: document.getElementById("health-mode-badge"),
  healthModeText: document.getElementById("health-mode-text"),
  healthModeDot: document.getElementById("health-mode-dot"),
  healthSwitchBadge: document.getElementById("health-switch-badge"),
  healthSwitchText: document.getElementById("health-switch-text"),
  healthSwitchDot: document.getElementById("health-switch-dot"),
  healthCtrlBadge: document.getElementById("health-ctrl-badge"),
  healthCtrlText: document.getElementById("health-ctrl-text"),
  healthCtrlDot: document.getElementById("health-ctrl-dot"),
  healthLoggerBadge: document.getElementById("health-logger-badge"),
  healthLoggerText: document.getElementById("health-logger-text"),
  healthLoggerDot: document.getElementById("health-logger-dot"),
  healthWsBadge: document.getElementById("health-ws-badge"),
  healthWsText: document.getElementById("health-ws-text"),
  healthWsDot: document.getElementById("health-ws-dot"),
  healthEventText: document.getElementById("health-event-text"),
  pipelineAlertBanner: document.getElementById("pipeline-alert-banner"),
  pipelineAlertMsg: document.getElementById("pipeline-alert-msg"),
  modalErrorBox: document.getElementById("modal-error-box"),

  canvas: document.getElementById("topologyCanvas"),
  topoAlertOverlay: document.getElementById("topo-alert-overlay"),
  topoAlertText: document.getElementById("topo-alert-text"),

  // 3 Blocking Criteria Badges & Readouts
  badgeSynRate: document.getElementById("badge-syn-rate"),
  readoutSynRate: document.getElementById("readout-syn-rate"),
  gaugeFillSynRate: document.getElementById("gauge-fill-syn-rate"),
  sliderSynThreshold: document.getElementById("slider-syn-threshold"),
  sliderSynWindow: document.getElementById("slider-syn-window"),
  labelValSynThreshold: document.getElementById("label-val-syn-threshold"),
  labelValSynWindow: document.getElementById("label-val-syn-window"),

  badgeRapidReconnect: document.getElementById("badge-rapid-reconnect"),
  readoutRapidReconnect: document.getElementById("readout-rapid-reconnect"),
  gaugeFillRapidReconnect: document.getElementById("gauge-fill-rapid-reconnect"),
  sliderReconnectThreshold: document.getElementById("slider-reconnect-threshold"),
  sliderReconnectWindow: document.getElementById("slider-reconnect-window"),
  labelValReconnectThreshold: document.getElementById("label-val-reconnect-threshold"),
  labelValReconnectWindow: document.getElementById("label-val-reconnect-window"),

  badgeHalfOpen: document.getElementById("badge-half-open"),
  readoutHalfOpen: document.getElementById("readout-half-open"),
  gaugeFillHalfOpen: document.getElementById("gauge-fill-half-open"),
  sliderHalfOpenThreshold: document.getElementById("slider-half-open-threshold"),
  sliderHalfOpenWindow: document.getElementById("slider-half-open-window"),
  labelValHalfOpenThreshold: document.getElementById("label-val-half-open-threshold"),
  labelValHalfOpenWindow: document.getElementById("label-val-half-open-window"),

  sliderBlockDuration: document.getElementById("slider-block-duration"),
  labelValBlockDuration: document.getElementById("label-val-block-duration"),

  // Loss Monitor
  lossTableBody: document.getElementById("loss-table-body"),
  sliderLossWarning: document.getElementById("slider-loss-warning"),
  labelValLossWarning: document.getElementById("label-val-loss-warning"),

  // Flowchart
  btnFlowPlay: document.getElementById("btn-flow-play"),
  btnFlowPause: document.getElementById("btn-flow-pause"),
  btnFlowNext: document.getElementById("btn-flow-next"),
  btnFlowReset: document.getElementById("btn-flow-reset"),
  btnViewTopdown: document.getElementById("btn-view-topdown"),
  btnViewLeftright: document.getElementById("btn-view-leftright"),
  wrapperTopdownView: document.getElementById("wrapper-topdown-view"),
  wrapperLeftrightView: document.getElementById("wrapper-leftright-view"),
  flowCaptionStep: document.getElementById("flow-caption-step"),
  flowCaptionDesc: document.getElementById("flow-caption-desc"),

  // Tables & Logs
  flowTableBody: document.getElementById("flow-table-body"),
  packetTimelineBody: document.getElementById("packet-timeline-body"),
  securityEventList: document.getElementById("security-event-list"),
  filterAllBtn: document.getElementById("filter-all-btn"),
  filterBlockBtn: document.getElementById("filter-block-btn"),
  filterUnblockBtn: document.getElementById("filter-unblock-btn"),

  // Telemetry Criterion Tabs & Controls
  tabTelemetrySyn: document.getElementById("tab-telemetry-syn"),
  tabTelemetryReconnect: document.getElementById("tab-telemetry-reconnect"),
  tabTelemetryHalfOpen: document.getElementById("tab-telemetry-halfopen"),
  telemetryCriterionLabel: document.getElementById("telemetry-criterion-label"),
  telemetryThresholdLabel: document.getElementById("telemetry-threshold-label"),
  telemetryStatusPill: document.getElementById("telemetry-status-pill"),
  telemetryChartSubtitle: document.getElementById("telemetry-chart-subtitle"),

  // Confirmation Modal
  modalConfirmDialog: document.getElementById("modal-confirm-dialog"),
  modalIcon: document.getElementById("modal-icon"),
  modalTitle: document.getElementById("modal-title"),
  modalBodyText: document.getElementById("modal-body-text"),
  modalBtnConfirm: document.getElementById("modal-btn-confirm"),
  modalBtnCancel: document.getElementById("modal-btn-cancel")
};

// ==============================================================================
// 3. Canvas Topology Engine (Spacious Layout & Masked Text Pills - Zero Overlap)
// ==============================================================================
const ctx = dom.canvas.getContext("2d");
let canvasWidth = 1400;
let canvasHeight = 650;

const TOPOLOGY = {
  nodes: {
    h2: { id: "h2", label: "h2", ip: "10.0.0.2", type: "client", xRatio: 0.12, yRatio: 0.20, icon: "💻" },
    h3: { id: "h3", label: "h3", ip: "10.0.0.3", type: "attacker", xRatio: 0.12, yRatio: 0.50, icon: "⚡" },
    h4: { id: "h4", label: "h4", ip: "10.0.0.4", type: "client", xRatio: 0.12, yRatio: 0.80, icon: "💻" },
    s1: { id: "s1", label: "s1 (OVS)", ip: "Switch", type: "switch", xRatio: 0.46, yRatio: 0.50, icon: "🔀" },
    c0: { id: "c0", label: "c0 (Ryu)", ip: "Controller", type: "controller", xRatio: 0.46, yRatio: 0.16, icon: "🧠" },
    logger: { id: "logger", label: "Logger", ip: "Event DB", type: "service", xRatio: 0.86, yRatio: 0.16, icon: "📜" },
    h1: { id: "h1", label: "h1 (Server)", ip: "10.0.0.1", type: "server", xRatio: 0.86, yRatio: 0.50, icon: "🖥️" }
  },
  links: [
    { from: "h2", to: "s1" },
    { from: "h3", to: "s1" },
    { from: "h4", to: "s1" },
    { from: "s1", to: "c0", label: "OpenFlow 1.3 (:6653)", labelOffsetX: 150, labelOffsetY: 0 },
    { from: "c0", to: "logger", label: "REST Ingest (:8081)", labelOffsetX: 0, labelOffsetY: -24 },
    { from: "s1", to: "h1", label: "TCP Echo (:9999)", labelOffsetX: 0, labelOffsetY: -24 }
  ]
};

let activePackets = [];
let activeRipples = [];

function resizeCanvas() {
  if (!dom.canvas) return;
  const rect = dom.canvas.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  canvasWidth = rect.width;
  canvasHeight = rect.height;
  dom.canvas.width = Math.floor(canvasWidth * dpr);
  dom.canvas.height = Math.floor(canvasHeight * dpr);
  ctx.resetTransform();
  ctx.scale(dpr, dpr);
}

window.addEventListener("resize", resizeCanvas);
setTimeout(resizeCanvas, 60);

function getNodePos(nodeId) {
  const node = TOPOLOGY.nodes[nodeId];
  if (!node) return { x: 0, y: 0 };
  return {
    x: node.xRatio * canvasWidth,
    y: node.yRatio * canvasHeight
  };
}

class PacketParticle {
  constructor(path, color = "#6FA88A", speed = 0.02) {
    this.path = path;
    this.currentIndex = 0;
    this.progress = 0;
    this.speed = speed;
    this.color = color;
    this.isDead = false;
  }

  update() {
    this.progress += this.speed;
    if (this.progress >= 1.0) {
      this.progress = 0;
      this.currentIndex++;
      if (this.currentIndex >= this.path.length - 1) {
        this.isDead = true;
        const lastNode = this.path[this.path.length - 1];
        if (lastNode === "s1" && this.color === "#B87878") {
          const pos = getNodePos("s1");
          activeRipples.push(new ImpactRipple(pos.x, pos.y, "#B87878"));
        }
      }
    }
  }

  draw(context) {
    if (this.isDead || this.currentIndex >= this.path.length - 1) return;
    const fromPos = getNodePos(this.path[this.currentIndex]);
    const toPos = getNodePos(this.path[this.currentIndex + 1]);

    const curX = fromPos.x + (toPos.x - fromPos.x) * this.progress;
    const curY = fromPos.y + (toPos.y - fromPos.y) * this.progress;

    context.save();
    context.beginPath();
    context.arc(curX, curY, 10, 0, Math.PI * 2);
    context.fillStyle = this.color;
    context.shadowColor = this.color;
    context.shadowBlur = 12;
    context.fill();
    context.restore();
  }
}

class ImpactRipple {
  constructor(x, y, color = "#B87878") {
    this.x = x;
    this.y = y;
    this.color = color;
    this.radius = 12;
    this.maxRadius = 55;
    this.opacity = 0.9;
    this.isDead = false;
  }

  update() {
    this.radius += 1.6;
    this.opacity -= 0.035;
    if (this.opacity <= 0 || this.radius >= this.maxRadius) {
      this.isDead = true;
    }
  }

  draw(context) {
    if (this.isDead) return;
    context.save();
    context.beginPath();
    context.arc(this.x, this.y, this.radius, 0, Math.PI * 2);
    context.strokeStyle = `rgba(184, 120, 120, ${this.opacity})`;
    context.lineWidth = 4;
    context.stroke();
    context.restore();
  }
}

function animateTopology() {
  ctx.clearRect(0, 0, canvasWidth, canvasHeight);

  // 1. Draw Links
  TOPOLOGY.links.forEach(link => {
    const from = getNodePos(link.from);
    const to = getNodePos(link.to);

    ctx.save();
    ctx.beginPath();
    ctx.moveTo(from.x, from.y);
    ctx.lineTo(to.x, to.y);
    ctx.strokeStyle = "rgba(138, 148, 166, 0.28)";
    ctx.lineWidth = 5;
    ctx.stroke();

    // Link label with background pill to prevent text collisions
    if (link.label) {
      const midX = (from.x + to.x) / 2 + (link.labelOffsetX || 0);
      const midY = (from.y + to.y) / 2 + (link.labelOffsetY || 0);

      ctx.font = "bold 15px 'JetBrains Mono', monospace";
      const metrics = ctx.measureText(link.label);
      const pillW = metrics.width + 16;
      const pillH = 26;

      ctx.fillStyle = "#0B0E14";
      ctx.strokeStyle = "rgba(138, 148, 166, 0.35)";
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.roundRect(midX - pillW / 2, midY - pillH / 2, pillW, pillH, 6);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = "#94A3B8";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText(link.label, midX, midY);
    }
    ctx.restore();
  });

  // 2. Draw Packet Particles
  activePackets = activePackets.filter(p => !p.isDead);
  activePackets.forEach(p => {
    p.update();
    p.draw(ctx);
  });

  // 3. Draw Impact Ripples
  activeRipples = activeRipples.filter(r => !r.isDead);
  activeRipples.forEach(r => {
    r.update();
    r.draw(ctx);
  });

  // 4. Draw Scaled Nodes with Masked Label Pills (Zero Overlap)
  const now = Date.now() / 1000;
  Object.values(TOPOLOGY.nodes).forEach(node => {
    const pos = getNodePos(node.id);
    const isBlocked = !!STATE.blockedHosts[node.ip];

    ctx.save();

    // Soft quarantine pulse ring
    if (isBlocked) {
      const pulseRadius = 50 + Math.sin(now * 4) * 6;
      ctx.beginPath();
      ctx.arc(pos.x, pos.y, pulseRadius, 0, Math.PI * 2);
      ctx.strokeStyle = "rgba(184, 120, 120, 0.75)";
      ctx.lineWidth = 4;
      ctx.stroke();
    }

    // Node body circle (Radius = 40px)
    ctx.beginPath();
    ctx.arc(pos.x, pos.y, 40, 0, Math.PI * 2);

    let fillColor = "#161D2E";
    let strokeColor = "#8A94A6";

    if (node.type === "switch") {
      fillColor = "#101522";
      strokeColor = "#8A94A6";
    } else if (node.type === "controller") {
      fillColor = "#151C2C";
      strokeColor = "#7C97B8";
    } else if (node.type === "server") {
      fillColor = "rgba(30, 48, 40, 0.9)";
      strokeColor = "#6FA88A";
    } else if (node.type === "service") {
      fillColor = "#161D2E";
      strokeColor = "#7C97B8";
    }

    if (isBlocked) {
      fillColor = "rgba(48, 28, 30, 0.95)";
      strokeColor = "#B87878";
    }

    ctx.fillStyle = fillColor;
    ctx.fill();
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 3.5;
    ctx.stroke();

    // Node Icon / Emoji (28px)
    ctx.font = "28px sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(node.icon, pos.x, pos.y);

    // Dedicated Background Pill for Node Name & IP (prevents link collisions)
    const pillY = pos.y + 48;
    const pillW = 120;
    const pillH = 44;

    ctx.fillStyle = "#101522";
    ctx.strokeStyle = isBlocked ? "#B87878" : "rgba(138, 148, 166, 0.3)";
    ctx.lineWidth = 1.5;
    ctx.beginPath();
    ctx.roundRect(pos.x - pillW / 2, pillY, pillW, pillH, 8);
    ctx.fill();
    ctx.stroke();

    // Node Name
    ctx.font = "bold 17px 'Plus Jakarta Sans', sans-serif";
    ctx.fillStyle = isBlocked ? "#E2B8B8" : "#E2E8F0";
    ctx.fillText(node.label, pos.x, pillY + 16);

    // IP Sub-label
    ctx.font = "bold 13px 'JetBrains Mono', monospace";
    ctx.fillStyle = isBlocked ? "#B87878" : "#94A3B8";
    ctx.fillText(node.ip, pos.x, pillY + 34);

    // Block Countdown Badge (Above Node)
    if (isBlocked) {
      const rem = STATE.blockedHosts[node.ip].remaining_seconds || 0;
      const bRule = STATE.blockedHosts[node.ip].rule_name || "DROP";
      const bText = `QUARANTINE [${bRule}]: ${rem}s`;

      ctx.font = "bold 14px 'JetBrains Mono', monospace";
      const bW = ctx.measureText(bText).width + 16;
      ctx.fillStyle = "rgba(48, 28, 30, 0.95)";
      ctx.strokeStyle = "#B87878";
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.roundRect(pos.x - bW / 2, pos.y - 58, bW, 26, 6);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = "#E2B8B8";
      ctx.fillText(bText, pos.x, pos.y - 42);
    }

    ctx.restore();
  });

  requestAnimationFrame(animateTopology);
}
requestAnimationFrame(animateTopology);

// ==============================================================================
// 4. Decision Flow Controller (Flowchart & Tree View)
// ==============================================================================
function selectFlowNode(stepNum) {
  if (stepNum < 1) stepNum = 1;
  if (stepNum > STATE.stages.length) stepNum = STATE.stages.length;
  STATE.flowCurrentStep = stepNum;

  const stage = STATE.stages.find(s => s.step === stepNum) || STATE.stages[0];

  if (dom.flowCaptionStep) dom.flowCaptionStep.textContent = stage.title;
  if (dom.flowCaptionDesc) dom.flowCaptionDesc.textContent = stage.desc;

  document.querySelectorAll(".flow-node").forEach(node => {
    node.classList.remove("active-glow", "active-drop-glow", "active-allow-glow");
  });

  const activeNode = document.getElementById(stage.nodeId);
  if (activeNode) activeNode.classList.add(stage.glowClass);

  document.querySelectorAll(`#svg-flowchart-tree [onclick="selectFlowNode(${stepNum})"]`).forEach(node => {
    node.classList.add(stage.glowClass);
  });

  document.querySelectorAll(".flow-link").forEach(link => {
    link.classList.remove("flow-link-active");
  });
  if (stage.linkId) {
    const activeLink = document.getElementById(stage.linkId);
    if (activeLink) activeLink.classList.add("flow-link-active");
  }

  // Animate corresponding packet on topology
  if (stage.activeLink === "h3-s1") {
    activePackets.push(new PacketParticle(["h3", "s1"], stage.packetColor, 0.022));
  } else if (stage.activeLink === "s1-c0") {
    activePackets.push(new PacketParticle(["s1", "c0"], stage.packetColor, 0.022));
  } else if (stage.activeLink === "c0-s1") {
    activePackets.push(new PacketParticle(["c0", "s1"], stage.packetColor, 0.022));
  } else if (stage.activeLink === "s1-h1") {
    activePackets.push(new PacketParticle(["s1", "h1"], stage.packetColor, 0.022));
  } else if (stage.activeLink === "c0-logger") {
    activePackets.push(new PacketParticle(["c0", "logger"], stage.packetColor, 0.022));
  }
}
window.selectFlowNode = selectFlowNode;

function playFlowAnimation() {
  if (STATE.flowAutoPlay) return;
  STATE.flowAutoPlay = true;
  if (dom.btnFlowPlay) {
    dom.btnFlowPlay.textContent = "▶ Playing Flow...";
    dom.btnFlowPlay.style.borderColor = "var(--text-primary)";
  }

  STATE.flowPlayTimer = setInterval(() => {
    let nextStep = STATE.flowCurrentStep + 1;
    if (nextStep > STATE.stages.length) nextStep = 1;
    selectFlowNode(nextStep);
  }, 2600);
}

function pauseFlowAnimation() {
  STATE.flowAutoPlay = false;
  if (STATE.flowPlayTimer) {
    clearInterval(STATE.flowPlayTimer);
    STATE.flowPlayTimer = null;
  }
  if (dom.btnFlowPlay) {
    dom.btnFlowPlay.textContent = "▶ Play Flow Animation";
    dom.btnFlowPlay.style.borderColor = "var(--color-allow-border)";
  }
}

function nextFlowStep() {
  pauseFlowAnimation();
  let nextStep = STATE.flowCurrentStep + 1;
  if (nextStep > STATE.stages.length) nextStep = 1;
  selectFlowNode(nextStep);
}

function resetFlowAnimation() {
  pauseFlowAnimation();
  selectFlowNode(1);
}

if (dom.btnFlowPlay) dom.btnFlowPlay.addEventListener("click", playFlowAnimation);
if (dom.btnFlowPause) dom.btnFlowPause.addEventListener("click", pauseFlowAnimation);
if (dom.btnFlowNext) dom.btnFlowNext.addEventListener("click", nextFlowStep);
if (dom.btnFlowReset) dom.btnFlowReset.addEventListener("click", resetFlowAnimation);

if (dom.btnViewTopdown && dom.btnViewLeftright) {
  dom.btnViewTopdown.addEventListener("click", () => {
    STATE.flowViewMode = "topdown";
    dom.btnViewTopdown.className = "mode-toggle-btn active";
    dom.btnViewLeftright.className = "mode-toggle-btn";
    if (dom.wrapperTopdownView) dom.wrapperTopdownView.style.display = "flex";
    if (dom.wrapperLeftrightView) dom.wrapperLeftrightView.style.display = "none";
    selectFlowNode(STATE.flowCurrentStep);
  });

  dom.btnViewLeftright.addEventListener("click", () => {
    STATE.flowViewMode = "leftright";
    dom.btnViewLeftright.className = "mode-toggle-btn active";
    dom.btnViewTopdown.className = "mode-toggle-btn";
    if (dom.wrapperTopdownView) dom.wrapperTopdownView.style.display = "none";
    if (dom.wrapperLeftrightView) dom.wrapperLeftrightView.style.display = "flex";
    selectFlowNode(STATE.flowCurrentStep);
  });
}

// ==============================================================================
// 5. Three Blocking Criteria Handlers & Sliders
// ==============================================================================

/**
 * Triggers demonstration scenario for a specific rule from host h3:
 * - 'syn_rate': Rapid SYN flood
 * - 'rapid_reconnect': Rapid completed connection cycling
 * - 'half_open': Incomplete handshakes without ACK
 * - 'normal': Benign 1 conn / 2s
 */
function triggerRuleDemo(ruleMode) {
  fetch("/api/demo", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ rule: ruleMode, host: "h3" })
  });

  if (ruleMode === "syn_rate") {
    selectFlowNode(1);
    setTimeout(() => selectFlowNode(6), 1000);
    setTimeout(() => selectFlowNode(7), 2000);
    setTimeout(() => selectFlowNode(9), 3000);
  } else if (ruleMode === "rapid_reconnect") {
    selectFlowNode(1);
    setTimeout(() => selectFlowNode(6), 1500);
    setTimeout(() => selectFlowNode(9), 3500);
  } else if (ruleMode === "half_open") {
    selectFlowNode(1);
    setTimeout(() => selectFlowNode(6), 1500);
    setTimeout(() => selectFlowNode(9), 3200);
  }
}
window.triggerRuleDemo = triggerRuleDemo;

// Debounced Live Rule Configuration Update
let ruleUpdateTimeout = null;
function sendRuleConfigUpdate(ruleName, payload) {
  if (ruleUpdateTimeout) clearTimeout(ruleUpdateTimeout);
  ruleUpdateTimeout = setTimeout(() => {
    fetch("/api/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ rule_name: ruleName, ...payload })
    })
    .then(res => res.json())
    .then(data => {
      if (data.status === "ok") {
        console.log(`[+] Successfully updated ${ruleName} config:`, data);
      }
    })
    .catch(err => console.error("Error updating rule config:", err));
  }, 250);
}

// SYN_RATE Sliders
if (dom.sliderSynThreshold) {
  dom.sliderSynThreshold.addEventListener("input", (e) => {
    const val = parseInt(e.target.value);
    if (dom.labelValSynThreshold) dom.labelValSynThreshold.textContent = `${val} SYNs`;
    STATE.rulesConfig.SYN_RATE.threshold = val;
    STATE.threshold = val;
    if (STATE.selectedCriterion === "SYN_RATE") updateRateChart();
    sendRuleConfigUpdate("SYN_RATE", { threshold: val });
  });
}
if (dom.sliderSynWindow) {
  dom.sliderSynWindow.addEventListener("input", (e) => {
    const val = parseFloat(e.target.value);
    if (dom.labelValSynWindow) dom.labelValSynWindow.textContent = `${val.toFixed(1)}s`;
    STATE.rulesConfig.SYN_RATE.window_seconds = val;
    STATE.window = val;
    if (STATE.selectedCriterion === "SYN_RATE") updateRateChart();
    sendRuleConfigUpdate("SYN_RATE", { window_seconds: val });
  });
}

// RAPID_RECONNECT Sliders
if (dom.sliderReconnectThreshold) {
  dom.sliderReconnectThreshold.addEventListener("input", (e) => {
    const val = parseInt(e.target.value);
    if (dom.labelValReconnectThreshold) dom.labelValReconnectThreshold.textContent = `${val} conns`;
    STATE.rulesConfig.RAPID_RECONNECT.threshold = val;
    if (STATE.selectedCriterion === "RAPID_RECONNECT") updateRateChart();
    sendRuleConfigUpdate("RAPID_RECONNECT", { threshold: val });
  });
}
if (dom.sliderReconnectWindow) {
  dom.sliderReconnectWindow.addEventListener("input", (e) => {
    const val = parseFloat(e.target.value);
    if (dom.labelValReconnectWindow) dom.labelValReconnectWindow.textContent = `${val.toFixed(1)}s`;
    STATE.rulesConfig.RAPID_RECONNECT.window_seconds = val;
    if (STATE.selectedCriterion === "RAPID_RECONNECT") updateRateChart();
    sendRuleConfigUpdate("RAPID_RECONNECT", { window_seconds: val });
  });
}

// HALF_OPEN Sliders
if (dom.sliderHalfOpenThreshold) {
  dom.sliderHalfOpenThreshold.addEventListener("input", (e) => {
    const val = parseInt(e.target.value);
    if (dom.labelValHalfOpenThreshold) dom.labelValHalfOpenThreshold.textContent = `${val} handshakes`;
    STATE.rulesConfig.HALF_OPEN.threshold = val;
    if (STATE.selectedCriterion === "HALF_OPEN") updateRateChart();
    sendRuleConfigUpdate("HALF_OPEN", { threshold: val });
  });
}
if (dom.sliderHalfOpenWindow) {
  dom.sliderHalfOpenWindow.addEventListener("input", (e) => {
    const val = parseFloat(e.target.value);
    if (dom.labelValHalfOpenWindow) dom.labelValHalfOpenWindow.textContent = `${val.toFixed(1)}s`;
    STATE.rulesConfig.HALF_OPEN.window_seconds = val;
    if (STATE.selectedCriterion === "HALF_OPEN") updateRateChart();
    sendRuleConfigUpdate("HALF_OPEN", { window_seconds: val });
  });
}

// Shared Block Duration Slider
if (dom.sliderBlockDuration) {
  dom.sliderBlockDuration.addEventListener("input", (e) => {
    const val = parseFloat(e.target.value);
    if (dom.labelValBlockDuration) dom.labelValBlockDuration.textContent = `${val.toFixed(1)}s`;
    STATE.blockDuration = val;
    sendRuleConfigUpdate("SHARED", { block_duration: val });
  });
}

function resetRuleSliders(ruleName) {
  if (ruleName === "SYN_RATE") {
    dom.sliderSynThreshold.value = 10;
    dom.sliderSynWindow.value = 5.0;
    dom.labelValSynThreshold.textContent = "10 SYNs";
    dom.labelValSynWindow.textContent = "5.0s";
    sendRuleConfigUpdate("SYN_RATE", { threshold: 10, window_seconds: 5.0 });
  } else if (ruleName === "RAPID_RECONNECT") {
    dom.sliderReconnectThreshold.value = 15;
    dom.sliderReconnectWindow.value = 10.0;
    dom.labelValReconnectThreshold.textContent = "15 conns";
    dom.labelValReconnectWindow.textContent = "10.0s";
    sendRuleConfigUpdate("RAPID_RECONNECT", { threshold: 15, window_seconds: 10.0 });
  } else if (ruleName === "HALF_OPEN") {
    dom.sliderHalfOpenThreshold.value = 5;
    dom.sliderHalfOpenWindow.value = 10.0;
    dom.labelValHalfOpenThreshold.textContent = "5 handshakes";
    dom.labelValHalfOpenWindow.textContent = "10.0s";
    sendRuleConfigUpdate("HALF_OPEN", { threshold: 5, window_seconds: 10.0 });
  }
  updateRateChart();
}
window.resetRuleSliders = resetRuleSliders;

function updateCriteriaGauges(metrics) {
  if (!metrics || !metrics.h3) return;
  const h3Metrics = metrics.h3;

  // 1. SYN_RATE
  if (h3Metrics.SYN_RATE) {
    const m = h3Metrics.SYN_RATE;
    if (dom.readoutSynRate) dom.readoutSynRate.textContent = `${m.observed_value} / ${m.limit} SYNs`;
    const pct = Math.min(100, m.ratio);
    if (dom.gaugeFillSynRate) {
      dom.gaugeFillSynRate.style.width = `${pct}%`;
      dom.gaugeFillSynRate.style.backgroundColor = m.status === "BREACH" ? "var(--color-drop)" : (m.status === "WARNING" ? "var(--color-recovery)" : "var(--color-allow)");
    }
    if (dom.badgeSynRate) {
      dom.badgeSynRate.className = `criteria-status-badge status-${m.status.toLowerCase()}`;
      dom.badgeSynRate.textContent = `STATUS: ${m.status}`;
    }
  }

  // 2. RAPID_RECONNECT
  if (h3Metrics.RAPID_RECONNECT) {
    const m = h3Metrics.RAPID_RECONNECT;
    if (dom.readoutRapidReconnect) dom.readoutRapidReconnect.textContent = `${m.observed_value} / ${m.limit} conns`;
    const pct = Math.min(100, m.ratio);
    if (dom.gaugeFillRapidReconnect) {
      dom.gaugeFillRapidReconnect.style.width = `${pct}%`;
      dom.gaugeFillRapidReconnect.style.backgroundColor = m.status === "BREACH" ? "var(--color-drop)" : (m.status === "WARNING" ? "var(--color-recovery)" : "var(--color-allow)");
    }
    if (dom.badgeRapidReconnect) {
      dom.badgeRapidReconnect.className = `criteria-status-badge status-${m.status.toLowerCase()}`;
      dom.badgeRapidReconnect.textContent = `STATUS: ${m.status}`;
    }
  }

  // 3. HALF_OPEN
  if (h3Metrics.HALF_OPEN) {
    const m = h3Metrics.HALF_OPEN;
    if (dom.readoutHalfOpen) dom.readoutHalfOpen.textContent = `${m.observed_value} / ${m.limit} handshakes`;
    const pct = Math.min(100, m.ratio);
    if (dom.gaugeFillHalfOpen) {
      dom.gaugeFillHalfOpen.style.width = `${pct}%`;
      dom.gaugeFillHalfOpen.style.backgroundColor = m.status === "BREACH" ? "var(--color-drop)" : (m.status === "WARNING" ? "var(--color-recovery)" : "var(--color-allow)");
    }
    if (dom.badgeHalfOpen) {
      dom.badgeHalfOpen.className = `criteria-status-badge status-${m.status.toLowerCase()}`;
      dom.badgeHalfOpen.textContent = `STATUS: ${m.status}`;
    }
  }
}

// ==============================================================================
// 6. Packet Loss Monitor (Monitoring Only) - Grouped Bar Chart & Table
// ==============================================================================
const lossChartCtx = document.getElementById("lossChart").getContext("2d");

const lossChart = new Chart(lossChartCtx, {
  type: "bar",
  data: {
    labels: ["Client h2 (10.0.0.2)", "Attacker h3 (10.0.0.3)", "Client h4 (10.0.0.4)"],
    datasets: [
      {
        label: "Packets Sent (Ingress)",
        backgroundColor: "rgba(124, 151, 184, 0.75)",
        borderColor: "#7C97B8",
        borderWidth: 2,
        borderRadius: 6,
        data: [24, 0, 18]
      },
      {
        label: "Packets Received by Server (Egress)",
        backgroundColor: "rgba(111, 168, 138, 0.75)",
        borderColor: "#6FA88A",
        borderWidth: 2,
        borderRadius: 6,
        data: [24, 0, 18]
      },
      {
        label: "Dropped by Firewall (Intentional DROP Rule)",
        backgroundColor: "rgba(184, 120, 120, 0.75)",
        borderColor: "#B87878",
        borderWidth: 2,
        borderRadius: 6,
        data: [0, 0, 0]
      }
    ]
  },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    animation: { duration: 300 },
    scales: {
      x: {
        ticks: { color: "#E2E8F0", font: { family: "'Plus Jakarta Sans', sans-serif", size: 17, weight: "bold" } },
        grid: { color: "rgba(255, 255, 255, 0.05)" }
      },
      y: {
        min: 0,
        suggestedMax: 30,
        title: {
          display: true,
          text: "Packet Count",
          color: "#94A3B8",
          font: { family: "'Plus Jakarta Sans', sans-serif", size: 18, weight: "bold" }
        },
        ticks: { color: "#CBD5E1", font: { family: "'JetBrains Mono', monospace", size: 16 } },
        grid: { color: "rgba(255, 255, 255, 0.08)" }
      }
    },
    plugins: {
      legend: {
        position: "top",
        align: "center",
        labels: {
          color: "#E2E8F0",
          font: { family: "'JetBrains Mono', monospace", size: 17, weight: "bold" },
          padding: 18,
          boxWidth: 20
        }
      },
      tooltip: {
        titleFont: { size: 17, weight: "bold" },
        bodyFont: { size: 16, family: "'JetBrains Mono', monospace" },
        padding: 12
      }
    }
  }
});

function renderLossStats(lossData) {
  if (!lossData || !lossData.clients) return;
  const clients = lossData.clients;

  // 1. Update Chart Data
  const order = ["h2", "h3", "h4"];
  const sentData = order.map(k => clients[k] ? clients[k].sent : 0);
  const recvData = order.map(k => clients[k] ? clients[k].received : 0);
  const dropData = order.map(k => clients[k] ? clients[k].dropped_by_firewall : 0);

  lossChart.data.datasets[0].data = sentData;
  lossChart.data.datasets[1].data = recvData;
  lossChart.data.datasets[2].data = dropData;
  lossChart.update("none");

  // 2. Update Table Rows
  if (!dom.lossTableBody) return;
  dom.lossTableBody.innerHTML = "";

  order.forEach(k => {
    const c = clients[k];
    if (!c) return;
    const tr = document.createElement("tr");

    let lossRatioBadge = `<span style="color:#6FA88A; font-weight:800;">0.0%</span>`;
    if (!c.has_data) {
      lossRatioBadge = `<span style="color:#64748B;">No Data</span>`;
    } else if (c.loss_percent > lossData.warning_percent) {
      lossRatioBadge = `<span style="color:#B87878; font-weight:800;">${c.loss_percent}% (High)</span>`;
    } else if (c.loss_percent > 0) {
      lossRatioBadge = `<span style="color:#B8A47C; font-weight:800;">${c.loss_percent}%</span>`;
    }

    let fwDropBadge = c.dropped_by_firewall > 0 
      ? `<span class="badge-block">${c.dropped_by_firewall} (Firewall Drop)</span>`
      : `<span style="color:#64748B;">0</span>`;

    tr.innerHTML = `
      <td style="font-weight:700; color:#E2E8F0;">${c.name}</td>
      <td style="color:#7C97B8; font-weight:700;">${c.sent}</td>
      <td style="color:#6FA88A; font-weight:700;">${c.received}</td>
      <td style="color:#E2E8F0;">${c.lost}</td>
      <td>${lossRatioBadge}</td>
      <td>${fwDropBadge}</td>
      <td style="color:#94A3B8;">${c.other_loss}</td>
    `;
    dom.lossTableBody.appendChild(tr);
  });
}

// Loss Warning Percentage Slider
if (dom.sliderLossWarning) {
  dom.sliderLossWarning.addEventListener("input", (e) => {
    const val = parseFloat(e.target.value);
    if (dom.labelValLossWarning) dom.labelValLossWarning.textContent = `${val.toFixed(1)}%`;
    fetch("/api/loss/config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ warning_percent: val })
    });
  });
}

// ==============================================================================
// 7. Multi-Criterion Live Telemetry Chart (Chart.js + Breach Callout Plugin)
// ==============================================================================
function getMetricYAxisTitle(crit, windowSec) {
  if (crit === "RAPID_RECONNECT") {
    return `Connections to target / ${windowSec.toFixed(1)}s window`;
  } else if (crit === "HALF_OPEN") {
    return `Half-Open Handshakes / ${windowSec.toFixed(1)}s window`;
  }
  return `TCP SYNs in the last ${windowSec.toFixed(1)}s`;
}

// Custom plugin to shade active quarantine periods and draw breach callout badges
const breachMarkerPlugin = {
  id: "breachMarkerPlugin",
  beforeDraw(chart) {
    const ctx = chart.ctx;
    const xAxis = chart.scales.x;
    const yAxis = chart.scales.y;
    if (!xAxis || !yAxis) return;

    // 1. Shaded blocked region if host 10.0.0.3 is currently quarantined
    if (STATE.blockedHosts["10.0.0.3"]) {
      ctx.save();
      const leftX = xAxis.getPixelForValue(Math.max(0, MAX_CHART_POINTS - 12));
      const rightX = xAxis.getPixelForValue(MAX_CHART_POINTS - 1);
      const topY = yAxis.top;
      const botY = yAxis.bottom;

      ctx.fillStyle = "rgba(184, 120, 120, 0.12)";
      ctx.fillRect(leftX, topY, rightX - leftX, botY - topY);

      // Shaded area label
      ctx.font = "bold 13px 'JetBrains Mono', monospace";
      ctx.fillStyle = "#B87878";
      ctx.textAlign = "center";
      ctx.fillText("ACTIVE QUARANTINE PERIOD", (leftX + rightX) / 2, topY + 22);
      ctx.restore();
    }
  },
  afterDraw(chart) {
    const ctx = chart.ctx;
    const xAxis = chart.scales.x;
    const yAxis = chart.scales.y;
    if (!xAxis || !yAxis) return;

    // 2. Draw Breach Markers
    if (STATE.activeBreachMarkers && STATE.activeBreachMarkers.length > 0) {
      ctx.save();
      STATE.activeBreachMarkers.forEach(marker => {
        if (marker.rule !== STATE.selectedCriterion) return;
        const xPos = xAxis.getPixelForValue(marker.xIndex);
        const yPos = yAxis.getPixelForValue(marker.value);
        if (xPos >= xAxis.left && xPos <= xAxis.right && yPos >= yAxis.top && yPos <= yAxis.bottom) {
          // Circle dot on breach coordinate
          ctx.beginPath();
          ctx.arc(xPos, yPos, 7, 0, Math.PI * 2);
          ctx.fillStyle = "#B87878";
          ctx.fill();
          ctx.strokeStyle = "#FFFFFF";
          ctx.lineWidth = 2;
          ctx.stroke();

          // Callout tag
          ctx.font = "bold 13px 'JetBrains Mono', monospace";
          const text = marker.text;
          const textW = ctx.measureText(text).width + 16;
          const badgeY = Math.max(yAxis.top + 8, yPos - 30);

          ctx.fillStyle = "rgba(17, 24, 39, 0.95)";
          ctx.strokeStyle = "#B87878";
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.roundRect(xPos - textW / 2, badgeY, textW, 24, 6);
          ctx.fill();
          ctx.stroke();

          ctx.fillStyle = "#FFFFFF";
          ctx.textAlign = "center";
          ctx.fillText(text, xPos, badgeY + 16);
        }
      });
      ctx.restore();
    }
  }
};

const chartCtx = document.getElementById("rateChart").getContext("2d");
const MAX_CHART_POINTS = 30;
const chartLabels = Array(MAX_CHART_POINTS).fill("");

const rateChart = new Chart(chartCtx, {
  type: "line",
  data: {
    labels: chartLabels,
    datasets: [
      {
        label: "Attacker (h3: 10.0.0.3)",
        borderColor: "#B87878",
        backgroundColor: "rgba(184, 120, 120, 0.15)",
        data: Array(MAX_CHART_POINTS).fill(0),
        borderWidth: 4,
        tension: 0.35,
        fill: true,
        pointRadius: 3
      },
      {
        label: "Normal Client (h2: 10.0.0.2)",
        borderColor: "#6FA88A",
        backgroundColor: "transparent",
        data: Array(MAX_CHART_POINTS).fill(0),
        borderWidth: 4,
        tension: 0.35,
        pointRadius: 3
      },
      {
        label: "Normal Client (h4: 10.0.0.4)",
        borderColor: "#7C97B8",
        backgroundColor: "transparent",
        data: Array(MAX_CHART_POINTS).fill(0),
        borderWidth: 4,
        tension: 0.35,
        pointRadius: 3
      },
      {
        label: `SYN_RATE Threshold (N = ${STATE.threshold})`,
        borderColor: "#B87878",
        borderDash: [8, 6],
        borderWidth: 3.5,
        pointRadius: 0,
        fill: false,
        data: Array(MAX_CHART_POINTS).fill(STATE.threshold)
      }
    ]
  },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    animation: { duration: 250 },
    scales: {
      x: {
        display: true,
        title: { display: true, text: "Sliding-Window Timeline (500ms intervals)", color: "#8A94A6", font: { size: 16, weight: "bold" } },
        ticks: { display: false },
        grid: { color: "rgba(255, 255, 255, 0.05)" }
      },
      y: {
        min: 0,
        suggestedMax: 24,
        title: { display: true, text: "SYNs in the last 5.0s", color: "#E2E8F0", font: { size: 18, weight: "bold" } },
        ticks: { color: "#CBD5E1", font: { family: "'JetBrains Mono', monospace", size: 16, weight: "bold" } },
        grid: { color: "rgba(255, 255, 255, 0.08)" }
      }
    },
    plugins: {
      legend: {
        position: "top",
        align: "center",
        labels: { color: "#E2E8F0", font: { family: "'JetBrains Mono', monospace", size: 17, weight: "bold" }, padding: 18, boxWidth: 22 }
      }
    }
  },
  plugins: [breachMarkerPlugin]
});

function updateTelemetryInfoBar(crit, windowSec, threshold, attackerVal) {
  if (dom.telemetryCriterionLabel) {
    let unit = "SYNs";
    if (crit === "RAPID_RECONNECT") unit = "conns";
    else if (crit === "HALF_OPEN") unit = "handshakes";
    dom.telemetryCriterionLabel.textContent = `Current Metric: Rolling ${unit} in the last ${windowSec.toFixed(1)}s`;
  }
  if (dom.telemetryThresholdLabel) {
    dom.telemetryThresholdLabel.textContent = `Active Threshold: ${threshold}`;
  }
  if (dom.telemetryStatusPill) {
    if (STATE.blockedHosts["10.0.0.3"]) {
      dom.telemetryStatusPill.className = "badge-status-blocked";
      dom.telemetryStatusPill.textContent = "Status: ATTACKER QUARANTINED";
    } else if (attackerVal >= threshold * 0.7) {
      dom.telemetryStatusPill.className = "badge-status-blocked";
      dom.telemetryStatusPill.textContent = "Status: ELEVATED / NEAR THRESHOLD";
    } else {
      dom.telemetryStatusPill.className = "badge-status-normal";
      dom.telemetryStatusPill.textContent = "Status: Normal Flow";
    }
  }
  if (dom.telemetryChartSubtitle) {
    dom.telemetryChartSubtitle.textContent = `Plotting rolling ${crit} metric against threshold (${threshold}). Attacker line visibly crosses threshold on violation.`;
  }
}

function switchTelemetryCriterion(crit) {
  STATE.selectedCriterion = crit;

  // Update tabs
  ["tab-telemetry-syn", "tab-telemetry-reconnect", "tab-telemetry-halfopen"].forEach(id => {
    const el = document.getElementById(id);
    if (!el) return;
    const match = (crit === "SYN_RATE" && id.includes("syn")) ||
                  (crit === "RAPID_RECONNECT" && id.includes("reconnect")) ||
                  (crit === "HALF_OPEN" && id.includes("halfopen"));
    el.classList.toggle("active", match);
  });

  const cfg = STATE.rulesConfig && STATE.rulesConfig[crit] ? STATE.rulesConfig[crit] : {};
  const threshold = cfg.threshold || (crit === "SYN_RATE" ? 10 : (crit === "RAPID_RECONNECT" ? 15 : 5));
  const windowSec = cfg.window_seconds || (crit === "SYN_RATE" ? 5.0 : 10.0);

  // Update threshold dataset
  rateChart.data.datasets[3].data = Array(MAX_CHART_POINTS).fill(threshold);
  rateChart.data.datasets[3].label = `${crit} Threshold (N = ${threshold})`;
  rateChart.options.scales.y.title.text = getMetricYAxisTitle(crit, windowSec);

  // Re-push values from current rolling counts
  let attackerVal = 0;
  if (STATE.rollingCounts && STATE.rollingCounts[crit]) {
    attackerVal = STATE.rollingCounts[crit]["10.0.0.3"] || 0;
  }
  const maxVal = Math.max(threshold * 1.5, attackerVal + 2, 16);
  rateChart.options.scales.y.suggestedMax = maxVal;

  rateChart.update();
  updateTelemetryInfoBar(crit, windowSec, threshold, attackerVal);
}

function updateRateChart() {
  const crit = STATE.selectedCriterion;
  const cfg = STATE.rulesConfig && STATE.rulesConfig[crit] ? STATE.rulesConfig[crit] : {};
  const threshold = cfg.threshold || (crit === "SYN_RATE" ? 10 : (crit === "RAPID_RECONNECT" ? 15 : 5));
  const windowSec = cfg.window_seconds || (crit === "SYN_RATE" ? 5.0 : 10.0);

  let attackerVal = 0;
  let h2Val = 0;
  let h4Val = 0;

  if (STATE.rollingCounts && STATE.rollingCounts[crit]) {
    attackerVal = STATE.rollingCounts[crit]["10.0.0.3"] || 0;
    h2Val = STATE.rollingCounts[crit]["10.0.0.2"] || 0;
    h4Val = STATE.rollingCounts[crit]["10.0.0.4"] || 0;
  } else if (crit === "SYN_RATE" && STATE.rates) {
    attackerVal = STATE.rates["10.0.0.3"] || 0;
    h2Val = STATE.rates["10.0.0.2"] || 0;
    h4Val = STATE.rates["10.0.0.4"] || 0;
  }

  rateChart.data.datasets[0].data.shift();
  rateChart.data.datasets[0].data.push(attackerVal);

  rateChart.data.datasets[1].data.shift();
  rateChart.data.datasets[1].data.push(h2Val);

  rateChart.data.datasets[2].data.shift();
  rateChart.data.datasets[2].data.push(h4Val);

  rateChart.data.datasets[3].data = Array(MAX_CHART_POINTS).fill(threshold);
  rateChart.data.datasets[3].label = `${crit} Threshold (N = ${threshold})`;

  // Shift breach markers
  if (STATE.activeBreachMarkers && STATE.activeBreachMarkers.length > 0) {
    STATE.activeBreachMarkers.forEach(m => m.xIndex--);
    STATE.activeBreachMarkers = STATE.activeBreachMarkers.filter(m => m.xIndex >= 0);
  }

  const maxVal = Math.max(threshold * 1.5, attackerVal + 2, 16);
  rateChart.options.scales.y.suggestedMax = maxVal;
  rateChart.options.scales.y.title.text = getMetricYAxisTitle(crit, windowSec);

  rateChart.update("none");
  updateTelemetryInfoBar(crit, windowSec, threshold, attackerVal);
}

function handleBlockEvent(evt) {
  const rule = evt.rule_name || "SYN_RATE";
  const val = evt.observed_value || evt.threshold || 11;
  const cfg = STATE.rulesConfig && STATE.rulesConfig[rule] ? STATE.rulesConfig[rule] : {};
  const win = cfg.window_seconds || 5.0;

  let unit = "SYN";
  if (rule === "RAPID_RECONNECT") unit = "Conn";
  else if (rule === "HALF_OPEN") unit = "Probe";

  const markerText = `BLOCKED: ${val}th ${unit} in ${win.toFixed(1)}s`;

  STATE.activeBreachMarkers.push({
    xIndex: MAX_CHART_POINTS - 1,
    text: markerText,
    host: evt.src_ip,
    rule: rule,
    value: val
  });

  // Automatically switch tab to the rule that fired so presenter sees the line cross
  if (STATE.selectedCriterion !== rule) {
    switchTelemetryCriterion(rule);
  }
}

// ==============================================================================
// 7B. Confirmation Modal Dialog & Manual Action Handlers
// ==============================================================================
let isActionInFlight = false;

function showToast(msg, type = "success") {
  const container = document.getElementById("toast-container");
  if (!container) return;
  const toast = document.createElement("div");
  toast.className = `toast-msg toast-${type}`;
  const icon = type === "success" ? "✅" : (type === "info" ? "ℹ️" : "⚠️");
  toast.innerHTML = `<span style="margin-right:0.6rem;">${icon}</span>${msg}`;
  container.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = "0";
    toast.style.transform = "translateY(-15px)";
    setTimeout(() => toast.remove(), 350);
  }, 3200);
}

function showModalError(msg) {
  if (dom.modalErrorBox) {
    dom.modalErrorBox.textContent = msg;
    dom.modalErrorBox.classList.remove("hidden");
  }
}

function hideModalError() {
  if (dom.modalErrorBox) {
    dom.modalErrorBox.textContent = "";
    dom.modalErrorBox.classList.add("hidden");
  }
}

function showPipelineAlert(msg) {
  if (dom.pipelineAlertBanner && dom.pipelineAlertMsg) {
    dom.pipelineAlertMsg.textContent = msg;
    dom.pipelineAlertBanner.classList.remove("hidden");
  }
}

function openManualUnblockModal(ip) {
  hideModalError();
  isActionInFlight = false;
  const targetIp = ip || "10.0.0.3";
  if (dom.modalIcon) dom.modalIcon.textContent = "🔓";
  if (dom.modalTitle) dom.modalTitle.textContent = "Confirm Manual Unblock";
  if (dom.modalBodyText) {
    dom.modalBodyText.innerHTML = `Unblock <strong>${targetIp}</strong>?<br/>It will be allowed to send traffic again immediately.`;
  }
  if (dom.modalBtnConfirm) {
    dom.modalBtnConfirm.disabled = false;
    dom.modalBtnConfirm.style.pointerEvents = "auto";
    dom.modalBtnConfirm.style.cursor = "pointer";
    dom.modalBtnConfirm.style.opacity = "1";
    dom.modalBtnConfirm.textContent = "Confirm Unblock";
    dom.modalBtnConfirm.style.background = "#6FA88A";
    dom.modalBtnConfirm.style.color = "#0B0E14";
  }
  STATE.confirmModalCallback = () => executeManualUnblock(targetIp);
  if (dom.modalConfirmDialog) dom.modalConfirmDialog.classList.remove("hidden");
}

function openUnblockAllModal() {
  hideModalError();
  isActionInFlight = false;
  if (dom.modalIcon) dom.modalIcon.textContent = "🔓";
  if (dom.modalTitle) dom.modalTitle.textContent = "Confirm Unblock All";
  if (dom.modalBodyText) {
    dom.modalBodyText.innerHTML = `Unblock <strong>ALL</strong> currently quarantined hosts?<br/>All Priority 100 DROP rules will be deleted from switch datapath.`;
  }
  if (dom.modalBtnConfirm) {
    dom.modalBtnConfirm.disabled = false;
    dom.modalBtnConfirm.style.pointerEvents = "auto";
    dom.modalBtnConfirm.style.cursor = "pointer";
    dom.modalBtnConfirm.style.opacity = "1";
    dom.modalBtnConfirm.textContent = "Unblock All";
    dom.modalBtnConfirm.style.background = "#6FA88A";
    dom.modalBtnConfirm.style.color = "#0B0E14";
  }
  STATE.confirmModalCallback = () => executeManualUnblockAll();
  if (dom.modalConfirmDialog) dom.modalConfirmDialog.classList.remove("hidden");
}

function openManualBlockModal(hostOrIp) {
  hideModalError();
  isActionInFlight = false;
  const target = hostOrIp || "h3";
  const ip = target === "h3" ? "10.0.0.3" : (target === "h2" ? "10.0.0.2" : (target === "h4" ? "10.0.0.4" : target));
  if (dom.modalIcon) dom.modalIcon.textContent = "🚫";
  if (dom.modalTitle) dom.modalTitle.textContent = "Confirm Manual Block";
  if (dom.modalBodyText) {
    dom.modalBodyText.innerHTML = `Manually BLOCK <strong>${ip} (${target})</strong>?<br/>A dynamic Priority 100 DROP flow rule will be installed in switch s1.`;
  }
  if (dom.modalBtnConfirm) {
    dom.modalBtnConfirm.disabled = false;
    dom.modalBtnConfirm.style.pointerEvents = "auto";
    dom.modalBtnConfirm.style.cursor = "pointer";
    dom.modalBtnConfirm.style.opacity = "1";
    dom.modalBtnConfirm.textContent = "Confirm Block";
    dom.modalBtnConfirm.style.background = "#B87878";
    dom.modalBtnConfirm.style.color = "#FFFFFF";
  }
  STATE.confirmModalCallback = () => executeManualBlock(target);
  if (dom.modalConfirmDialog) dom.modalConfirmDialog.classList.remove("hidden");
}

function closeConfirmModal() {
  hideModalError();
  isActionInFlight = false;
  if (dom.modalConfirmDialog) dom.modalConfirmDialog.classList.add("hidden");
  STATE.confirmModalCallback = null;
  if (dom.modalBtnConfirm) {
    dom.modalBtnConfirm.disabled = false;
    dom.modalBtnConfirm.style.pointerEvents = "auto";
    dom.modalBtnConfirm.style.cursor = "pointer";
    dom.modalBtnConfirm.style.opacity = "1";
  }
}

function onConfirmModalClick() {
  if (isActionInFlight) return;
  if (STATE.confirmModalCallback) {
    STATE.confirmModalCallback();
  }
}

if (dom.modalBtnConfirm) {
  dom.modalBtnConfirm.addEventListener("click", onConfirmModalClick);
}
if (dom.modalBtnCancel) {
  dom.modalBtnCancel.addEventListener("click", closeConfirmModal);
}
if (dom.modalConfirmDialog) {
  dom.modalConfirmDialog.addEventListener("click", (evt) => {
    if (evt.target === dom.modalConfirmDialog) closeConfirmModal();
  });
}
window.addEventListener("keydown", (evt) => {
  if (evt.key === "Escape" && dom.modalConfirmDialog && !dom.modalConfirmDialog.classList.contains("hidden")) {
    closeConfirmModal();
  }
});

function executeManualUnblock(ip) {
  if (isActionInFlight) return;
  isActionInFlight = true;
  if (dom.modalBtnConfirm) {
    dom.modalBtnConfirm.disabled = true;
    dom.modalBtnConfirm.style.pointerEvents = "none";
    dom.modalBtnConfirm.style.cursor = "not-allowed";
    dom.modalBtnConfirm.style.opacity = "0.7";
    dom.modalBtnConfirm.dataset.origText = dom.modalBtnConfirm.textContent;
    dom.modalBtnConfirm.textContent = "Unblocking...";
  }
  hideModalError();

  fetch("/api/unblock", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ src_ip: ip })
  }).then(r => r.json()).then(data => {
    isActionInFlight = false;
    if (dom.modalBtnConfirm) {
      dom.modalBtnConfirm.disabled = false;
      dom.modalBtnConfirm.style.pointerEvents = "auto";
      dom.modalBtnConfirm.style.cursor = "pointer";
      dom.modalBtnConfirm.style.opacity = "1";
      dom.modalBtnConfirm.textContent = dom.modalBtnConfirm.dataset.origText || "Confirm Unblock";
    }

    if (data.status === "error" || data.error) {
      const err = data.message || data.error || "Unblock failed";
      showModalError(`Failed to unblock ${ip}: ${err}`);
      showPipelineAlert(`Unblock failed: ${err}`);
      return;
    }

    // Success (fresh unblock or benign already-unblocked)
    delete STATE.blockedHosts[ip];
    updateOverlayBanner();
    updateHostCardUnblockButtons();
    selectFlowNode(13); // Highlight recovery in decision flowchart
    closeConfirmModal();

    if (data.already) {
      showToast(`${ip} is already unblocked`, "info");
    } else {
      showToast(`${ip} unblocked`, "success");
    }
  }).catch(err => {
    isActionInFlight = false;
    if (dom.modalBtnConfirm) {
      dom.modalBtnConfirm.disabled = false;
      dom.modalBtnConfirm.style.pointerEvents = "auto";
      dom.modalBtnConfirm.style.cursor = "pointer";
      dom.modalBtnConfirm.style.opacity = "1";
      dom.modalBtnConfirm.textContent = dom.modalBtnConfirm.dataset.origText || "Confirm Unblock";
    }
    console.error("Error manual unblock:", err);
    showModalError(`Network error: ${err.message}`);
    showPipelineAlert(`Unblock network error: ${err.message}`);
  });
}

function executeManualUnblockAll() {
  if (isActionInFlight) return;
  isActionInFlight = true;
  if (dom.modalBtnConfirm) {
    dom.modalBtnConfirm.disabled = true;
    dom.modalBtnConfirm.style.pointerEvents = "none";
    dom.modalBtnConfirm.style.cursor = "not-allowed";
    dom.modalBtnConfirm.style.opacity = "0.7";
    dom.modalBtnConfirm.dataset.origText = dom.modalBtnConfirm.textContent;
    dom.modalBtnConfirm.textContent = "Unblocking All...";
  }
  hideModalError();

  fetch("/api/unblock_all", {
    method: "POST"
  }).then(r => r.json()).then(data => {
    isActionInFlight = false;
    if (dom.modalBtnConfirm) {
      dom.modalBtnConfirm.disabled = false;
      dom.modalBtnConfirm.style.pointerEvents = "auto";
      dom.modalBtnConfirm.style.cursor = "pointer";
      dom.modalBtnConfirm.style.opacity = "1";
      dom.modalBtnConfirm.textContent = dom.modalBtnConfirm.dataset.origText || "Unblock All";
    }

    if (data.status === "error" || data.error) {
      const err = data.message || data.error || "Unblock all failed";
      showModalError(`Failed to unblock hosts: ${err}`);
      showPipelineAlert(`Unblock all failed: ${err}`);
      return;
    }

    STATE.blockedHosts = {};
    updateOverlayBanner();
    updateHostCardUnblockButtons();
    selectFlowNode(13);
    closeConfirmModal();

    if (data.already) {
      showToast("No hosts currently blocked", "info");
    } else {
      showToast("All hosts unblocked", "success");
    }
  }).catch(err => {
    isActionInFlight = false;
    if (dom.modalBtnConfirm) {
      dom.modalBtnConfirm.disabled = false;
      dom.modalBtnConfirm.style.pointerEvents = "auto";
      dom.modalBtnConfirm.style.cursor = "pointer";
      dom.modalBtnConfirm.style.opacity = "1";
      dom.modalBtnConfirm.textContent = dom.modalBtnConfirm.dataset.origText || "Unblock All";
    }
    console.error("Error unblock all:", err);
    showModalError(`Network error: ${err.message}`);
    showPipelineAlert(`Unblock network error: ${err.message}`);
  });
}

function executeManualBlock(target) {
  if (isActionInFlight) return;
  isActionInFlight = true;
  if (dom.modalBtnConfirm) {
    dom.modalBtnConfirm.disabled = true;
    dom.modalBtnConfirm.style.pointerEvents = "none";
    dom.modalBtnConfirm.style.cursor = "not-allowed";
    dom.modalBtnConfirm.style.opacity = "0.7";
    dom.modalBtnConfirm.dataset.origText = dom.modalBtnConfirm.textContent;
    dom.modalBtnConfirm.textContent = "Blocking...";
  }
  hideModalError();

  fetch("/api/block", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ host: target })
  }).then(r => r.json()).then(data => {
    isActionInFlight = false;
    if (dom.modalBtnConfirm) {
      dom.modalBtnConfirm.disabled = false;
      dom.modalBtnConfirm.style.pointerEvents = "auto";
      dom.modalBtnConfirm.style.cursor = "pointer";
      dom.modalBtnConfirm.style.opacity = "1";
      dom.modalBtnConfirm.textContent = dom.modalBtnConfirm.dataset.origText || "Confirm Block";
    }

    if (data.status === "error" || data.error) {
      const err = data.message || data.error || "Block failed";
      showModalError(`Failed to block ${target}: ${err}`);
      return;
    }

    selectFlowNode(9); // Highlight quarantine drop
    updateOverlayBanner();
    updateHostCardUnblockButtons();
    closeConfirmModal();

    if (data.already) {
      showToast(`${target} is already quarantined`, "info");
    } else {
      showToast(`${target} quarantined`, "success");
    }
  }).catch(err => {
    isActionInFlight = false;
    if (dom.modalBtnConfirm) {
      dom.modalBtnConfirm.disabled = false;
      dom.modalBtnConfirm.style.pointerEvents = "auto";
      dom.modalBtnConfirm.style.cursor = "pointer";
      dom.modalBtnConfirm.style.opacity = "1";
      dom.modalBtnConfirm.textContent = dom.modalBtnConfirm.dataset.origText || "Confirm Block";
    }
    console.error("Error manual block:", err);
    showModalError(`Network error: ${err.message}`);
  });
}

// ==============================================================================
// Mode Switching & Health Polling
// ==============================================================================
function applyModeUI(mode) {
  const isLive = mode === "live";
  STATE.mode = mode;

  // Visual toggle — always applied immediately (optimistic update)
  if (dom.modeLiveBtn) {
    dom.modeLiveBtn.classList.toggle("active", isLive);
    dom.modeLiveBtn.style.opacity = "1";
  }
  if (dom.modeSimBtn) {
    dom.modeSimBtn.classList.toggle("active", !isLive);
    dom.modeSimBtn.style.opacity = "1";
  }

  if (dom.healthModeText) dom.healthModeText.textContent = isLive ? "LIVE MININET" : "SIMULATION MODE";
  if (dom.healthModeBadge) dom.healthModeBadge.classList.toggle("live", isLive);

  if (isLive) {
    // Stop rendering simulation particle animations
    activePackets.length = 0;
  }
}

function setDashboardMode(mode) {
  // Dim both buttons while request is in-flight
  if (dom.modeLiveBtn) dom.modeLiveBtn.style.opacity = "0.5";
  if (dom.modeSimBtn) dom.modeSimBtn.style.opacity = "0.5";

  // Apply UI changes immediately so the user sees instant feedback
  applyModeUI(mode);

  fetch("/api/mode", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ mode: mode })
  })
    .then(r => r.json())
    .then(data => {
      if (data.mode) applyModeUI(data.mode); // confirm server agrees
      refreshPipelineData();
      pollPipelineHealth();
    })
    .catch(err => {
      console.error("Error setting mode:", err);
      showPipelineAlert("Could not reach web server to switch mode: " + err.message);
    });
}

if (dom.modeSimBtn) {
  dom.modeSimBtn.addEventListener("click", () => setDashboardMode("simulation"));
}
if (dom.modeLiveBtn) {
  dom.modeLiveBtn.addEventListener("click", () => setDashboardMode("live"));
}

function refreshPipelineData() {
  fetch("/api/status")
    .then(r => r.json())
    .then(snap => {
      if (snap.rules_config && snap.rules_config.rules) {
        STATE.rulesConfig = snap.rules_config.rules;
      }
      if (snap.rolling_counts) STATE.rollingCounts = snap.rolling_counts;
      renderFlowTable(snap.flows || []);
      STATE.blockedHosts = {};
      (snap.blocked_hosts || []).forEach(b => { STATE.blockedHosts[b.src_ip] = b; });
      if (snap.loss_stats) renderLossStats(snap.loss_stats);
      if (snap.rule_metrics) updateCriteriaGauges(snap.rule_metrics);
      updateOverlayBanner();
      updateHostCardUnblockButtons();
      updateRateChart();
    })
    .catch(err => console.error("Error refreshing status:", err));
}

function pollPipelineHealth() {
  fetch("/api/health")
    .then(r => r.json())
    .then(h => {
      // Sync mode badge (do NOT override user's current toggle — only sync if server disagrees)
      if (h.mode && h.mode !== STATE.mode) {
        applyModeUI(h.mode);
      } else if (h.mode) {
        // Just update the text without touching toggle state
        if (dom.healthModeText) dom.healthModeText.textContent = h.mode === "live" ? "LIVE MININET" : "SIMULATION MODE";
        if (dom.healthModeBadge) dom.healthModeBadge.classList.toggle("live", h.mode === "live");
      }

      const swOk = h.switch_connected;
      if (dom.healthSwitchText) dom.healthSwitchText.textContent = swOk ? "Connected" : "Disconnected";
      if (dom.healthSwitchDot) dom.healthSwitchDot.className = `health-dot ${swOk ? 'dot-online' : 'dot-offline'}`;

      const ctrlOk = h.controller_connected;
      if (dom.healthCtrlText) dom.healthCtrlText.textContent = ctrlOk ? "Connected" : "Disconnected";
      if (dom.healthCtrlDot) dom.healthCtrlDot.className = `health-dot ${ctrlOk ? 'dot-online' : 'dot-offline'}`;

      const logOk = h.logger_reachable;
      if (dom.healthLoggerText) dom.healthLoggerText.textContent = logOk ? "Reachable" : "Unreachable";
      if (dom.healthLoggerDot) dom.healthLoggerDot.className = `health-dot ${logOk ? 'dot-online' : 'dot-offline'}`;

      const wsOk = STATE.ws && STATE.ws.readyState === WebSocket.OPEN;
      if (dom.healthWsText) dom.healthWsText.textContent = wsOk ? "Connected" : "Connecting...";
      if (dom.healthWsDot) dom.healthWsDot.className = `health-dot ${wsOk ? 'dot-online' : 'dot-warn'}`;

      if (dom.healthEventText) {
        dom.healthEventText.textContent = h.last_event_seconds_ago != null
          ? `${h.last_event_seconds_ago}s ago`
          : "None";
      }

      if (dom.pipelineAlertBanner && dom.pipelineAlertMsg) {
        if (h.broken_links && h.broken_links.length > 0) {
          dom.pipelineAlertBanner.classList.remove("hidden");
          dom.pipelineAlertMsg.textContent = `Pipeline alert: ${h.broken_links.join(" • ")}`;
        } else {
          dom.pipelineAlertBanner.classList.add("hidden");
        }
      }
    })
    .catch(err => {
      // Web server unreachable
      if (dom.healthCtrlDot) dom.healthCtrlDot.className = "health-dot dot-offline";
      if (dom.healthWsDot) dom.healthWsDot.className = "health-dot dot-offline";
      if (dom.pipelineAlertBanner && dom.pipelineAlertMsg) {
        dom.pipelineAlertBanner.classList.remove("hidden");
        dom.pipelineAlertMsg.textContent = "Web server unreachable. Is web_server.py running?";
      }
    });
}

function updateHostCardUnblockButtons() {
  const isBlocked = !!STATE.blockedHosts["10.0.0.3"];
  const bInfo = STATE.blockedHosts["10.0.0.3"];
  const rem = bInfo ? Math.round(bInfo.remaining_seconds) : 0;

  ["btn-unblock-syn", "btn-unblock-reconnect", "btn-unblock-halfopen"].forEach(id => {
    const btn = document.getElementById(id);
    if (!btn) return;
    if (isBlocked) {
      btn.style.opacity = "1";
      btn.style.pointerEvents = "auto";
      btn.style.background = "rgba(111, 168, 138, 0.35)";
      btn.style.borderColor = "var(--color-allow)";
      btn.style.color = "#FFFFFF";
      btn.innerHTML = `🔓 Unblock h3 (${rem}s)`;
    } else {
      btn.style.opacity = "0.5";
      btn.style.pointerEvents = "none";
      btn.style.background = "rgba(111, 168, 138, 0.1)";
      btn.style.borderColor = "rgba(111, 168, 138, 0.2)";
      btn.style.color = "#8A94A6";
      btn.innerHTML = `🔓 Unblock h3`;
    }
  });

  const btnAll = document.getElementById("btn-unblock-all");
  if (btnAll) {
    const count = Object.keys(STATE.blockedHosts).length;
    if (count > 0) {
      btnAll.innerHTML = `🔓 Unblock All (${count})`;
      btnAll.style.background = "var(--color-allow)";
      btnAll.style.color = "#0B0E14";
    } else {
      btnAll.innerHTML = `🔓 Unblock All`;
      btnAll.style.background = "rgba(111, 168, 138, 0.2)";
      btnAll.style.color = "var(--color-allow)";
    }
  }
}

// Expose globals for HTML onclick attributes
window.switchTelemetryCriterion = switchTelemetryCriterion;
window.openManualUnblockModal = openManualUnblockModal;
window.openUnblockAllModal = openUnblockAllModal;
window.openManualBlockModal = openManualBlockModal;
window.closeConfirmModal = closeConfirmModal;

// ==============================================================================
// 8. Flow Table, Wire Trace & Incident Log Renderers
// ==============================================================================
function renderFlowTable(flows) {
  if (!dom.flowTableBody) return;
  dom.flowTableBody.innerHTML = "";
  if (!flows || flows.length === 0) {
    dom.flowTableBody.innerHTML = `<tr><td colspan="5" style="padding:2rem; text-align:center; color:#64748B;">No active flows</td></tr>`;
    return;
  }

  flows.forEach(flow => {
    const tr = document.createElement("tr");
    let priorityBadge = `<span class="badge-fwd">${flow.priority}</span>`;
    if (flow.priority === 100) {
      priorityBadge = `<span class="badge-block">100 (DROP)</span>`;
    } else if (flow.priority === 10) {
      priorityBadge = `<span class="badge-fwd">10 (FWD)</span>`;
    } else if (flow.priority === 0) {
      priorityBadge = `<span class="badge-fwd" style="background:#151C2C; color:#8A94A6;">0 (TABLE-MISS)</span>`;
    }

    let matchStr = typeof flow.match === "object" ? JSON.stringify(flow.match).replace(/[{"}]/g, " ") : String(flow.match);
    let actionBadge = flow.action === "DROP" ? `<span class="badge-block">DROP</span>` : `<span class="badge-fwd">${flow.action}</span>`;

    tr.innerHTML = `
      <td style="padding:1rem 1.5rem;">${priorityBadge}</td>
      <td style="padding:1rem 1.5rem; color:#CBD5E1; font-size:17px;">${matchStr}</td>
      <td style="padding:1rem 1.5rem;">${actionBadge}</td>
      <td style="padding:1rem 1.5rem; text-align:right; color:#7C97B8; font-weight:700;">${flow.packet_count || 0}</td>
      <td style="padding:1rem 1.5rem; text-align:right; color:#8A94A6; font-weight:700;">${flow.byte_count || 0}</td>
    `;
    dom.flowTableBody.appendChild(tr);
  });
}

function addPacketToTimeline(pkt) {
  STATE.packetTimeline.unshift(pkt);
  if (STATE.packetTimeline.length > 50) STATE.packetTimeline.pop();
  if (!dom.packetTimelineBody) return;

  const tr = document.createElement("tr");

  let ruleBadge = `<span class="badge-fwd">L2 Forward</span>`;
  if (pkt.rule_name === "SYN_RATE") {
    ruleBadge = `<span class="badge-block">SYN_RATE</span>`;
  } else if (pkt.rule_name === "RAPID_RECONNECT") {
    ruleBadge = `<span class="badge-reconnect">RAPID_RECONNECT</span>`;
  } else if (pkt.rule_name === "HALF_OPEN") {
    ruleBadge = `<span class="badge-halfopen">HALF_OPEN</span>`;
  }

  let sdnDecisionBadge = `<span class="badge-fwd">FORWARDED</span>`;
  if (pkt.decision.includes("DROP") || pkt.decision.includes("BLOCKED")) {
    sdnDecisionBadge = `<span class="badge-block">OVS DROP</span>`;
  }

  tr.innerHTML = `
    <td style="padding:0.75rem 1.5rem; color:#8A94A6;">${pkt.timestamp}</td>
    <td style="padding:0.75rem 1.5rem; font-weight:700; color:#E2E8F0;">${pkt.src_host || pkt.src_ip}</td>
    <td style="padding:0.75rem 1.5rem; color:#CBD5E1;">${pkt.dst_host || pkt.dst_ip}</td>
    <td style="padding:0.75rem 1.5rem;">${ruleBadge}</td>
    <td style="padding:0.75rem 1.5rem; color:#B8A47C; font-weight:700;">${pkt.flags || "SYN"}</td>
    <td style="padding:0.75rem 1.5rem;">${sdnDecisionBadge}</td>
  `;

  dom.packetTimelineBody.prepend(tr);
  if (dom.packetTimelineBody.children.length > 50) {
    dom.packetTimelineBody.removeChild(dom.packetTimelineBody.lastChild);
  }
}

function addSecurityEvent(evt) {
  STATE.securityEvents.unshift(evt);
  renderSecurityEvents();
  updateOverlayBanner();
}

function renderSecurityEvents() {
  if (!dom.securityEventList) return;
  dom.securityEventList.innerHTML = "";

  const filtered = STATE.securityEvents.filter(evt => {
    if (STATE.filterEventType === "ALL") return true;
    if (STATE.filterEventType === "UNBLOCK") {
      return evt.event_type === "UNBLOCK" || evt.event_type === "AUTO_UNBLOCK" || evt.event_type === "MANUAL_UNBLOCK";
    }
    return evt.event_type === STATE.filterEventType;
  });

  if (filtered.length === 0) {
    dom.securityEventList.innerHTML = `<div style="padding:2.5rem; text-align:center; color:#64748B; font-size:18px;">No incident records</div>`;
    return;
  }

  filtered.forEach(evt => {
    const card = document.createElement("div");
    card.className = "security-event-card";

    let ruleBadge = `<span class="badge-block">${evt.rule_name || "SYN_RATE"}</span>`;
    if (evt.rule_name === "RAPID_RECONNECT") ruleBadge = `<span class="badge-reconnect">RAPID_RECONNECT</span>`;
    else if (evt.rule_name === "HALF_OPEN") ruleBadge = `<span class="badge-halfopen">HALF_OPEN</span>`;

    if (evt.event_type === "BLOCK") {
      card.classList.add("event-block");
      let unblockBtn = "";
      if (STATE.blockedHosts[evt.src_ip]) {
        unblockBtn = `<div style="margin-top:0.6rem; text-align:right;"><button class="btn-action" style="font-size:16px; font-weight:700; padding:0.35rem 1.1rem; background:rgba(111,168,138,0.25); color:#6FA88A; border:1.5px solid #6FA88A; border-radius:0.5rem; cursor:pointer;" onclick="openManualUnblockModal('${evt.src_ip}')">🔓 Unblock ${evt.src_ip}</button></div>`;
      }
      card.innerHTML = `
        <div style="display:flex; justify-content:space-between; align-items:center;">
          <div style="display:flex; align-items:center; gap:0.6rem;">
            <span class="badge-block">QUARANTINE ENFORCED</span>
            ${ruleBadge}
          </div>
          <span style="font-family:'JetBrains Mono',monospace; color:#8A94A6; font-size:16px;">${evt.timestamp}</span>
        </div>
        <p style="font-size:20px; font-weight:800; color:#FFFFFF; margin:0.3rem 0;">
          Target Quarantined: <span style="color:#B87878; font-family:'JetBrains Mono',monospace;">${evt.src_ip}</span>
        </p>
        <p style="font-size:18px; color:#CBD5E1; margin:0.25rem 0;">${evt.reason}</p>
        <div style="display:flex; justify-content:space-between; font-family:'JetBrains Mono',monospace; font-size:16px; color:#8A94A6; margin-top:0.5rem; border-top:1px solid rgba(255,255,255,0.06); padding-top:0.5rem;">
          <span>Observed: ${evt.observed_value || evt.threshold}</span>
          <span>Limit: ${evt.limit || evt.threshold}</span>
          <span>Rule ID: ${evt.rule_id}</span>
        </div>
        ${unblockBtn}
      `;
    } else if (evt.event_type === "MANUAL_UNBLOCK") {
      card.classList.add("event-unblock");
      card.innerHTML = `
        <div style="display:flex; justify-content:space-between; align-items:center;">
          <div style="display:flex; align-items:center; gap:0.6rem;">
            <span class="badge-fwd" style="background:rgba(124,151,184,0.2); color:#7C97B8; border:1px solid #7C97B8;">MANUALLY UNBLOCKED</span>
            ${ruleBadge}
          </div>
          <span style="font-family:'JetBrains Mono',monospace; color:#8A94A6; font-size:16px;">${evt.timestamp}</span>
        </div>
        <p style="font-size:20px; font-weight:800; color:#FFFFFF; margin:0.3rem 0;">
          Restored Host: <span style="color:#7C97B8; font-family:'JetBrains Mono',monospace;">${evt.src_ip}</span>
        </p>
        <p style="font-size:18px; color:#CBD5E1; margin:0.25rem 0;">${evt.reason}</p>
        <div style="font-family:'JetBrains Mono',monospace; font-size:15px; color:#8A94A6; margin-top:0.4rem; border-top:1px solid rgba(255,255,255,0.06); padding-top:0.4rem;">
          Remaining Duration at Cancel: ${evt.remaining_seconds != null ? evt.remaining_seconds + 's' : '0s'} • Source: dashboard
        </div>
      `;
    } else {
      card.classList.add("event-unblock");
      card.innerHTML = `
        <div style="display:flex; justify-content:space-between; align-items:center;">
          <div style="display:flex; align-items:center; gap:0.6rem;">
            <span class="badge-fwd">AUTO RECOVERY (UNBLOCKED)</span>
            ${ruleBadge}
          </div>
          <span style="font-family:'JetBrains Mono',monospace; color:#8A94A6; font-size:16px;">${evt.timestamp}</span>
        </div>
        <p style="font-size:20px; font-weight:800; color:#FFFFFF; margin:0.3rem 0;">
          Restored Host: <span style="color:#6FA88A; font-family:'JetBrains Mono',monospace;">${evt.src_ip}</span>
        </p>
        <p style="font-size:18px; color:#CBD5E1; margin:0.25rem 0;">${evt.reason}</p>
      `;
    }

    dom.securityEventList.appendChild(card);
  });
}

function updateOverlayBanner() {
  const activeDrops = Object.keys(STATE.blockedHosts).length;
  if (!dom.topoAlertOverlay) return;

  if (activeDrops > 0) {
    dom.topoAlertOverlay.classList.remove("hidden");
    const firstIp = Object.keys(STATE.blockedHosts)[0];
    const bInfo = STATE.blockedHosts[firstIp];
    if (dom.topoAlertText) {
      dom.topoAlertText.innerHTML = `QUARANTINE ACTIVE [${bInfo.rule_name || "DROP"}]: Priority 100 flow enforced for ${firstIp} <button class="btn-action" style="margin-left:1.5rem; font-size:16px; font-weight:700; padding:0.35rem 1.1rem; background:#6FA88A; color:#0B0E14; border:none; border-radius:0.5rem; cursor:pointer;" onclick="openManualUnblockModal('${firstIp}')">🔓 Unblock Now</button>`;
    }
  } else {
    dom.topoAlertOverlay.classList.add("hidden");
  }
}

if (dom.filterAllBtn) dom.filterAllBtn.addEventListener("click", () => { STATE.filterEventType = "ALL"; renderSecurityEvents(); });
if (dom.filterBlockBtn) dom.filterBlockBtn.addEventListener("click", () => { STATE.filterEventType = "BLOCK"; renderSecurityEvents(); });
if (dom.filterUnblockBtn) dom.filterUnblockBtn.addEventListener("click", () => { STATE.filterEventType = "UNBLOCK"; renderSecurityEvents(); });

// ==============================================================================
// 9. WebSocket Client & Message Dispatcher
// ==============================================================================
function initWebSocket() {
  const wsHost = window.location.hostname || "127.0.0.1";
  const urlParams = new URLSearchParams(window.location.search);
  const wsPortParam = urlParams.get("ws_port");
  let wsPort = 8083;
  if (wsPortParam) {
    wsPort = parseInt(wsPortParam, 10);
  } else if (window.location.port && window.location.port !== "8082") {
    wsPort = parseInt(window.location.port, 10) + 1;
  }
  const wsUrl = `ws://${wsHost}:${wsPort}`;

  try {
    STATE.ws = new WebSocket(wsUrl);

    STATE.ws.onopen = () => {
      if (dom.wsIndicator) dom.wsIndicator.style.background = "#6FA88A";
      if (dom.wsStatus) dom.wsStatus.textContent = "Live Stream Active";
    };

    STATE.ws.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        handleServerMessage(msg);
      } catch (err) {
        console.error("Error parsing WS msg:", err);
      }
    };

    STATE.ws.onclose = () => {
      if (dom.wsIndicator) dom.wsIndicator.style.background = "#B8A47C";
      if (dom.wsStatus) dom.wsStatus.textContent = "Reconnecting...";
      setTimeout(initWebSocket, 2000);
    };

    STATE.ws.onerror = () => {
      if (STATE.ws) STATE.ws.close();
    };
  } catch (e) {
    setTimeout(initWebSocket, 2500);
  }
}

function handleServerMessage(msg) {
  if (msg.type === "init") {
    const snap = msg.snapshot;
    STATE.threshold = snap.threshold;
    STATE.window = snap.window;
    if (snap.rules_config && snap.rules_config.rules) {
      STATE.rulesConfig = snap.rules_config.rules;
    }
    if (snap.rolling_counts) STATE.rollingCounts = snap.rolling_counts;
    renderFlowTable(snap.flows);
    snap.blocked_hosts.forEach(b => { STATE.blockedHosts[b.src_ip] = b; });
    if (snap.loss_stats) renderLossStats(snap.loss_stats);
    if (snap.rule_metrics) updateCriteriaGauges(snap.rule_metrics);
    updateOverlayBanner();
    updateHostCardUnblockButtons();
    updateRateChart();
  } else if (msg.type === "packet") {
    activePackets.push(new PacketParticle(msg.path, msg.color, 0.024));
    addPacketToTimeline(msg);
  } else if (msg.type === "rates_update") {
    STATE.rates = msg.rates;
    if (msg.rolling_counts) STATE.rollingCounts = msg.rolling_counts;
    if (msg.rules_config && msg.rules_config.rules) STATE.rulesConfig = msg.rules_config.rules;
    STATE.threshold = msg.threshold;
    STATE.blockedHosts = {};
    msg.blocked_hosts.forEach(b => { STATE.blockedHosts[b.src_ip] = b; });
    updateRateChart();
    if (msg.rule_metrics) updateCriteriaGauges(msg.rule_metrics);
    updateOverlayBanner();
    updateHostCardUnblockButtons();
  } else if (msg.type === "loss_stats") {
    renderLossStats(msg.data);
  } else if (msg.type === "flow_table_updated") {
    STATE.flows = msg.flows;
    renderFlowTable(msg.flows);
  } else if (msg.type === "security_event") {
    addSecurityEvent(msg);
    if (msg.event_type === "BLOCK") {
      selectFlowNode(9);
      handleBlockEvent(msg);
      updateHostCardUnblockButtons();
    } else if (msg.event_type === "UNBLOCK" || msg.event_type === "AUTO_UNBLOCK" || msg.event_type === "MANUAL_UNBLOCK") {
      selectFlowNode(13);
      delete STATE.blockedHosts[msg.src_ip];
      updateOverlayBanner();
      updateHostCardUnblockButtons();
    }
  } else if (msg.type === "mode_changed") {
    applyModeUI(msg.mode);
  }
}

// Canvas click listener to unblock quarantined node
if (dom.canvas) {
  dom.canvas.addEventListener("click", (evt) => {
    const rect = dom.canvas.getBoundingClientRect();
    const scaleX = canvasWidth / rect.width;
    const scaleY = canvasHeight / rect.height;
    const clickX = (evt.clientX - rect.left) * scaleX;
    const clickY = (evt.clientY - rect.top) * scaleY;

    Object.values(TOPOLOGY.nodes).forEach(node => {
      if (STATE.blockedHosts[node.ip]) {
        const pos = getNodePos(node.id);
        const dist = Math.hypot(clickX - pos.x, clickY - pos.y);
        const inPill = Math.abs(clickX - pos.x) < 75 && clickY >= pos.y - 65 && clickY <= pos.y + 115;
        if (dist <= 48 || inPill) {
          openManualUnblockModal(node.ip);
        }
      }
    });
  });
}

// Initial bootstrap
initWebSocket();
selectFlowNode(1);
updateRateChart();
pollPipelineHealth();
setInterval(pollPipelineHealth, 2500);
