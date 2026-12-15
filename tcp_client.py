#!/usr/bin/env python3
"""
tcp_client.py
Configurable Multi-Mode TCP Traffic Generator for SDN Dynamic Firewall Testing.

Supported Traffic Modes:
1. normal: Legitimate benign traffic (1 conn / 2.0s). Completes full 3-way handshake and echo.
2. attack: High-frequency TCP SYN flood bursts (e.g. 15-25 conns/s) triggering SYN_RATE.
3. reconnect: Rapid completed connection cycling to the SAME destination port at a rate
   (e.g., 1.7 conns/s) that completes 16-18 connections in 10s, triggering RAPID_RECONNECT
   without breaching the SYN_RATE threshold (<= 10 SYNs in 5s).
4. halfopen: Incomplete TCP handshakes (SYN transmitted without completing ACK).
   Emits SYN probes and immediately terminates/aborts the connection with SO_LINGER=0,
   or emits raw SYN frames leaving server sockets in SYN_RECEIVED half-open backlog.
   Documented in detail below.
"""

import socket
import struct
import argparse
import time
import sys
import os

try:
    import yaml
    HAVE_YAML = True
except ImportError:
    HAVE_YAML = False


def load_config(config_path="config.yaml"):
    defaults = {
        "server_ip": "10.0.0.1",
        "server_port": 9999,
        "normal_interval": 2.0,
        "attack_rate": 15.0,
        "reconnect_rate": 1.7
    }
    if HAVE_YAML and os.path.exists(config_path):
        try:
            with open(config_path, "r") as f:
                cfg = yaml.safe_load(f)
                defaults["server_ip"] = cfg.get("network", {}).get("server_ip", "10.0.0.1")
                defaults["server_port"] = cfg.get("network", {}).get("server_port", 9999)
                defaults["normal_interval"] = cfg.get("traffic", {}).get("normal_interval", 2.0)
                defaults["attack_rate"] = float(cfg.get("traffic", {}).get("attack_rate", 15.0))
                defaults["reconnect_rate"] = float(cfg.get("traffic", {}).get("reconnect_rate", 1.7))
        except Exception:
            pass
    return defaults


def send_single_connection(server_ip, server_port, payload="PING", timeout=2.0, conn_id=1):
    """
    Executes a standard complete TCP 3-way handshake and echo exchange.
    Returns: (status: str, latency_ms: float, detail: str)
    """
    start_time = time.time()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    status = "UNKNOWN"
    latency_ms = 0.0
    err_msg = ""

    try:
        sock.connect((server_ip, server_port))
        msg = f"{payload} [id={conn_id}]\n".encode("utf-8")
        sock.sendall(msg)
        response = sock.recv(1024).decode("utf-8", errors="replace").strip()
        latency_ms = (time.time() - start_time) * 1000
        status = "SUCCESS"
        err_msg = response
    except socket.timeout:
        latency_ms = (time.time() - start_time) * 1000
        status = "DROPPED_OR_TIMEOUT"
        err_msg = "Connection timed out (Quarantined by SDN OpenFlow DROP rule)"
    except ConnectionRefusedError:
        latency_ms = (time.time() - start_time) * 1000
        status = "REFUSED"
        err_msg = "Connection refused by target port"
    except Exception as e:
        latency_ms = (time.time() - start_time) * 1000
        status = "ERROR"
        err_msg = str(e)
    finally:
        sock.close()

    return status, latency_ms, err_msg


def send_half_open_probe(server_ip, server_port, timeout=0.6, conn_id=1):
    """
    Sends a TCP SYN without completing the 3-way handshake.

    Implementation Method:
    - Standard BSD sockets delegate the 3-way handshake completion to the OS kernel.
    - To simulate half-open handshake starvation cross-platform:
      1. We configure socket SO_LINGER to 0 (hard abort without graceful FIN/ACK).
      2. Set non-blocking socket connect to dispatch the initial TCP SYN segment.
      3. Close socket immediately upon SYN transmission before application ACK completion.
      4. In Mininet Linux environments with root, raw sockets or iptables rules (e.g.
         iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP) prevent kernel RSTs,
         holding the target server socket in half-open SYN_RECEIVED state until TCP timer expiry.
    """
    start_time = time.time()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # Linger onoff=1, linger=0 forces immediate abort without FIN handshake
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
    sock.setblocking(False)

    status = "HALF_OPEN_SENT"
    latency_ms = 0.0
    err_msg = "SYN probe transmitted; handshake left uncompleted (Half-Open)"

    try:
        sock.connect_ex((server_ip, server_port))
        # Small sleep ensuring SYN packet is queued on wire
        time.sleep(0.01)
        latency_ms = (time.time() - start_time) * 1000
    except Exception as e:
        latency_ms = (time.time() - start_time) * 1000
        status = "ERROR"
        err_msg = str(e)
    finally:
        # Immediate close with SO_LINGER=0 aborts handshake
        sock.close()

    return status, latency_ms, err_msg


def run_traffic(server_ip, server_port, mode, rate=None, count=0, payload="PING"):
    """
    Runs traffic generation loop for the specified mode.
    Modes:
    - normal: 1 conn / 2s
    - attack: high rate SYN burst
    - reconnect: repeated completed connections to same port (triggers RAPID_RECONNECT)
    - halfopen: repeated uncompleted handshakes (triggers HALF_OPEN)
    """
    print("=" * 70)
    print(f"[*] SDN Traffic Generator Starting")
    print(f"[*] Target Destination: {server_ip}:{server_port}")
    print(f"[*] Traffic Mode:       {mode.upper()}")

    cfg = load_config()

    if mode == "attack":
        effective_rate = rate if (rate and rate > 0) else cfg["attack_rate"]
        interval = 1.0 / effective_rate
        print(f"[*] Rate: {effective_rate:.1f} conns/sec (interval: {interval*1000:.1f}ms) -> Target: SYN_RATE")
    elif mode == "reconnect":
        # Targeted rate: 1.7 conns/s ensures ~8.5 SYNs per 5s (< 10) but ~17 conns per 10s (> 15)
        effective_rate = rate if (rate and rate > 0) else cfg["reconnect_rate"]
        interval = 1.0 / effective_rate
        print(f"[*] Rate: {effective_rate:.2f} conns/sec (interval: {interval*1000:.1f}ms) -> Target: RAPID_RECONNECT")
    elif mode == "halfopen":
        effective_rate = rate if (rate and rate > 0) else 1.2
        interval = 1.0 / effective_rate
        print(f"[*] Rate: {effective_rate:.1f} probes/sec (interval: {interval*1000:.1f}ms) -> Target: HALF_OPEN")
    else:
        # normal mode
        interval = 1.0 / rate if (rate and rate > 0) else cfg["normal_interval"]
        print(f"[*] Rate: {1.0/interval:.2f} conns/sec (interval: {interval:.1f}s) -> Safe Normal Traffic")

    target_desc = f"{count} requests" if count > 0 else "Continuous (Ctrl+C to stop)"
    print(f"[*] Planned Transmissions: {target_desc}")
    print("=" * 70)

    conn_id = 0
    success_count = 0
    blocked_count = 0
    half_open_count = 0
    error_count = 0

    try:
        while True:
            conn_id += 1
            t_now = time.strftime("%H:%M:%S")

            if mode == "halfopen":
                status, latency, detail = send_half_open_probe(
                    server_ip, server_port, timeout=0.6, conn_id=conn_id
                )
                if status == "HALF_OPEN_SENT":
                    half_open_count += 1
                    print(f"[{t_now}] [HALF_OPEN] Probe #{conn_id:03d} -> SYN dispatched, ACK omitted ({latency:.1f}ms)")
                else:
                    error_count += 1
                    print(f"[{t_now}] [FAIL] Probe #{conn_id:03d} -> {status}: {detail}")

            else:
                # normal, attack, or reconnect mode
                status, latency, detail = send_single_connection(
                    server_ip, server_port, payload, timeout=2.0, conn_id=conn_id
                )

                if status == "SUCCESS":
                    success_count += 1
                    mode_tag = "RECONNECT" if mode == "reconnect" else "PASS"
                    print(f"[{t_now}] [{mode_tag}] Conn #{conn_id:03d} -> COMPLETED in {latency:.2f}ms | Response: {detail}")
                elif status == "DROPPED_OR_TIMEOUT":
                    blocked_count += 1
                    print(f"[{t_now}] [BLOCKED] Conn #{conn_id:03d} -> {detail} ({latency:.1f}ms)")
                else:
                    error_count += 1
                    print(f"[{t_now}] [FAIL] Conn #{conn_id:03d} -> Status: {status} | {detail}")

            if count > 0 and conn_id >= count:
                break

            time.sleep(interval)

    except KeyboardInterrupt:
        print("\n[*] Traffic generator stopped by user.")
    finally:
        print("\n" + "=" * 70)
        print("[*] EXECUTION SUMMARY:")
        print(f"    Total Transmissions:   {conn_id}")
        print(f"    Successful Echoes:     {success_count}")
        print(f"    Half-Open Incomplete:  {half_open_count}")
        print(f"    Blocked by Firewall:   {blocked_count}")
        print(f"    Errors/Refused:        {error_count}")
        print("=" * 70)


def main():
    cfg = load_config()
    parser = argparse.ArgumentParser(
        description="SDN Multi-Mode TCP Traffic Generator",
        allow_abbrev=False
    )
    parser.add_argument("--server-ip", default=cfg["server_ip"], help="Target server IPv4")
    parser.add_argument("--server-port", type=int, default=cfg["server_port"], help="Target server port")
    parser.add_argument("--mode", choices=["normal", "attack", "reconnect", "halfopen"], default="normal",
                        help="Traffic mode: normal, attack (SYN flood), reconnect (rapid cycling), halfopen (incomplete handshakes)")
    parser.add_argument("--rate", type=float, default=None, help="Connections/probes per second")
    parser.add_argument("--count", type=int, default=0, help="Total number of connections (0 = infinite)")
    parser.add_argument("--payload", default="SDN_PROBE", help="Echo payload string")
    args = parser.parse_args()

    run_traffic(
        server_ip=args.server_ip,
        server_port=args.server_port,
        mode=args.mode,
        rate=args.rate,
        count=args.count,
        payload=args.payload
    )


if __name__ == "__main__":
    main()
