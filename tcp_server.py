#!/usr/bin/env python3
"""
tcp_server.py
Threaded TCP echo server for h1 in SDN Dynamic Firewall topology.
Listens for incoming client connections, echoes data back, and logs connection metrics.
"""

import socket
import threading
import argparse
import sys
import time
import os

try:
    import yaml
    HAVE_YAML = True
except ImportError:
    HAVE_YAML = False


def load_config(config_path="config.yaml"):
    """Load configuration with safe fallbacks."""
    defaults = {
        "host": "0.0.0.0",
        "port": 9999
    }
    if HAVE_YAML and os.path.exists(config_path):
        try:
            with open(config_path, "r") as f:
                cfg = yaml.safe_load(f)
                defaults["port"] = cfg.get("network", {}).get("server_port", 9999)
        except Exception as e:
            print(f"[WARN] Error loading {config_path}: {e}. Using defaults.")
    return defaults


class EchoClientHandler(threading.Thread):
    """Handles an individual client connection in a dedicated thread."""

    def __init__(self, client_sock, client_addr, client_id):
        super().__init__(daemon=True)
        self.sock = client_sock
        self.addr = client_addr
        self.client_id = client_id

    def run(self):
        src_ip, src_port = self.addr
        start_time = time.time()
        print(f"[+] [{time.strftime('%H:%M:%S')}] Connection #{self.client_id} ACCEPTED from {src_ip}:{src_port}")

        try:
            self.sock.settimeout(10.0)
            while True:
                data = self.sock.recv(4096)
                if not data:
                    break
                decoded = data.decode("utf-8", errors="replace").strip()
                print(f"    [#{self.client_id} {src_ip}:{src_port}] RECV: '{decoded}' ({len(data)} bytes)")
                
                # Echo response with timestamp acknowledgement
                ack_response = f"ECHO_ACK [{time.strftime('%H:%M:%S')}]: {decoded}\n"
                self.sock.sendall(ack_response.encode("utf-8"))
        except socket.timeout:
            print(f"    [#{self.client_id} {src_ip}:{src_port}] Socket timed out.")
        except ConnectionResetError:
            print(f"    [#{self.client_id} {src_ip}:{src_port}] Client reset connection.")
        except Exception as e:
            print(f"    [#{self.client_id} {src_ip}:{src_port}] Error: {e}")
        finally:
            self.sock.close()
            elapsed = time.time() - start_time
            print(f"[-] [{time.strftime('%H:%M:%S')}] Connection #{self.client_id} CLOSED ({src_ip}:{src_port}) - active {elapsed:.2f}s")


class ThreadedTCPServer:
    """Threaded TCP Server."""

    def __init__(self, host="0.0.0.0", port=9999):
        self.host = host
        self.port = port
        self.server_sock = None
        self.is_running = False
        self.conn_counter = 0

    def start(self):
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            self.server_sock.bind((self.host, self.port))
            self.server_sock.listen(128)
            self.is_running = True
            print("=" * 60)
            print(f"[*] SDN Target TCP Echo Server")
            print(f"[*] Listening on: {self.host}:{self.port}")
            print(f"[*] PID: {os.getpid()} | Press Ctrl+C to terminate.")
            print("=" * 60)

            while self.is_running:
                try:
                    client_sock, client_addr = self.server_sock.accept()
                    self.conn_counter += 1
                    handler = EchoClientHandler(client_sock, client_addr, self.conn_counter)
                    handler.start()
                except (socket.error, OSError):
                    if not self.is_running:
                        break
        except KeyboardInterrupt:
            print("\n[*] Server shutdown initiated by user (SIGINT)...")
        except Exception as e:
            print(f"[!] Server error: {e}")
        finally:
            self.stop()

    def stop(self):
        self.is_running = False
        if self.server_sock:
            try:
                self.server_sock.close()
            except Exception:
                pass
        print(f"[*] Server stopped. Total connections served: {self.conn_counter}")


def main():
    config = load_config()
    parser = argparse.ArgumentParser(
        description="SDN Project: Threaded TCP Server (h1)",
        allow_abbrev=False
    )
    parser.add_argument("--host", default="0.0.0.0", help=f"Host interface to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=config["port"], help=f"Port to bind (default: {config['port']})")
    args = parser.parse_args()

    server = ThreadedTCPServer(host=args.host, port=args.port)
    server.start()


if __name__ == "__main__":
    main()
