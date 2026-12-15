#!/usr/bin/env python3
"""
logger_service.py
Security Event Logger Service for SDN Dynamic Firewall.
Provides HTTP REST endpoints to ingest (POST /event) and query (GET /events)
security incidents and monitoring warnings.
Persists data dual-mode: SQLite database + JSON-Lines log.

Enhancements:
- Stores rule_name (SYN_RATE, RAPID_RECONNECT, HALF_OPEN, MONITOR)
- Records observed_value and limit for complete auditability
- Backward-compatible schema migration for existing databases
"""

import sys
import os
import time
import json
import sqlite3
import argparse
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
import threading

try:
    import yaml
    HAVE_YAML = True
except ImportError:
    HAVE_YAML = False


def load_config(config_path="config.yaml"):
    defaults = {
        "host": "0.0.0.0",
        "port": 8081,
        "db_path": "security_events.db",
        "jsonl_path": "security_events.jsonl"
    }
    if HAVE_YAML and os.path.exists(config_path):
        try:
            with open(config_path, "r") as f:
                cfg = yaml.safe_load(f)
                log_cfg = cfg.get("services", {}).get("logger", {})
                defaults["host"] = log_cfg.get("host", "0.0.0.0")
                defaults["port"] = log_cfg.get("port", 8081)
                defaults["db_path"] = log_cfg.get("db_path", "security_events.db")
                defaults["jsonl_path"] = log_cfg.get("jsonl_path", "security_events.jsonl")
        except Exception:
            pass
    return defaults


class EventStorage:
    """Thread-safe SQLite + JSONL dual-storage repository."""

    def __init__(self, db_path="security_events.db", jsonl_path="security_events.jsonl"):
        self.db_path = db_path
        self.jsonl_path = jsonl_path
        self.lock = threading.Lock()
        self._init_db()

    def _init_db(self):
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    epoch_time REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    rule_name TEXT DEFAULT '',
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER,
                    reason TEXT,
                    threshold INTEGER,
                    observed_value INTEGER DEFAULT 0,
                    limit_val INTEGER DEFAULT 0,
                    rule_id TEXT,
                    action TEXT DEFAULT '',
                    source TEXT DEFAULT '',
                    metadata TEXT
                )
            """)

            # Backward-compatible migrations for existing databases
            for col_def in [
                ("rule_name", "TEXT DEFAULT ''"),
                ("observed_value", "INTEGER DEFAULT 0"),
                ("limit_val", "INTEGER DEFAULT 0"),
                ("action", "TEXT DEFAULT ''"),
                ("source", "TEXT DEFAULT ''")
            ]:
                try:
                    cursor.execute(f"ALTER TABLE security_events ADD COLUMN {col_def[0]} {col_def[1]}")
                except sqlite3.OperationalError:
                    pass

            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_src_ip ON security_events(src_ip)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(event_type)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_rule ON security_events(rule_name)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_events_epoch ON security_events(epoch_time)")
            conn.commit()
            conn.close()

    def record_event(self, event_dict):
        """Persists event adhering to the unified SDN event schema."""
        now = time.time()
        iso_ts = event_dict.get("timestamp") or time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
        epoch = float(event_dict.get("epoch_time", now))
        event_type = event_dict.get("event_type", "UNKNOWN").upper()
        rule_name = str(event_dict.get("rule_name", "SYN_RATE"))
        src_ip = event_dict.get("src_ip", "0.0.0.0")
        dst_ip = event_dict.get("dst_ip", "0.0.0.0")
        dst_port = int(event_dict.get("dst_port", 0))
        reason = event_dict.get("reason", "")
        threshold = int(event_dict.get("threshold", 0))
        observed_value = int(event_dict.get("observed", event_dict.get("observed_value", event_dict.get("count", 0))))
        limit_val = int(event_dict.get("limit", event_dict.get("limit_val", threshold)))
        rule_id = str(event_dict.get("rule_id", ""))

        action = event_dict.get("action")
        if not action:
            if event_type == "BLOCK":
                action = "DROP"
            elif event_type in ["UNBLOCK", "AUTO_UNBLOCK", "MANUAL_UNBLOCK"]:
                action = "UNBLOCK"
            elif event_type == "LOSS_WARNING":
                action = "WARN"
            else:
                action = "FORWARD"

        rem_sec = event_dict.get("remaining_seconds")
        source = event_dict.get("source", "controller" if "AUTO" in event_type or event_type == "BLOCK" else "dashboard")

        meta = event_dict.get("metadata", {})
        if not isinstance(meta, dict):
            meta = {}
        meta_json = json.dumps(meta)

        clean_record = {
            "type": "security_event",
            "event_type": event_type,
            "timestamp": iso_ts,
            "epoch_time": epoch,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "rule_name": rule_name,
            "observed": observed_value,
            "observed_value": observed_value,
            "limit": limit_val,
            "action": action,
            "reason": reason,
            "threshold": threshold,
            "rule_id": rule_id,
            "remaining_seconds": rem_sec,
            "source": source,
            "metadata": meta
        }

        with self.lock:
            # 1. SQLite insert
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO security_events 
                (timestamp, epoch_time, event_type, rule_name, src_ip, dst_ip, dst_port, reason, threshold, observed_value, limit_val, rule_id, action, source, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (iso_ts, epoch, event_type, rule_name, src_ip, dst_ip, dst_port, reason, threshold, observed_value, limit_val, rule_id, action, source, meta_json))
            new_id = cursor.lastrowid
            conn.commit()
            conn.close()

            clean_record["id"] = new_id

            # 2. JSON-Lines append
            with open(self.jsonl_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(clean_record) + "\n")

        return clean_record

    def get_events(self, limit=100, event_type=None, src_ip=None, rule_name=None):
        """Queries stored events with optional filters adhering to the unified schema."""
        query = ("SELECT id, timestamp, epoch_time, event_type, rule_name, src_ip, dst_ip, dst_port, "
                 "reason, threshold, observed_value, limit_val, rule_id, action, source, metadata FROM security_events WHERE 1=1")
        params = []

        if event_type:
            query += " AND event_type = ?"
            params.append(event_type.upper())
        if src_ip:
            query += " AND src_ip = ?"
            params.append(src_ip)
        if rule_name:
            query += " AND rule_name = ?"
            params.append(rule_name.upper())

        query += " ORDER BY id DESC LIMIT ?"
        params.append(int(limit))

        with self.lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
            conn.close()

        events = []
        for r in rows:
            meta = {}
            if r[15]:
                try:
                    meta = json.loads(r[15])
                except Exception:
                    pass
            events.append({
                "id": r[0],
                "type": "security_event",
                "timestamp": r[1],
                "epoch_time": r[2],
                "event_type": r[3],
                "rule_name": r[4] or "SYN_RATE",
                "src_ip": r[5],
                "dst_ip": r[6],
                "dst_port": r[7],
                "reason": r[8],
                "threshold": r[9],
                "observed": r[10] or 0,
                "observed_value": r[10] or 0,
                "limit": r[11] or r[9],
                "rule_id": r[12],
                "action": r[13] or ("DROP" if r[3] == "BLOCK" else "UNBLOCK"),
                "source": r[14] or "controller",
                "remaining_seconds": meta.get("remaining_seconds"),
                "metadata": meta
            })
        return events

    def get_stats(self):
        """Calculates incident summary statistics."""
        with self.lock:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM security_events")
            total = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM security_events WHERE event_type = 'BLOCK'")
            blocks = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM security_events WHERE event_type IN ('UNBLOCK', 'AUTO_UNBLOCK', 'MANUAL_UNBLOCK')")
            unblocks = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM security_events WHERE event_type = 'AUTO_UNBLOCK'")
            auto_unblocks = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM security_events WHERE event_type = 'MANUAL_UNBLOCK'")
            manual_unblocks = cursor.fetchone()[0]
            conn.close()

            return {
                "total_events": total,
                "blocks": blocks,
                "unblocks": unblocks,
                "auto_unblocks": auto_unblocks,
                "manual_unblocks": manual_unblocks,
                "active_blocked_count": max(0, blocks - unblocks)
            }


class LoggerHTTPHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler for Security Logger REST Endpoints."""

    storage = None

    def _send_json(self, status_code, data):
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode("utf-8"))

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/events":
            limit = int(qs.get("limit", [100])[0])
            event_type = qs.get("type", [None])[0]
            src_ip = qs.get("src_ip", [None])[0]
            rule_name = qs.get("rule_name", [None])[0]

            events = self.storage.get_events(limit=limit, event_type=event_type, src_ip=src_ip, rule_name=rule_name)
            self._send_json(200, {
                "count": len(events),
                "events": events
            })
        elif path == "/health":
            self._send_json(200, {"status": "healthy", "service": "security_logger"})
        else:
            self._send_json(404, {"error": "Endpoint not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/event":
            content_len = int(self.headers.get("Content-Length", 0))
            if content_len == 0:
                self._send_json(400, {"error": "Missing JSON request body"})
                return

            body = self.rfile.read(content_len).decode("utf-8")
            try:
                event_data = json.loads(body)
            except Exception as e:
                self._send_json(400, {"error": f"Malformed JSON: {e}"})
                return

            saved = self.storage.record_event(event_data)
            self._send_json(201, {
                "status": "recorded",
                "event": saved
            })
        else:
            self._send_json(404, {"error": "Endpoint not found"})

    def log_message(self, format, *args):
        pass


def run_server(host="0.0.0.0", port=8081, db_path="security_events.db", jsonl_path="security_events.jsonl"):
    storage = EventStorage(db_path=db_path, jsonl_path=jsonl_path)
    LoggerHTTPHandler.storage = storage

    server_address = (host, port)
    httpd = HTTPServer(server_address, LoggerHTTPHandler)
    print("=" * 65)
    print(f"[*] Security Event Logger Service Active")
    print(f"[*] Ingest Target:   http://{host}:{port}/event")
    print(f"[*] Query Target:    http://{host}:{port}/events")
    print(f"[*] SQLite Database: {os.path.abspath(db_path)}")
    print(f"[*] JSON-Lines Log:  {os.path.abspath(jsonl_path)}")
    print("=" * 65)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Stopping Logger Service...")
    finally:
        httpd.server_close()
        print("[*] Logger Service stopped.")


def main():
    parser = argparse.ArgumentParser(
        description="SDN Security Event Logger Service",
        allow_abbrev=False
    )
    parser.add_argument("--host", default=None, help="Listen host")
    parser.add_argument("--port", type=int, default=None, help="Listen port")
    parser.add_argument("--db", default=None, help="SQLite DB path")
    parser.add_argument("--jsonl", default=None, help="JSONL log path")
    args = parser.parse_args()

    cfg = load_config()
    host = args.host or cfg["host"]
    port = args.port or cfg["port"]
    db_path = args.db or cfg["db_path"]
    jsonl_path = args.jsonl or cfg["jsonl_path"]

    run_server(host=host, port=port, db_path=db_path, jsonl_path=jsonl_path)


if __name__ == "__main__":
    main()
