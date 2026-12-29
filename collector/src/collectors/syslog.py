import socket
import re
import threading
import time
from datetime import datetime
from typing import Dict, Any, Optional, Callable

try:
    from .base_collector import BaseCollector
except (ImportError, ValueError):
    from base_collector import BaseCollector

class SyslogCollector(BaseCollector):
    """
    RFC 3164 Syslog server listening over UDP (default port 5140).
    Receives syslog events from Linux servers, firewalls, or test clients.
    """

    # RFC 3164 regex pattern: <PRI>TIMESTAMP HOSTNAME TAG: MESSAGE
    SYSLOG_REGEX = re.compile(
        r"^<(?P<priority>\d{1,3})>(?P<timestamp>[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(?P<hostname>\S+)\s+(?P<app>[\w\.\-]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
    )

    def __init__(self, host: str = "0.0.0.0", port: int = 5140, on_log_received: Optional[Callable[[Dict[str, Any]], None]] = None):
        self.host = host
        self.port = port
        self.on_log_received = on_log_received
        self.is_running = False
        self.sock = None
        self.server_thread = None
        self.buffer = []

    def parse_syslog(self, raw_data: str, client_ip: str) -> Dict[str, Any]:
        """Parses raw syslog line into structured fields."""
        match = self.SYSLOG_REGEX.match(raw_data.strip())
        if match:
            groups = match.groupdict()
            pri = int(groups.get("priority", 13))
            facility = pri >> 3
            severity = pri & 7

            return {
                "dataset": "syslog",
                "raw": raw_data,
                "client_ip": client_ip,
                "facility": facility,
                "severity": severity,
                "hostname": groups.get("hostname"),
                "app_name": groups.get("app"),
                "pid": groups.get("pid"),
                "message": groups.get("message"),
                "timestamp": groups.get("timestamp") or datetime.utcnow().isoformat()
            }
        else:
            # Fallback for non-standard syslog formats
            return {
                "dataset": "syslog",
                "raw": raw_data,
                "client_ip": client_ip,
                "message": raw_data.strip(),
                "timestamp": datetime.utcnow().isoformat()
            }

    def start_server(self):
        """Starts UDP syslog listening in a background thread."""
        self.is_running = True
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((self.host, self.port))
        print(f"[INFO] Syslog UDP Server listening on {self.host}:{self.port}...")

        def listen_loop():
            while self.is_running:
                try:
                    data, addr = self.sock.recvfrom(4096)
                    message_str = data.decode("utf-8", errors="replace")
                    parsed = self.parse_syslog(message_str, addr[0])
                    self.buffer.append(parsed)

                    if self.on_log_received:
                        self.on_log_received(parsed)
                except Exception as e:
                    if self.is_running:
                        print(f"[WARN] Error receiving syslog packet: {e}")
                    break

        self.server_thread = threading.Thread(target=listen_loop, daemon=True)
        self.server_thread.start()

    def stop_server(self):
        """Stops the UDP syslog server."""
        self.is_running = False
        if self.sock:
            self.sock.close()
        print("[INFO] Syslog server stopped.")

    def collect(self):
        """Collects buffered messages and flushes the buffer."""
        collected = list(self.buffer)
        self.buffer.clear()
        return collected

    @staticmethod
    def send_test_message(target_host: str = "127.0.0.1", target_port: int = 5140, message: Optional[str] = None):
        """Utility to send a test RFC 3164 syslog packet."""
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if not message:
            message = "<34>Oct 17 18:25:00 ubuntu-server sshd[4128]: Failed password for invalid user admin from 192.168.1.105 port 52311 ssh2"
        client.sendto(message.encode("utf-8"), (target_host, target_port))
        client.close()

if __name__ == "__main__":
    def log_handler(log_entry):
        print(f"[RECEIVED] App: {log_entry.get('app_name')} | Host: {log_entry.get('hostname')} | Msg: {log_entry.get('message')}")

    server = SyslogCollector(port=5140, on_log_received=log_handler)
    server.start_server()

    print("[TEST] Sending test syslog packet...")
    time.sleep(0.5)
    SyslogCollector.send_test_message(target_port=5140)
    time.sleep(1)

    logs = server.collect()
    print(f"[OK] SyslogCollector successfully received and parsed {len(logs)} message(s).")
    server.stop_server()
