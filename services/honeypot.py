"""
honeypot.py

Active Defense Gateway - Phase 3 HTTP / TCP Honeypot Service
Captures, logs, and responds to redirected attacker requests with deceptive server banners.
Used alongside the Tarpit to capture attack payloads and verify transparent redirection.
"""

import logging
import socket
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import List, Optional

MAX_BODY_CAPTURE_BYTES = 65536

logger = logging.getLogger("ADG-Honeypot")


@dataclass
class HoneypotRequest:
    timestamp: float
    client_ip: str
    client_port: int
    method: str
    path: str
    headers: dict
    body: bytes


class HoneypotHandler(BaseHTTPRequestHandler):
    def version_string(self):
        return self.server.server_banner

    def log_message(self, format, *args):
        logger.info("[HONEYPOT HTTP] %s - - [%s] %s", self.address_string(), self.log_date_time_string(), format % args)

    def do_GET(self):
        self._record_request("GET")
        self._send_deceptive_response()

    def do_POST(self):
        content_len = min(max(0, int(self.headers.get("Content-Length", 0))), MAX_BODY_CAPTURE_BYTES)
        body = self.rfile.read(content_len) if content_len > 0 else b""
        self._record_request("POST", body=body)
        self._send_deceptive_response()

    def do_HEAD(self):
        self._record_request("HEAD")
        self._send_deceptive_response(include_body=False)

    def _record_request(self, method: str, body: bytes = b""):
        req = HoneypotRequest(
            timestamp=time.time(),
            client_ip=self.client_address[0],
            client_port=self.client_address[1],
            method=method,
            path=self.path,
            headers=dict(self.headers),
            body=body,
        )
        with self.server._log_lock:
            self.server.requests_log.append(req)
        logger.warning("[HONEYPOT CAPTURE] Method=%s Path=%s from %s:%s",
                       method, self.path, self.client_address[0], self.client_address[1])

    def _send_deceptive_response(self, include_body: bool = True):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        body_content = b"<html><body><h1>Internal Production Portal</h1><p>Authorized access only.</p></body></html>"
        self.send_header("Content-Length", str(len(body_content)))
        self.end_headers()
        if include_body:
            self.wfile.write(body_content)


class DeceptionHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 256

    def __init__(self, server_address, RequestHandlerClass, server_banner: str = "Apache/2.4.58 (Ubuntu)"):
        super().__init__(server_address, RequestHandlerClass)
        self.requests_log: List[HoneypotRequest] = []
        self._log_lock = threading.Lock()
        self.server_banner = server_banner


class HoneypotServer:
    def __init__(self, host: str = "0.0.0.0", port: int = 8080, server_banner: str = "Apache/2.4.58 (Ubuntu)"):
        self.host = host
        self.port = port
        self.server_banner = server_banner
        self._httpd: Optional[DeceptionHTTPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self):
        self._httpd = DeceptionHTTPServer((self.host, self.port), HoneypotHandler, server_banner=self.server_banner)
        self.port = self._httpd.server_port
        logger.info("Honeypot HTTP server listening on %s:%s", self.host, self.port)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self):
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        logger.info("Honeypot HTTP server stopped.")

    def get_requests(self) -> List[HoneypotRequest]:
        return self._httpd.requests_log if self._httpd else []

    def clear_requests(self):
        if self._httpd:
            self._httpd.requests_log.clear()
