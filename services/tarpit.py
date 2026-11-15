"""
tarpit.py

Active Defense Gateway - Phase 3 Lightweight TCP Tarpit Service
Holds suspicious / redirected connections open in a controlled manner,
consuming attacker time and socket resources while enforcing strict concurrency,
idle timeout, and duration limits.
"""

import logging
import select
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

logger = logging.getLogger("ADG-Tarpit")


@dataclass
class TarpitMetrics:
    connections_accepted: int = 0
    connections_active: int = 0
    connections_held: int = 0
    connections_timed_out: int = 0
    connections_duration_expired: int = 0
    connections_client_disconnected: int = 0
    connections_rejected_limit: int = 0
    total_bytes_received: int = 0
    total_bytes_sent: int = 0
    hold_durations_sec: List[float] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "connections_accepted": self.connections_accepted,
            "connections_active": self.connections_active,
            "connections_held": self.connections_held,
            "connections_timed_out": self.connections_timed_out,
            "connections_duration_expired": self.connections_duration_expired,
            "connections_client_disconnected": self.connections_client_disconnected,
            "connections_rejected_limit": self.connections_rejected_limit,
            "total_bytes_received": self.total_bytes_received,
            "total_bytes_sent": self.total_bytes_sent,
            "avg_hold_duration_sec": (
                sum(self.hold_durations_sec) / len(self.hold_durations_sec)
                if self.hold_durations_sec
                else 0.0
            ),
        }


class TarpitServer:
    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8888,
        max_connections: int = 50,
        idle_timeout: float = 5.0,
        max_duration: float = 15.0,
        trickle_interval: float = 2.0,
        trickle_banner: bytes = b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n",
        echo_response: bool = True,
    ):
        self.host = host
        self.port = port
        self.max_connections = max_connections
        self.idle_timeout = idle_timeout
        self.max_duration = max_duration
        self.trickle_interval = trickle_interval
        self.trickle_banner = trickle_banner
        self.echo_response = echo_response

        self.metrics = TarpitMetrics()
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._server_sock: Optional[socket.socket] = None
        self._server_thread: Optional[threading.Thread] = None
        self._client_threads: List[threading.Thread] = []

    def start(self):
        """Starts the TCP Tarpit server listener in a background thread."""
        self._stop_event.clear()
        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.host, self.port))
        self._server_sock.listen(128)
        self._server_sock.settimeout(0.5)

        # Get actual bound port if port was 0 (ephemeral for tests)
        self.port = self._server_sock.getsockname()[1]
        logger.info("Tarpit server listening on %s:%s (max_conn=%s, idle=%ss, max_dur=%ss)",
                    self.host, self.port, self.max_connections, self.idle_timeout, self.max_duration)

        self._server_thread = threading.Thread(target=self._listen_loop, daemon=True)
        self._server_thread.start()

    def stop(self):
        """Cleanly stops the tarpit listener and closes all active connection sockets."""
        self._stop_event.set()
        if self._server_sock:
            try:
                self._server_sock.close()
            except Exception:
                pass
        if self._server_thread and self._server_thread.is_alive():
            self._server_thread.join(timeout=2.0)
        logger.info("Tarpit server stopped.")

    def get_metrics(self) -> dict:
        with self._lock:
            return self.metrics.to_dict()

    def reset_metrics(self):
        with self._lock:
            self.metrics = TarpitMetrics()

    def _listen_loop(self):
        while not self._stop_event.is_set():
            try:
                client_sock, client_addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            with self._lock:
                if self.metrics.connections_active >= self.max_connections:
                    self.metrics.connections_rejected_limit += 1
                    logger.warning("[TARPIT REJECT] Connection from %s:%s rejected: limit %s reached",
                                   client_addr[0], client_addr[1], self.max_connections)
                    try:
                        client_sock.close()
                    except Exception:
                        pass
                    continue

                self.metrics.connections_accepted += 1
                self.metrics.connections_active += 1

            logger.info("[TARPIT ACCEPT] Connection from %s:%s (active: %s)",
                        client_addr[0], client_addr[1], self.metrics.connections_active)

            t = threading.Thread(target=self._handle_client, args=(client_sock, client_addr), daemon=True)
            t.start()
            self._client_threads.append(t)

    def _handle_client(self, client_sock: socket.socket, client_addr: tuple):
        start_time = time.time()
        last_activity = start_time
        termination_reason = "MAX_DURATION_EXPIRED"
        bytes_recv = 0
        bytes_sent = 0

        client_sock.setblocking(False)

        # Initial slow banner if configured
        if self.trickle_banner:
            try:
                client_sock.sendall(self.trickle_banner[:1])
                bytes_sent += 1
            except Exception:
                pass

        trickle_idx = 1
        last_trickle = time.time()

        try:
            while not self._stop_event.is_set():
                now = time.time()
                elapsed = now - start_time

                if elapsed >= self.max_duration:
                    termination_reason = "MAX_DURATION_EXPIRED"
                    break

                if (now - last_activity) >= self.idle_timeout:
                    termination_reason = "IDLE_TIMEOUT"
                    break

                # Sleep / select briefly
                r, _, _ = select.select([client_sock], [], [], 0.2)
                if r:
                    try:
                        data = client_sock.recv(1024)
                        if not data:
                            termination_reason = "CLIENT_DISCONNECTED"
                            break
                        bytes_recv += len(data)
                        last_activity = time.time()
                        if self.echo_response:
                            resp = f"ACK_{self.port}:".encode() + data
                            client_sock.sendall(resp)
                            bytes_sent += len(resp)
                    except (BlockingIOError, InterruptedError):
                        pass
                    except (ConnectionResetError, BrokenPipeError):
                        termination_reason = "CLIENT_DISCONNECTED"
                        break

                # Optional slow trickle (1 byte per interval) to hold TCP window active
                if self.trickle_banner and (time.time() - last_trickle) >= self.trickle_interval:
                    if trickle_idx < len(self.trickle_banner):
                        try:
                            client_sock.sendall(self.trickle_banner[trickle_idx : trickle_idx + 1])
                            bytes_sent += 1
                            trickle_idx += 1
                            last_trickle = time.time()
                        except Exception:
                            termination_reason = "CLIENT_DISCONNECTED"
                            break

        finally:
            hold_duration = time.time() - start_time
            try:
                client_sock.close()
            except Exception:
                pass

            with self._lock:
                self.metrics.connections_active = max(0, self.metrics.connections_active - 1)
                self.metrics.total_bytes_received += bytes_recv
                self.metrics.total_bytes_sent += bytes_sent
                self.metrics.hold_durations_sec.append(hold_duration)

                if hold_duration >= 1.0:
                    self.metrics.connections_held += 1

                if termination_reason == "MAX_DURATION_EXPIRED":
                    self.metrics.connections_duration_expired += 1
                elif termination_reason == "IDLE_TIMEOUT":
                    self.metrics.connections_timed_out += 1
                elif termination_reason == "CLIENT_DISCONNECTED":
                    self.metrics.connections_client_disconnected += 1

            logger.info("[TARPIT CLOSED] %s:%s held for %.2fs, reason: %s, recv: %sB, sent: %sB",
                        client_addr[0], client_addr[1], hold_duration, termination_reason, bytes_recv, bytes_sent)
