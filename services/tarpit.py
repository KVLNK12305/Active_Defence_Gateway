"""
tarpit.py

Active Defense Gateway - Phase 3 Event-Driven TCP Tarpit Service
Holds suspicious / redirected connections open in a controlled manner using a single
non-blocking selectors (epoll/poll) loop, eliminating per-connection OS threads and
enforcing strict concurrency, idle timeout, and max duration limits without accept races.
"""

import logging
import selectors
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
    connections_peak_active: int = 0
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
            "connections_peak_active": self.connections_peak_active,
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


@dataclass
class _ClientState:
    sock: socket.socket
    addr: tuple
    start_time: float
    last_activity: float
    last_trickle: float
    trickle_idx: int = 0
    bytes_recv: int = 0
    bytes_sent: int = 0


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
        self._selector: Optional[selectors.BaseSelector] = None
        self._server_thread: Optional[threading.Thread] = None
        self._clients: Dict[int, _ClientState] = {}

    def start(self):
        """Starts the single-threaded event-driven TCP Tarpit listener."""
        self._stop_event.clear()
        self._clients.clear()
        self._selector = selectors.DefaultSelector()

        self._server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_sock.bind((self.host, self.port))
        self._server_sock.listen(max(512, min(self.max_connections * 2, 4096)))
        self._server_sock.setblocking(False)
        self._selector.register(self._server_sock, selectors.EVENT_READ, data="ACCEPT")

        self.port = self._server_sock.getsockname()[1]
        logger.info(
            "Tarpit server listening on %s:%s (max_conn=%s, idle=%ss, max_dur=%ss)",
            self.host, self.port, self.max_connections, self.idle_timeout, self.max_duration,
        )

        self._server_thread = threading.Thread(target=self._event_loop, daemon=True)
        self._server_thread.start()

    def stop(self):
        """Cleanly stops the tarpit listener and closes all active connection sockets."""
        self._stop_event.set()
        if self._server_thread and self._server_thread.is_alive():
            self._server_thread.join(timeout=2.0)
        if self._server_sock:
            try:
                self._server_sock.close()
            except Exception:
                pass
            self._server_sock = None
        if self._selector:
            try:
                self._selector.close()
            except Exception:
                pass
            self._selector = None
        logger.info("Tarpit server stopped.")

    def get_metrics(self) -> dict:
        with self._lock:
            return self.metrics.to_dict()

    def reset_metrics(self):
        with self._lock:
            active = len(self._clients)
            self.metrics = TarpitMetrics(
                connections_active=active,
                connections_peak_active=active,
            )

    def _accept_pending(self, now: float):
        assert self._server_sock is not None and self._selector is not None
        while not self._stop_event.is_set():
            try:
                client_sock, client_addr = self._server_sock.accept()
            except (BlockingIOError, InterruptedError):
                break
            except OSError:
                break

            with self._lock:
                if len(self._clients) >= self.max_connections:
                    self.metrics.connections_rejected_limit += 1
                    logger.warning(
                        "[TARPIT REJECT] Connection from %s:%s rejected: limit %s reached",
                        client_addr[0], client_addr[1], self.max_connections,
                    )
                    try:
                        client_sock.close()
                    except Exception:
                        pass
                    continue

                client_sock.setblocking(False)
                state = _ClientState(
                    sock=client_sock,
                    addr=client_addr,
                    start_time=now,
                    last_activity=now,
                    last_trickle=now,
                )
                if self.trickle_banner:
                    try:
                        sent = client_sock.send(self.trickle_banner[:1])
                        if sent > 0:
                            state.bytes_sent += sent
                            state.trickle_idx = 1
                    except (BlockingIOError, OSError):
                        pass

                fd = client_sock.fileno()
                self._clients[fd] = state
                self._selector.register(client_sock, selectors.EVENT_READ, data=fd)
                self.metrics.connections_accepted += 1
                self.metrics.connections_active = len(self._clients)
                if self.metrics.connections_active > self.metrics.connections_peak_active:
                    self.metrics.connections_peak_active = self.metrics.connections_active
                active_now = self.metrics.connections_active

            logger.info("[TARPIT ACCEPT] Connection from %s:%s (active: %s)", client_addr[0], client_addr[1], active_now)

    def _close_client(self, fd: int, reason: str, now: float):
        state = self._clients.pop(fd, None)
        if state is None:
            return
        if self._selector is not None:
            try:
                self._selector.unregister(state.sock)
            except Exception:
                pass
        try:
            state.sock.close()
        except Exception:
            pass

        hold_duration = max(0.0, now - state.start_time)
        with self._lock:
            self.metrics.connections_active = len(self._clients)
            self.metrics.total_bytes_received += state.bytes_recv
            self.metrics.total_bytes_sent += state.bytes_sent
            self.metrics.hold_durations_sec.append(hold_duration)
            if hold_duration >= 1.0:
                self.metrics.connections_held += 1
            if reason == "MAX_DURATION_EXPIRED":
                self.metrics.connections_duration_expired += 1
            elif reason == "IDLE_TIMEOUT":
                self.metrics.connections_timed_out += 1
            elif reason == "CLIENT_DISCONNECTED":
                self.metrics.connections_client_disconnected += 1

        logger.info(
            "[TARPIT CLOSED] %s:%s held for %.2fs, reason: %s, recv: %sB, sent: %sB",
            state.addr[0], state.addr[1], hold_duration, reason, state.bytes_recv, state.bytes_sent,
        )

    def _event_loop(self):
        assert self._selector is not None
        try:
            while not self._stop_event.is_set():
                try:
                    events = self._selector.select(timeout=0.1)
                except (OSError, ValueError):
                    break
                now = time.time()

                for key, _ in events:
                    if key.data == "ACCEPT":
                        self._accept_pending(now)
                    else:
                        fd = key.data
                        state = self._clients.get(fd)
                        if state is None:
                            continue
                        try:
                            data = state.sock.recv(4096)
                        except (BlockingIOError, InterruptedError):
                            continue
                        except OSError:
                            self._close_client(fd, "CLIENT_DISCONNECTED", now)
                            continue

                        if not data:
                            self._close_client(fd, "CLIENT_DISCONNECTED", now)
                            continue

                        state.bytes_recv += len(data)
                        state.last_activity = now
                        if self.echo_response:
                            resp = f"ACK_{self.port}:".encode() + data
                            try:
                                sent = state.sock.send(resp)
                                state.bytes_sent += sent
                            except (BlockingIOError, OSError):
                                self._close_client(fd, "CLIENT_DISCONNECTED", now)

                # Enforce duration, idle timeout, and slow banner trickle across active clients
                now = time.time()
                for fd in list(self._clients.keys()):
                    state = self._clients.get(fd)
                    if state is None:
                        continue
                    if (now - state.start_time) >= self.max_duration:
                        self._close_client(fd, "MAX_DURATION_EXPIRED", now)
                    elif (now - state.last_activity) >= self.idle_timeout:
                        self._close_client(fd, "IDLE_TIMEOUT", now)
                    elif (
                        self.trickle_banner
                        and state.trickle_idx < len(self.trickle_banner)
                        and (now - state.last_trickle) >= self.trickle_interval
                    ):
                        nxt = self.trickle_banner[state.trickle_idx : state.trickle_idx + 1]
                        try:
                            sent = state.sock.send(nxt)
                            if sent > 0:
                                state.bytes_sent += sent
                                state.trickle_idx += 1
                                state.last_trickle = now
                        except BlockingIOError:
                            pass
                        except OSError:
                            self._close_client(fd, "CLIENT_DISCONNECTED", now)
        finally:
            now = time.time()
            for fd in list(self._clients.keys()):
                self._close_client(fd, "SERVER_STOPPED", now)
