#!/usr/bin/env python3
"""
test_tarpit.py

Unit tests for Phase 3 TCP Tarpit service (services/tarpit.py).
Validates connection holding, idle timeout, max duration expiration,
concurrency limits, client disconnect, and metrics collection.
"""

import os
import socket
import sys
import time
import unittest

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from services.tarpit import TarpitServer


class TestTarpitServer(unittest.TestCase):
    def test_connection_accepted_and_held(self):
        # Ephemeral port, short hold
        server = TarpitServer(host="127.0.0.1", port=0, idle_timeout=3.0, max_duration=3.0)
        server.start()
        try:
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.connect(("127.0.0.1", server.port))
            time.sleep(1.2)  # Hold beyond 1.0s threshold
            client.close()
            time.sleep(0.3)

            metrics = server.get_metrics()
            self.assertEqual(metrics["connections_accepted"], 1)
            self.assertEqual(metrics["connections_held"], 1)
            self.assertEqual(metrics["connections_client_disconnected"], 1)
            self.assertGreater(metrics["avg_hold_duration_sec"], 1.0)
        finally:
            server.stop()

    def test_idle_timeout_expiration(self):
        server = TarpitServer(host="127.0.0.1", port=0, idle_timeout=1.0, max_duration=5.0, trickle_banner=b"")
        server.start()
        try:
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.connect(("127.0.0.1", server.port))
            # Stay completely silent for > 1.0s
            time.sleep(1.4)
            # Try to read: server should have closed connection
            data = client.recv(1024)
            self.assertEqual(data, b"")  # EOF from server
            client.close()

            metrics = server.get_metrics()
            self.assertEqual(metrics["connections_timed_out"], 1)
        finally:
            server.stop()

    def test_max_duration_expiration(self):
        server = TarpitServer(host="127.0.0.1", port=0, idle_timeout=2.0, max_duration=1.5)
        server.start()
        try:
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            client.connect(("127.0.0.1", server.port))
            # Send periodic heartbeats every 0.4s to prevent idle timeout
            for _ in range(4):
                time.sleep(0.4)
                try:
                    client.sendall(b"ping")
                except Exception:
                    break
            time.sleep(0.2)
            client.close()

            metrics = server.get_metrics()
            self.assertEqual(metrics["connections_duration_expired"], 1)
        finally:
            server.stop()

    def test_max_connections_limit_rejection(self):
        server = TarpitServer(host="127.0.0.1", port=0, max_connections=2, idle_timeout=5.0, max_duration=5.0)
        server.start()
        clients = []
        try:
            # Connect 2 clients (allowed)
            c1 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c1.connect(("127.0.0.1", server.port))
            clients.append(c1)

            c2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c2.connect(("127.0.0.1", server.port))
            clients.append(c2)
            time.sleep(0.2)

            # Connect 3rd client (must be rejected)
            c3 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            c3.connect(("127.0.0.1", server.port))
            # c3 should be closed immediately by server
            time.sleep(0.3)
            data = c3.recv(1024)
            self.assertEqual(data, b"")  # Immediate close
            c3.close()

            metrics = server.get_metrics()
            self.assertEqual(metrics["connections_accepted"], 2)
            self.assertEqual(metrics["connections_rejected_limit"], 1)
        finally:
            for c in clients:
                try:
                    c.close()
                except Exception:
                    pass
            server.stop()

    def test_metrics_fields_completeness(self):
        server = TarpitServer(host="127.0.0.1", port=0)
        metrics = server.get_metrics()
        required_keys = [
            "connections_accepted", "connections_active", "connections_held",
            "connections_timed_out", "connections_duration_expired",
            "connections_client_disconnected", "connections_rejected_limit",
            "total_bytes_received", "total_bytes_sent", "avg_hold_duration_sec"
        ]
        for k in required_keys:
            self.assertIn(k, metrics, f"Metric key '{k}' must be present")


if __name__ == '__main__':
    unittest.main()
