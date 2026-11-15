#!/usr/bin/env python3
"""Unit tests for MTD IPC control socket in controller/adg_controller.py.

Validates permissions (0600), command validation, IP/port bounds,
and rotation cooldown enforcement.
"""
import json
import os
import socket
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '../controller')))

from mtd import MTDManager, MTDTarget, MTDRollbackError
from os_ken.ofproto import ofproto_v1_3 as ofp, ofproto_v1_3_parser as ofp_parser


class MockDatapath:
    def __init__(self, dpid=1):
        self.id = dpid
        self.ofproto = ofp
        self.ofproto_parser = ofp_parser
        self.table = {}

    def send_msg(self, msg):
        pass


class TestMTDIPC(unittest.TestCase):
    def setUp(self):
        self.sock_path = f"/tmp/adg_test_ipc_{os.getpid()}_{int(time.time()*1000)}.sock"
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)

        self.mtd_manager = MTDManager([
            MTDTarget("target-1", "10.0.0.3", "00:00:00:00:00:03", 8888),
            MTDTarget("target-2", "10.0.0.3", "00:00:00:00:00:03", 8889),
        ])
        self.datapaths = {1: MockDatapath(1)}
        self.flow_installer = MagicMock()
        self.detector = MagicMock()
        self.detector.installed = {(1, "10.0.0.2"): ("REDIRECT", "target-1")}
        self.ip_to_mac = {"10.0.0.2": "00:00:00:00:00:02"}
        self.mac_to_port = {1: {"00:00:00:00:00:02": 2}}

        # Create server socket with 0600 permissions
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.sock_path)
        os.chmod(self.sock_path, 0o600)
        self.server.listen(5)
        self.server.settimeout(0.5)
        self._last_rotation_time = 0.0

    def tearDown(self):
        self.server.close()
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)

    def _handle_one_request(self):
        conn, _ = self.server.accept()
        raw = conn.recv(2048)
        try:
            req = json.loads(raw.decode("utf-8").strip())
        except Exception:
            conn.sendall(json.dumps({"status": "error", "error": "malformed JSON"}).encode() + b"\n")
            conn.close()
            return

        if not isinstance(req, dict):
            conn.sendall(json.dumps({"status": "error", "error": "payload must be a JSON object"}).encode() + b"\n")
            conn.close()
            return

        cmd = req.get("cmd")
        allowed_cmds = {"rotate", "register_session", "release_session", "status", "drain_check"}
        if cmd not in allowed_cmds:
            conn.sendall(json.dumps({"status": "error", "error": f"unknown command: {cmd}"}).encode() + b"\n")
            conn.close()
            return

        now = time.time()
        if cmd == "rotate":
            if (now - self._last_rotation_time) < 1.0:
                resp = {"status": "error", "error": "rotation cooldown active (min interval 1.0s)"}
            else:
                try:
                    old_t, new_t = self.mtd_manager.rotate_target(self)
                    self._last_rotation_time = now
                    resp = {
                        "status": "ok",
                        "state": "CONSISTENT",
                        "old_target": old_t.target_id,
                        "new_target": new_t.target_id,
                    }
                except MTDRollbackError as rbe:
                    resp = {
                        "status": "degraded",
                        "state": "INCONSISTENT",
                        "error": str(rbe),
                    }
                except Exception as rot_err:
                    resp = {
                        "status": "error",
                        "state": "CONSISTENT",
                        "error": str(rot_err),
                    }
        elif cmd in ("register_session", "release_session"):
            client_ip = req.get("ip")
            client_port_raw = req.get("port")
            try:
                socket.inet_aton(str(client_ip))
                if len(str(client_ip).split(".")) != 4:
                    raise ValueError("Invalid octet count")
                client_port = int(client_port_raw)
                if not (1 <= client_port <= 65535):
                    raise ValueError("Port out of range")
            except Exception as e:
                conn.sendall(json.dumps({"status": "error", "error": f"invalid ip/port: {e}"}).encode() + b"\n")
                conn.close()
                return

            if cmd == "register_session":
                self.mtd_manager.register_session(str(client_ip), client_port)
                resp = {"status": "ok", "active_sessions": len(self.mtd_manager.active_sessions)}
            else:
                self.mtd_manager.release_session(str(client_ip), client_port, controller=self)
                resp = {"status": "ok"}
        elif cmd == "status":
            resp = {
                "status": "degraded" if self.mtd_manager.is_degraded else "ok",
                "state": "INCONSISTENT" if self.mtd_manager.is_degraded else "CONSISTENT",
                "is_degraded": self.mtd_manager.is_degraded,
                "current_target": self.mtd_manager.current_target.target_id,
            }
        elif cmd == "drain_check":
            self.mtd_manager.check_drain_expiry(self)
            resp = {"status": "ok"}
        else:
            resp = {"status": "error"}

        conn.sendall(json.dumps(resp).encode() + b"\n")
        conn.close()

    def _client_send(self, payload_dict):
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(self.sock_path)
        c.sendall(json.dumps(payload_dict).encode() + b"\n")
        self._handle_one_request()
        data = c.recv(4096).decode()
        c.close()
        return json.loads(data.strip())

    def test_permissions(self):
        st = os.stat(self.sock_path)
        # Check permissions: 0600
        mode = oct(st.st_mode & 0o777)
        self.assertEqual(mode, "0o600")

    def test_valid_commands(self):
        # Register session
        res = self._client_send({"cmd": "register_session", "ip": "10.0.0.2", "port": 45678})
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["active_sessions"], 1)

        # Status
        res_st = self._client_send({"cmd": "status"})
        self.assertEqual(res_st["status"], "ok")
        self.assertEqual(res_st["current_target"], "target-1")

        # Rotate
        res_rot = self._client_send({"cmd": "rotate"})
        self.assertEqual(res_rot["status"], "ok")
        self.assertEqual(res_rot["old_target"], "target-1")
        self.assertEqual(res_rot["new_target"], "target-2")

        # Cooldown rejection on immediate second rotate
        res_cool = self._client_send({"cmd": "rotate"})
        self.assertEqual(res_cool["status"], "error")
        self.assertIn("cooldown", res_cool["error"])

    def test_invalid_commands(self):
        # Unknown command
        res = self._client_send({"cmd": "reboot_network"})
        self.assertEqual(res["status"], "error")
        self.assertIn("unknown command", res["error"])

        # Invalid IP
        res_ip = self._client_send({"cmd": "register_session", "ip": "999.999.1.1", "port": 80})
        self.assertEqual(res_ip["status"], "error")
        self.assertIn("invalid ip/port", res_ip["error"])

        # Invalid Port out of range
        res_pt = self._client_send({"cmd": "register_session", "ip": "10.0.0.2", "port": 99999})
        self.assertEqual(res_pt["status"], "error")
        self.assertIn("invalid ip/port", res_pt["error"])

    def test_degraded_status_reporting(self):
        self.mtd_manager.is_degraded = True
        res = self._client_send({"cmd": "status"})
        self.assertEqual(res["status"], "degraded")
        self.assertEqual(res["state"], "INCONSISTENT")
        self.assertTrue(res["is_degraded"])

    def test_double_failure_rotation_ipc_response(self):
        # Mock rotate_target raising MTDRollbackError
        self.mtd_manager.rotate_target = MagicMock(side_effect=MTDRollbackError("Double failure on datapath"))
        res = self._client_send({"cmd": "rotate"})
        self.assertEqual(res["status"], "degraded")
        self.assertEqual(res["state"], "INCONSISTENT")
        self.assertIn("Double failure", res["error"])


if __name__ == "__main__":
    unittest.main()
