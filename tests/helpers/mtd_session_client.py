#!/usr/bin/env python3
"""Standalone MTD session verification helper.

Manages persistent session C1 across rotation and post-rotation session C2,
verifying bidirectional application payload transmission and endpoint responses.
"""
import argparse
import json
import socket
import sys
import time
from pathlib import Path


def run_c1(target_ip: str, target_port: int, rendezvous_file: Path, trigger_file: Path, timeout: float = 15.0) -> dict:
    s = socket.create_connection((target_ip, target_port), timeout=5.0)
    s_ip, s_port = s.getsockname()
    p_ip, p_port = s.getpeername()

    # Read initial trickle banner byte(s)
    s.settimeout(3.0)
    initial_data = b""
    try:
        initial_data = s.recv(64)
    except socket.timeout:
        pass

    # Record learned client port so test harness registers it with MTDManager
    rendezvous_file.write_text(f"{s_port}\n")

    # Await signal indicating MTD target rotation has executed
    t0 = time.time()
    while not trigger_file.exists():
        time.sleep(0.05)
        if time.time() - t0 > timeout:
            s.close()
            return {"session": "C1", "success": False, "error": "Timed out waiting for rotation trigger"}

    # Transmit application payload on persistent session C1 AFTER rotation
    payload = b"PAYLOAD_FROM_C1\n"
    s.sendall(payload)

    # Read application response from Target 1 (port 8888)
    response = b""
    s.settimeout(5.0)
    t_end = time.time() + 5.0
    try:
        while time.time() < t_end:
            try:
                chunk = s.recv(1024)
                if not chunk:
                    break
                response += chunk
                if b"ACK_" in response:
                    break
            except socket.timeout:
                break
    finally:
        s.close()

    resp_str = response.decode("utf-8", errors="replace").strip()
    # Target 1 (port 8888) returns ACK_8888; client peer remains 10.0.0.1:80
    success = "ACK_8888" in resp_str and p_ip == target_ip and p_port == target_port
    return {
        "session": "C1",
        "client_port": s_port,
        "peer": f"{p_ip}:{p_port}",
        "initial_banner": initial_data[:15].decode("utf-8", errors="replace"),
        "payload_sent": payload.decode().strip(),
        "response_received": resp_str,
        "success": success,
    }


def run_c2(target_ip: str, target_port: int) -> dict:
    s = socket.create_connection((target_ip, target_port), timeout=5.0)
    s_ip, s_port = s.getsockname()
    p_ip, p_port = s.getpeername()

    s.settimeout(3.0)
    initial_data = b""
    try:
        initial_data = s.recv(64)
    except socket.timeout:
        pass

    # Transmit application payload on newly initiated session C2
    payload = b"PAYLOAD_FROM_C2\n"
    s.sendall(payload)

    # Read application response from Target 2 (port 8889)
    response = b""
    s.settimeout(5.0)
    t_end = time.time() + 5.0
    try:
        while time.time() < t_end:
            try:
                chunk = s.recv(1024)
                if not chunk:
                    break
                response += chunk
                if b"ACK_" in response:
                    break
            except socket.timeout:
                break
    finally:
        s.close()

    resp_str = response.decode("utf-8", errors="replace").strip()
    # Target 2 (port 8889) returns ACK_8889; client peer remains 10.0.0.1:80
    success = "ACK_8889" in resp_str and p_ip == target_ip and p_port == target_port
    return {
        "session": "C2",
        "client_port": s_port,
        "peer": f"{p_ip}:{p_port}",
        "initial_banner": initial_data[:15].decode("utf-8", errors="replace"),
        "payload_sent": payload.decode().strip(),
        "response_received": resp_str,
        "success": success,
    }


def main():
    parser = argparse.ArgumentParser(description="MTD Session Client Helper")
    parser.add_argument("--mode", choices=["c1", "c2"], required=True, help="Session mode")
    parser.add_argument("--target", default="10.0.0.1", help="Target IP")
    parser.add_argument("--port", type=int, default=80, help="Target Port")
    parser.add_argument("--rendezvous", default="/tmp/adg_c1_port.txt", help="C1 port rendezvous path")
    parser.add_argument("--trigger", default="/tmp/adg_c1_trigger.txt", help="C1 rotation trigger path")
    args = parser.parse_args()

    if args.mode == "c1":
        res = run_c1(args.target, args.port, Path(args.rendezvous), Path(args.trigger))
    else:
        res = run_c2(args.target, args.port)

    print(json.dumps(res))
    sys.exit(0 if res.get("success") else 1)


if __name__ == "__main__":
    main()
