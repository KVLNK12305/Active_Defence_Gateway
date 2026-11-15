#!/usr/bin/env python3
"""Standalone concurrent client benchmark / validation helper.

Generates multiple simultaneous connections to target, reads initial banner,
and returns structured JSON metrics.
"""
import argparse
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor


def probe_single(target_ip: str, target_port: int, timeout: float = 3.0) -> dict:
    t0 = time.time()
    try:
        s = socket.create_connection((target_ip, target_port), timeout=timeout)
        s_ip, s_port = s.getsockname()
        p_ip, p_port = s.getpeername()
        s.settimeout(timeout)
        data = s.recv(1024)
        s.close()
        return {
            "success": True,
            "src": f"{s_ip}:{s_port}",
            "peer": f"{p_ip}:{p_port}",
            "banner": data[:20].decode("utf-8", errors="replace"),
            "latency_ms": round((time.time() - t0) * 1000.0, 2),
        }
    except Exception as e:
        return {"success": False, "error": str(e), "latency_ms": round((time.time() - t0) * 1000.0, 2)}


def main():
    parser = argparse.ArgumentParser(description="Concurrent TCP Client Prober")
    parser.add_argument("--target", default="10.0.0.1", help="Target IP")
    parser.add_argument("--port", type=int, default=80, help="Target Port")
    parser.add_argument("--concurrency", type=int, default=5, help="Number of concurrent clients")
    parser.add_argument("--timeout", type=float, default=3.0, help="Socket timeout seconds")
    args = parser.parse_args()

    with ThreadPoolExecutor(max_workers=args.concurrency) as ex:
        futures = [ex.submit(probe_single, args.target, args.port, args.timeout) for _ in range(args.concurrency)]
        results = [f.result() for f in futures]

    successes = sum(1 for r in results if r["success"])
    output = {
        "total": len(results),
        "success": successes,
        "failed": len(results) - successes,
        "target": f"{args.target}:{args.port}",
        "details": results,
    }
    print(json.dumps(output))
    sys.exit(0 if successes == len(results) else 1)


if __name__ == "__main__":
    main()
