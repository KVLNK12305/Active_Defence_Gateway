#!/usr/bin/env python3
"""Standalone HTTP Honeypot probe helper.

Sends HTTP GET to the deception service and validates HTTP status,
deceptive headers, and HTML payload.
"""
import argparse
import json
import sys
import urllib.request


def probe_honeypot(url: str, timeout: float = 3.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "SecurityScanner/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            server_hdr = resp.headers.get("Server", "")
            powered_by = resp.headers.get("X-Powered-By", "")
            body = resp.read().decode("utf-8", errors="replace")
            success = status == 200 and "Apache" in server_hdr and "Production Portal" in body
            return {
                "success": success,
                "status": status,
                "server": server_hdr,
                "powered_by": powered_by,
                "body_snippet": body[:50],
            }
    except Exception as e:
        return {"success": False, "error": str(e)}


def main():
    parser = argparse.ArgumentParser(description="Honeypot HTTP Prober")
    parser.add_argument("--url", default="http://10.0.0.3:8080/", help="Honeypot target URL")
    parser.add_argument("--timeout", type=float, default=3.0, help="HTTP timeout seconds")
    args = parser.parse_args()

    res = probe_honeypot(args.url, args.timeout)
    print(json.dumps(res))
    sys.exit(0 if res["success"] else 1)


if __name__ == "__main__":
    main()
