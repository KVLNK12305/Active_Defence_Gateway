#!/usr/bin/env python3
"""Clean background launcher for Phase 3 Honeypot + Tarpit services inside Mininet host hp."""
import argparse
import signal
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "controller"))

from services.honeypot import HoneypotServer
from services.tarpit import TarpitServer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--ip", default="10.0.0.3")
    parser.add_argument("--hp-port", type=int, default=8080)
    parser.add_argument("--tarpit-ports", default="8888,8889,8890")
    parser.add_argument("--max-connections", type=int, default=50)
    parser.add_argument("--idle-timeout", type=float, default=10.0)
    parser.add_argument("--max-duration", type=float, default=30.0)
    parser.add_argument("--ready-file", default=None)
    args = parser.parse_args()

    import logging
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")

    hp = HoneypotServer(host=args.ip, port=args.hp_port)
    hp.start()
    tarpits = []
    for p_str in args.tarpit_ports.split(","):
        if p_str.strip():
            tp = TarpitServer(
                host=args.ip,
                port=int(p_str.strip()),
                max_connections=args.max_connections,
                idle_timeout=args.idle_timeout,
                max_duration=args.max_duration,
            )
            tp.start()
            tarpits.append(tp)

    if args.ready_file:
        Path(args.ready_file).write_text("ready\n")
    print(f"SERVICES READY ip={args.ip} hp={args.hp_port} tarpits={args.tarpit_ports}", flush=True)

    stop = False

    def _handle(_sig, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)

    while not stop:
        time.sleep(0.25)

    for tp in tarpits:
        tp.stop()
    hp.stop()


if __name__ == "__main__":
    main()
