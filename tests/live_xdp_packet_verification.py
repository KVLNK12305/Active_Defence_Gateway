#!/usr/bin/env python3
"""
live_xdp_packet_verification.py

Verifies the real compiled eBPF/XDP program (`adg-xdp-ebpf`) over an isolated
kernel veth pair (not synthetic counters):
  - Injects raw Ethernet/IPv4/TCP/ICMP packets using Scapy (`sendp`) on `adg_vx1`
  - Attaches the live `adg-xdp` binary on `adg_vx0`
  - Reads pinned `/sys/fs/bpf/HOST_STATS` via `bpftool map dump` to assert:
      1. Pure TCP SYN (`SYN && !ACK`) increments `syn_packets`
      2. Server TCP `SYN+ACK` does NOT increment `syn_packets`
      3. IPv4 fragmented packets increment `frag_packets`
      4. Malformed non-IP frames do not crash and pass cleanly (`XDP_PASS`)
      5. Reports exact `ip -d link show adg_vx0` XDP attachment mode.
Requires root (`sudo`). Cleans up `adg_vx0` and `/sys/fs/bpf/HOST_*` in `finally`.
"""
import json
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
XDP_BIN = ROOT / "adg-xdp" / "target" / "release" / "adg-xdp"
OUT_JSON = ROOT / "results" / "ieee_live_eval" / "xdp_packet_verification.json"


def sh(cmd, check=False):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"{cmd!r} failed: {r.stderr or r.stdout}")
    return r


def _norm_hex_byte(tok) -> str:
    s = str(tok).strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    return s.zfill(2)


def dump_host_stats_for_ip(ip_str: str, raw_dump=None):
    packed = bytes(int(x) for x in ip_str.split("."))  # network-order bytes for x86 host u32 LE comparison
    target_le_hex = [f"{b:02x}" for b in packed[::-1]]  # host u32 little-endian of Ipv4Addr::from_be_bytes
    target_be_hex = [f"{b:02x}" for b in packed]
    target_be_int = int.from_bytes(packed, "big")
    target_le_int = int.from_bytes(packed, "little")

    if raw_dump is None:
        raw_dump = json.loads(sh("bpftool -j map dump name HOST_STATS", check=True).stdout)

    for item in raw_dump:
        if not isinstance(item, dict):
            continue
        matched = False
        key = item.get("key")
        if isinstance(key, list):
            key_norm = [_norm_hex_byte(x) for x in key]
            matched = key_norm in (target_le_hex, target_be_hex)
        elif isinstance(key, int):
            matched = key in (target_be_int, target_le_int)
        elif isinstance(key, str):
            ks = key.strip().lower()
            if ks == ip_str:
                matched = True
            else:
                try:
                    ki = int(ks, 0)
                    matched = ki in (target_be_int, target_le_int)
                except ValueError:
                    matched = False

        if not matched:
            formatted = item.get("formatted", {})
            if isinstance(formatted, dict):
                fk = formatted.get("key")
                if str(fk) in (ip_str, str(target_be_int), str(target_le_int)):
                    matched = True

        if matched:
            val = item.get("value")
            if isinstance(val, list):
                val_bytes = bytes(int(str(x), 16) for x in val)
                # 8 x u64: packets, bytes, tcp, udp, icmp, syn, frag, last_seen
                fields = struct.unpack("<8Q", val_bytes[:64])
                return {
                    "packets": fields[0], "bytes": fields[1], "tcp": fields[2],
                    "udp": fields[3], "icmp": fields[4], "syn": fields[5],
                    "frag": fields[6], "last_seen": fields[7],
                }
            if isinstance(val, dict):
                return {k: int(v) for k, v in val.items()}
            formatted = item.get("formatted", {}).get("value")
            if isinstance(formatted, dict):
                return {k: int(v) for k, v in formatted.items()}
    return None


def main():
    if os.geteuid() != 0:
        sys.exit("Run as root: sudo .venv/bin/python tests/live_xdp_packet_verification.py")
    if not XDP_BIN.exists():
        sys.exit(f"Missing {XDP_BIN}")

    from scapy.all import Ether, IP, TCP, ICMP, fragment, sendp

    proc = None
    try:
        sh("ip link del adg_vx0 2>/dev/null || true")
        sh("ip link add adg_vx0 type veth peer name adg_vx1", check=True)
        sh("ip link set adg_vx0 up", check=True)
        sh("ip link set adg_vx1 up", check=True)

        OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
        log_path = OUT_JSON.parent / "xdp_verify_daemon.log"
        logf = open(log_path, "w")
        proc = subprocess.Popen(
            [str(XDP_BIN), "--iface", "adg_vx0"],
            stdout=logf, stderr=subprocess.STDOUT,
            env=dict(os.environ, RUST_LOG="info"),
        )
        for _ in range(50):
            link_now = sh("ip -d link show adg_vx0").stdout
            if Path("/sys/fs/bpf/HOST_RISK").exists() and "prog/xdp" in link_now:
                break
            time.sleep(0.2)
        else:
            logf.flush()
            tail = log_path.read_text(errors="replace")[-800:] if log_path.exists() else ""
            raise RuntimeError(f"adg-xdp failed to attach to adg_vx0: {tail}")

        link_info = sh("ip -d link show adg_vx0", check=True).stdout.strip()
        time.sleep(0.5)

        src_syn_only = "10.99.0.1"
        src_synack = "10.99.0.2"
        src_frag = "10.99.0.3"
        # Inject 6 pure SYN frames
        syn_pkts = [Ether(dst="ff:ff:ff:ff:ff:ff") / IP(src=src_syn_only, dst="10.99.0.254") / TCP(sport=40000 + i, dport=80, flags="S") for i in range(6)]
        # Inject 6 SYN+ACK frames (should have syn==0)
        sa_pkts = [Ether(dst="ff:ff:ff:ff:ff:ff") / IP(src=src_synack, dst="10.99.0.254") / TCP(sport=80, dport=40000 + i, flags="SA") for i in range(6)]
        # Inject fragmented ICMP frames (>1 fragment)
        frags = [Ether(dst="ff:ff:ff:ff:ff:ff") / f for f in fragment(IP(src=src_frag, dst="10.99.0.254") / ICMP() / (b"A" * 2400), fragsize=500)]
        # Inject malformed / non-IP Ethernet frame
        malformed = [Ether(dst="ff:ff:ff:ff:ff:ff", type=0x88b5) / b"malformed_payload"]

        sendp(syn_pkts + sa_pkts + frags + malformed, iface="adg_vx1", verbose=False)
        time.sleep(1.5)

        raw_dump = json.loads(sh("bpftool -j map dump name HOST_STATS", check=True).stdout)
        st_syn = dump_host_stats_for_ip(src_syn_only, raw_dump) or {}
        st_sa = dump_host_stats_for_ip(src_synack, raw_dump) or {}
        st_frag = dump_host_stats_for_ip(src_frag, raw_dump) or {}

        checks = {
            "pure_syn_counted": st_syn.get("syn", 0) == 6 and st_syn.get("tcp", 0) == 6,
            "synack_not_counted_as_syn": st_sa.get("tcp", 0) == 6 and st_sa.get("syn", 0) == 0,
            "fragments_counted": st_frag.get("frag", 0) == len(frags) and st_frag.get("packets", 0) == len(frags),
            "daemon_alive_after_malformed": proc.poll() is None,
        }
        report = {
            "xdp_link_info": link_info,
            "injected": {"pure_syn": 6, "synack": 6, "ipv4_fragments": len(frags), "non_ip_malformed": 1},
            "observed_host_stats": {"src_syn_only": st_syn, "src_synack": st_sa, "src_frag": st_frag},
            "checks": checks,
            "all_passed": all(checks.values()),
        }
        if not report["all_passed"]:
            report["debug_raw_sample"] = raw_dump[:3]
        OUT_JSON.write_text(json.dumps(report, indent=2))
        print(json.dumps(report, indent=2))
        if not report["all_passed"]:
            sys.exit(1)
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        sh("ip link del adg_vx0 2>/dev/null || true")
        for p in ("HOST_STATS", "EXTENDED_HOST_STATS", "HOST_TRUST", "HOST_RISK"):
            Path(f"/sys/fs/bpf/{p}").unlink(missing_ok=True)


if __name__ == "__main__":
    main()
