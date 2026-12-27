#!/usr/bin/env python3
"""
pcap_to_replay.py

Streaming converter from a (possibly multi-GB) libpcap or pcapng capture to the line protocol
consumed by `adg-replay` (RESET / EVENT / STATS / TICK).

The per-packet semantics mirror the kernel program in adg-xdp-ebpf/src/main.rs:
  * only Ethernet frames with ethertype 0x0800 are counted (VLAN-tagged frames pass
    through XDP uncounted, so they are skipped here too);
  * bytes = IPv4 tot_len; fragment = MF flag or non-zero offset;
  * TCP/UDP/ICMP counters follow ip.protocol;
  * syn_packets counts pure connection initiations (SYN && !ACK);
  * a FLOW_EVENT is emitted for every TCP frame with SYN, FIN, or RST set (SYN-ACK
    included) whose 20-byte TCP header is present in the capture; its last field is
    the raw TCP flags byte, as the daemon receives it in the kernel FlowEvent.

Window semantics mirror the daemon (adg-xdp/src/main.rs): every 2 s it scores every
host present in HOST_STATS using the delta since the previous poll, so a host that
goes quiet is scored with a zero delta. Here that is reproduced by emitting a STATS
line for every monitored host seen so far, zeros included, at every TICK.

Only hosts inside --monitor are scored (STATS lines); EVENT lines are emitted for all
sources so FlowTable/SecurityGraph state matches what the daemon would hold.
"""

import argparse
import csv
import ipaddress
import random
import socket
import struct
import sys
from pathlib import Path

WINDOW_NS = 2_000_000_000
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}
LINKTYPE_ETHERNET = 1
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


class Monitor:
    def __init__(self, cidrs):
        self.nets = [ipaddress.ip_network(c.strip(), strict=False) for c in cidrs if c.strip()]
        self._cache = {}

    def __contains__(self, ip_str):
        hit = self._cache.get(ip_str)
        if hit is None:
            addr = ipaddress.ip_address(ip_str)
            hit = any(addr in n for n in self.nets)
            self._cache[ip_str] = hit
        return hit


def read_packets(path):
    """Yields (ts_ns, frame_bytes) from a classic libpcap or pcapng file without
    loading it."""
    with open(path, "rb", buffering=1 << 22) as f:
        magic = f.read(4)
        f.seek(0)
        if magic == PCAPNG_SHB:
            yield from _read_pcapng(f, path)
        else:
            yield from _read_pcap(f, path)


def _read_pcap(f, path):
    gh = f.read(24)
    if len(gh) < 24:
        raise ValueError(f"{path}: truncated pcap header")
    if gh[:4] not in PCAP_MAGICS:
        raise ValueError(f"{path}: not a libpcap or pcapng file")
    endian, nano = PCAP_MAGICS[gh[:4]]
    linktype = struct.unpack(endian + "I", gh[20:24])[0] & 0x0FFFFFFF
    if linktype != LINKTYPE_ETHERNET:
        raise ValueError(f"{path}: linktype {linktype} unsupported (Ethernet only)")
    rec = struct.Struct(endian + "IIII")
    mult = 1 if nano else 1000
    read = f.read
    while True:
        hdr = read(16)
        if len(hdr) < 16:
            return
        ts_sec, ts_sub, incl_len, _orig = rec.unpack(hdr)
        data = read(incl_len)
        if len(data) < incl_len:
            return
        yield ts_sec * 1_000_000_000 + ts_sub * mult, data


def _tsresol_to_ns(units, resol):
    """Converts a pcapng timestamp in interface units to ns. resol is the if_tsresol
    byte: MSB clear -> 10^-v s, MSB set -> 2^-v s."""
    v = resol & 0x7F
    if resol & 0x80:
        return (units * 1_000_000_000) >> v
    return units * 10 ** (9 - v) if v <= 9 else units // 10 ** (v - 9)


def _read_pcapng(f, path):
    read = f.read
    endian = "<"
    ifaces = []  # per section: (linktype, tsresol)
    while True:
        head = read(8)
        if len(head) < 8:
            return
        if head[:4] == PCAPNG_SHB:
            bom = read(4)
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise ValueError(f"{path}: bad pcapng byte-order magic")
            total = struct.unpack(endian + "I", head[4:8])[0]
            if total < 28:
                raise ValueError(f"{path}: malformed pcapng section header")
            read(total - 12)
            ifaces = []
            continue
        btype, total = struct.unpack(endian + "II", head)
        if total < 12 or total % 4:
            raise ValueError(f"{path}: malformed pcapng block (type {btype}, length {total})")
        body = read(total - 8)
        if len(body) < total - 8:
            return
        body = body[:-4]  # trailing copy of the block length
        if btype == 1:  # Interface Description Block
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            resol, off = 6, 8
            while off + 4 <= len(body):
                code, olen = struct.unpack_from(endian + "HH", body, off)
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    resol = body[off + 4]
                off += 4 + ((olen + 3) & ~3)
            ifaces.append((linktype, resol))
        elif btype in (6, 2):  # Enhanced Packet Block, obsolete Packet Block
            if btype == 6:
                iface, ts_hi, ts_lo, caplen, _orig = struct.unpack_from(endian + "IIIII", body, 0)
            else:
                iface, _drops, ts_hi, ts_lo, caplen, _orig = struct.unpack_from(endian + "HHIIII", body, 0)
            if iface >= len(ifaces):
                raise ValueError(f"{path}: packet references undeclared interface {iface}")
            linktype, resol = ifaces[iface]
            if linktype != LINKTYPE_ETHERNET:
                raise ValueError(f"{path}: interface {iface} linktype {linktype} unsupported (Ethernet only)")
            yield _tsresol_to_ns((ts_hi << 32) | ts_lo, resol), body[20:20 + caplen]
        # other blocks (name resolution, statistics, simple packets without timestamps) are skipped


def convert(pcaps, monitor, out, windows_csv=None, start_ns=None, sample_n=1, seed=0):
    """Writes replay lines to `out` (a text stream). Returns a summary dict.

    sample_n > 1 emulates an sFlow agent on the switch port: each frame is kept with
    probability 1/sample_n (seeded), per-host counters are scaled by sample_n (the
    collector's standard estimator), and FLOW_EVENTs exist only for sampled frames.

    If windows_csv is given, writes one row per (window, monitored host) with the
    window counters plus the number of distinct 5-tuples, for switch-counter baselines.
    """
    inet_ntoa = socket.inet_ntoa
    stats = {}            # src -> [pkts, bytes, tcp, udp, icmp, syn, frag]
    flows = {}            # src -> set of 5-tuples (monitored hosts only)
    seen = []             # monitored hosts in first-seen order
    seen_set = set()
    events = []
    t0 = None
    cur = 0
    n_pkts = n_ipv4 = n_events = n_reordered = n_sampled = 0
    keep = random.Random(seed).random
    inv = 1.0 / sample_n

    wcsv = None
    if windows_csv is not None:
        wfile = open(windows_csv, "w", newline="")
        wcsv = csv.writer(wfile)
        wcsv.writerow(["window", "tick_ns", "src", "packets", "bytes", "tcp", "udp", "icmp", "syn", "frag", "nflows"])

    out.write("RESET\n")

    def flush(widx):
        tick = t0 + (widx + 1) * WINDOW_NS
        if events:
            out.write("".join(events))
            events.clear()
        for ip in seen:
            st = stats.get(ip)
            if st is None:
                out.write(f"STATS {ip} 0 0 0 0 0 0 0 {tick}\n")
                continue
            if sample_n > 1:
                st = [v * sample_n for v in st]
            out.write(f"STATS {ip} {st[0]} {st[1]} {st[2]} {st[3]} {st[4]} {st[5]} {st[6]} {tick}\n")
            if wcsv is not None:
                wcsv.writerow([widx, tick, ip, *st, len(flows.get(ip, ()))])
        out.write(f"TICK {tick}\n")
        stats.clear()
        flows.clear()

    for path in pcaps:
        for ts, pkt in read_packets(path):
            n_pkts += 1
            if t0 is None:
                base = ts if start_ns is None else min(ts, start_ns)
                t0 = base - (base % WINDOW_NS)
            widx = (ts - t0) // WINDOW_NS
            if widx < cur:
                n_reordered += 1
                widx = cur
            while widx > cur:
                flush(cur)
                cur += 1
            if sample_n > 1 and keep() >= inv:
                continue
            n_sampled += 1
            if len(pkt) < 34 or pkt[12] != 0x08 or pkt[13] != 0x00:
                continue
            n_ipv4 += 1
            ihl = (pkt[14] & 0x0F) * 4
            tot_len = (pkt[16] << 8) | pkt[17]
            frag = 1 if (((pkt[20] << 8) | pkt[21]) & 0x3FFF) else 0
            proto = pkt[23]
            src = inet_ntoa(pkt[26:30])
            mon = src in monitor
            st = None
            if mon:
                st = stats.get(src)
                if st is None:
                    st = stats[src] = [0, 0, 0, 0, 0, 0, 0]
                    if src not in seen_set:
                        seen_set.add(src)
                        seen.append(src)
                st[0] += 1
                st[1] += tot_len
                st[6] += frag
            l4 = 14 + ihl
            if proto == 6:
                sport = dport = 0
                if len(pkt) >= l4 + 20:
                    sport = (pkt[l4] << 8) | pkt[l4 + 1]
                    dport = (pkt[l4 + 2] << 8) | pkt[l4 + 3]
                    flags = pkt[l4 + 13]
                    if mon and (flags & 0x02) and not (flags & 0x10):
                        st[5] += 1
                    if flags & 0x07:
                        n_events += 1
                        events.append(
                            f"EVENT {src} {inet_ntoa(pkt[30:34])} {sport} {dport} "
                            f"{1 if flags & 0x02 else 0} {1 if flags & 0x04 else 0} {1 if flags & 0x01 else 0} "
                            f"{tot_len} {ts} {flags}\n")
                if mon:
                    st[2] += 1
                    flows.setdefault(src, set()).add((pkt[30:34], 6, sport, dport))
            elif proto == 17:
                if mon:
                    st[3] += 1
                    if len(pkt) >= l4 + 4:
                        flows.setdefault(src, set()).add((pkt[30:34], 17, (pkt[l4] << 8) | pkt[l4 + 1], (pkt[l4 + 2] << 8) | pkt[l4 + 3]))
            elif proto == 1 and mon:
                st[4] += 1
                flows.setdefault(src, set()).add((pkt[30:34], 1, 0, 0))

    if t0 is not None:
        flush(cur)
    if wcsv is not None:
        wfile.close()
    return {
        "packets": n_pkts, "ipv4_packets": n_ipv4, "flow_events": n_events,
        "reordered_packets": n_reordered, "windows": (cur + 1) if t0 is not None else 0,
        "t0_ns": t0, "monitored_hosts": len(seen), "sample_n": sample_n, "sampled_packets": n_sampled,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap", nargs="+", type=Path, help="libpcap file(s), in time order")
    ap.add_argument("--monitor", required=True, help="comma-separated CIDRs whose sources are scored")
    ap.add_argument("--out", type=Path, help="replay lines file (default: stdout)")
    ap.add_argument("--windows-csv", type=Path, help="per-window counters for baselines")
    ap.add_argument("--sample", type=int, default=1, help="emulate sFlow 1-in-N packet sampling")
    args = ap.parse_args()
    out = open(args.out, "w", buffering=1 << 20) if args.out else sys.stdout
    summary = convert(args.pcap, Monitor(args.monitor.split(",")), out, args.windows_csv, sample_n=args.sample)
    if args.out:
        out.close()
    print(summary, file=sys.stderr)


if __name__ == "__main__":
    main()
