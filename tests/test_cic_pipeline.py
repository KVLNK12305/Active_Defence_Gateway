"""End-to-end check of pcap_to_replay + run_cic_eval on a synthetic CIC-style capture.

Builds a 60 s PCAP with one benign web client and one SYN port-scanner, writes a
CICFlowMeter-format label CSV whose timestamps are in UTC-3 local time (as in
CIC-IDS2017), and asserts that the clock offset is recovered, the scan is detected,
and the benign client is not flagged.
"""

import contextlib
import csv
import io
import os
import struct
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pcap_to_replay as p2r  # noqa: E402
import run_cic_eval as cic  # noqa: E402

BASE = datetime(2017, 7, 7, 17, 0, 0, tzinfo=timezone.utc)  # 14:00 local (UTC-3)
BENIGN, SCANNER, VICTIM, WEB = "192.168.10.5", "172.16.0.1", "192.168.10.50", "93.184.216.34"


def _ip(a):
    return bytes(int(x) for x in a.split("."))


def _csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b)//2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    return (~(s + (s >> 16))) & 0xFFFF


def frame(src, dst, sport, dport, flags, payload=b""):
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 65535, 0, 0) + payload
    tot = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, tot, 1, 0, 64, 6, 0, _ip(src), _ip(dst))
    ip = ip[:10] + struct.pack("!H", _csum(ip)) + ip[12:]
    return b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + b"\x08\x00" + ip + tcp


def write_pcap(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in sorted(packets, key=lambda p: p[0]):
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)) + data)


def write_pcapng(path, packets, endian="<", tsresol=None):
    """Minimal pcapng writer: SHB, one Ethernet IDB (optional if_tsresol), a name
    resolution block that readers must skip, then one EPB per packet."""
    def block(btype, body):
        body += b"\x00" * (-len(body) % 4)
        n = len(body) + 12
        return struct.pack(endian + "II", btype, n) + body + struct.pack(endian + "I", n)
    units = 10 ** tsresol if tsresol is not None else 10 ** 6
    with open(path, "wb") as f:
        f.write(block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1)))
        opts = b""
        if tsresol is not None:
            opts = struct.pack(endian + "HH", 9, 1) + bytes([tsresol]) + b"\x00" * 3 + struct.pack(endian + "HH", 0, 0)
        f.write(block(1, struct.pack(endian + "HHI", 1, 0, 65535) + opts))
        f.write(block(4, struct.pack(endian + "HH", 0, 0)))
        for ts, data in sorted(packets, key=lambda p: p[0]):
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            t = sec * units + usec * units // 10 ** 6
            f.write(block(6, struct.pack(endian + "IIIII", 0, t >> 32, t & 0xFFFFFFFF, len(data), len(data)) + data))


def build_capture(tmp):
    t0 = BASE.timestamp()
    pkts, rows = [], []
    local = lambda t: (datetime.fromtimestamp(t, timezone.utc) - timedelta(hours=3)).strftime("%d/%m/%Y %H:%M:%S")
    # Benign client: one HTTP request/response exchange per second for 60 s.
    for i in range(60):
        t, sp = t0 + i, 40000 + i
        pkts += [(t, frame(BENIGN, WEB, sp, 80, 0x02)), (t + 0.01, frame(WEB, BENIGN, 80, sp, 0x12)),
                 (t + 0.02, frame(BENIGN, WEB, sp, 80, 0x10))]
        pkts += [(t + 0.03 + k * 0.001, frame(BENIGN, WEB, sp, 80, 0x18, b"x" * 200)) for k in range(5)]
        pkts += [(t + 0.20, frame(BENIGN, WEB, sp, 80, 0x11))]
        rows.append((BENIGN, sp, WEB, 80, local(t), 200_000, "BENIGN"))
    # Port scan: 200 SYNs per second to distinct ports between t=20 s and t=30 s.
    port = 1
    for i in range(20, 30):
        for k in range(200):
            t = t0 + i + k / 200.0
            pkts.append((t, frame(SCANNER, VICTIM, 55555, port, 0x02)))
            pkts.append((t + 0.0005, frame(VICTIM, SCANNER, port, 55555, 0x14)))
            rows.append((SCANNER, 55555, VICTIM, port, local(t), 500, "PortScan"))
            port += 1
    pcap = Path(tmp) / "synthetic.pcap"
    write_pcap(pcap, pkts)
    build_capture.packets = pkts
    csv_path = Path(tmp) / "synthetic.pcap_ISCX.csv"
    with open(csv_path, "w") as f:
        f.write("Flow ID, Source IP, Source Port, Destination IP, Destination Port, Protocol, Timestamp, Flow Duration, Label\n")
        for src, sp, dst, dp, ts, dur, lab in rows:
            f.write(f"{src}-{dst}-{sp}-{dp}-6,{src},{sp},{dst},{dp},6,{ts},{dur},{lab}\n")
    return pcap, csv_path


@unittest.skipUnless(cic.REPLAY_BIN.exists(), "adg-replay not built")
class TestCicPipeline(unittest.TestCase):
    def test_converter_counts_match_xdp_semantics(self):
        with tempfile.TemporaryDirectory() as tmp:
            pcap, _ = build_capture(tmp)
            out = io.StringIO()
            summary = p2r.convert([pcap], p2r.Monitor(["192.168.10.0/24", "172.16.0.1/32"]), out)
            lines = out.getvalue().splitlines()
            self.assertEqual(lines[0], "RESET")
            self.assertEqual(summary["monitored_hosts"], 3)  # benign, scanner, victim (RST replies)
            # Victim replies with RST|ACK: counted as TCP, never as pure SYN.
            victim = [l.split() for l in lines if l.startswith(f"STATS {VICTIM} ")]
            self.assertTrue(victim and all(int(v[7]) == 0 for v in victim))
            # Benign client: SYN+ACK from the server is not counted as the client's SYN.
            benign = [l.split() for l in lines if l.startswith(f"STATS {BENIGN} ") and int(l.split()[2])]
            self.assertTrue(all(int(b[7]) <= 2 for b in benign))
            # Every TICK is preceded by STATS for every seen monitored host (zeros when idle).
            self.assertEqual(sum(l.startswith("TICK") for l in lines), summary["windows"])

    def test_pcapng_matches_pcap(self):
        """The CIC-IDS2017 captures ship as pcapng: the reader must yield exactly the
        same frames and timestamps as from classic pcap, for both byte orders and
        microsecond (default) or nanosecond if_tsresol."""
        with tempfile.TemporaryDirectory() as tmp:
            pcap, _ = build_capture(tmp)
            ref = list(p2r.read_packets(pcap))
            mon = p2r.Monitor(["192.168.10.0/24", "172.16.0.1/32"])
            ref_out = io.StringIO()
            p2r.convert([pcap], mon, ref_out)
            for endian, resol in (("<", None), (">", None), ("<", 9)):
                ng = Path(tmp) / f"syn_{'le' if endian == '<' else 'be'}_{resol}.pcapng"
                write_pcapng(ng, build_capture.packets, endian, resol)
                self.assertEqual(list(p2r.read_packets(ng)), ref, (endian, resol))
                out = io.StringIO()
                p2r.convert([ng], p2r.Monitor(["192.168.10.0/24", "172.16.0.1/32"]), out)
                self.assertEqual(out.getvalue(), ref_out.getvalue(), (endian, resol))

    def test_benign_only_capture_reports_false_positives(self):
        """CIC-IDS2017 Monday has no attacks: the runner must score it (FPR only)
        instead of exiting, but only when every label in the CSVs is BENIGN."""
        with tempfile.TemporaryDirectory() as tmp:
            pcap, csv_path = build_capture(tmp)
            benign_csv = Path(tmp) / "benign_only.csv"
            lines = Path(csv_path).read_text().splitlines()
            benign_csv.write_text("\n".join([lines[0]] + [l for l in lines[1:] if l.endswith(",BENIGN")]) + "\n")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                summary = cic.main(["--pcap", str(pcap), "--labels", str(benign_csv), "--name", "unittest",
                                    "--out-dir", str(Path(tmp) / "out"), "--sflow", ""])
            self.assertTrue(summary["benign_only"])
            self.assertEqual(summary["host_windows"]["attack"], 0)
            self.assertGreater(summary["host_windows"]["benign"], 0)
            self.assertIsNone(summary["detectors"]["adg"]["roc_auc"])
            self.assertEqual(summary["episodes"]["adg"], {})
            # A CSV that has attack labels, none from monitored sources, must still fail.
            foreign = Path(tmp) / "foreign.csv"
            foreign.write_text(lines[0] + "\n" + lines[-1].replace("172.16.0.1", "10.9.9.9") + "\n")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    cic.main(["--pcap", str(pcap), "--labels", str(foreign), "--name", "unittest",
                              "--out-dir", str(Path(tmp) / "out2"), "--sflow", ""])

    def test_end_to_end_alignment_and_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            pcap, csv_path = build_capture(tmp)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                summary = cic.main(["--pcap", str(pcap), "--labels", str(csv_path), "--name", "unittest",
                                    "--out-dir", str(Path(tmp) / "out"), "--sflow", "1,64"])
            self.assertEqual(summary["clock_alignment"]["offset_hours"], -3)
            self.assertFalse(summary["clock_alignment"]["pm_fix"])
            ep = summary["episodes"]["adg"]["PortScan"]
            self.assertEqual((ep["episodes"], ep["detected"]), (1, 1))
            adg = summary["detectors"]["adg"]
            self.assertGreater(adg["tpr_pct"], 50.0)
            rows = list(csv.DictReader(io.StringIO((Path(tmp) / "out" / "host_windows.csv").read_text())))
            # The benign client never leaves ALLOW.
            self.assertTrue(all(r["action"] == "ALLOW" for r in rows if r["ip"] == BENIGN))
            # Resets are attributed to the connection's initiator: the scan victim's
            # RST|ACK replies count against the scanner, so the victim stays ALLOW.
            victim = {r["action"] for r in rows if r["ip"] == VICTIM}
            self.assertEqual(victim, {"ALLOW"})
            self.assertEqual(adg["fpr_by_action_pct"]["DROP"], 0.0)
            # sFlow baseline: 1-in-1 sampling must reproduce full XDP telemetry exactly.
            same = summary["detectors"]["adg_on_sflow_1in1"]
            self.assertEqual({k: same[k] for k in ("tp", "fp", "tn", "fn")}, {k: adg[k] for k in ("tp", "fp", "tn", "fn")})
            self.assertIn("adg_on_sflow_1in64", summary["detectors"])
            self.assertIn("PortScan", summary["episodes"]["adg_on_sflow_1in64"])


if __name__ == "__main__":
    unittest.main()
