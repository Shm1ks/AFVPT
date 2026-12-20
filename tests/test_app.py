"""Проверка собранного приложения без root и внешних пакетов Python."""
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

DEMO = Path("examples/demo.pcap")
ETH = bytes.fromhex("0200000000020200000000010800")


def checksum(data):
    data += bytes(len(data) % 2)
    s = sum(x[0] for x in struct.iter_unpack("!H", data))
    while s >> 16:
        s = (s & 65535) + (s >> 16)
    return 65535 - s


def frame(body, proto=17):
    addr = bytes([192, 0, 2, 1, 192, 0, 2, 2])
    if proto == 17:
        seg = struct.pack("!4H", 41000, 42000, len(body)+8, 0) + body
    else:
        seg = struct.pack("!HHIIHHHH", 41000, 42000, 1, 1, 0x5018, 4096, 0, 0) + body
        check = checksum(addr + struct.pack("!HH", proto, len(seg)) + seg)
        seg = seg[:16] + struct.pack("!H", check) + seg[18:]
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20+len(seg), 1, 0, 64, proto, 0) + addr
    return ETH + ip[:10] + struct.pack("!H", checksum(ip)) + addr + seg


def capture(frames, link=1):
    raw = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, link)
    for i, data in enumerate(frames):
        raw += struct.pack("<IIII", 1700000000+i, 0, len(data), len(data)) + data
    return raw


UDP = frame(b"\x00\xffAB")
SAMPLE = capture([UDP, frame(b"HELLO demo", 6), frame(b"other"), frame(b""), UDP[:-1]])


def run(*args, ok=True):
    p = subprocess.run(["./vpnfilter", *args], capture_output=True, text=True, timeout=5)
    if ok and p.returncode != 0:
        raise AssertionError(p.stderr)
    if not ok and (p.returncode not in (1, 2) or not p.stderr):
        raise AssertionError((p.returncode, p.stderr))
    if "Sanitizer" in p.stderr or "runtime error:" in p.stderr:
        raise AssertionError(p.stderr)
    return p


class Application(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cfg = Path(tmp.name) / "rules.yaml"
        self.data = Path(tmp.name) / "in.pcap"
        self.log = Path(tmp.name) / "out.jsonl"

    def test_demo(self):
        self.assertEqual(DEMO.read_bytes(), SAMPLE)
        for _ in range(2):
            run("--pcap", DEMO, "--log", self.log)
        events = [json.loads(s) for s in self.log.read_text().splitlines()]
        self.assertEqual(len(events), 10)
        self.assertEqual(events[:5], events[5:])
        for i, rule in enumerate(["demo-drop", "demo-log", None, "demo-empty", None]):
            self.assertEqual(events[i], dict(source="pcap", packet_id=i+1,
                status="TRUNCATED" if i == 4 else "OK", rule_id=rule,
                calculated="DROP" if i == 0 else "ALLOW", actual="SIMULATED"))

    def test_first_match(self):
        self.cfg.write_text('- {id: "a\\n\\"b", action: log, transport: UDP}\n'
                            '- {id: second, action: drop, prefix_hex: "00ff"}')
        first = json.loads(run("-p", DEMO, "-r", self.cfg).stdout.splitlines()[0])
        self.assertEqual(first["rule_id"], 'a\n"b')
        self.assertEqual(first["calculated"], "ALLOW")

    def test_empty(self):
        self.cfg.write_text("rules: []")
        rows = run("-p", DEMO, "-r", self.cfg).stdout.splitlines()
        self.assertTrue(all(json.loads(s)["rule_id"] is None for s in rows))

    def test_bad_config(self):
        for part in ["paylod_length: 0", "prefix_hex: 'abc'", "prefix_hex: zz",
                     "prefix_text: ''", "prefix_hex: 'ab', prefix_text: x",
                     "payload_length: -1", "payload_length: 9999999999999999999999",
                     "transport: udp, transport: tcp", "transport: icmp", "label: x",
                     "payload_length: 1, prefix_text: xx", "transport: [tcp]"]:
            with self.subTest(field=part):
                self.cfg.write_text("- {id: a, action: log, transport: udp}\n"
                                    "- {id: b, action: drop, " + part + "}")
                msg = run("-r", self.cfg, "--check", ok=False).stderr
                self.assertIn("№2", msg)
                if "paylod" in part:
                    self.assertIn("paylod_length", msg)
        for cfg in ["- {id: a, action: log, transport: tcp}\n"*2,
                    "- {id: a, action: allow, transport: udp}",
                    "- {action: drop, transport: tcp}", "- {id: a, transport: udp}",
                    "rules: [", "rules: []\n---\n[]", "rules: []\nextra: 1"]:
            self.cfg.write_text(cfg)
            run("-r", self.cfg, "--check", ok=False)

    def test_frames(self):
        self.data.write_bytes(capture([b"x", ETH[:-2]+b"\x08\x06"+UDP[14:],
                                      ETH+b"\x44", ETH+b"\x45", ETH[:-2]+b"\x81\x00",
                                      ETH[:-2]+b"\x81\x00\x00\x01"+UDP[12:]]))
        rows = [json.loads(s) for s in run("-p", self.data).stdout.splitlines()]
        self.assertEqual([r["status"] for r in rows],
                         ["TRUNCATED", "UNSUPPORTED", "INVALID", "TRUNCATED", "TRUNCATED", "OK"])
        self.assertEqual(rows[-1]["calculated"], "DROP")

    def test_errors(self):
        self.data.write_bytes(capture([], 101))
        self.assertIn("Ethernet", run("-p", self.data, ok=False).stderr)
        self.data.write_bytes(SAMPLE[:-1])
        run("-p", self.data, ok=False)
        for args in [[], ["-q", "-1"], ["-q", "65536"], ["-p", DEMO, "-b"],
                     ["-p", DEMO, "-q", "1"], ["-p", self.data, "-l", self.data]]:
            run(*args, ok=False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
