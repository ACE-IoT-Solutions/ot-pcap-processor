"""Integration checks against the installed Python wheel or source distribution."""
import ipaddress
import json
import os
from pathlib import Path
import struct
import subprocess
import signal
import time
import tempfile
import unittest

from ot_pcap_processor import (
    Analyzer, AnonymizationMap, analyze_capture, anonymize_capture, service_name, __version__,
)

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "docs/examples/mixed-traffic.pcap"


def capture(apdus):
    """Small raw-IP PCAP with exact timestamps and confirmed APDU fixtures."""
    data = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    for i, apdu in enumerate(apdus):
        payload = b"\x81\x0a" + struct.pack("!H", len(apdu) + 6) + b"\x01\x00" + apdu
        udp = struct.pack("!HHHH", 49152, 47808, len(payload) + 8, 0) + payload
        ip = bytearray(20)
        ip[0] = 0x45
        ip[2:4] = struct.pack("!H", 20 + len(udp))
        ip[8:10] = b"\x40\x11"
        ip[12:20] = bytes([10, 0, 0, 1, 10, 0, 0, 2])
        frame = bytes(ip) + udp
        data += struct.pack("<IIII", 100 + i, 123456, len(frame), len(frame)) + frame
    return bytes(data)


def rpm():
    parameters = bytearray()
    for kind, instance in [(2, 100), (8, 200), (2, 100)]:
        parameters += b"\x0c" + struct.pack("!I", (kind << 22) | instance) + b"\x1e"
        for property_id in [85, 111]:
            parameters += bytes([0x09, property_id, 0x19, 3])
        parameters += b"\x1f"
    return bytes([0x02, 5, 42, 14]) + parameters


class BindingsTest(unittest.TestCase):
    def test_summary_and_exports(self):
        summary = analyze_capture(SAMPLE)
        self.assertEqual(summary["total_packets"], 2)
        self.assertEqual(summary["bacnet_packets"], 1)
        self.assertEqual(summary["modbus_messages"], 1)
        analyzer = Analyzer()
        analyzer.read_capture_bytes(SAMPLE.read_bytes())
        self.assertEqual(analyzer.summary(), summary)
        self.assertIn("digraph", analyzer.graph_dot())
        self.assertIn("@prefix", analyzer.corona_turtle())
        self.assertEqual(analyzer.pending_events(), [])
        retained = Analyzer(retain_events=True)
        retained.read_capture(SAMPLE)
        self.assertGreater(len(retained.pending_events()), 0)
        retained.acknowledge_events(len(retained.pending_events()))
        self.assertEqual(retained.pending_events(), [])

    def test_streaming_request_boundaries(self):
        observations = []
        analyzer = Analyzer()
        analyzer.read_capture_bytes(capture([rpm(), rpm()]), on_observation=observations.append)
        self.assertEqual(len(observations), 2)
        first = observations[0]
        self.assertEqual(first["kind"], "bacnet_ip")
        obs = first["observation"]
        self.assertEqual(obs["packet_index"], 1)
        self.assertEqual(obs["timestamp_ns"], 100123456000)
        self.assertTrue(obs["is_complete_request"])
        self.assertEqual(obs["timestamp"], {"secs": 100, "nanos": 123456000})
        self.assertEqual(obs["message_kind"], {"kind": "confirmed_request"})
        self.assertEqual(obs["invoke_id"], 42)
        self.assertEqual(obs["service"]["choice"], 14)
        self.assertEqual(obs["source"]["mac"][-2:], [192, 0])
        self.assertEqual(obs["outer_source"], "10.0.0.1:49152")
        self.assertEqual(obs["request_details"]["status"], "decoded")
        self.assertEqual(len(obs["request_details"]["data"]), 3)
        self.assertEqual(len(obs["request_details"]["data"][0]["properties"]), 2)
        self.assertEqual(observations[1]["observation"]["packet_index"], 2)
        self.assertEqual(analyzer.summary()["total_packets"], 2)

    def test_service_names_without_packets_and_in_counters(self):
        expected = [(True,6,"atomic_read_file"), (False,2,"unconfirmed_cov_notification"),
                    (True,13,"read_property_conditional"), (True,24,"authenticate"),
                    (True,25,"request_key"), (True,34,"auth_request"),
                    (True,255,"unknown_confirmed_255"), (False,255,"unknown_unconfirmed_255")]
        for confirmed,choice,name in expected:
            self.assertEqual(service_name(choice, confirmed=confirmed), name)
        with self.assertRaises(OverflowError):
            service_name(256, confirmed=True)
        analyzer = Analyzer()
        events = []
        analyzer.read_capture_bytes(capture([bytes([0,5,42,6]), bytes([0x20,42,6]), bytes([0x10,2])]), on_observation=events.append)
        self.assertEqual([e["observation"]["service"]["name"] for e in events], ["atomic_read_file", "atomic_read_file", "unconfirmed_cov_notification"])
        messages = analyzer.summary()["sources"][0]["messages"]
        self.assertEqual(messages["atomic_read_file_request"], 1)
        self.assertEqual(messages["atomic_read_file_response"], 1)
        self.assertEqual(messages["unconfirmed_cov_notification"], 1)

    def test_who_is_range_is_not_broadcast_scope(self):
        observations = []
        Analyzer().read_capture_bytes(capture([b"\x10\x08", bytes([0x10,8,0x09,10,0x19,20]), bytes([0x10,8,0x09,10])]), on_observation=observations.append)
        self.assertEqual(observations[0]["observation"]["who_is_range"], {"kind": "unbounded"})
        self.assertEqual(observations[1]["observation"]["who_is_range"], {"kind": "bounded", "low_limit": 10, "high_limit": 20})
        self.assertIsNone(observations[2]["observation"]["who_is_range"])
        self.assertEqual(observations[2]["observation"]["request_details"]["status"], "malformed")

    def test_fragments_unknown_and_malformed(self):
        observations = []
        Analyzer().read_capture_bytes(capture([
            bytes([0x0a, 5, 42, 0, 1, 12, 0]),  # confirmed segment
            bytes([0x02, 5, 42, 255]),
            bytes([0x02, 5, 42, 12]),
            bytes([0x20, 42, 12]),  # simple ack
        ]), on_observation=observations.append)
        obs = [o["observation"] for o in observations]
        self.assertEqual(obs[0]["request_details"]["status"], "incomplete")
        self.assertTrue(obs[0]["segmentation"]["segmented"])
        self.assertFalse(obs[0]["is_complete_request"])
        self.assertIn("unknown_confirmed", obs[1]["service"]["name"])
        self.assertEqual(obs[1]["request_details"]["status"], "unsupported")
        self.assertEqual(obs[2]["request_details"]["status"], "malformed")
        self.assertEqual(obs[3]["request_details"]["status"], "not_applicable")

    def test_errors_and_skips(self):
        with self.assertRaises(FileNotFoundError):
            analyze_capture(SAMPLE.parent / "does-not-exist.pcap")
        with self.assertRaises((OSError, ValueError)):
            Analyzer().read_capture_bytes(b"garbage")
        def fail(_):
            raise LookupError("callback sentinel")
        with self.assertRaisesRegex(LookupError, "callback sentinel"):
            Analyzer().read_capture(SAMPLE, on_observation=fail)
        with self.assertRaises(TypeError):
            Analyzer().read_capture(SAMPLE, on_observation=42)
        analyzer = Analyzer()
        analyzer.read_capture_bytes(SAMPLE.read_bytes() + b"\x00\x01")
        self.assertEqual(analyzer.summary()["total_packets"], 3)
        self.assertEqual(analyzer.summary()["skipped_frames"], 1)
        self.assertTrue(analyzer.summary()["skip_reasons"])

    def test_pcapng_mstp_and_invalid_frames(self):
        def block(kind, body):
            size = len(body) + 12
            return struct.pack("<II", kind, size) + body + struct.pack("<I", size)
        data = block(0x0a0d0d0a, struct.pack("<IHHq", 0x1a2b3c4d, 1, 0, -1))
        data += block(1, struct.pack("<HHI", 165, 0, 65535))
        token = bytes.fromhex("55ff002f2e0000bb")
        for i, frame in enumerate([token, bytes.fromhex("55ff002e2f0000aa"), bytes.fromhex("55ff092f2e000001"), token[:-1] + b"\x00"]):
            data += block(6, struct.pack("<IIIII", 0, 0, 1000000 + i, len(frame), len(frame)) + frame)
        events = []
        analyzer = Analyzer()
        analyzer.read_capture_bytes(data, on_observation=events.append)
        self.assertEqual([event["kind"] for event in events], ["mstp", "mstp", "mstp", "invalid_mstp"])
        frame = events[0]["observation"]
        self.assertEqual(frame["frame_type_name"], "token")
        self.assertEqual(frame["frame_type_code"], 0)
        self.assertEqual(frame["source"], 46)
        self.assertIsNone(frame["bacnet"])
        self.assertEqual(frame["bus"], {"capture": 1, "section": 0, "interface": 0})
        self.assertIn("Frame", events[3]["observation"]["error"])
        stats = analyzer.summary()["mstp_buses"][0]["stats"]
        self.assertEqual(stats["token_passes"], 2)
        self.assertEqual(stats["token_rotations"], 1)
        self.assertEqual(stats["frame_types"]["reserved_9"], 1)
        self.assertEqual(stats["invalid_frames"], 1)

    def test_map_and_consistent_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mapping = root / "map.json"
            report = anonymize_capture(SAMPLE, root / "one.pcap", map_path=mapping)
            self.assertEqual(report["frames_written"], 2)
            self.assertEqual(Path(report["map_path"]), mapping.resolve())
            first = AnonymizationMap.load(mapping)
            before = first.to_dict()
            source = first.map_ip("10.0.0.1")
            anonymize_capture(SAMPLE, root / "two.pcap", map_path=mapping)
            self.assertEqual((root / "one.pcap").read_bytes(), (root / "two.pcap").read_bytes())
            second = AnonymizationMap.load(mapping)
            self.assertEqual(second.to_dict(), before)
            new = second.map_ip("10.0.0.99")
            self.assertEqual(ipaddress.ip_network(source + "/24", strict=False), ipaddress.ip_network(new + "/24", strict=False))
            roundtrip = AnonymizationMap.from_json(second.to_json())
            self.assertEqual(roundtrip.map_ip("10.0.0.99"), new)
            roundtrip.save(root / "saved.json")
            self.assertEqual(AnonymizationMap.load(root / "saved.json").map_ip("10.0.0.1"), source)
            if os.name == "posix":
                self.assertEqual(mapping.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                anonymize_capture(SAMPLE, root / "one.pcap", map_path=mapping)
            self.assertEqual(analyze_capture(root / "one.pcap")["total_packets"], 2)

    def test_map_validation_and_cache(self):
        with self.assertRaises(ValueError):
            AnonymizationMap(ipv4_prefix=40)
        with self.assertRaises(ValueError):
            AnonymizationMap.from_json("{}")
        with self.assertRaises(ValueError):
            AnonymizationMap().map_ip("invalid")
        with tempfile.TemporaryDirectory() as directory:
            old = os.environ.get("XDG_CACHE_HOME")
            os.environ["XDG_CACHE_HOME"] = directory
            try:
                report = anonymize_capture(SAMPLE, Path(directory) / "out.pcap")
                self.assertTrue(Path(report["map_path"]).exists())
            finally:
                if old is None:
                    os.environ.pop("XDG_CACHE_HOME", None)
                else:
                    os.environ["XDG_CACHE_HOME"] = old

    def test_cli(self):
        executable = str(Path(os.sys.executable).parent / "ot-pcap-processor")
        result = subprocess.run([executable, "--version"], capture_output=True, text=True, check=True)
        self.assertIn(__version__, result.stdout)
        result = subprocess.run([executable, "file", str(SAMPLE)], capture_output=True, text=True, check=True)
        self.assertIn("Captured frames: 2", result.stdout)
        result = subprocess.run([executable, "file", "/does-not-exist.pcap"], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Error:", result.stderr)

    @unittest.skipUnless(os.name == "posix", "POSIX signal behavior")
    def test_cli_interrupts_native_pipe_loop(self):
        executable = str(Path(os.sys.executable).parent / "ot-pcap-processor")
        process = subprocess.Popen([executable, "pipe"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            process.stdin.write(SAMPLE.read_bytes())
            process.stdin.flush()
            time.sleep(0.2)
            self.assertIsNone(process.poll())
            process.send_signal(signal.SIGINT)
            self.assertEqual(process.wait(timeout=5), -signal.SIGINT)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            process.stdin.close()
            process.stdout.close()
            process.stderr.close()


if __name__ == "__main__":
    unittest.main()
