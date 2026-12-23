"""CLI integration tests with local synthetic files only."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from packet_analyzer import PacketError
from packet_analyzer.__main__ import MAX_FIXTURE_TEXT, read_fixture

ROOT = Path(__file__).resolve().parents[1]


def invoke(path):
    return subprocess.run(
        [sys.executable, "-m", "packet_analyzer", str(path)],
        cwd=ROOT, capture_output=True, text=True, timeout=5, check=False,
    )


class CLITests(unittest.TestCase):
    def test_tcp_and_udp_fixtures(self):
        for name, key in (("tcp_syn.hex", "tcp"), ("udp_empty.hex", "udp")):
            with self.subTest(fixture=name):
                result = invoke(ROOT / "fixtures" / name)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(key, json.loads(result.stdout))
                self.assertEqual(result.stderr, "")

    def test_invalid_fixtures(self):
        for name, message in (
            ("truncated_ipv4.hex", "Truncated IPv4"),
            ("invalid_hex.hex", "valid ASCII hexadecimal"),
        ):
            with self.subTest(fixture=name):
                result = invoke(ROOT / "fixtures" / name)
                self.assertEqual(result.returncode, 1)
                self.assertIn(message, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("Traceback", result.stderr)

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as directory:
            result = invoke(Path(directory) / "missing.hex")
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertNotIn("Traceback", result.stderr)

    def test_oversized_text(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.hex"
            path.write_bytes(b" " * (MAX_FIXTURE_TEXT + 1))
            with self.assertRaisesRegex(PacketError, "exceeds 256 KiB"):
                read_fixture(path)

    def test_bad_hex_variants(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.hex"
            for contents in (b"f", b"gg", b"\xff"):
                with self.subTest(contents=contents):
                    path.write_bytes(contents)
                    with self.assertRaisesRegex(PacketError, "valid ASCII hexadecimal"):
                        read_fixture(path)

    def test_oversized_binary_frame(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.hex"
            path.write_text("00" * (14 + 65535 + 1), encoding="ascii")
            with self.assertRaisesRegex(PacketError, "maximum supported frame size"):
                read_fixture(path)


if __name__ == "__main__":
    unittest.main()
