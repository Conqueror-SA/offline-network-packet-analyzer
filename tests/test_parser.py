"""Tests use exclusively synthetic header fixtures and byte mutations."""

from pathlib import Path
import unittest

from packet_analyzer import PacketError, parse_frame

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


def frame(name):
    return bytes.fromhex((FIXTURES / name).read_text(encoding="ascii"))


def changed(raw, offset, replacement):
    return raw[:offset] + replacement + raw[offset + len(replacement):]


class ParserTests(unittest.TestCase):
    def setUp(self):
        self.tcp = frame("tcp_syn.hex")
        self.udp = frame("udp_empty.hex")

    def assert_rejected(self, raw, message):
        with self.assertRaisesRegex(PacketError, message):
            parse_frame(raw)

    def test_tcp_metadata(self):
        meta = parse_frame(self.tcp)
        self.assertEqual(set(meta), {"ethernet", "ipv4", "tcp"})
        self.assertEqual(meta["ethernet"], {
            "destination": "02:00:00:00:00:02",
            "source": "02:00:00:00:00:01",
            "ether_type": "0x0800",
        })
        self.assertEqual(meta["ipv4"], {
            "source": "192.0.2.1", "destination": "198.51.100.2",
            "version": 4, "header_length_bytes": 20, "total_length_bytes": 40,
            "identification": 1, "ttl": 64, "protocol": 6, "dont_fragment": True,
        })
        self.assertEqual(meta["tcp"], {
            "source_port": 50000, "destination_port": 8080,
            "sequence_number": 1, "acknowledgment_number": 0,
            "header_length_bytes": 20, "flags": ["SYN"], "window_size": 8192,
        })

    def test_udp_metadata(self):
        meta = parse_frame(self.udp)
        self.assertEqual(set(meta), {"ethernet", "ipv4", "udp"})
        self.assertEqual(meta["ipv4"]["protocol"], 17)
        self.assertFalse(meta["ipv4"]["dont_fragment"])
        self.assertEqual(meta["udp"], {
            "source_port": 50001, "destination_port": 10000, "length_bytes": 8,
        })

    def test_all_truncated_prefixes_rejected(self):
        for raw in (self.tcp, self.udp):
            for length in range(len(raw)):
                with self.subTest(frame_length=len(raw), prefix_length=length):
                    with self.assertRaises(PacketError):
                        parse_frame(raw[:length])

    def test_truncated_fixture(self):
        self.assert_rejected(frame("truncated_ipv4.hex"), "Truncated IPv4 base")

    def test_unsupported_ethertype(self):
        self.assert_rejected(changed(self.tcp, 12, b"\x86\xdd"), "EtherType")

    def test_invalid_version(self):
        self.assert_rejected(changed(self.tcp, 14, b"\x65"), "version")

    def test_invalid_ihl(self):
        self.assert_rejected(changed(self.tcp, 14, b"\x44"), "header length")

    def test_total_length_below_ihl(self):
        self.assert_rejected(changed(self.tcp, 16, b"\x00\x13"), "smaller than header")

    def test_truncated_ipv4_options(self):
        self.assert_rejected(changed(self.tcp, 14, b"\x4f"), "total length smaller than header")
        raw = changed(self.tcp, 14, b"\x4f")
        raw = changed(raw, 16, b"\x00\x50")
        self.assert_rejected(raw, "Truncated IPv4 header/options")

    def test_ipv4_options_skipped(self):
        raw = changed(self.tcp, 14, b"\x46")
        raw = changed(raw, 16, b"\x00\x2c")
        raw = raw[:34] + bytes(4) + raw[34:]
        meta = parse_frame(raw)
        self.assertEqual(meta["ipv4"]["header_length_bytes"], 24)
        self.assertEqual(meta["tcp"], parse_frame(self.tcp)["tcp"])

    def test_reserved_ipv4_flag(self):
        self.assert_rejected(changed(self.tcp, 20, b"\x80\x00"), "Reserved")

    def test_ipv4_fragments(self):
        for field in (b"\x20\x00", b"\x00\x01"):
            with self.subTest(flags_fragment=field):
                self.assert_rejected(changed(self.tcp, 20, field), "Fragmented")

    def test_unsupported_ip_protocol(self):
        self.assert_rejected(changed(self.tcp, 23, b"\x01"), "Unsupported IPv4 protocol")

    def test_tcp_bound_is_declared_ip_end_not_frame_end(self):
        self.assert_rejected(changed(self.tcp, 16, b"\x00\x27"), "Truncated TCP base")

    def test_bad_tcp_offset(self):
        self.assert_rejected(changed(self.tcp, 46, b"\x40"), "Invalid TCP header length")
        self.assert_rejected(changed(self.tcp, 46, b"\x60"), "Truncated TCP header/options")

    def test_tcp_options_skipped(self):
        raw = changed(self.tcp, 46, b"\x60")
        raw = changed(raw, 16, b"\x00\x2c") + bytes(4)
        self.assertEqual(parse_frame(raw)["tcp"]["header_length_bytes"], 24)

    def test_combined_tcp_flags(self):
        raw = changed(self.tcp, 47, b"\x12")
        self.assertEqual(parse_frame(raw)["tcp"]["flags"], ["ACK", "SYN"])

    def test_udp_bound_is_declared_ip_end(self):
        self.assert_rejected(changed(self.udp, 16, b"\x00\x1b"), "Truncated UDP header")

    def test_bad_udp_length(self):
        self.assert_rejected(changed(self.udp, 38, b"\x00\x07"), "Invalid UDP length")
        self.assert_rejected(changed(self.udp, 38, b"\x00\x09"), "does not match")
        raw = changed(self.udp, 16, b"\x00\x1d") + bytes(1)
        self.assert_rejected(raw, "does not match")

    def test_trailing_padding_ignored(self):
        self.assertEqual(parse_frame(self.tcp + bytes(6)), parse_frame(self.tcp))

    def test_transport_data_not_returned(self):
        # Only zero filler, never real user/application data.
        raw = changed(self.tcp, 16, b"\x00\x2c") + bytes(4)
        self.assertEqual(parse_frame(raw)["tcp"], parse_frame(self.tcp)["tcp"])
        raw = changed(self.udp, 16, b"\x00\x20") + bytes(4)
        raw = changed(raw, 38, b"\x00\x0c")
        self.assertEqual(set(parse_frame(raw)["udp"]),
                         {"source_port", "destination_port", "length_bytes"})

    def test_non_bytes_input(self):
        self.assert_rejected("invalid", "must be bytes")


if __name__ == "__main__":
    unittest.main()
