# Raw Socket Network Packet Analyzer — Offline Educational Edition

A small Python portfolio project demonstrating how binary network headers
can be decoded with byte offsets, network byte order, bit masks and length
validation.

**Despite the portfolio title, this is not a raw-socket implementation.**
It is an entirely offline parser of synthetic local hexadecimal fixtures.
It never opens a socket, captures traffic, sends packets, accesses a
network, extracts payloads, handles credentials, or requires administrator
privileges. This is a teaching demonstration, not a traffic monitoring tool.

## Features

- Ethernet II: source/destination MAC addresses and EtherType.
- IPv4: addresses, version, header/total lengths, identification, TTL,
  protocol number and Don't Fragment flag.
- TCP: ports, sequence/acknowledgment numbers, header length, flags
  (including the historical NS bit label) and window size.
- UDP: ports and datagram length.
- Human-readable JSON metadata or a clear error with nonzero exit status.
- Input-size bounds and checks for invalid lengths, truncation, fragments,
  and unsupported protocols.
- Bundled synthetic examples and built-in unittest tests.

## Windows setup (PowerShell or Command Prompt)

Prerequisite: Python 3.10 or later with the Python launcher (`py`) or
`python` available. The Python standard library is sufficient; no pip
install, network connection or third-party dependencies are needed.

1. Extract the ZIP using Windows' **Extract All**.
2. Open a terminal in the extracted `raw_socket_packet_analyzer` folder
   (the folder containing this README).
3. Confirm your version:

   ```powershell
   py --version
   ```

4. Run both examples:

   ```powershell
   py -m packet_analyzer fixtures/tcp_syn.hex
   py -m packet_analyzer fixtures/udp_empty.hex
   ```

5. Try the malformed and truncated examples (an error and exit code 1 are
   expected):

   ```powershell
   py -m packet_analyzer fixtures/truncated_ipv4.hex
   py -m packet_analyzer fixtures/invalid_hex.hex
   ```

6. Run all automated tests:

   ```powershell
   py -m unittest discover -s tests -v
   ```

If the launcher is absent but Python is installed, replace `py` with
`python` in each command. The tests and commands do not modify the fixtures.

## Example: UDP result

```json
{
  "ethernet": {
    "destination": "02:00:00:00:00:02",
    "source": "02:00:00:00:00:01",
    "ether_type": "0x0800"
  },
  "ipv4": {
    "source": "192.0.2.1",
    "destination": "198.51.100.2",
    "version": 4,
    "header_length_bytes": 20,
    "total_length_bytes": 28,
    "identification": 2,
    "ttl": 64,
    "protocol": 17,
    "dont_fragment": false
  },
  "udp": {
    "source_port": 50001,
    "destination_port": 10000,
    "length_bytes": 8
  }
}
```

## Architecture

```text
raw_socket_packet_analyzer/
  README.md
  requirements.txt
  .gitignore
  packet_analyzer/
    __init__.py
    __main__.py          # CLI, bounded local hex-file input, JSON output
    parser.py            # Header parsing and validation
  fixtures/
    README.md
    tcp_syn.hex
    udp_empty.hex
    truncated_ipv4.hex
    invalid_hex.hex
  tests/
    test_parser.py
    test_cli.py
```

Flow: local synthetic hex fixture -> ASCII/hex validation -> Ethernet ->
IPv4 boundary check -> TCP or UDP header -> metadata dictionary -> JSON.
The parser uses the declared IPv4 length, not the end of the Ethernet frame,
as its transport boundary. It skips header options using their lengths
without decoding their contents.

Use only manually constructed synthetic fixtures: one Ethernet II frame
per ASCII text file, with hexadecimal byte pairs separated by whitespace.
The TCP and UDP fixtures have no transport payload. Addresses use reserved
documentation IPv4 ranges and locally administered MAC addresses.

## Limitations

- Ethernet II / IPv4 / TCP / UDP only; no VLAN, IPv6, fragmentation,
  reassembly, ICMP, streams, pcap files, or capture functionality.
- Does not verify checksums, Ethernet FCS, TCP state, reserved TCP bits,
  option semantics, or detailed protocol validity. Checksums in examples
  are zero placeholders; frames are not intended for transmission.
- Reports lengths but does not decode, store separately or display payloads,
  options, trailing padding or application-layer content.
- The parser cannot prove the origin of input bytes. Only supply synthetic
  fixtures; do not feed it real network traffic or sensitive data.
- Maximum CLI fixture text size: 256 KiB; maximum decoded frame size:
  65,549 bytes. One fixture per invocation, no capture loop.
- This is not Wireshark, a production network diagnostic tool, or a
  security-monitoring/forensic tool.

## Portfolio summary

Implemented an offline network header analyzer in Python for synthetic packet
fixtures, demonstrating Ethernet/IPv4/TCP/UDP decoding, bitwise operations,
defensive parsing, JSON output and automated testing without live capture.
