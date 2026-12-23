"""Command-line viewer for local, synthetic hexadecimal fixture files."""

import argparse
import json
from pathlib import Path
import sys

from .parser import PacketError, parse_frame

MAX_FIXTURE_TEXT = 256 * 1024
MAX_FRAME_BYTES = 14 + 65535


def read_fixture(path: Path) -> bytes:
    """Accept bounded ASCII hexadecimal text with whitespace separators."""
    with path.open("rb") as source:
        raw = source.read(MAX_FIXTURE_TEXT + 1)
    if len(raw) > MAX_FIXTURE_TEXT:
        raise PacketError("Fixture text exceeds 256 KiB")
    try:
        frame = bytes.fromhex(raw.decode("ascii"))
    except ValueError as exc:
        raise PacketError("Fixture must contain valid ASCII hexadecimal bytes") from exc
    if len(frame) > MAX_FRAME_BYTES:
        raise PacketError("Fixture exceeds maximum supported frame size")
    return frame


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(
        description="Offline synthetic Ethernet/IPv4 TCP/UDP metadata viewer"
    )
    cli.add_argument("fixture", type=Path, help="Local ASCII hexadecimal fixture file")
    args = cli.parse_args(argv)
    try:
        result = parse_frame(read_fixture(args.fixture))
    except (OSError, PacketError) as exc:
        # Avoid echoing fixture bytes in errors.
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
