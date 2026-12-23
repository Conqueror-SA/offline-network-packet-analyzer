"""Decode basic header metadata only; never return transport payload bytes."""

import ipaddress
import struct


class PacketError(ValueError):
    """Invalid, truncated, or unsupported fixture."""


def _mac(raw: bytes) -> str:
    return ":".join(f"{octet:02x}" for octet in raw)


def parse_frame(frame: bytes) -> dict:
    """Parse one Ethernet II frame (without FCS) containing IPv4 and TCP/UDP.

    Header lengths and declared bounds are checked before unpacking. Options
    and data are ignored; fragments and other protocols are not supported.
    """
    if not isinstance(frame, bytes):
        raise PacketError("Frame must be bytes")
    if len(frame) < 14:
        raise PacketError("Truncated Ethernet header")

    eth_type = struct.unpack_from("!H", frame, 12)[0]
    if eth_type != 0x0800:
        raise PacketError("Unsupported EtherType; only IPv4 is supported")
    ip_start = 14
    if len(frame) < ip_start + 20:
        raise PacketError("Truncated IPv4 base header")
    first, _, total, ident, flags_frag, ttl, protocol, _, src, dst = (
        struct.unpack_from("!BBHHHBBH4s4s", frame, ip_start)
    )
    version, ihl_words = first >> 4, first & 0x0F
    if version != 4:
        raise PacketError("Invalid IPv4 version")
    if ihl_words < 5:
        raise PacketError("Invalid IPv4 header length")
    ip_hlen = ihl_words * 4
    if total < ip_hlen:
        raise PacketError("IPv4 total length smaller than header")
    if len(frame) < ip_start + ip_hlen:
        raise PacketError("Truncated IPv4 header/options")
    ip_end = ip_start + total
    if len(frame) < ip_end:
        raise PacketError("Truncated IPv4 packet")
    if flags_frag & 0x8000:
        raise PacketError("Reserved IPv4 flag set")
    if flags_frag & 0x3FFF:
        raise PacketError("Fragmented IPv4 packets are unsupported")

    transport = ip_start + ip_hlen
    transport_len = ip_end - transport
    metadata = {
        "ethernet": {
            "destination": _mac(frame[0:6]),
            "source": _mac(frame[6:12]),
            "ether_type": f"0x{eth_type:04x}",
        },
        "ipv4": {
            "source": str(ipaddress.IPv4Address(src)),
            "destination": str(ipaddress.IPv4Address(dst)),
            "version": version,
            "header_length_bytes": ip_hlen,
            "total_length_bytes": total,
            "identification": ident,
            "ttl": ttl,
            "protocol": protocol,
            "dont_fragment": bool(flags_frag & 0x4000),
        },
    }

    if protocol == 6:
        if transport_len < 20:
            raise PacketError("Truncated TCP base header")
        source, destination, seq, ack, offset_flags, window, _, _ = (
            struct.unpack_from("!HHIIHHHH", frame, transport)
        )
        tcp_hlen = (offset_flags >> 12) * 4
        if tcp_hlen < 20:
            raise PacketError("Invalid TCP header length")
        if tcp_hlen > transport_len:
            raise PacketError("Truncated TCP header/options")
        names = ((0x100, "NS"), (0x80, "CWR"), (0x40, "ECE"),
                 (0x20, "URG"), (0x10, "ACK"), (0x08, "PSH"),
                 (0x04, "RST"), (0x02, "SYN"), (0x01, "FIN"))
        metadata["tcp"] = {
            "source_port": source,
            "destination_port": destination,
            "sequence_number": seq,
            "acknowledgment_number": ack,
            "header_length_bytes": tcp_hlen,
            "flags": [name for mask, name in names if offset_flags & mask],
            "window_size": window,
        }
    elif protocol == 17:
        if transport_len < 8:
            raise PacketError("Truncated UDP header")
        source, destination, udp_len, _ = struct.unpack_from("!HHHH", frame, transport)
        if udp_len < 8:
            raise PacketError("Invalid UDP length")
        if udp_len != transport_len:
            raise PacketError("UDP length does not match IPv4 packet")
        metadata["udp"] = {
            "source_port": source,
            "destination_port": destination,
            "length_bytes": udp_len,
        }
    else:
        raise PacketError("Unsupported IPv4 protocol; only TCP and UDP are supported")
    return metadata
