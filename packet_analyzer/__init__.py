"""Offline synthetic Ethernet/IPv4 header analyzer (no capture capability)."""

from .parser import PacketError, parse_frame

__all__ = ["PacketError", "parse_frame"]
