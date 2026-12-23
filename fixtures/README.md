# Synthetic fixtures

These are manually constructed examples, not captured network traffic. Each
file contains whitespace-separated hexadecimal bytes for one Ethernet II
frame, without a frame check sequence. All examples use locally administered
MAC addresses and documentation-range IPv4 addresses. TCP and UDP examples
contain no transport data. Checksums are placeholders and are not verified.

| File | Expected outcome |
| --- | --- |
| tcp_syn.hex | IPv4/TCP metadata, SYN flag, ports 50000 and 8080 |
| udp_empty.hex | IPv4/UDP metadata, ports 50001 and 10000, UDP length 8 |
| truncated_ipv4.hex | Truncated IPv4 base-header error |
| invalid_hex.hex | Invalid hex error (not a packet) |
