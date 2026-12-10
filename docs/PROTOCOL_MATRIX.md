# Nero Wire — Protocol Support Matrix

This matrix honestly classifies every protocol by exact verification level. No protocol is marked **Fully Supported** without automated test coverage.

| Protocol | Packet Parsing / Encoding | Simulation Mode Model | Real Network Mode | Configuration | Monitoring / Capture | Notes & Fidelity Boundaries |
|---|---|---|---|---|---|---|
| **Ethernet II** | Tested | Tested | Native Kernel | Tested | Tested | Real 14-byte frame header & deterministic MACs |
| **802.1Q VLAN** | Tested | Tested | Native Kernel | Tested | Tested | Access/Trunk tagging, allowed VLAN filtering, FDB scoping |
| **ARP** | Tested | Modeled | Native Kernel | Automatic | Tested | Binary ARP builder/parser; simulated L2 peer resolution |
| **IPv4** | Tested | Tested | Native Kernel | Tested | Tested | Full header checksum, TTL decrement, CIDR LPM routing |
| **IPv6** | Tested | Tested | Native Kernel | Tested | Tested | Full 40-byte header, Hop Limit, `::/0` and ULA LPM routing |
| **ICMP** | Tested | Tested | Native Kernel | Tested | Tested | Echo Request/Reply, traceroute TTL expiry |
| **ICMPv6** | Tested | Tested | Native Kernel | Tested | Tested | Echo Request/Reply over IPv6 (`next_header = 58`) |
| **TCP** | Tested | Modeled | Native Kernel | Tested | Tested | Binary header, flags, seq/ack, handshake timing & Mathis throughput bound in Sim; full kernel stack in Real Mode |
| **UDP** | Tested | Tested | Native Kernel | Tested | Tested | Binary header, throughput, port filtering, stateless/stateful conntrack |
| **DNS** | Tested | Tested | External Daemon | Tested | Tested | Real wire QNAME parsing, authoritative record service, transaction latency pairing |
| **DHCP** | Tested | Modeled | External Daemon | Tested | Tested | Binary magic cookie/option 53 parser; simulated pool lease assignment |
| **HTTP/1.x** | Tested | Tested | Native Process | Tested | Tested | Request/status/Host parsing, simulated HTTP server & Load Balancer |
| **HTTPS / TLS** | Metadata Tested | Tunnel/Metadata | Native Process | Tested | Metadata Only | Extracts TLS version & ClientHello SNI; **never** falsely presents encrypted payloads as decrypted |
| **QUIC** | Metadata Tested | UDP Metadata | Native Process | Tested | Metadata Only | Parses QUIC Long Header version & DCID length; marks payload encrypted |
| **NAT (SNAT/DNAT/Masquerade/PortForward)** | N/A | Tested | `nftables` | Tested | Tested | Address/port translation tracked in packet traces |
| **WireGuard / OpenVPN / Proxies** | UDP/TCP | Overhead & Stability Model | Isolated External Binary | Tested | Tested | External binaries isolated by license; keys always scrubbed by `SecretRedactor` |
| **BGP / OSPF / RIP / GRE / VXLAN / MPLS** | Planned (Phase 7+) | Static/ECMP/Failover | External FRR/BIRD Daemon | Planned | Planned | Documented roadmap; not claimed as native simulation state machines yet |
