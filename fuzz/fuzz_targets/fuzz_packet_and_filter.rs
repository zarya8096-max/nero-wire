#![no_main]

use libfuzzer_sys::fuzz_target;
use wire_core::InputLimits;
use wire_packet::{parse_ethernet_frame, read_pcap, read_pcapng, FilterExpr, PacketDirection};
use wire_topology::Topology;

fuzz_target!(|data: &[u8]| {
    let limits = InputLimits::default();
    // 1. Fuzz raw Ethernet / VLAN / IPv4 / IPv6 / TCP / UDP / DNS / DHCP / HTTP / TLS / QUIC parser
    let pkt = parse_ethernet_frame(1, 0, "fuzz", "eth0", PacketDirection::Inbound, data);

    // 2. Fuzz PCAP & PCAPNG binary decoders
    let _ = read_pcap(data, &limits);
    let _ = read_pcapng(data, &limits);

    // 3. Fuzz Filter DSL & YAML/JSON manifest parser on UTF-8 slices
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(expr) = FilterExpr::parse_with_limits(text, &limits) {
            let _ = expr.matches(&pkt);
        }
        let _ = Topology::from_yaml_str_with_limits(text, &limits);
    }
});
