//! Property-based tests verifying panic-freedom and round-trip invariants.

use proptest::prelude::*;
use wire_core::{InputLimits, MacAddress};
use wire_packet::{
    parse_ethernet_frame, read_pcap, write_pcap, FilterExpr, PacketBuilder, PacketDirection,
    TcpFlags,
};

proptest! {
    #[test]
    fn raw_ethernet_parser_never_panics_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..512)) {
        let pkt = parse_ethernet_frame(1, 0, "prop", "eth0", PacketDirection::Inbound, &bytes);
        prop_assert_eq!(pkt.size, bytes.len());
    }

    #[test]
    fn filter_dsl_never_panics_on_arbitrary_strings(expr in ".*") {
        let _ = FilterExpr::parse(&expr);
    }

    #[test]
    fn pcap_roundtrip_preserves_tcp_ports_and_timestamps(
        ts_us in 0u64..1_000_000_000_000u64,
        sport in 1u16..65535u16,
        dport in 1u16..65535u16,
        payload_len in 0usize..256usize,
    ) {
        let raw = PacketBuilder::build_tcp(
            MacAddress::deterministic("a", "eth0"),
            MacAddress::deterministic("b", "eth0"),
            None,
            "10.0.1.2".parse().unwrap(),
            "10.0.2.2".parse().unwrap(),
            64,
            sport,
            dport,
            1,
            0,
            TcpFlags { syn: true, ..Default::default() },
            &vec![0xabu8; payload_len],
        );
        let pkt = parse_ethernet_frame(1, ts_us, "n", "eth0", PacketDirection::Outbound, &raw);
        let encoded = write_pcap(std::slice::from_ref(&pkt));
        let decoded = read_pcap(&encoded, &InputLimits::default()).unwrap();
        prop_assert_eq!(decoded.len(), 1);
        prop_assert_eq!(decoded[0].timestamp_us, ts_us);
        prop_assert_eq!(decoded[0].src_port, Some(sport));
        prop_assert_eq!(decoded[0].dst_port, Some(dport));
    }
}
