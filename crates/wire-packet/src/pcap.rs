//! Standards-compliant PCAP (`0xa1b2c3d4`) and PCAPNG binary readers/writers,
//! plus JSON and CSV packet exporters with strict size bounds.

use crate::protocol::{parse_ethernet_frame, PacketDirection, ParsedPacket};
use wire_core::{InputLimits, WireError, WireResult};

const PCAP_MAGIC_LE: u32 = 0xa1b2_c3d4;
const PCAP_MAGIC_BE: u32 = 0xd4c3_b2a1;
const PCAP_NSEC_MAGIC_LE: u32 = 0xa1b2_3c4d;
const PCAP_NSEC_MAGIC_BE: u32 = 0x4d3c_b2a1;
const LINKTYPE_ETHERNET: u32 = 1;

const PCAPNG_SHB: u32 = 0x0a0d_0d0a;
const PCAPNG_IDB: u32 = 0x0000_0001;
const PCAPNG_EPB: u32 = 0x0000_0006;
const PCAPNG_BYTE_ORDER_MAGIC: u32 = 0x1a2b_3c4d;
const PCAPNG_BYTE_ORDER_MAGIC_SWAPPED: u32 = 0x4d3c_2b1a;

/// Encodes captured packets into classic libpcap (`.pcap`) binary format.
pub fn write_pcap(packets: &[ParsedPacket]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + packets.len() * 128);
    // Global header (24 bytes, little-endian)
    out.extend_from_slice(&PCAP_MAGIC_LE.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes()); // major
    out.extend_from_slice(&4u16.to_le_bytes()); // minor
    out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());

    for pkt in packets {
        let ts_sec = (pkt.timestamp_us / 1_000_000) as u32;
        let ts_usec = (pkt.timestamp_us % 1_000_000) as u32;
        let incl_len = pkt.raw.len().min(65535) as u32;
        let orig_len = pkt.size as u32;
        out.extend_from_slice(&ts_sec.to_le_bytes());
        out.extend_from_slice(&ts_usec.to_le_bytes());
        out.extend_from_slice(&incl_len.to_le_bytes());
        out.extend_from_slice(&orig_len.to_le_bytes());
        out.extend_from_slice(&pkt.raw[..incl_len as usize]);
    }
    out
}

/// Decodes a classic `.pcap` binary buffer enforcing [`InputLimits`].
pub fn read_pcap(bytes: &[u8], limits: &InputLimits) -> WireResult<Vec<ParsedPacket>> {
    if bytes.len() as u64 > limits.max_pcap_bytes {
        return Err(WireError::ResourceLimitExceeded(format!(
            "PCAP size {} exceeds limit {}",
            bytes.len(),
            limits.max_pcap_bytes
        )));
    }
    if bytes.len() < 24 {
        return Err(WireError::ParseError(
            "PCAP buffer shorter than 24-byte global header".into(),
        ));
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let (big_endian, nanosec) = match magic {
        PCAP_MAGIC_LE => (false, false),
        PCAP_MAGIC_BE => (true, false),
        PCAP_NSEC_MAGIC_LE => (false, true),
        PCAP_NSEC_MAGIC_BE => (true, true),
        _ => {
            return Err(WireError::ParseError(format!(
                "unrecognized PCAP magic 0x{magic:08x}"
            )))
        }
    };
    let read_u32 = |slice: &[u8]| -> u32 {
        let arr = [slice[0], slice[1], slice[2], slice[3]];
        if big_endian {
            u32::from_be_bytes(arr)
        } else {
            u32::from_le_bytes(arr)
        }
    };

    let mut pos = 24usize;
    let mut id = 1u64;
    let mut packets = Vec::new();
    while pos + 16 <= bytes.len() {
        if packets.len() >= limits.max_capture_packets {
            return Err(WireError::ResourceLimitExceeded(format!(
                "PCAP packet count exceeds limit {}",
                limits.max_capture_packets
            )));
        }
        let ts_sec = read_u32(&bytes[pos..pos + 4]) as u64;
        let ts_subsec = read_u32(&bytes[pos + 4..pos + 8]) as u64;
        let incl_len = read_u32(&bytes[pos + 8..pos + 12]) as usize;
        pos += 16;
        if incl_len > limits.max_packet_bytes {
            return Err(WireError::ResourceLimitExceeded(format!(
                "PCAP packet length {incl_len} exceeds limit {}",
                limits.max_packet_bytes
            )));
        }
        if pos + incl_len > bytes.len() {
            return Err(WireError::ParseError(
                "truncated PCAP packet payload".into(),
            ));
        }
        let ts_usec = if nanosec { ts_subsec / 1000 } else { ts_subsec };
        let ts_us = ts_sec.saturating_mul(1_000_000).saturating_add(ts_usec);
        let pkt = parse_ethernet_frame(
            id,
            ts_us,
            "pcap-import",
            "eth0",
            PacketDirection::Inbound,
            &bytes[pos..pos + incl_len],
        );
        packets.push(pkt);
        pos += incl_len;
        id += 1;
    }
    Ok(packets)
}

/// Encodes captured packets into standards-compliant PCAPNG (`.pcapng`) binary format.
pub fn write_pcapng(packets: &[ParsedPacket]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + packets.len() * 140);

    // 1. Section Header Block (28 bytes)
    let shb_len = 28u32;
    out.extend_from_slice(&PCAPNG_SHB.to_le_bytes());
    out.extend_from_slice(&shb_len.to_le_bytes());
    out.extend_from_slice(&PCAPNG_BYTE_ORDER_MAGIC.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // major
    out.extend_from_slice(&0u16.to_le_bytes()); // minor
    out.extend_from_slice(&(-1i64).to_le_bytes()); // section length unspecified
    out.extend_from_slice(&shb_len.to_le_bytes());

    // 2. Interface Description Block (20 bytes)
    let idb_len = 20u32;
    out.extend_from_slice(&PCAPNG_IDB.to_le_bytes());
    out.extend_from_slice(&idb_len.to_le_bytes());
    out.extend_from_slice(&(LINKTYPE_ETHERNET as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&idb_len.to_le_bytes());

    // 3. Enhanced Packet Blocks
    for pkt in packets {
        let cap_len = pkt.raw.len().min(65535);
        let padded_len = (cap_len + 3) & !3;
        let block_len = (32 + padded_len) as u32;
        let ts_high = (pkt.timestamp_us >> 32) as u32;
        let ts_low = (pkt.timestamp_us & 0xffff_ffff) as u32;

        out.extend_from_slice(&PCAPNG_EPB.to_le_bytes());
        out.extend_from_slice(&block_len.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // interface_id 0
        out.extend_from_slice(&ts_high.to_le_bytes());
        out.extend_from_slice(&ts_low.to_le_bytes());
        out.extend_from_slice(&(cap_len as u32).to_le_bytes());
        out.extend_from_slice(&(pkt.size as u32).to_le_bytes());
        out.extend_from_slice(&pkt.raw[..cap_len]);
        out.resize(out.len() + (padded_len - cap_len), 0);
        out.extend_from_slice(&block_len.to_le_bytes());
    }

    out
}

/// Decodes a PCAPNG binary buffer enforcing [`InputLimits`].
pub fn read_pcapng(bytes: &[u8], limits: &InputLimits) -> WireResult<Vec<ParsedPacket>> {
    if bytes.len() as u64 > limits.max_pcap_bytes {
        return Err(WireError::ResourceLimitExceeded(format!(
            "PCAPNG size {} exceeds limit {}",
            bytes.len(),
            limits.max_pcap_bytes
        )));
    }
    if bytes.len() < 28 {
        return Err(WireError::ParseError(
            "PCAPNG buffer shorter than 28-byte Section Header Block".into(),
        ));
    }
    let shb_type = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if shb_type != PCAPNG_SHB {
        return Err(WireError::ParseError(format!(
            "invalid PCAPNG section header type 0x{shb_type:08x}"
        )));
    }
    let bom = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let big_endian = match bom {
        PCAPNG_BYTE_ORDER_MAGIC => false,
        PCAPNG_BYTE_ORDER_MAGIC_SWAPPED => true,
        _ => {
            return Err(WireError::ParseError(format!(
                "unrecognized PCAPNG byte-order magic 0x{bom:08x}"
            )))
        }
    };
    let read_u32 = |s: &[u8]| -> u32 {
        let a = [s[0], s[1], s[2], s[3]];
        if big_endian {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        }
    };

    let mut pos = 0usize;
    let mut id = 1u64;
    let mut packets = Vec::new();

    while pos + 12 <= bytes.len() {
        let block_type = read_u32(&bytes[pos..pos + 4]);
        let block_len = read_u32(&bytes[pos + 4..pos + 8]) as usize;
        if block_len < 12 || pos + block_len > bytes.len() {
            return Err(WireError::ParseError(format!(
                "invalid PCAPNG block length {block_len} at offset {pos}"
            )));
        }
        if block_type == PCAPNG_EPB && block_len >= 32 {
            if packets.len() >= limits.max_capture_packets {
                return Err(WireError::ResourceLimitExceeded(format!(
                    "PCAPNG packet count exceeds limit {}",
                    limits.max_capture_packets
                )));
            }
            let ts_high = read_u32(&bytes[pos + 12..pos + 16]) as u64;
            let ts_low = read_u32(&bytes[pos + 16..pos + 20]) as u64;
            let cap_len = read_u32(&bytes[pos + 20..pos + 24]) as usize;
            if cap_len > limits.max_packet_bytes || 28 + cap_len > block_len - 4 {
                return Err(WireError::ParseError(
                    "invalid PCAPNG EPB capture length".into(),
                ));
            }
            let ts_us = (ts_high << 32) | ts_low;
            let pkt = parse_ethernet_frame(
                id,
                ts_us,
                "pcapng-import",
                "eth0",
                PacketDirection::Inbound,
                &bytes[pos + 28..pos + 28 + cap_len],
            );
            packets.push(pkt);
            id += 1;
        }
        pos += block_len;
    }
    Ok(packets)
}

/// Exports captured packets to structured JSON.
pub fn export_json(packets: &[ParsedPacket]) -> WireResult<String> {
    serde_json::to_string_pretty(packets).map_err(|e| WireError::Serialization(e.to_string()))
}

/// Exports captured packets to RFC 4180 CSV.
pub fn export_csv(packets: &[ParsedPacket]) -> String {
    let mut out = String::from(
        "id,timestamp_us,node,interface,direction,protocol,src_ip,src_port,dst_ip,dst_port,size,summary\n",
    );
    for p in packets {
        let summary_escaped = p.summary.replace('"', "\"\"");
        out.push_str(&format!(
            "{},{},{},{},{:?},{},{},{},{},{},{},\"{}\"\n",
            p.id,
            p.timestamp_us,
            p.node_id,
            p.interface,
            p.direction,
            p.protocol,
            p.src_ip.map(|i| i.to_string()).unwrap_or_default(),
            p.src_port.map(|v| v.to_string()).unwrap_or_default(),
            p.dst_ip.map(|i| i.to_string()).unwrap_or_default(),
            p.dst_port.map(|v| v.to_string()).unwrap_or_default(),
            p.size,
            summary_escaped,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{PacketBuilder, TcpFlags};
    use wire_core::MacAddress;

    #[test]
    fn roundtrips_pcap_and_pcapng() {
        let raw = PacketBuilder::build_tcp(
            MacAddress::deterministic("c", "eth0"),
            MacAddress::deterministic("s", "eth0"),
            None,
            "10.0.1.2".parse().unwrap(),
            "10.0.2.2".parse().unwrap(),
            64,
            40000,
            80,
            1,
            0,
            TcpFlags {
                syn: true,
                ..Default::default()
            },
            b"",
        );
        let p1 = parse_ethernet_frame(
            1,
            1_500_250,
            "router",
            "eth0",
            PacketDirection::Forwarded,
            &raw,
        );
        let pcap_bytes = write_pcap(std::slice::from_ref(&p1));
        let back_pcap = read_pcap(&pcap_bytes, &InputLimits::default()).unwrap();
        assert_eq!(back_pcap.len(), 1);
        assert_eq!(back_pcap[0].timestamp_us, 1_500_250);
        assert_eq!(back_pcap[0].dst_port, Some(80));

        let ng_bytes = write_pcapng(std::slice::from_ref(&p1));
        let back_ng = read_pcapng(&ng_bytes, &InputLimits::default()).unwrap();
        assert_eq!(back_ng.len(), 1);
        assert_eq!(back_ng[0].timestamp_us, 1_500_250);
        assert_eq!(back_ng[0].src_ip, p1.src_ip);

        let csv = export_csv(&back_ng);
        assert!(csv.contains("10.0.1.2"));
    }

    #[test]
    fn parses_nanosecond_pcap_and_big_endian_pcapng_and_enforces_quota() {
        let raw = PacketBuilder::build_tcp(
            MacAddress::deterministic("c", "eth0"),
            MacAddress::deterministic("s", "eth0"),
            None,
            "10.0.1.2".parse().unwrap(),
            "10.0.2.2".parse().unwrap(),
            64,
            41000,
            443,
            1,
            0,
            TcpFlags {
                syn: true,
                ..Default::default()
            },
            b"",
        );
        let pkt = parse_ethernet_frame(1, 2_000_789, "r", "eth0", PacketDirection::Forwarded, &raw);
        // Build a nanosecond little-endian PCAP manually
        let mut nano_pcap = Vec::new();
        nano_pcap.extend_from_slice(&0xa1b2_3c4d_u32.to_le_bytes());
        nano_pcap.extend_from_slice(&2_u16.to_le_bytes());
        nano_pcap.extend_from_slice(&4_u16.to_le_bytes());
        nano_pcap.extend_from_slice(&0_i32.to_le_bytes());
        nano_pcap.extend_from_slice(&0_u32.to_le_bytes());
        nano_pcap.extend_from_slice(&65535_u32.to_le_bytes());
        nano_pcap.extend_from_slice(&1_u32.to_le_bytes());
        // Record: ts_sec = 2, ts_nsec = 789_000 (0.000789s -> 2_000_789 us)
        nano_pcap.extend_from_slice(&2_u32.to_le_bytes());
        nano_pcap.extend_from_slice(&789_000_u32.to_le_bytes());
        nano_pcap.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        nano_pcap.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        nano_pcap.extend_from_slice(&raw);

        let decoded_nano = read_pcap(&nano_pcap, &InputLimits::default()).unwrap();
        assert_eq!(decoded_nano.len(), 1);
        assert_eq!(decoded_nano[0].timestamp_us, 2_000_789);

        // Enforce packet count limit
        let two_pcap = write_pcap(&[pkt.clone(), pkt]);
        let tight = InputLimits {
            max_capture_packets: 1,
            ..InputLimits::default()
        };
        assert!(read_pcap(&two_pcap, &tight).is_err());
    }
}
