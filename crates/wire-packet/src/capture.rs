//! Bounded packet capture buffer with backpressure tracking, filtered querying,
//! conversation statistics, DNS transaction pairing, and TCP stream summaries.

use crate::filter::FilterExpr;
use crate::protocol::{ParsedPacket, Protocol};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use wire_core::{InputLimits, WireResult};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ConversationStat {
    pub flow_id: String,
    pub endpoint_a: String,
    pub endpoint_b: String,
    pub protocol: Protocol,
    pub packets: u64,
    pub bytes: u64,
    pub first_seen_us: u64,
    pub last_seen_us: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DnsTransaction {
    pub transaction_id: u16,
    pub qname: String,
    pub query_time_us: u64,
    pub response_time_us: Option<u64>,
    pub latency_us: Option<u64>,
    pub answer_count: u16,
    pub rcode: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TcpStreamSummary {
    pub flow_id: String,
    pub packet_count: u64,
    pub bytes: u64,
    pub saw_syn: bool,
    pub saw_syn_ack: bool,
    pub saw_fin: bool,
    pub saw_rst: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaptureStats {
    pub total_captured: u64,
    pub buffered_count: usize,
    pub buffered_bytes: usize,
    pub dropped_backpressure: u64,
    pub protocol_distribution: BTreeMap<String, u64>,
    pub conversations: Vec<ConversationStat>,
    pub dns_transactions: Vec<DnsTransaction>,
    pub tcp_streams: Vec<TcpStreamSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaptureQueryResult {
    pub total_matched: usize,
    pub offset: usize,
    pub limit: usize,
    pub packets: Vec<ParsedPacket>,
}

/// Memory-bounded capture ring buffer enforcing backpressure quotas.
#[derive(Debug, Clone)]
pub struct PacketCaptureBuffer {
    max_packets: usize,
    max_bytes: usize,
    buffered_bytes: usize,
    total_captured: u64,
    dropped_backpressure: u64,
    active: bool,
    target_nodes: Vec<String>,
    packets: VecDeque<ParsedPacket>,
}

impl PacketCaptureBuffer {
    pub fn new(limits: &InputLimits) -> Self {
        Self {
            max_packets: limits.max_capture_packets,
            max_bytes: 64 * 1024 * 1024, // 64 MiB default in-memory ring cap
            buffered_bytes: 0,
            total_captured: 0,
            dropped_backpressure: 0,
            active: true,
            target_nodes: Vec::new(),
            packets: VecDeque::new(),
        }
    }

    pub fn start(&mut self, nodes: Vec<String>) {
        self.active = true;
        self.target_nodes = nodes;
    }

    pub fn stop(&mut self) {
        self.active = false;
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn clear(&mut self) {
        self.packets.clear();
        self.buffered_bytes = 0;
    }

    /// Pushes a packet into the ring buffer, evicting oldest entries under backpressure.
    pub fn push(&mut self, pkt: ParsedPacket) {
        if !self.active {
            return;
        }
        if !self.target_nodes.is_empty() && !self.target_nodes.iter().any(|n| n == &pkt.node_id) {
            return;
        }
        let pkt_bytes = pkt.raw.len() + 256;
        while self.packets.len() >= self.max_packets
            || self.buffered_bytes.saturating_add(pkt_bytes) > self.max_bytes
        {
            if let Some(evicted) = self.packets.pop_front() {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(evicted.raw.len() + 256);
                self.dropped_backpressure += 1;
            } else {
                break;
            }
        }
        self.buffered_bytes += pkt_bytes;
        self.total_captured += 1;
        self.packets.push_back(pkt);
    }

    pub fn all_packets(&self) -> Vec<ParsedPacket> {
        self.packets.iter().cloned().collect()
    }

    pub fn total_captured(&self) -> u64 {
        self.total_captured
    }

    pub fn dropped_backpressure(&self) -> u64 {
        self.dropped_backpressure
    }

    /// Restores buffered packets and exact counters from a persisted session without double-counting.
    pub fn restore_state(
        &mut self,
        packets: Vec<ParsedPacket>,
        total_captured: u64,
        dropped_backpressure: u64,
    ) {
        self.packets.clear();
        self.buffered_bytes = 0;
        for p in packets {
            self.buffered_bytes += p.raw.len() + 256;
            self.packets.push_back(p);
        }
        self.total_captured = total_captured.max(self.packets.len() as u64);
        self.dropped_backpressure = dropped_backpressure;
    }

    /// Imports externally parsed packets (e.g., from PCAP/PCAPNG files) into the ring buffer,
    /// enforcing the same backpressure and memory limits while reassigning sequential packet IDs.
    pub fn import_packets(&mut self, packets: Vec<ParsedPacket>) -> usize {
        let was_active = self.active;
        let prev_targets = std::mem::take(&mut self.target_nodes);
        self.active = true;
        let mut next_id = self
            .packets
            .back()
            .map(|p| p.id.saturating_add(1))
            .unwrap_or(1)
            .max(self.total_captured.saturating_add(1));
        let mut imported = 0usize;
        for mut p in packets {
            p.id = next_id;
            next_id = next_id.saturating_add(1);
            self.push(p);
            imported += 1;
        }
        self.active = was_active;
        self.target_nodes = prev_targets;
        imported
    }

    /// Queries buffered packets with an optional Filter DSL expression and zero-waste single-pass pagination.
    pub fn query(
        &self,
        filter_str: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> WireResult<CaptureQueryResult> {
        let filter = match filter_str {
            Some(s) if !s.trim().is_empty() => FilterExpr::parse(s)?,
            _ => FilterExpr::parse("")?,
        };
        let bounded_limit = limit.clamp(1, 1000);
        let mut total_matched = 0usize;
        let mut page = Vec::with_capacity(bounded_limit.min(self.packets.len()));
        for pkt in &self.packets {
            if filter.matches(pkt) {
                if total_matched >= offset && page.len() < bounded_limit {
                    page.push(pkt.clone());
                }
                total_matched += 1;
            }
        }
        Ok(CaptureQueryResult {
            total_matched,
            offset,
            limit: bounded_limit,
            packets: page,
        })
    }

    /// Computes live protocol distribution, conversations, DNS transactions, and TCP streams.
    pub fn stats(&self) -> CaptureStats {
        let mut proto_dist: BTreeMap<String, u64> = BTreeMap::new();
        let mut conv_map: BTreeMap<String, ConversationStat> = BTreeMap::new();
        let mut dns_map: BTreeMap<u16, DnsTransaction> = BTreeMap::new();
        let mut tcp_map: BTreeMap<String, TcpStreamSummary> = BTreeMap::new();

        for p in &self.packets {
            *proto_dist.entry(p.protocol.to_string()).or_insert(0) += 1;

            let ep_a = p
                .src_ip
                .map(|ip| match p.src_port {
                    Some(pt) => format!("{ip}:{pt}"),
                    None => ip.to_string(),
                })
                .unwrap_or_else(|| p.node_id.clone());
            let ep_b = p
                .dst_ip
                .map(|ip| match p.dst_port {
                    Some(pt) => format!("{ip}:{pt}"),
                    None => ip.to_string(),
                })
                .unwrap_or_else(|| p.interface.clone());

            conv_map
                .entry(p.flow_id.clone())
                .and_modify(|c| {
                    c.packets += 1;
                    c.bytes += p.size as u64;
                    c.last_seen_us = c.last_seen_us.max(p.timestamp_us);
                })
                .or_insert_with(|| ConversationStat {
                    flow_id: p.flow_id.clone(),
                    endpoint_a: ep_a,
                    endpoint_b: ep_b,
                    protocol: p.protocol,
                    packets: 1,
                    bytes: p.size as u64,
                    first_seen_us: p.timestamp_us,
                    last_seen_us: p.timestamp_us,
                });

            if let Some(ref dns) = p.dns {
                if !dns.is_response {
                    dns_map
                        .entry(dns.transaction_id)
                        .or_insert_with(|| DnsTransaction {
                            transaction_id: dns.transaction_id,
                            qname: dns.qname.clone(),
                            query_time_us: p.timestamp_us,
                            response_time_us: None,
                            latency_us: None,
                            answer_count: 0,
                            rcode: None,
                        });
                } else if let Some(tx) = dns_map.get_mut(&dns.transaction_id) {
                    tx.response_time_us = Some(p.timestamp_us);
                    tx.latency_us = Some(p.timestamp_us.saturating_sub(tx.query_time_us));
                    tx.answer_count = dns.answer_count;
                    tx.rcode = Some(dns.rcode);
                }
            }

            if let Some(flags) = p.tcp_flags {
                let entry = tcp_map
                    .entry(p.flow_id.clone())
                    .or_insert_with(|| TcpStreamSummary {
                        flow_id: p.flow_id.clone(),
                        packet_count: 0,
                        bytes: 0,
                        saw_syn: false,
                        saw_syn_ack: false,
                        saw_fin: false,
                        saw_rst: false,
                    });
                entry.packet_count += 1;
                entry.bytes += p.size as u64;
                if flags.syn && !flags.ack {
                    entry.saw_syn = true;
                }
                if flags.syn && flags.ack {
                    entry.saw_syn_ack = true;
                }
                if flags.fin {
                    entry.saw_fin = true;
                }
                if flags.rst {
                    entry.saw_rst = true;
                }
            }
        }

        CaptureStats {
            total_captured: self.total_captured,
            buffered_count: self.packets.len(),
            buffered_bytes: self.buffered_bytes,
            dropped_backpressure: self.dropped_backpressure,
            protocol_distribution: proto_dist,
            conversations: conv_map.into_values().collect(),
            dns_transactions: dns_map.into_values().collect(),
            tcp_streams: tcp_map.into_values().collect(),
        }
    }
}
