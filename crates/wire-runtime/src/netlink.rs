//! Pure-Rust RFC 3549 `NETLINK_ROUTE` binary encoder/decoder for Linux network interfaces,
//! bridges, veth pairs, IP addresses, and routing entries without unsafe shell interpolation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use wire_core::{WireError, WireResult};

// Standard Linux Netlink constants (RFC 3549 / linux/rtnetlink.h)
pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_CREATE: u16 = 0x0400;

pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_NEWROUTE: u16 = 24;

pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;
pub const VETH_INFO_PEER: u16 = 1;

pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;

pub const RTA_DST: u16 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;

pub const NLA_F_NESTED: u16 = 1 << 15;

pub const IFF_UP: u32 = 0x1;

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// Decoded Netlink TLV attribute (`struct rtattr`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkAttr {
    pub rta_type: u16,
    pub payload: Vec<u8>,
}

impl NetlinkAttr {
    pub fn new(rta_type: u16, payload: Vec<u8>) -> Self {
        Self { rta_type, payload }
    }

    pub fn string_nul(rta_type: u16, s: &str) -> Self {
        let mut p = s.as_bytes().to_vec();
        p.push(0);
        Self {
            rta_type,
            payload: p,
        }
    }

    pub fn u32_le(rta_type: u16, val: u32) -> Self {
        Self {
            rta_type,
            payload: val.to_le_bytes().to_vec(),
        }
    }

    pub fn nested(rta_type: u16, children: &[NetlinkAttr]) -> Self {
        let mut buf = Vec::new();
        for c in children {
            c.encode_into(&mut buf);
        }
        Self {
            rta_type: rta_type | NLA_F_NESTED,
            payload: buf,
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let rta_len = (4 + self.payload.len()) as u16;
        out.extend_from_slice(&rta_len.to_ne_bytes());
        out.extend_from_slice(&self.rta_type.to_ne_bytes());
        out.extend_from_slice(&self.payload);
        let pad = align4(rta_len as usize) - (rta_len as usize);
        out.resize(out.len() + pad, 0);
    }

    pub fn decode_all(mut slice: &[u8]) -> WireResult<Vec<Self>> {
        let mut attrs = Vec::new();
        while slice.len() >= 4 {
            let len = u16::from_ne_bytes([slice[0], slice[1]]) as usize;
            let rta_type = u16::from_ne_bytes([slice[2], slice[3]]);
            if len < 4 || len > slice.len() {
                return Err(WireError::ParseError(format!(
                    "invalid rtattr length {len} (remaining {})",
                    slice.len()
                )));
            }
            attrs.push(NetlinkAttr {
                rta_type,
                payload: slice[4..len].to_vec(),
            });
            let step = align4(len).min(slice.len());
            slice = &slice[step..];
        }
        Ok(attrs)
    }
}

/// Complete binary `NETLINK_ROUTE` message (`nlmsghdr` + family header + TLV attributes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetlinkMessage {
    pub msg_type: u16,
    pub flags: u16,
    pub seq: u32,
    pub pid: u32,
    pub body: Vec<u8>,
}

impl NetlinkMessage {
    pub fn to_bytes(&self) -> Vec<u8> {
        let total = align4(16 + self.body.len());
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&(total as u32).to_ne_bytes());
        out.extend_from_slice(&self.msg_type.to_ne_bytes());
        out.extend_from_slice(&self.flags.to_ne_bytes());
        out.extend_from_slice(&self.seq.to_ne_bytes());
        out.extend_from_slice(&self.pid.to_ne_bytes());
        out.extend_from_slice(&self.body);
        out.resize(total, 0);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> WireResult<Self> {
        if bytes.len() < 16 {
            return Err(WireError::ParseError(
                "netlink message shorter than 16-byte nlmsghdr".into(),
            ));
        }
        let len = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if len < 16 || len > bytes.len() {
            return Err(WireError::ParseError(format!(
                "invalid netlink nlmsg_len {len} for buffer {}",
                bytes.len()
            )));
        }
        Ok(Self {
            msg_type: u16::from_ne_bytes([bytes[4], bytes[5]]),
            flags: u16::from_ne_bytes([bytes[6], bytes[7]]),
            seq: u32::from_ne_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            pid: u32::from_ne_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            body: bytes[16..len].to_vec(),
        })
    }
}

/// High-level safe `NETLINK_ROUTE` request builder for Nero Wire Linux network provisioning.
pub struct RtNetlinkBuilder;

impl RtNetlinkBuilder {
    fn encode_ifinfomsg(if_index: i32, flags: u32, change: u32) -> Vec<u8> {
        let mut body = Vec::with_capacity(16);
        body.push(0); // ifi_family = AF_UNSPEC
        body.push(0); // pad
        body.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type
        body.extend_from_slice(&if_index.to_ne_bytes());
        body.extend_from_slice(&flags.to_ne_bytes());
        body.extend_from_slice(&change.to_ne_bytes());
        body
    }

    /// Builds an `RTM_NEWLINK` message creating a Linux bridge interface (`bridge_name`).
    pub fn create_bridge(bridge_name: &str, mtu: u32, seq: u32) -> NetlinkMessage {
        let mut body = Self::encode_ifinfomsg(0, IFF_UP, IFF_UP);
        NetlinkAttr::string_nul(IFLA_IFNAME, bridge_name).encode_into(&mut body);
        NetlinkAttr::u32_le(IFLA_MTU, mtu).encode_into(&mut body);
        let linkinfo = NetlinkAttr::nested(
            IFLA_LINKINFO,
            &[NetlinkAttr::string_nul(IFLA_INFO_KIND, "bridge")],
        );
        linkinfo.encode_into(&mut body);

        NetlinkMessage {
            msg_type: RTM_NEWLINK,
            flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            seq,
            pid: 0,
            body,
        }
    }

    /// Builds an `RTM_NEWLINK` message creating a `veth` interface pair `(local, peer)`.
    pub fn create_veth_pair(
        local_name: &str,
        peer_name: &str,
        mtu: u32,
        seq: u32,
    ) -> NetlinkMessage {
        let mut body = Self::encode_ifinfomsg(0, 0, 0);
        NetlinkAttr::string_nul(IFLA_IFNAME, local_name).encode_into(&mut body);
        NetlinkAttr::u32_le(IFLA_MTU, mtu).encode_into(&mut body);

        let mut peer_payload = Self::encode_ifinfomsg(0, 0, 0);
        NetlinkAttr::string_nul(IFLA_IFNAME, peer_name).encode_into(&mut peer_payload);
        NetlinkAttr::u32_le(IFLA_MTU, mtu).encode_into(&mut peer_payload);

        let veth_data = NetlinkAttr::nested(
            IFLA_INFO_DATA,
            &[NetlinkAttr::new(VETH_INFO_PEER, peer_payload)],
        );
        let linkinfo = NetlinkAttr::nested(
            IFLA_LINKINFO,
            &[NetlinkAttr::string_nul(IFLA_INFO_KIND, "veth"), veth_data],
        );
        linkinfo.encode_into(&mut body);

        NetlinkMessage {
            msg_type: RTM_NEWLINK,
            flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
            seq,
            pid: 0,
            body,
        }
    }

    /// Builds an `RTM_DELLINK` message removing an interface by name.
    pub fn delete_link(if_name: &str, seq: u32) -> NetlinkMessage {
        let mut body = Self::encode_ifinfomsg(0, 0, 0);
        NetlinkAttr::string_nul(IFLA_IFNAME, if_name).encode_into(&mut body);
        NetlinkMessage {
            msg_type: RTM_DELLINK,
            flags: NLM_F_REQUEST | NLM_F_ACK,
            seq,
            pid: 0,
            body,
        }
    }

    /// Builds an `RTM_NEWADDR` message assigning an IPv4 or IPv6 address to `if_index`.
    pub fn add_address(if_index: u32, ip: IpAddr, prefix_len: u8, seq: u32) -> NetlinkMessage {
        let (family, addr_bytes): (u8, Vec<u8>) = match ip {
            IpAddr::V4(v4) => (2 /* AF_INET */, v4.octets().to_vec()),
            IpAddr::V6(v6) => (10 /* AF_INET6 */, v6.octets().to_vec()),
        };
        let mut body = Vec::with_capacity(8 + 24);
        body.push(family);
        body.push(prefix_len);
        body.push(0); // ifa_flags
        body.push(0); // RT_SCOPE_UNIVERSE
        body.extend_from_slice(&if_index.to_ne_bytes());
        NetlinkAttr::new(IFA_LOCAL, addr_bytes.clone()).encode_into(&mut body);
        NetlinkAttr::new(IFA_ADDRESS, addr_bytes).encode_into(&mut body);

        NetlinkMessage {
            msg_type: RTM_NEWADDR,
            flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
            seq,
            pid: 0,
            body,
        }
    }

    /// Builds an `RTM_NEWROUTE` message installing an IPv4/IPv6 static route.
    pub fn add_route(
        dst: IpAddr,
        dst_prefix: u8,
        gateway: Option<IpAddr>,
        oif_index: Option<u32>,
        seq: u32,
    ) -> NetlinkMessage {
        let (family, dst_bytes): (u8, Vec<u8>) = match dst {
            IpAddr::V4(v4) => (2, v4.octets().to_vec()),
            IpAddr::V6(v6) => (10, v6.octets().to_vec()),
        };
        let mut body = vec![
            family, dst_prefix, 0,   // rtm_src_len
            0,   // rtm_tos
            254, // RT_TABLE_MAIN
            3,   // RTPROT_BOOT
            0,   // RT_SCOPE_UNIVERSE
            1,   // RTN_UNICAST
            0, 0, 0, 0, // rtm_flags
        ];
        if dst_prefix > 0 {
            NetlinkAttr::new(RTA_DST, dst_bytes).encode_into(&mut body);
        }
        if let Some(gw) = gateway {
            let gw_bytes = match gw {
                IpAddr::V4(v4) => v4.octets().to_vec(),
                IpAddr::V6(v6) => v6.octets().to_vec(),
            };
            NetlinkAttr::new(RTA_GATEWAY, gw_bytes).encode_into(&mut body);
        }
        if let Some(oif) = oif_index {
            NetlinkAttr::u32_le(RTA_OIF, oif).encode_into(&mut body);
        }

        NetlinkMessage {
            msg_type: RTM_NEWROUTE,
            flags: NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
            seq,
            pid: 0,
            body,
        }
    }
}

#[allow(dead_code)]
fn _addr_helpers(_: Ipv4Addr, _: Ipv6Addr) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_veth_bridge_and_route_netlink_messages() {
        let veth = RtNetlinkBuilder::create_veth_pair("nw-12345678-a", "nw-12345678-b", 1500, 1);
        let raw = veth.to_bytes();
        assert_eq!(raw.len() % 4, 0);
        let parsed = NetlinkMessage::from_bytes(&raw).unwrap();
        assert_eq!(parsed.msg_type, RTM_NEWLINK);
        assert_eq!(parsed.seq, 1);
        let attrs = NetlinkAttr::decode_all(&parsed.body[16..]).unwrap();
        assert_eq!(attrs[0].rta_type, IFLA_IFNAME);
        assert_eq!(attrs[0].payload, b"nw-12345678-a\0");

        let br = RtNetlinkBuilder::create_bridge("nw-12345678-br0", 1500, 2);
        let br_raw = br.to_bytes();
        assert_eq!(
            NetlinkMessage::from_bytes(&br_raw).unwrap().msg_type,
            RTM_NEWLINK
        );

        let rt = RtNetlinkBuilder::add_route(
            "10.0.2.0".parse().unwrap(),
            24,
            Some("10.0.1.1".parse().unwrap()),
            Some(3),
            3,
        );
        let rt_parsed = NetlinkMessage::from_bytes(&rt.to_bytes()).unwrap();
        assert_eq!(rt_parsed.msg_type, RTM_NEWROUTE);
    }
}
