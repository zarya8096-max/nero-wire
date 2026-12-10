//! Strongly typed network engineering units with human-readable parsing and formatting.

use crate::error::{WireError, WireResult};
use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// Network bandwidth stored internally in bits per second (bps).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Bandwidth(pub u64);

impl Bandwidth {
    pub const ZERO: Self = Self(0);

    pub const fn from_bps(bps: u64) -> Self {
        Self(bps)
    }

    pub const fn from_kbps(kbps: u64) -> Self {
        Self(kbps.saturating_mul(1_000))
    }

    pub const fn from_mbps(mbps: u64) -> Self {
        Self(mbps.saturating_mul(1_000_000))
    }

    pub const fn from_gbps(gbps: u64) -> Self {
        Self(gbps.saturating_mul(1_000_000_000))
    }

    pub const fn bps(self) -> u64 {
        self.0
    }

    pub fn mbps(self) -> f64 {
        self.0 as f64 / 1_000_000.0
    }

    /// Computes serialization delay in microseconds for a frame of `bytes` bytes.
    pub fn serialization_delay_us(self, bytes: usize) -> u64 {
        if self.0 == 0 {
            return u64::MAX / 4;
        }
        let bits = (bytes as u128) * 8;
        let us = (bits * 1_000_000) / (self.0 as u128);
        us.max(1) as u64
    }
}

impl Default for Bandwidth {
    fn default() -> Self {
        Self::from_gbps(1)
    }
}

impl FromStr for Bandwidth {
    type Err = WireError;

    fn from_str(raw: &str) -> WireResult<Self> {
        let s = raw.trim().to_ascii_lowercase();
        if s.is_empty() {
            return Err(WireError::ParseError("empty bandwidth value".into()));
        }
        let idx = s
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(s.len());
        let (num_part, unit_part) = s.split_at(idx);
        let value: f64 = num_part
            .parse()
            .map_err(|_| WireError::ParseError(format!("invalid bandwidth number: '{raw}'")))?;
        if !value.is_finite() || value < 0.0 {
            return Err(WireError::ParseError(format!(
                "bandwidth must be non-negative finite: '{raw}'"
            )));
        }
        let mult: f64 = match unit_part.trim() {
            "" | "bps" | "b/s" => 1.0,
            "k" | "kbps" | "kb/s" => 1_000.0,
            "m" | "mbps" | "mb/s" => 1_000_000.0,
            "g" | "gbps" | "gb/s" => 1_000_000_000.0,
            "t" | "tbps" | "tb/s" => 1_000_000_000_000.0,
            other => {
                return Err(WireError::ParseError(format!(
                    "unknown bandwidth unit '{other}' in '{raw}'"
                )))
            }
        };
        let bps = (value * mult).round();
        if bps > u64::MAX as f64 {
            return Err(WireError::ParseError(format!(
                "bandwidth overflows u64: '{raw}'"
            )));
        }
        Ok(Self(bps as u64))
    }
}

impl fmt::Display for Bandwidth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 >= 1_000_000_000 && self.0.is_multiple_of(1_000_000_000) {
            write!(f, "{}gbps", self.0 / 1_000_000_000)
        } else if self.0 >= 1_000_000 && self.0.is_multiple_of(1_000_000) {
            write!(f, "{}mbps", self.0 / 1_000_000)
        } else if self.0 >= 1_000 && self.0.is_multiple_of(1_000) {
            write!(f, "{}kbps", self.0 / 1_000)
        } else {
            write!(f, "{}bps", self.0)
        }
    }
}

impl Serialize for Bandwidth {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Bandwidth {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BwVisitor;
        impl<'de> de::Visitor<'de> for BwVisitor {
            type Value = Bandwidth;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "bandwidth string (e.g. '100mbps') or integer bps")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(Bandwidth(v))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Bandwidth::from_str(v).map_err(de::Error::custom)
            }
        }
        deserializer.deserialize_any(BwVisitor)
    }
}

impl JsonSchema for Bandwidth {
    fn schema_name() -> String {
        "Bandwidth".to_string()
    }
    fn json_schema(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        String::json_schema(gen)
    }
}

/// Simulation duration/latency stored internally in microseconds (`u64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SimDuration(pub u64);

impl SimDuration {
    pub const ZERO: Self = Self(0);

    pub const fn from_us(us: u64) -> Self {
        Self(us)
    }

    pub const fn from_ms(ms: u64) -> Self {
        Self(ms.saturating_mul(1_000))
    }

    pub const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(1_000_000))
    }

    pub const fn as_us(self) -> u64 {
        self.0
    }

    pub fn as_ms_f64(self) -> f64 {
        self.0 as f64 / 1_000.0
    }

    pub fn as_secs_f64(self) -> f64 {
        self.0 as f64 / 1_000_000.0
    }
}

impl FromStr for SimDuration {
    type Err = WireError;

    fn from_str(raw: &str) -> WireResult<Self> {
        let s = raw.trim().to_ascii_lowercase();
        if s.is_empty() {
            return Err(WireError::ParseError("empty duration value".into()));
        }
        let idx = s
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(s.len());
        let (num_part, unit_part) = s.split_at(idx);
        let value: f64 = num_part
            .parse()
            .map_err(|_| WireError::ParseError(format!("invalid duration number: '{raw}'")))?;
        if !value.is_finite() || value < 0.0 {
            return Err(WireError::ParseError(format!(
                "duration must be non-negative finite: '{raw}'"
            )));
        }
        let mult_us: f64 = match unit_part.trim() {
            "us" | "µs" => 1.0,
            "" | "ms" => 1_000.0,
            "s" | "sec" | "secs" => 1_000_000.0,
            "m" | "min" | "mins" => 60_000_000.0,
            "h" | "hr" | "hrs" => 3_600_000_000.0,
            other => {
                return Err(WireError::ParseError(format!(
                    "unknown duration unit '{other}' in '{raw}'"
                )))
            }
        };
        Ok(Self((value * mult_us).round() as u64))
    }
}

impl fmt::Display for SimDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0 == 0 {
            write!(f, "0ms")
        } else if self.0 >= 1_000_000 && self.0.is_multiple_of(1_000_000) {
            write!(f, "{}s", self.0 / 1_000_000)
        } else if self.0 >= 1_000 && self.0.is_multiple_of(1_000) {
            write!(f, "{}ms", self.0 / 1_000)
        } else {
            write!(f, "{}us", self.0)
        }
    }
}

impl Serialize for SimDuration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for SimDuration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DurVisitor;
        impl<'de> de::Visitor<'de> for DurVisitor {
            type Value = SimDuration;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "duration string (e.g. '10ms', '2s') or integer ms")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(SimDuration::from_ms(v))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                if !v.is_finite() || v < 0.0 {
                    return Err(de::Error::custom("negative duration"));
                }
                Ok(SimDuration((v * 1_000.0).round() as u64))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                SimDuration::from_str(v).map_err(de::Error::custom)
            }
        }
        deserializer.deserialize_any(DurVisitor)
    }
}

impl JsonSchema for SimDuration {
    fn schema_name() -> String {
        "SimDuration".to_string()
    }
    fn json_schema(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        String::json_schema(gen)
    }
}

/// Packet loss / corruption / duplication percentage in `[0.0, 100.0]`.
#[derive(Debug, Clone, Copy, PartialEq, PartialOrd, Default)]
pub struct PacketLoss(f64);

impl PacketLoss {
    pub const ZERO: Self = Self(0.0);

    pub fn from_percent(percent: f64) -> WireResult<Self> {
        if !percent.is_finite() || !(0.0..=100.0).contains(&percent) {
            return Err(WireError::InvalidInput(format!(
                "packet loss percentage must be within [0, 100], got {percent}"
            )));
        }
        Ok(Self(percent))
    }

    pub fn percent(self) -> f64 {
        self.0
    }

    pub fn probability(self) -> f64 {
        self.0 / 100.0
    }
}

impl FromStr for PacketLoss {
    type Err = WireError;

    fn from_str(raw: &str) -> WireResult<Self> {
        let trimmed = raw.trim();
        let num_str = trimmed.strip_suffix('%').unwrap_or(trimmed).trim();
        let val: f64 = num_str
            .parse()
            .map_err(|_| WireError::ParseError(format!("invalid percentage: '{raw}'")))?;
        Self::from_percent(val)
    }
}

impl fmt::Display for PacketLoss {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}%", self.0)
    }
}

impl Serialize for PacketLoss {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PacketLoss {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct LossVisitor;
        impl<'de> de::Visitor<'de> for LossVisitor {
            type Value = PacketLoss;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                write!(f, "percentage string (e.g. '0.5%') or float in [0, 100]")
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
                PacketLoss::from_percent(v).map_err(de::Error::custom)
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                PacketLoss::from_percent(v as f64).map_err(de::Error::custom)
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                PacketLoss::from_str(v).map_err(de::Error::custom)
            }
        }
        deserializer.deserialize_any(LossVisitor)
    }
}

impl JsonSchema for PacketLoss {
    fn schema_name() -> String {
        "PacketLoss".to_string()
    }
    fn json_schema(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        String::json_schema(gen)
    }
}

/// IEEE 802 MAC-48 hardware address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddress(pub [u8; 6]);

impl MacAddress {
    pub const BROADCAST: Self = Self([0xff; 6]);
    pub const ZERO: Self = Self([0x00; 6]);

    /// Deterministically derives a locally administered unicast MAC address from `(node_id, iface_name)`.
    pub fn deterministic(node_id: &str, iface_name: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"nerowire-mac-v1:");
        hasher.update(node_id.as_bytes());
        hasher.update(b":");
        hasher.update(iface_name.as_bytes());
        let digest = hasher.finalize();
        let mut bytes = [0u8; 6];
        bytes.copy_from_slice(&digest[..6]);
        // Set locally administered bit (0x02) and clear multicast bit (0x01)
        bytes[0] = (bytes[0] & 0xfe) | 0x02;
        Self(bytes)
    }

    pub fn is_broadcast(self) -> bool {
        self == Self::BROADCAST
    }

    pub fn is_multicast(self) -> bool {
        (self.0[0] & 0x01) != 0
    }

    pub fn octets(self) -> [u8; 6] {
        self.0
    }
}

impl FromStr for MacAddress {
    type Err = WireError;

    fn from_str(s: &str) -> WireResult<Self> {
        let parts: Vec<&str> = s.trim().split([':', '-']).collect();
        if parts.len() != 6 {
            return Err(WireError::ParseError(format!(
                "invalid MAC address '{s}': expected 6 octets"
            )));
        }
        let mut out = [0u8; 6];
        for (i, p) in parts.iter().enumerate() {
            out[i] = u8::from_str_radix(p, 16)
                .map_err(|_| WireError::ParseError(format!("invalid MAC octet '{p}' in '{s}'")))?;
        }
        Ok(Self(out))
    }
}

impl fmt::Display for MacAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl Serialize for MacAddress {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for MacAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        MacAddress::from_str(&s).map_err(de::Error::custom)
    }
}

impl JsonSchema for MacAddress {
    fn schema_name() -> String {
        "MacAddress".to_string()
    }
    fn json_schema(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        String::json_schema(gen)
    }
}

/// IPv4 or IPv6 CIDR address (e.g. `10.0.1.2/24` or `fd00:1::2/64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CidrAddr(pub IpNet);

impl CidrAddr {
    pub fn addr(self) -> IpAddr {
        self.0.addr()
    }

    pub fn network(self) -> IpAddr {
        self.0.network()
    }

    pub fn broadcast(self) -> IpAddr {
        self.0.broadcast()
    }

    pub fn prefix_len(self) -> u8 {
        self.0.prefix_len()
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        self.0.contains(&ip)
    }

    pub fn is_ipv4(self) -> bool {
        matches!(self.0, IpNet::V4(_))
    }

    pub fn is_ipv6(self) -> bool {
        matches!(self.0, IpNet::V6(_))
    }

    pub fn same_subnet(self, other: Self) -> bool {
        self.0.network() == other.0.network() && self.0.prefix_len() == other.0.prefix_len()
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.0.contains(&other.0.network()) || other.0.contains(&self.0.network())
    }
}

impl FromStr for CidrAddr {
    type Err = WireError;

    fn from_str(s: &str) -> WireResult<Self> {
        let net: IpNet = s
            .trim()
            .parse()
            .map_err(|_| WireError::ParseError(format!("invalid CIDR address: '{s}'")))?;
        Ok(Self(net))
    }
}

impl fmt::Display for CidrAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Serialize for CidrAddr {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for CidrAddr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        CidrAddr::from_str(&s).map_err(de::Error::custom)
    }
}

impl JsonSchema for CidrAddr {
    fn schema_name() -> String {
        "CidrAddr".to_string()
    }
    fn json_schema(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        String::json_schema(gen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats_bandwidth() {
        assert_eq!(
            "100mbps".parse::<Bandwidth>().unwrap(),
            Bandwidth::from_mbps(100)
        );
        assert_eq!(
            "1gbps".parse::<Bandwidth>().unwrap(),
            Bandwidth::from_gbps(1)
        );
        assert_eq!(
            "512kbps".parse::<Bandwidth>().unwrap(),
            Bandwidth::from_kbps(512)
        );
        assert_eq!(Bandwidth::from_mbps(100).to_string(), "100mbps");
        // 1500 bytes = 12,000 bits at 100Mbps => 120 microseconds
        assert_eq!(Bandwidth::from_mbps(100).serialization_delay_us(1500), 120);
    }

    #[test]
    fn parses_and_formats_duration() {
        assert_eq!(
            "80ms".parse::<SimDuration>().unwrap(),
            SimDuration::from_ms(80)
        );
        assert_eq!(
            "1.5s".parse::<SimDuration>().unwrap(),
            SimDuration::from_ms(1500)
        );
        assert_eq!(
            "250us".parse::<SimDuration>().unwrap(),
            SimDuration::from_us(250)
        );
        assert_eq!(SimDuration::from_ms(80).to_string(), "80ms");
    }

    #[test]
    fn validates_packet_loss_bounds() {
        assert_eq!("0.5%".parse::<PacketLoss>().unwrap().probability(), 0.005);
        assert!("101%".parse::<PacketLoss>().is_err());
        assert!("-1%".parse::<PacketLoss>().is_err());
    }

    #[test]
    fn deterministic_mac_is_locally_administered_unicast() {
        let m1 = MacAddress::deterministic("router", "eth0");
        let m2 = MacAddress::deterministic("router", "eth0");
        let m3 = MacAddress::deterministic("router", "eth1");
        assert_eq!(m1, m2);
        assert_ne!(m1, m3);
        assert!(!m1.is_multicast());
        assert_eq!(m1.octets()[0] & 0x02, 0x02);
        assert_eq!(m1.to_string().parse::<MacAddress>().unwrap(), m1);
    }

    #[test]
    fn cidr_subnet_helpers_work_for_v4_and_v6() {
        let a: CidrAddr = "10.0.1.2/24".parse().unwrap();
        let b: CidrAddr = "10.0.1.1/24".parse().unwrap();
        let c: CidrAddr = "10.0.2.1/24".parse().unwrap();
        assert!(a.same_subnet(b));
        assert!(!a.same_subnet(c));

        let v6a: CidrAddr = "fd00:1::2/64".parse().unwrap();
        let v6b: CidrAddr = "fd00:1::1/64".parse().unwrap();
        assert!(v6a.is_ipv6());
        assert!(v6a.same_subnet(v6b));
    }
}
