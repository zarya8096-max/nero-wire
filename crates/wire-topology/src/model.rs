//! Canonical topology data structures supporting YAML and JSON manifests (`version: "1"`).

use schemars::JsonSchema;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use wire_core::{
    migrate_raw_manifest, preflight_manifest_str, Bandwidth, CidrAddr, InputLimits, MacAddress,
    PacketLoss, ProjectMetadata, RuntimeConfig, SimDuration, WireError, WireResult,
    CURRENT_MANIFEST_VERSION,
};

/// Root Nero Wire network project topology manifest (`version: "1"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Topology {
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub project: ProjectMetadata,
    #[serde(default)]
    pub runtime: RuntimeConfig,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default)]
    pub routes: Vec<GlobalRoute>,
    #[serde(default)]
    pub subnets: Vec<SubnetDef>,
    #[serde(default)]
    pub vlans: Vec<VlanDef>,
    #[serde(default)]
    pub policies: Vec<NetworkPolicy>,
    #[serde(default)]
    pub groups: Vec<NodeGroup>,
}

fn default_version() -> String {
    CURRENT_MANIFEST_VERSION.to_string()
}

impl Default for Topology {
    fn default() -> Self {
        Self {
            version: default_version(),
            project: ProjectMetadata::default(),
            runtime: RuntimeConfig::default(),
            nodes: Vec::new(),
            links: Vec::new(),
            routes: Vec::new(),
            subnets: Vec::new(),
            vlans: Vec::new(),
            policies: Vec::new(),
            groups: Vec::new(),
        }
    }
}

impl Topology {
    /// Parses a YAML topology manifest with input-size bounds and automatic schema migration.
    pub fn from_yaml_str(raw: &str) -> WireResult<(Self, Vec<String>)> {
        Self::from_yaml_str_with_limits(raw, &InputLimits::default())
    }

    pub fn from_yaml_str_with_limits(
        raw: &str,
        limits: &InputLimits,
    ) -> WireResult<(Self, Vec<String>)> {
        let warnings = preflight_manifest_str(raw, limits)?;
        let val: serde_json::Value = serde_yaml::from_str(raw)
            .map_err(|e| WireError::ParseError(format!("YAML parse error: {e}")))?;
        let migrated = migrate_raw_manifest(val)?;
        let mut topo: Self = serde_json::from_value(migrated)
            .map_err(|e| WireError::ParseError(format!("topology schema error: {e}")))?;
        topo.normalize();
        Ok((topo, warnings))
    }

    /// Parses a JSON topology manifest with input-size bounds and automatic schema migration.
    pub fn from_json_str(raw: &str) -> WireResult<(Self, Vec<String>)> {
        let warnings = preflight_manifest_str(raw, &InputLimits::default())?;
        let val: serde_json::Value = serde_json::from_str(raw)
            .map_err(|e| WireError::ParseError(format!("JSON parse error: {e}")))?;
        let migrated = migrate_raw_manifest(val)?;
        let mut topo: Self = serde_json::from_value(migrated)
            .map_err(|e| WireError::ParseError(format!("topology schema error: {e}")))?;
        topo.normalize();
        Ok((topo, warnings))
    }

    /// Deterministically serializes to Git-friendly YAML.
    pub fn to_yaml_string(&self) -> WireResult<String> {
        serde_yaml::to_string(self).map_err(|e| WireError::Serialization(e.to_string()))
    }

    /// Deterministically serializes to pretty JSON.
    pub fn to_json_pretty(&self) -> WireResult<String> {
        serde_json::to_string_pretty(self).map_err(|e| WireError::Serialization(e.to_string()))
    }

    /// Generates the official JSON Schema for Nero Wire Topology v1.
    pub fn json_schema() -> serde_json::Value {
        let schema = schemars::schema_for!(Topology);
        serde_json::to_value(schema).unwrap_or_default()
    }

    /// Normalizes derived defaults (deterministic MAC addresses, display names, link presets).
    pub fn normalize(&mut self) {
        for node in &mut self.nodes {
            if node.name.is_empty() {
                node.name = node.id.clone();
            }
            for iface in &mut node.interfaces {
                if iface.mac.is_none() {
                    iface.mac = Some(MacAddress::deterministic(&node.id, &iface.name));
                }
            }
        }
        for link in &mut self.links {
            if let Some(preset) = link.profile {
                link.apply_preset_if_default(preset);
            }
        }
    }

    /// Returns a reference to a node by ID.
    pub fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Returns a mutable reference to a node by ID.
    pub fn node_mut(&mut self, id: &str) -> Option<&mut Node> {
        self.nodes.iter_mut().find(|n| n.id == id)
    }

    /// Returns a reference to a link by ID.
    pub fn link(&self, id: &str) -> Option<&Link> {
        self.links.iter().find(|l| l.id == id)
    }

    /// Returns a mutable reference to a link by ID.
    pub fn link_mut(&mut self, id: &str) -> Option<&mut Link> {
        self.links.iter_mut().find(|l| l.id == id)
    }

    /// Collects all routes effective on a given node (both node-local and top-level `routes`).
    pub fn effective_routes_for(&self, node_id: &str) -> Vec<RouteEntry> {
        let mut out = Vec::new();
        if let Some(n) = self.node(node_id) {
            out.extend(n.routes.clone());
        }
        for gr in &self.routes {
            if gr.node == node_id {
                out.push(RouteEntry {
                    destination: gr.destination,
                    gateway: gr.gateway,
                    interface: gr.interface.clone(),
                    metric: gr.metric,
                });
            }
        }
        out
    }

    /// Finds which `(node_id, iface_name)` owns a specific IP address.
    pub fn find_ip_owner(&self, ip: IpAddr) -> Option<(&Node, &Interface)> {
        for node in &self.nodes {
            for iface in &node.interfaces {
                if iface.address.map(|c| c.addr()) == Some(ip)
                    || iface.ipv6_address.map(|c| c.addr()) == Some(ip)
                {
                    return Some((node, iface));
                }
            }
        }
        None
    }

    /// Finds the first IPv4 or IPv6 address assigned to a node.
    pub fn primary_ip(&self, node_id: &str) -> Option<IpAddr> {
        let node = self.node(node_id)?;
        for iface in &node.interfaces {
            if let Some(addr) = iface.address {
                return Some(addr.addr());
            }
            if let Some(addr6) = iface.ipv6_address {
                return Some(addr6.addr());
            }
        }
        None
    }

    /// Collects all firewall rules effective on a node (node-local + targeted global policies).
    pub fn effective_firewall_rules_for(&self, node_id: &str) -> Vec<FirewallRule> {
        let mut rules = Vec::new();
        if let Some(n) = self.node(node_id) {
            rules.extend(n.firewall_rules.clone());
        }
        for pol in &self.policies {
            if pol.target_nodes.is_empty() || pol.target_nodes.iter().any(|t| t == node_id) {
                rules.extend(pol.rules.clone());
            }
        }
        rules.sort_by_key(|r| r.priority);
        rules
    }
}

/// Supported device/node categories (all 17 required types).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum NodeType {
    #[default]
    Computer,
    Server,
    Router,
    Switch,
    Layer3Switch,
    Firewall,
    LoadBalancer,
    DnsServer,
    DhcpServer,
    VpnGateway,
    ProxyServer,
    DatabaseServer,
    WebServer,
    InternetSimulator,
    IotDevice,
    Container,
    Custom,
}

impl NodeType {
    /// Whether this node type performs Layer 3 IP packet forwarding across interfaces by default.
    pub fn forwards_l3(self) -> bool {
        matches!(
            self,
            NodeType::Router
                | NodeType::Layer3Switch
                | NodeType::Firewall
                | NodeType::VpnGateway
                | NodeType::InternetSimulator
                | NodeType::LoadBalancer
                | NodeType::ProxyServer
        )
    }

    /// Whether this node type acts as a Layer 2 Ethernet bridge/switch.
    pub fn is_l2_switch(self) -> bool {
        matches!(self, NodeType::Switch | NodeType::Layer3Switch)
    }
}

impl fmt::Display for NodeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| "custom".into());
        write!(f, "{s}")
    }
}

/// 2D canvas coordinate for visual topology editors.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema, Default)]
pub struct CanvasPos {
    pub x: f64,
    pub y: f64,
}

/// Resource limits for a node (enforced via cgroups v2 in Real Mode and accounted in Simulation Mode).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NodeResources {
    #[serde(default = "default_cpu_cores")]
    pub cpu_cores: f64,
    #[serde(default = "default_memory_mb")]
    pub memory_mb: u64,
}

fn default_cpu_cores() -> f64 {
    1.0
}

fn default_memory_mb() -> u64 {
    256
}

impl Default for NodeResources {
    fn default() -> Self {
        Self {
            cpu_cores: default_cpu_cores(),
            memory_mb: default_memory_mb(),
        }
    }
}

/// A single network node within a topology.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Node {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type", default)]
    pub node_type: NodeType,
    #[serde(default = "default_os_runtime")]
    pub os_runtime: String,
    #[serde(default)]
    pub interfaces: Vec<Interface>,
    #[serde(default)]
    pub resources: NodeResources,
    #[serde(default)]
    pub routes: Vec<RouteEntry>,
    #[serde(default)]
    pub firewall_rules: Vec<FirewallRule>,
    #[serde(default)]
    pub nat_rules: Vec<NatRule>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
    #[serde(default)]
    pub startup_config: Vec<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub position: Option<CanvasPos>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_os_runtime() -> String {
    "sim-linux".to_string()
}

fn default_true() -> bool {
    true
}

impl Node {
    pub fn new(id: impl Into<String>, node_type: NodeType) -> Self {
        let id = id.into();
        Self {
            name: id.clone(),
            id,
            node_type,
            os_runtime: default_os_runtime(),
            interfaces: Vec::new(),
            resources: NodeResources::default(),
            routes: Vec::new(),
            firewall_rules: Vec::new(),
            nat_rules: Vec::new(),
            env: BTreeMap::new(),
            services: Vec::new(),
            startup_config: Vec::new(),
            group: None,
            position: None,
            enabled: true,
        }
    }

    pub fn interface(&self, name: &str) -> Option<&Interface> {
        self.interfaces.iter().find(|i| i.name == name)
    }

    pub fn interface_mut(&mut self, name: &str) -> Option<&mut Interface> {
        self.interfaces.iter_mut().find(|i| i.name == name)
    }
}

/// Switch port VLAN behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SwitchPortMode {
    Access {
        vlan: u16,
    },
    Trunk {
        allowed_vlans: Vec<u16>,
        native_vlan: Option<u16>,
    },
}

/// Network interface attached to a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Interface {
    pub name: String,
    #[serde(default)]
    pub address: Option<CidrAddr>,
    #[serde(default)]
    pub ipv6_address: Option<CidrAddr>,
    #[serde(default)]
    pub mac: Option<MacAddress>,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub vlan_id: Option<u16>,
    #[serde(default)]
    pub switch_port: Option<SwitchPortMode>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_mtu() -> u16 {
    1500
}

impl Interface {
    pub fn new(name: impl Into<String>, address: Option<CidrAddr>) -> Self {
        Self {
            name: name.into(),
            address,
            ipv6_address: None,
            mac: None,
            mtu: default_mtu(),
            vlan_id: None,
            switch_port: None,
            enabled: true,
        }
    }
}

/// Link endpoint formatted as `"node_id:interface_name"`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LinkEndpoint {
    pub node: String,
    pub interface: String,
}

impl LinkEndpoint {
    pub fn new(node: impl Into<String>, interface: impl Into<String>) -> Self {
        Self {
            node: node.into(),
            interface: interface.into(),
        }
    }
}

impl FromStr for LinkEndpoint {
    type Err = WireError;

    fn from_str(s: &str) -> WireResult<Self> {
        let (node, iface) = s.split_once(':').ok_or_else(|| {
            WireError::ParseError(format!(
                "invalid link endpoint '{s}': expected 'node_id:interface_name'"
            ))
        })?;
        if node.trim().is_empty() || iface.trim().is_empty() {
            return Err(WireError::ParseError(format!(
                "invalid link endpoint '{s}': node and interface cannot be empty"
            )));
        }
        Ok(Self {
            node: node.trim().to_string(),
            interface: iface.trim().to_string(),
        })
    }
}

impl fmt::Display for LinkEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.node, self.interface)
    }
}

impl Serialize for LinkEndpoint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for LinkEndpoint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        LinkEndpoint::from_str(&s).map_err(de::Error::custom)
    }
}

impl JsonSchema for LinkEndpoint {
    fn schema_name() -> String {
        "LinkEndpoint".to_string()
    }
    fn json_schema(gen: &mut schemars::gen::SchemaGenerator) -> schemars::schema::Schema {
        String::json_schema(gen)
    }
}

/// Realistic pre-defined link impairment profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LinkProfilePreset {
    Mobile4g,
    HomeBroadband,
    EnterpriseLan,
    SatelliteGeo,
    Intercontinental,
    Unstable,
    Congested,
}

/// Optional reverse-direction parameters for asymmetric links (e.g. ADSL, LTE, satellite).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AsymmetricProfile {
    pub reverse_bandwidth: Bandwidth,
    pub reverse_latency: SimDuration,
    #[serde(default)]
    pub reverse_jitter: SimDuration,
    #[serde(default)]
    pub reverse_packet_loss: PacketLoss,
}

/// Scheduled link condition change at a virtual timestamp.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ScheduledLinkChange {
    pub at: SimDuration,
    #[serde(default)]
    pub bandwidth: Option<Bandwidth>,
    #[serde(default)]
    pub latency: Option<SimDuration>,
    #[serde(default)]
    pub jitter: Option<SimDuration>,
    #[serde(default)]
    pub packet_loss: Option<PacketLoss>,
    #[serde(default)]
    pub up: Option<bool>,
}

/// Point-to-point network link connecting two node interfaces with statistical impairment settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Link {
    pub id: String,
    pub source: LinkEndpoint,
    pub target: LinkEndpoint,
    #[serde(default)]
    pub bandwidth: Bandwidth,
    #[serde(default)]
    pub latency: SimDuration,
    #[serde(default)]
    pub jitter: SimDuration,
    #[serde(default)]
    pub packet_loss: PacketLoss,
    #[serde(default)]
    pub packet_duplication: PacketLoss,
    #[serde(default)]
    pub packet_reordering: PacketLoss,
    #[serde(default)]
    pub packet_corruption: PacketLoss,
    #[serde(default = "default_queue_size")]
    pub queue_size: usize,
    #[serde(default = "default_mtu")]
    pub mtu: u16,
    #[serde(default)]
    pub burst_capacity_bytes: Option<usize>,
    #[serde(default)]
    pub asymmetric: Option<AsymmetricProfile>,
    #[serde(default)]
    pub profile: Option<LinkProfilePreset>,
    #[serde(default)]
    pub schedule: Vec<ScheduledLinkChange>,
    #[serde(default = "default_true")]
    pub up: bool,
}

fn default_queue_size() -> usize {
    1024
}

impl Link {
    pub fn new(id: impl Into<String>, source: LinkEndpoint, target: LinkEndpoint) -> Self {
        Self {
            id: id.into(),
            source,
            target,
            bandwidth: Bandwidth::from_gbps(1),
            latency: SimDuration::from_ms(1),
            jitter: SimDuration::ZERO,
            packet_loss: PacketLoss::ZERO,
            packet_duplication: PacketLoss::ZERO,
            packet_reordering: PacketLoss::ZERO,
            packet_corruption: PacketLoss::ZERO,
            queue_size: default_queue_size(),
            mtu: default_mtu(),
            burst_capacity_bytes: None,
            asymmetric: None,
            profile: None,
            schedule: Vec::new(),
            up: true,
        }
    }

    /// Populates realistic link parameters from a named preset when fields are left at defaults.
    pub fn apply_preset_if_default(&mut self, preset: LinkProfilePreset) {
        let is_default_bw = self.bandwidth == Bandwidth::default();
        let is_default_lat = self.latency == SimDuration::ZERO;
        match preset {
            LinkProfilePreset::Mobile4g => {
                if is_default_bw {
                    self.bandwidth = Bandwidth::from_mbps(35);
                }
                if is_default_lat {
                    self.latency = SimDuration::from_ms(45);
                }
                if self.jitter == SimDuration::ZERO {
                    self.jitter = SimDuration::from_ms(15);
                }
                if self.packet_loss == PacketLoss::ZERO {
                    self.packet_loss = PacketLoss::from_percent(0.8).unwrap();
                }
            }
            LinkProfilePreset::HomeBroadband => {
                if is_default_bw {
                    self.bandwidth = Bandwidth::from_mbps(100);
                }
                if is_default_lat {
                    self.latency = SimDuration::from_ms(12);
                }
                if self.jitter == SimDuration::ZERO {
                    self.jitter = SimDuration::from_ms(3);
                }
                if self.asymmetric.is_none() {
                    self.asymmetric = Some(AsymmetricProfile {
                        reverse_bandwidth: Bandwidth::from_mbps(25),
                        reverse_latency: SimDuration::from_ms(14),
                        reverse_jitter: SimDuration::from_ms(4),
                        reverse_packet_loss: PacketLoss::ZERO,
                    });
                }
            }
            LinkProfilePreset::EnterpriseLan => {
                if is_default_bw {
                    self.bandwidth = Bandwidth::from_gbps(10);
                }
                if is_default_lat {
                    self.latency = SimDuration::from_us(200);
                }
            }
            LinkProfilePreset::SatelliteGeo => {
                if is_default_bw {
                    self.bandwidth = Bandwidth::from_mbps(25);
                }
                if is_default_lat {
                    self.latency = SimDuration::from_ms(300);
                }
                if self.jitter == SimDuration::ZERO {
                    self.jitter = SimDuration::from_ms(25);
                }
                if self.packet_loss == PacketLoss::ZERO {
                    self.packet_loss = PacketLoss::from_percent(0.5).unwrap();
                }
            }
            LinkProfilePreset::Intercontinental => {
                if is_default_bw {
                    self.bandwidth = Bandwidth::from_gbps(1);
                }
                if is_default_lat {
                    self.latency = SimDuration::from_ms(95);
                }
                if self.jitter == SimDuration::ZERO {
                    self.jitter = SimDuration::from_ms(5);
                }
            }
            LinkProfilePreset::Unstable => {
                if is_default_bw {
                    self.bandwidth = Bandwidth::from_mbps(10);
                }
                if is_default_lat {
                    self.latency = SimDuration::from_ms(120);
                }
                if self.jitter == SimDuration::ZERO {
                    self.jitter = SimDuration::from_ms(60);
                }
                if self.packet_loss == PacketLoss::ZERO {
                    self.packet_loss = PacketLoss::from_percent(8.0).unwrap();
                }
                if self.packet_reordering == PacketLoss::ZERO {
                    self.packet_reordering = PacketLoss::from_percent(3.0).unwrap();
                }
            }
            LinkProfilePreset::Congested => {
                if is_default_bw {
                    self.bandwidth = Bandwidth::from_mbps(5);
                }
                if is_default_lat {
                    self.latency = SimDuration::from_ms(85);
                }
                if self.jitter == SimDuration::ZERO {
                    self.jitter = SimDuration::from_ms(35);
                }
                if self.packet_loss == PacketLoss::ZERO {
                    self.packet_loss = PacketLoss::from_percent(3.5).unwrap();
                }
                self.queue_size = self.queue_size.min(64);
            }
        }
    }

    /// Returns directional `(bandwidth, latency, jitter, loss)` for `from_node -> to_node`.
    pub fn directional_params(
        &self,
        from_node: &str,
    ) -> (Bandwidth, SimDuration, SimDuration, PacketLoss) {
        if from_node == self.target.node {
            if let Some(ref asym) = self.asymmetric {
                return (
                    asym.reverse_bandwidth,
                    asym.reverse_latency,
                    asym.reverse_jitter,
                    asym.reverse_packet_loss,
                );
            }
        }
        (self.bandwidth, self.latency, self.jitter, self.packet_loss)
    }

    /// Given one endpoint `(node, iface)`, returns the opposite endpoint if this link connects it.
    pub fn peer_of(&self, node: &str, iface: &str) -> Option<&LinkEndpoint> {
        if self.source.node == node && self.source.interface == iface {
            Some(&self.target)
        } else if self.target.node == node && self.target.interface == iface {
            Some(&self.source)
        } else {
            None
        }
    }
}

/// Static route entry attached to a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RouteEntry {
    pub destination: CidrAddr,
    #[serde(default)]
    pub gateway: Option<IpAddr>,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default = "default_metric")]
    pub metric: u32,
}

fn default_metric() -> u32 {
    100
}

/// Top-level route binding in manifest (`routes:` section).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GlobalRoute {
    pub node: String,
    pub destination: CidrAddr,
    #[serde(default)]
    pub gateway: Option<IpAddr>,
    #[serde(default)]
    pub interface: Option<String>,
    #[serde(default = "default_metric")]
    pub metric: u32,
}

/// Named network subnet definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SubnetDef {
    pub id: String,
    pub cidr: CidrAddr,
    #[serde(default)]
    pub gateway: Option<IpAddr>,
    #[serde(default)]
    pub vlan_id: Option<u16>,
    #[serde(default)]
    pub description: String,
}

/// IEEE 802.1Q VLAN definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VlanDef {
    pub id: u16,
    pub name: String,
    #[serde(default)]
    pub subnet: Option<CidrAddr>,
}

/// Logical visual/policy grouping of nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NodeGroup {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub nodes: Vec<String>,
}

/// Firewall chain direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum FirewallChain {
    Inbound,
    Outbound,
    #[default]
    Forward,
}

/// Firewall rule action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum FirewallAction {
    #[default]
    Allow,
    Deny,
    Reject,
    Log,
}

/// Transport/application protocol filter for firewall rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum FirewallProtocol {
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Dns,
    Http,
    Https,
}

/// Port match specification (single port or inclusive range).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum PortSpec {
    Single(u16),
    Range { start: u16, end: u16 },
}

impl PortSpec {
    pub fn matches(self, port: u16) -> bool {
        match self {
            PortSpec::Single(p) => p == port,
            PortSpec::Range { start, end } => port >= start && port <= end,
        }
    }

    pub fn covers(self, other: Self) -> bool {
        let (a_start, a_end) = match self {
            PortSpec::Single(p) => (p, p),
            PortSpec::Range { start, end } => (start, end),
        };
        let (b_start, b_end) = match other {
            PortSpec::Single(p) => (p, p),
            PortSpec::Range { start, end } => (start, end),
        };
        a_start <= b_start && a_end >= b_end
    }
}

/// Firewall / network policy rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FirewallRule {
    pub id: String,
    #[serde(default)]
    pub chain: FirewallChain,
    #[serde(default)]
    pub action: FirewallAction,
    #[serde(default)]
    pub protocol: FirewallProtocol,
    #[serde(default)]
    pub src_cidr: Option<CidrAddr>,
    #[serde(default)]
    pub dst_cidr: Option<CidrAddr>,
    #[serde(default)]
    pub src_port: Option<PortSpec>,
    #[serde(default)]
    pub dst_port: Option<PortSpec>,
    #[serde(default = "default_true")]
    pub stateful: bool,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_priority() -> i32 {
    100
}

/// Named group of firewall rules applicable to one or more nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NetworkPolicy {
    pub id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub target_nodes: Vec<String>,
    #[serde(default)]
    pub rules: Vec<FirewallRule>,
}

/// NAT / Port Forwarding rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NatRule {
    pub id: String,
    pub kind: NatKind,
    #[serde(default)]
    pub out_interface: Option<String>,
    #[serde(default)]
    pub match_dst_port: Option<u16>,
    #[serde(default)]
    pub target_ip: Option<IpAddr>,
    #[serde(default)]
    pub target_port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NatKind {
    Snat,
    Dnat,
    Masquerade,
    PortForward,
}

/// VPN tunnel software kinds supported in lab testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VpnKind {
    Wireguard,
    Openvpn,
    Ipsec,
}

/// Proxy software kinds supported in lab testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProxyKind {
    Socks5,
    HttpProxy,
    Shadowsocks,
    XrayCore,
    SingBox,
}

/// Load-balancing selection strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum LbAlgorithm {
    #[default]
    RoundRobin,
    LeastConnections,
    IpHash,
}

/// Services hosted on a node (simulated natively in Simulation Mode or executed in Real Mode).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServiceSpec {
    Dns {
        #[serde(default = "default_dns_port")]
        port: u16,
        #[serde(default)]
        records: BTreeMap<String, Vec<String>>,
        #[serde(default)]
        upstream: Option<String>,
        #[serde(default = "default_true")]
        running: bool,
    },
    Dhcp {
        pool_start: IpAddr,
        pool_end: IpAddr,
        gateway: IpAddr,
        #[serde(default)]
        dns_server: Option<IpAddr>,
        #[serde(default = "default_lease")]
        lease_secs: u32,
        #[serde(default = "default_true")]
        running: bool,
    },
    Http {
        #[serde(default = "default_http_port")]
        port: u16,
        #[serde(default = "default_http_status")]
        status_code: u16,
        #[serde(default = "default_http_body")]
        body: String,
        #[serde(default)]
        response_delay_ms: u64,
        #[serde(default = "default_true")]
        running: bool,
    },
    LoadBalancer {
        #[serde(default = "default_http_port")]
        listen_port: u16,
        #[serde(default)]
        backends: Vec<String>,
        #[serde(default)]
        algorithm: LbAlgorithm,
        #[serde(default = "default_true")]
        running: bool,
    },
    Vpn {
        vpn_kind: VpnKind,
        #[serde(default = "default_wg_port")]
        listen_port: u16,
        #[serde(default)]
        tunnel_subnet: Option<CidrAddr>,
        #[serde(default)]
        peer_endpoint: Option<String>,
        #[serde(default = "default_vpn_overhead")]
        overhead_bytes: u16,
        #[serde(default = "default_true")]
        running: bool,
    },
    Proxy {
        proxy_kind: ProxyKind,
        #[serde(default = "default_proxy_port")]
        listen_port: u16,
        #[serde(default)]
        upstream: Option<String>,
        #[serde(default = "default_true")]
        running: bool,
    },
    Database {
        #[serde(default = "default_db_port")]
        port: u16,
        #[serde(default = "default_db_engine")]
        engine: String,
        #[serde(default = "default_true")]
        running: bool,
    },
    Custom {
        name: String,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        command: Option<String>,
        #[serde(default = "default_true")]
        running: bool,
    },
}

fn default_dns_port() -> u16 {
    53
}
fn default_lease() -> u32 {
    3600
}
fn default_http_port() -> u16 {
    80
}
fn default_http_status() -> u16 {
    200
}
fn default_http_body() -> String {
    "OK".to_string()
}
fn default_wg_port() -> u16 {
    51820
}
fn default_vpn_overhead() -> u16 {
    60
}
fn default_proxy_port() -> u16 {
    1080
}
fn default_db_port() -> u16 {
    5432
}
fn default_db_engine() -> String {
    "postgres".to_string()
}

impl ServiceSpec {
    pub fn kind_name(&self) -> &'static str {
        match self {
            ServiceSpec::Dns { .. } => "dns",
            ServiceSpec::Dhcp { .. } => "dhcp",
            ServiceSpec::Http { .. } => "http",
            ServiceSpec::LoadBalancer { .. } => "load_balancer",
            ServiceSpec::Vpn { .. } => "vpn",
            ServiceSpec::Proxy { .. } => "proxy",
            ServiceSpec::Database { .. } => "database",
            ServiceSpec::Custom { .. } => "custom",
        }
    }

    pub fn is_running(&self) -> bool {
        match self {
            ServiceSpec::Dns { running, .. }
            | ServiceSpec::Dhcp { running, .. }
            | ServiceSpec::Http { running, .. }
            | ServiceSpec::LoadBalancer { running, .. }
            | ServiceSpec::Vpn { running, .. }
            | ServiceSpec::Proxy { running, .. }
            | ServiceSpec::Database { running, .. }
            | ServiceSpec::Custom { running, .. } => *running,
        }
    }

    pub fn set_running(&mut self, state: bool) {
        match self {
            ServiceSpec::Dns { running, .. }
            | ServiceSpec::Dhcp { running, .. }
            | ServiceSpec::Http { running, .. }
            | ServiceSpec::LoadBalancer { running, .. }
            | ServiceSpec::Vpn { running, .. }
            | ServiceSpec::Proxy { running, .. }
            | ServiceSpec::Database { running, .. }
            | ServiceSpec::Custom { running, .. } => *running = state,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reference_yaml_manifest() {
        let yaml = r#"
version: "1"

project:
  name: office-network
  description: Isolated network testing laboratory

runtime:
  mode: simulation
  seed: 42

nodes:
  - id: client
    type: computer
    interfaces:
      - name: eth0
        address: 10.0.1.2/24

  - id: router
    type: router
    interfaces:
      - name: eth0
        address: 10.0.1.1/24
      - name: eth1
        address: 10.0.2.1/24

  - id: server
    type: server
    interfaces:
      - name: eth0
        address: 10.0.2.2/24

links:
  - id: link-01
    source: client:eth0
    target: router:eth0
    bandwidth: 100mbps
    latency: 10ms

  - id: link-02
    source: router:eth1
    target: server:eth0
    bandwidth: 1gbps
    latency: 5ms

routes:
  - node: client
    destination: 0.0.0.0/0
    gateway: 10.0.1.1

  - node: server
    destination: 0.0.0.0/0
    gateway: 10.0.2.1
"#;
        let (topo, warnings) = Topology::from_yaml_str(yaml).unwrap();
        assert!(warnings.is_empty());
        assert_eq!(topo.project.name, "office-network");
        assert_eq!(topo.nodes.len(), 3);
        assert_eq!(topo.links.len(), 2);
        assert_eq!(topo.routes.len(), 2);
        assert_eq!(topo.links[0].bandwidth, Bandwidth::from_mbps(100));
        assert_eq!(topo.links[0].latency, SimDuration::from_ms(10));
        // Deterministic MAC populated
        assert!(topo.nodes[0].interfaces[0].mac.is_some());
    }
}
