//! Network topology graph model, versioned YAML/JSON serialization,
//! static validation, graph analysis, and firewall policy auditing.

pub mod graph;
pub mod model;
pub mod policy;
pub mod validator;

pub use graph::{GraphSummary, PathCandidate, TopologyGraph};
pub use model::*;
pub use policy::{PolicyAnalyzer, PolicyFinding, PolicyFindingKind, PolicyReport};
pub use validator::{IssueSeverity, TopologyValidator, ValidationIssue, ValidationReport};
