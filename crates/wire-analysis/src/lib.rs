//! Deterministic network diagnostics (Network Doctor), statistical performance
//! benchmarking, Chaos Engineering scenario execution, and redacted report export.

pub mod benchmark;
pub mod chaos;
pub mod doctor;
pub mod report;

pub use benchmark::{
    compare_benchmarks, compute_stats, BenchmarkComparison, BenchmarkConfig, BenchmarkReport,
    StatsSummary,
};
pub use chaos::{
    ChaosAction, ChaosAssertion, ChaosEventSpec, ChaosReport, ChaosRunner, ChaosScenario,
    ChaosScenarioFile,
};
pub use doctor::{
    Certainty, ConnectivityDiagnosis, DiagnosticFinding, DiagnosticKind, DoctorReport,
    NetworkDoctor,
};
pub use report::{export_lab_report, ReportFormat};
