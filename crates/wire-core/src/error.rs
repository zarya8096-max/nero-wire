//! Unified structured error types across Nero Wire crates.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical result alias for Nero Wire operations.
pub type WireResult<T> = Result<T, WireError>;

/// Machine-readable error category returned by API, CLI, and MCP layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    InvalidInput,
    ValidationFailed,
    NotFound,
    Conflict,
    PermissionDenied,
    SecurityViolation,
    ResourceLimitExceeded,
    UnsupportedPlatform,
    ParseError,
    IoError,
    RuntimeError,
    Timeout,
    Internal,
}

/// Primary error enum for Nero Wire.
#[derive(Debug, Error)]
pub enum WireError {
    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("validation failed: {0}")]
    ValidationFailed(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("security policy violation: {0}")]
    SecurityViolation(String),

    #[error("resource limit exceeded: {0}")]
    ResourceLimitExceeded(String),

    #[error("unsupported on current platform: {0}")]
    UnsupportedPlatform(String),

    #[error("parse error: {0}")]
    ParseError(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("runtime error: {0}")]
    Runtime(String),

    #[error("operation timed out: {0}")]
    Timeout(String),
}

impl WireError {
    /// Returns the structured machine-readable error code.
    pub fn code(&self) -> ErrorCode {
        match self {
            WireError::InvalidInput(_) => ErrorCode::InvalidInput,
            WireError::ValidationFailed(_) => ErrorCode::ValidationFailed,
            WireError::NotFound(_) => ErrorCode::NotFound,
            WireError::Conflict(_) => ErrorCode::Conflict,
            WireError::PermissionDenied(_) => ErrorCode::PermissionDenied,
            WireError::SecurityViolation(_) => ErrorCode::SecurityViolation,
            WireError::ResourceLimitExceeded(_) => ErrorCode::ResourceLimitExceeded,
            WireError::UnsupportedPlatform(_) => ErrorCode::UnsupportedPlatform,
            WireError::ParseError(_) => ErrorCode::ParseError,
            WireError::Io(_) => ErrorCode::IoError,
            WireError::Serialization(_) => ErrorCode::ParseError,
            WireError::Runtime(_) => ErrorCode::RuntimeError,
            WireError::Timeout(_) => ErrorCode::Timeout,
        }
    }

    /// Maps error to a standard POSIX/CLI exit code.
    pub fn exit_code(&self) -> i32 {
        match self {
            WireError::InvalidInput(_) | WireError::ParseError(_) => 2,
            WireError::ValidationFailed(_) => 3,
            WireError::NotFound(_) => 4,
            WireError::PermissionDenied(_) | WireError::SecurityViolation(_) => 5,
            WireError::UnsupportedPlatform(_) => 6,
            WireError::ResourceLimitExceeded(_) => 7,
            WireError::Timeout(_) => 124,
            WireError::Conflict(_)
            | WireError::Io(_)
            | WireError::Serialization(_)
            | WireError::Runtime(_) => 1,
        }
    }
}
