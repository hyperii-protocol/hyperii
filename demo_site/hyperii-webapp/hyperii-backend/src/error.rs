#![forbid(unsafe_code)]
//! Unified canonical HyperII v3.0 error types and structured response mapping.
//!
//! Maps application and cryptographic failures onto normative `CanonicalErrorCategory`
//! wire codes (`0x01..0x10`, Master Spec §9.6) without leaking stack traces or panicking
//! on malformed peer inputs.

use hyperii_hcs::CanonicalErrorCategory;
use serde_json::{json, Value};

/// Structured RPC error returned to callers over an encrypted `OP_RPC_RESPONSE` frame.
#[derive(Debug, Clone)]
pub struct AppError {
    /// HTTP-equivalent numeric status code for seamless frontend transport parity.
    pub status: u16,
    /// Normative HyperII v3.0 error category (`0x01..0x10`).
    pub category: CanonicalErrorCategory,
    /// Human-readable diagnostic error message.
    pub message: String,
    /// Optional structured metadata (e.g., `expectedMsgIdHex`, `provenanceHgei`, `errorCode`).
    pub extra: Value,
}

impl AppError {
    /// Construct a `400 InvalidArgument` (`0x01`) error.
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: 400,
            category: CanonicalErrorCategory::InvalidArgument,
            message: msg.into(),
            extra: json!({}),
        }
    }

    /// Construct a `401 Unauthenticated` (`0x02`) error.
    pub fn unauthenticated(msg: impl Into<String>) -> Self {
        Self {
            status: 401,
            category: CanonicalErrorCategory::Unauthenticated,
            message: msg.into(),
            extra: json!({}),
        }
    }

    /// Construct a `403 PermissionDenied` (`0x03`) error.
    pub fn permission_denied(msg: impl Into<String>) -> Self {
        Self {
            status: 403,
            category: CanonicalErrorCategory::PermissionDenied,
            message: msg.into(),
            extra: json!({}),
        }
    }

    /// Construct a `403 HumanApprovalRequired` (`0x04`) error with structured HITL fields.
    pub fn hitl_required(msg: impl Into<String>, extra: Value) -> Self {
        Self {
            status: 403,
            category: CanonicalErrorCategory::HumanApprovalRequired,
            message: msg.into(),
            extra,
        }
    }

    /// Construct a `403 TaintPolicyViolation` (`0x05`) error with structured provenance fields.
    pub fn taint_violation(msg: impl Into<String>, extra: Value) -> Self {
        Self {
            status: 403,
            category: CanonicalErrorCategory::TaintPolicyViolation,
            message: msg.into(),
            extra,
        }
    }

    /// Construct a `404 NotFound` (`0x06`) error.
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: 404,
            category: CanonicalErrorCategory::NotFound,
            message: msg.into(),
            extra: json!({}),
        }
    }

    /// Construct a `409 ConflictAlreadyExists` (`0x07`) error.
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: 409,
            category: CanonicalErrorCategory::ConflictAlreadyExists,
            message: msg.into(),
            extra: json!({}),
        }
    }

    /// Construct a `500 InternalFault` (`0x10`) error.
    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: 500,
            category: CanonicalErrorCategory::InternalFault,
            message: msg.into(),
            extra: json!({}),
        }
    }

    /// Canonical hexadecimal error category wire code (e.g. `"0x04"`, `"0x05"`).
    pub fn error_code_hex(&self) -> String {
        format!("0x{:02x}", self.category as u8)
    }
}
