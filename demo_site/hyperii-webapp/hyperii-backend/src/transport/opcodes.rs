#![forbid(unsafe_code)]
//! Normative HES Operation IDs and embedded `.hcs` contract parser/linter verification.

use hyperii_hcs::{lint_hcs_contract, parse_hcs_contract, HcsContractAst};

/// Normative `.hcs` contract source embedded at compile time and verified by `hyperii-hcs` at startup.
pub const EDITORIAL_HCS_CONTRACT: &str = include_str!("../../contracts/standarddispatch.hcs");

/// Pre-generated machine-parseable opcode & transport manifest JSON.
pub const OPCODE_MANIFEST_JSON: &str = include_str!("../../generated/opcode_manifest.json");

// Client -> Server HES Operation IDs (1..=22)
pub const OP_HEALTH_GET: u64 = 1;
pub const OP_ROUTES_MANIFEST: u64 = 2;
pub const OP_AUTH_REGISTER: u64 = 3;
pub const OP_AUTH_LOGIN: u64 = 4;
pub const OP_AUTH_ME: u64 = 5;
pub const OP_AUTH_PROFILE: u64 = 6;
pub const OP_AUTH_PASSWORD: u64 = 7;
pub const OP_POSTS_LIST: u64 = 8;
pub const OP_POSTS_GET: u64 = 9;
pub const OP_POSTS_CREATE: u64 = 10;
pub const OP_POSTS_UPDATE: u64 = 11;
pub const OP_POSTS_DELETE: u64 = 12;
pub const OP_POSTS_EXPORT_STREAM: u64 = 13;
pub const OP_POSTS_EXPORT_CSV: u64 = 14;
pub const OP_BOOKMARKS_LIST: u64 = 15;
pub const OP_BOOKMARKS_ADD: u64 = 16;
pub const OP_BOOKMARKS_REMOVE: u64 = 17;
pub const OP_STATS_OVERVIEW: u64 = 18;
pub const OP_HCAP_REVOKE: u64 = 19;
pub const OP_AI_PROCESS_SUBMISSION: u64 = 20;
pub const OP_AI_MODERATE_DELETE: u64 = 21;
pub const OP_ADMIN_REGISTER_ENCLAVE_PK: u64 = 22;

// Server -> Client HES Push / Response Operation IDs
pub const OP_RPC_RESPONSE: u64 = 100;
pub const OP_BULK_CHUNK: u64 = 101;
pub const OP_LIVE_EVENT: u64 = 200;
pub const OP_TELEMETRY_UPDATE: u64 = 201;

/// Parse and statically lint `contracts/standarddispatch.hcs` using the real `hyperii-hcs` compiler.
pub fn load_and_verify_contract() -> Result<HcsContractAst, String> {
    let ast = parse_hcs_contract(EDITORIAL_HCS_CONTRACT)?;
    lint_hcs_contract(&ast).map_err(|errs| format!("HCS contract lint failed: {errs:?}"))?;
    Ok(ast)
}
