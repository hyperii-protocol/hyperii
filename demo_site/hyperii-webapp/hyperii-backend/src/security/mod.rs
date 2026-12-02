#![forbid(unsafe_code)]
//! Cryptographic security enforcement layer for the StandardDispatch HyperII v3.0 server.
//!
//! Submodules:
//! - [`handshake_pop`]: Fresh per-connection Ed25519 Proof-of-Possession over the X-Wing transcript.
//! - [`hcap`]: Root `HCapTokenV3` minting, 1-hop & 2-hop offline delegation chain verification, and O(1) `CCBF` revocation.
//! - [`ai_guard`]: Wire-level `Tainted<T>` IFC barrier (`0x05`) and parameter-committed `HUMAN_ENCLAVE_SIGNATURE` gate (`0x04`).

pub mod ai_guard;
pub mod hcap;
pub mod handshake_pop;

use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};

use crate::models::{AuthUser, JwtClaims};

/// Encode raw bytes into lowercase hexadecimal.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Decode a hexadecimal string into raw bytes without panicking.
pub fn from_hex(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err("Invalid hex length (must be even)".to_string());
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| "Invalid hex digit".to_string())?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "Invalid hex digit".to_string())?;
        out.push(((hi << 4) | lo) as u8);
    }
    Ok(out)
}

/// Decode a fixed-length `[u8; N]` byte array from hexadecimal.
pub fn decode_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let raw = from_hex(s)?;
    if raw.len() != N {
        return Err(format!("{label}: expected {N} bytes, got {}", raw.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Current UNIX timestamp in seconds.
pub fn now_utc_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Issue a signed user profile JWT (always paired with session-bound `HCapTokenV3` on writes).
pub fn sign_session_jwt(user: &AuthUser, secret: &str) -> Result<String, String> {
    let exp = now_utc_secs() as usize + 12 * 3600;
    let claims = JwtClaims {
        id: user.id,
        email: user.email.clone(),
        full_name: user.full_name.clone(),
        bio: user.bio.clone(),
        role: user.role.clone(),
        exp,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| format!("Session JWT signing failed: {e}"))
}

/// Verify an optional session JWT and extract its `AuthUser` profile.
pub fn verify_session_jwt(token: Option<&str>, secret: &str) -> Option<AuthUser> {
    let raw = token?.trim();
    if raw.is_empty() {
        return None;
    }
    let data = decode::<JwtClaims>(
        raw,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::default(),
    )
    .ok()?;
    Some(AuthUser {
        id: data.claims.id,
        email: data.claims.email,
        full_name: data.claims.full_name,
        bio: data.claims.bio,
        role: data.claims.role,
    })
}
