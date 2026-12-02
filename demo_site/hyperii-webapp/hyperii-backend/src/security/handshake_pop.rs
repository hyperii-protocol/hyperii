#![forbid(unsafe_code)]
//! Fresh transcript-bound handshake Proof-of-Possession verification (`ADR-002`, `ADR-304`).
//!
//! Ensures no client can claim an arbitrary `HgeiV3` identity on `CLIENT_HELLO`:
//! the peer must sign `BLAKE3(server_ek) || client_ct || dcid || hcap_pk` with its
//! `DomainContext::TransportKeyCert` Ed25519 private key AFTER receiving `SERVER_HELLO`.

use hyperii_crypto::DomainContext;
use hyperii_wasm::{build_handshake_pop_transcript, derive_session_hgei};

use crate::models::VerifiedClientIdentity;

/// Canonical fixed byte length of an authenticated `CLIENT_HELLO` handshake message:
/// `[TAG(1) | transport_pk(32) | hcap_pk(32) | xwing_ct(1120) | pop_sig(64)] = 1,249 bytes`.
pub const CLIENT_HELLO_POP_LEN: usize = 1 + 32 + 32 + 1120 + 64;

/// Parse and cryptographically verify `CLIENT_HELLO`, returning `(xwing_ct, VerifiedClientIdentity)`.
///
/// Rejects truncated frames, forged signatures, and cross-connection replayed PoPs.
pub fn verify_client_hello_pop(
    raw_frame: &[u8],
    server_ek: &[u8],
    dcid: u64,
) -> Result<(Vec<u8>, VerifiedClientIdentity), String> {
    if raw_frame.len() != CLIENT_HELLO_POP_LEN {
        return Err(format!(
            "Invalid CLIENT_HELLO length: expected {CLIENT_HELLO_POP_LEN}, got {}",
            raw_frame.len()
        ));
    }

    let mut transport_pk = [0u8; 32];
    transport_pk.copy_from_slice(&raw_frame[1..33]);

    let mut hcap_pk = [0u8; 32];
    hcap_pk.copy_from_slice(&raw_frame[33..65]);

    let client_ct = raw_frame[65..1185].to_vec();

    let mut pop_sig = [0u8; 64];
    pop_sig.copy_from_slice(&raw_frame[1185..1249]);

    let transcript = build_handshake_pop_transcript(server_ek, &client_ct, dcid, &hcap_pk);
    if !DomainContext::TransportKeyCert.verify_domain(&transport_pk, &transcript, &pop_sig) {
        return Err(
            "Invalid TransportKeyCert Ed25519 Proof-of-Possession signature over X-Wing transcript"
                .to_string(),
        );
    }

    let session_hgei = derive_session_hgei(&transport_pk, &hcap_pk);
    Ok((
        client_ct,
        VerifiedClientIdentity {
            session_hgei,
            transport_pk,
            hcap_pk,
        },
    ))
}
