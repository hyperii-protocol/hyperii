#![forbid(unsafe_code)]
//! # `agility` — Cryptographic Agility Operations, Downgrade Defense & GREASE (Stage 58 / ADR-344)
//!
//! Provides normative cipher-suite negotiation, transcript-bound downgrade defense,
//! and anti-ossification mechanisms aligned with Section 5.1 & Table 17 of the HyperII v3
//! Master Specification and Feature `F17` in `review & changes02.docx`.
//!
//! ### Core Architectural Guarantees:
//! 1. **Registered Cipher Suite Catalogue (Table 17)**:
//!    Normative 16-bit suite identifiers binding Noise handshake patterns, AEAD algorithms,
//!    and Post-Quantum hybrid KEMs (Noise_XXhfs, Noise_IKhfs, X-Wing, CNSA 2.0).
//! 2. **RFC 8701 GREASE Anti-Ossification**:
//!    16 reserved cipher suite values injected into client advertisements to guarantee that
//!    intermediary middleboxes and peer servers do not ossify on initial suite choices.
//!    Servers MUST ignore GREASE values during selection, and clients MUST reject any server
//!    that incorrectly selects a GREASE suite.
//! 3. **Noise Prologue Transcript Binding Downgrade Defense**:
//!    The handshake prologue incorporates the full list of offered suites, server supported suites,
//!    selected suite, and protocol version. Any active Man-In-The-Middle (MITM) attempting to strip
//!    quantum-resistant suites or force fallback to weaker primitives induces a transcript mismatch,
//!    aborting the session before key emission.
//! 4. **Canonical 176-Byte Wire Descriptor (`WIRE_LEN = 176`, Magic `HCA1`)**:
//!    Cryptographically authenticated agility negotiation envelope verified with keyed BLAKE3 MACs
//!    under domain separation (`HYPERII-V3-CRYPTO-AGILITY-V1`).

use crate::{blake3_derive_key, blake3_keyed_hash, constant_time_eq_32, HgeiV3};

/// Domain separation context string for cryptographic agility negotiation (`ADR-301`).
pub const DOMAIN_CRYPTO_AGILITY: &str = "HYPERII-V3-CRYPTO-AGILITY-V1";

/// Wire magic prefix for crypto agility descriptors ('HCA1').
pub const AGILITY_MAGIC: [u8; 4] = [0x48, 0x43, 0x41, 0x31];

/// Canonical wire length of a serialized `CryptoAgilityDescriptor` in bytes.
pub const WIRE_LEN: usize = 176;

/// RFC 8701 GREASE reserved cipher suite values.
///
/// These values match the pattern `0x?A?A` and are reserved across IETF and HyperII specifications
/// to test protocol extensibility and prevent ecosystem ossification.
pub const GREASE_SUITES: [u16; 16] = [
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
];

/// Returns `true` if the given 16-bit suite identifier is a reserved RFC 8701 GREASE value.
#[inline]
pub fn is_grease_suite(val: u16) -> bool {
    GREASE_SUITES.contains(&val)
}

/// Normative HyperII v3 Cipher Suite Identifiers (Master Specification Table 17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u16)]
pub enum CipherSuiteId {
    /// 0x01: Noise_XXhfs_25519+XWing_ChaChaPoly_BLAKE2s (Default MTI for Micro, Standard, Edge-DC).
    DefaultNoiseXX = 0x0001,
    /// 0x02: Noise_XXhfs_25519+XWing_AESGCM_SHA256 (Hardware-AES MTI for Standard, Edge-DC, Regulated).
    HwAesNoiseXX = 0x0002,
    /// 0x03: Noise_IKhfs_25519+XWing_ChaChaPoly_BLAKE2s (0-RTT IK Cached Peer for Standard, Edge-DC).
    ZeroRttNoiseIK = 0x0003,
    /// 0x04: Noise_IKhfs_25519+XWing_AESGCM_SHA256 (0-RTT HW-AES for Standard, Edge-DC, Regulated).
    ZeroRttHwAesNoiseIK = 0x0004,
    /// 0x05: Noise_XXhfs_P384+MLKEM1024_AESGCM_SHA384 (CNSA 2.0 High-Assurance for Regulated).
    Cnsa2RegulatedNoiseXX = 0x0005,
}

/// Operational lifecycle state of a cryptographic suite (Feature F17 deprecation playbook).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuiteLifecycle {
    /// Experimental or draft suite undergoing standardization.
    Draft,
    /// Fully approved, active production suite recommended for general deployment.
    Current,
    /// Legacy suite scheduled for deprecation; emission triggers audit warnings.
    Deprecated,
    /// Inactive or revoked suite; negotiation MUST be rejected by compliant implementations.
    Sunset,
}

impl CipherSuiteId {
    /// Parse from wire representation u16.
    pub fn from_u16(val: u16) -> Result<Self, AgilityError> {
        match val {
            0x0001 => Ok(Self::DefaultNoiseXX),
            0x0002 => Ok(Self::HwAesNoiseXX),
            0x0003 => Ok(Self::ZeroRttNoiseIK),
            0x0004 => Ok(Self::ZeroRttHwAesNoiseIK),
            0x0005 => Ok(Self::Cnsa2RegulatedNoiseXX),
            other if is_grease_suite(other) => Err(AgilityError::GreaseSelectedByServer(other)),
            other => Err(AgilityError::UnsupportedSuite(other)),
        }
    }

    /// Return wire representation u16.
    pub fn as_u16(&self) -> u16 {
        *self as u16
    }

    /// Canonical Noise protocol pattern string.
    pub fn canonical_name(&self) -> &'static str {
        match self {
            Self::DefaultNoiseXX => "Noise_XXhfs_25519+XWing_ChaChaPoly_BLAKE2s",
            Self::HwAesNoiseXX => "Noise_XXhfs_25519+XWing_AESGCM_SHA256",
            Self::ZeroRttNoiseIK => "Noise_IKhfs_25519+XWing_ChaChaPoly_BLAKE2s",
            Self::ZeroRttHwAesNoiseIK => "Noise_IKhfs_25519+XWing_AESGCM_SHA256",
            Self::Cnsa2RegulatedNoiseXX => "Noise_XXhfs_P384+MLKEM1024_AESGCM_SHA384",
        }
    }

    /// AEAD cipher algorithm name.
    pub fn aead_cipher(&self) -> &'static str {
        match self {
            Self::DefaultNoiseXX | Self::ZeroRttNoiseIK => "ChaCha20-Poly1305",
            Self::HwAesNoiseXX | Self::ZeroRttHwAesNoiseIK | Self::Cnsa2RegulatedNoiseXX => {
                "AES-256-GCM"
            }
        }
    }

    /// KEM and DH group description.
    pub fn kem_group(&self) -> &'static str {
        match self {
            Self::DefaultNoiseXX | Self::HwAesNoiseXX => "X25519 + ML-KEM-768 (X-Wing)",
            Self::ZeroRttNoiseIK | Self::ZeroRttHwAesNoiseIK => "X25519 + ML-KEM-768 (Pre-fetched)",
            Self::Cnsa2RegulatedNoiseXX => "P-384 + ML-KEM-1024",
        }
    }

    /// Operational lifecycle status of the cipher suite.
    pub fn lifecycle(&self) -> SuiteLifecycle {
        match self {
            Self::DefaultNoiseXX
            | Self::HwAesNoiseXX
            | Self::ZeroRttNoiseIK
            | Self::ZeroRttHwAesNoiseIK
            | Self::Cnsa2RegulatedNoiseXX => SuiteLifecycle::Current,
        }
    }

    /// Returns `true` if this suite incorporates Post-Quantum hybrid key exchange.
    pub fn is_post_quantum(&self) -> bool {
        true
    }
}

/// Errors occurring during cryptographic agility negotiation, GREASE verification, or prologue validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgilityError {
    /// Wire frame length mismatch.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic frame header does not match expected 'HCA1'.
    InvalidMagic,
    /// Authorization MAC verification failed.
    AuthenticationFailed,
    /// No common mutually-supported cipher suite could be negotiated.
    NoCommonSuite,
    /// Unrecognized cipher suite ID.
    UnsupportedSuite(u16),
    /// Server improperly returned an RFC 8701 GREASE value as selected suite.
    GreaseSelectedByServer(u16),
    /// Server selected a suite that client never offered.
    ServerSelectedUnadvertisedSuite(u16),
    /// Attempted negotiation of a retired/sunset cipher suite.
    SunsetSuiteAttempted(u16),
    /// Handshake prologue transcript mismatch indicating MITM downgrade tampering.
    PrologueMismatch,
    /// Invalid parameter supplied during agility operations.
    InvalidParameter(String),
}

/// Computes the deterministic 32-byte Anti-Downgrade Prologue Digest.
///
/// Binds the client offered suites, server supported suites, selected suite,
/// and protocol version into a cryptographic transcript digest under `HYPERII-V3-CRYPTO-AGILITY-V1`.
pub fn compute_prologue_digest(
    client_offered: &[u16],
    server_supported: &[u16],
    selected_suite: CipherSuiteId,
    protocol_version: u32,
) -> [u8; 32] {
    let mut material = Vec::with_capacity(16 + (client_offered.len() + server_supported.len()) * 2);
    material.extend_from_slice(b"HYPERII-PROLOGUE-V1:");
    material.extend_from_slice(&protocol_version.to_be_bytes());
    material.extend_from_slice(&(client_offered.len() as u16).to_be_bytes());
    for s in client_offered {
        material.extend_from_slice(&s.to_be_bytes());
    }
    material.extend_from_slice(&(server_supported.len() as u16).to_be_bytes());
    for s in server_supported {
        material.extend_from_slice(&s.to_be_bytes());
    }
    material.extend_from_slice(&selected_suite.as_u16().to_be_bytes());

    blake3_derive_key(DOMAIN_CRYPTO_AGILITY, &material)
}

/// Cryptographic Agility Negotiation Engine (Feature F17 / ADR-344).
#[derive(Debug, Clone, Default)]
pub struct CryptoAgilityEngine;

impl CryptoAgilityEngine {
    /// Create a new agility engine instance.
    pub fn new() -> Self {
        Self
    }

    /// Construct client-offered cipher suite list with optional RFC 8701 GREASE injection.
    pub fn offer_suites(&self, preferences: &[CipherSuiteId], grease_val: Option<u16>) -> Vec<u16> {
        let mut offered =
            Vec::with_capacity(preferences.len() + if grease_val.is_some() { 1 } else { 0 });
        if let Some(grease) = grease_val {
            offered.push(grease);
        }
        for suite in preferences {
            offered.push(suite.as_u16());
        }
        offered
    }

    /// Server-side cipher suite selection algorithm.
    ///
    /// Silently ignores all RFC 8701 GREASE values in `client_offered`.
    /// Selects the highest-priority mutual suite supported by the server.
    /// Rejects retired suites (`SuiteLifecycle::Sunset`).
    pub fn select_server_suite(
        &self,
        client_offered: &[u16],
        server_supported: &[CipherSuiteId],
    ) -> Result<CipherSuiteId, AgilityError> {
        // Filter out GREASE from client offered suites
        let genuine_offered: Vec<u16> = client_offered
            .iter()
            .copied()
            .filter(|&val| !is_grease_suite(val))
            .collect();

        // Select the first server-supported suite that client also offered
        for &server_suite in server_supported {
            if server_suite.lifecycle() == SuiteLifecycle::Sunset {
                continue;
            }
            if genuine_offered.contains(&server_suite.as_u16()) {
                return Ok(server_suite);
            }
        }

        Err(AgilityError::NoCommonSuite)
    }

    /// Client-side validation of the server's selected cipher suite.
    ///
    /// Validates that:
    /// 1. The server did NOT pick a GREASE suite.
    /// 2. The server selected a suite that the client actually advertised.
    /// 3. The selected suite is recognized and active.
    pub fn validate_client_selection(
        &self,
        server_selected: u16,
        client_offered: &[u16],
    ) -> Result<CipherSuiteId, AgilityError> {
        if is_grease_suite(server_selected) {
            return Err(AgilityError::GreaseSelectedByServer(server_selected));
        }

        if !client_offered.contains(&server_selected) {
            return Err(AgilityError::ServerSelectedUnadvertisedSuite(
                server_selected,
            ));
        }

        let suite = CipherSuiteId::from_u16(server_selected)?;
        if suite.lifecycle() == SuiteLifecycle::Sunset {
            return Err(AgilityError::SunsetSuiteAttempted(server_selected));
        }

        Ok(suite)
    }

    /// Verifies that the client and server anti-downgrade prologue transcripts match identically.
    pub fn verify_prologue(
        &self,
        client_digest: &[u8; 32],
        server_digest: &[u8; 32],
    ) -> Result<(), AgilityError> {
        if constant_time_eq_32(client_digest, server_digest) {
            Ok(())
        } else {
            Err(AgilityError::PrologueMismatch)
        }
    }
}

/// Canonical 176-Byte Cryptographic Agility Negotiation Descriptor (`WIRE_LEN = 176`, Magic `HCA1`).
///
/// Cryptographically authenticated wire envelope carrying session identity, selected cipher suite,
/// GREASE marker, causal timestamp, anti-downgrade transcript digest, and keyed BLAKE3 MAC.
///
/// ### Binary Wire Layout:
/// - `[0..4]`: Magic `HCA1` (`[0x48, 0x43, 0x41, 0x31]`)
/// - `[4..36]`: Session ID (32 bytes)
/// - `[36..68]`: Client Sovereign HGEI (32 bytes)
/// - `[68..100]`: Server Sovereign HGEI (32 bytes)
/// - `[100..102]`: Selected Cipher Suite ID (2 bytes, big-endian)
/// - `[102..104]`: GREASE Injected Suite ID (2 bytes, big-endian; 0 if none)
/// - `[104..112]`: Handshake Hybrid Logical Clock (8 bytes, big-endian)
/// - `[112..144]`: Anti-Downgrade Prologue Digest (32 bytes)
/// - `[144..176]`: Agility Auth MAC (32 bytes)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoAgilityDescriptor {
    /// Ephemeral or transport session identifier.
    pub session_id: [u8; 32],
    /// Sovereign client HGEI.
    pub client_hgei: HgeiV3,
    /// Sovereign server HGEI.
    pub server_hgei: HgeiV3,
    /// Negotiated cipher suite.
    pub selected_suite: CipherSuiteId,
    /// RFC 8701 GREASE suite injected in advertisement (or 0).
    pub grease_injected: u16,
    /// Handshake hybrid logical clock timestamp.
    pub handshake_hlc: u64,
    /// 32-byte anti-downgrade prologue transcript digest.
    pub prologue_digest: [u8; 32],
    /// 32-byte keyed BLAKE3 authentication MAC.
    pub auth_mac: [u8; 32],
}

impl CryptoAgilityDescriptor {
    /// Canonical wire length of a serialized descriptor in bytes.
    pub const WIRE_LEN: usize = WIRE_LEN;

    /// Construct a new descriptor and generate its keyed BLAKE3 authentication tag.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: [u8; 32],
        client_hgei: HgeiV3,
        server_hgei: HgeiV3,
        selected_suite: CipherSuiteId,
        grease_injected: u16,
        handshake_hlc: u64,
        prologue_digest: [u8; 32],
        shared_auth_key: &[u8; 32],
    ) -> Self {
        let mut desc = Self {
            session_id,
            client_hgei,
            server_hgei,
            selected_suite,
            grease_injected,
            handshake_hlc,
            prologue_digest,
            auth_mac: [0u8; 32],
        };

        let mut body = [0u8; 144];
        body[0..4].copy_from_slice(&AGILITY_MAGIC);
        body[4..36].copy_from_slice(&desc.session_id);
        body[36..68].copy_from_slice(desc.client_hgei.as_bytes());
        body[68..100].copy_from_slice(desc.server_hgei.as_bytes());
        body[100..102].copy_from_slice(&desc.selected_suite.as_u16().to_be_bytes());
        body[102..104].copy_from_slice(&desc.grease_injected.to_be_bytes());
        body[104..112].copy_from_slice(&desc.handshake_hlc.to_be_bytes());
        body[112..144].copy_from_slice(&desc.prologue_digest);

        desc.auth_mac = blake3_keyed_hash(shared_auth_key, &body);
        desc
    }

    /// Serialize the descriptor to canonical 176-byte wire format.
    pub fn to_wire_bytes(&self) -> [u8; WIRE_LEN] {
        let mut bytes = [0u8; WIRE_LEN];
        bytes[0..4].copy_from_slice(&AGILITY_MAGIC);
        bytes[4..36].copy_from_slice(&self.session_id);
        bytes[36..68].copy_from_slice(self.client_hgei.as_bytes());
        bytes[68..100].copy_from_slice(self.server_hgei.as_bytes());
        bytes[100..102].copy_from_slice(&self.selected_suite.as_u16().to_be_bytes());
        bytes[102..104].copy_from_slice(&self.grease_injected.to_be_bytes());
        bytes[104..112].copy_from_slice(&self.handshake_hlc.to_be_bytes());
        bytes[112..144].copy_from_slice(&self.prologue_digest);
        bytes[144..176].copy_from_slice(&self.auth_mac);
        bytes
    }

    /// Parse and verify a descriptor from raw wire bytes.
    pub fn from_wire_bytes(bytes: &[u8], shared_auth_key: &[u8; 32]) -> Result<Self, AgilityError> {
        if bytes.len() != WIRE_LEN {
            return Err(AgilityError::InvalidWireLength {
                expected: WIRE_LEN,
                received: bytes.len(),
            });
        }

        if bytes[0..4] != AGILITY_MAGIC {
            return Err(AgilityError::InvalidMagic);
        }

        let expected_mac = blake3_keyed_hash(shared_auth_key, &bytes[0..144]);
        let mut received_mac = [0u8; 32];
        received_mac.copy_from_slice(&bytes[144..176]);

        if !constant_time_eq_32(&expected_mac, &received_mac) {
            return Err(AgilityError::AuthenticationFailed);
        }

        let mut session_id = [0u8; 32];
        session_id.copy_from_slice(&bytes[4..36]);

        let mut client_bytes = [0u8; 32];
        client_bytes.copy_from_slice(&bytes[36..68]);
        let client_hgei = HgeiV3(client_bytes);

        let mut server_bytes = [0u8; 32];
        server_bytes.copy_from_slice(&bytes[68..100]);
        let server_hgei = HgeiV3(server_bytes);

        let suite_raw = u16::from_be_bytes([bytes[100], bytes[101]]);
        let selected_suite = CipherSuiteId::from_u16(suite_raw)?;

        let grease_injected = u16::from_be_bytes([bytes[102], bytes[103]]);
        let handshake_hlc = u64::from_be_bytes(bytes[104..112].try_into().unwrap());

        let mut prologue_digest = [0u8; 32];
        prologue_digest.copy_from_slice(&bytes[112..144]);

        Ok(Self {
            session_id,
            client_hgei,
            server_hgei,
            selected_suite,
            grease_injected,
            handshake_hlc,
            prologue_digest,
            auth_mac: received_mac,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_grease_suite_identification() {
        for &grease in &GREASE_SUITES {
            assert!(is_grease_suite(grease));
        }
        assert!(!is_grease_suite(0x0001));
        assert!(!is_grease_suite(0x0002));
        assert!(!is_grease_suite(0x0005));
        assert!(!is_grease_suite(0xFFFF));
    }

    #[test]
    fn test_cipher_suite_catalogue_attributes() {
        let suites = [
            CipherSuiteId::DefaultNoiseXX,
            CipherSuiteId::HwAesNoiseXX,
            CipherSuiteId::ZeroRttNoiseIK,
            CipherSuiteId::ZeroRttHwAesNoiseIK,
            CipherSuiteId::Cnsa2RegulatedNoiseXX,
        ];

        for s in suites {
            assert_eq!(CipherSuiteId::from_u16(s.as_u16()).unwrap(), s);
            assert!(s.is_post_quantum());
            assert_eq!(s.lifecycle(), SuiteLifecycle::Current);
            assert!(!s.canonical_name().is_empty());
            assert!(!s.aead_cipher().is_empty());
            assert!(!s.kem_group().is_empty());
        }
    }

    #[test]
    fn test_server_negotiation_ignores_grease_and_picks_preferred() {
        let engine = CryptoAgilityEngine::new();
        let client_preferences = [CipherSuiteId::DefaultNoiseXX, CipherSuiteId::HwAesNoiseXX];
        let offered = engine.offer_suites(&client_preferences, Some(0x2A2A));
        assert_eq!(offered[0], 0x2A2A); // GREASE injected first

        let server_supported = [CipherSuiteId::HwAesNoiseXX, CipherSuiteId::DefaultNoiseXX];

        // Server prefers HwAesNoiseXX
        let selected = engine
            .select_server_suite(&offered, &server_supported)
            .unwrap();
        assert_eq!(selected, CipherSuiteId::HwAesNoiseXX);
    }

    #[test]
    fn test_client_validation_rejects_server_grease_selection() {
        let engine = CryptoAgilityEngine::new();
        let client_offered = vec![0x3A3A, 0x0001];

        // If server returns the GREASE suite 0x3A3A, client must abort
        let res = engine.validate_client_selection(0x3A3A, &client_offered);
        assert_eq!(res, Err(AgilityError::GreaseSelectedByServer(0x3A3A)));
    }

    #[test]
    fn test_client_validation_rejects_unadvertised_suite() {
        let engine = CryptoAgilityEngine::new();
        let client_offered = vec![0x0001]; // only offered DefaultNoiseXX

        let res = engine.validate_client_selection(0x0005, &client_offered);
        assert_eq!(
            res,
            Err(AgilityError::ServerSelectedUnadvertisedSuite(0x0005))
        );
    }

    #[test]
    fn test_prologue_transcript_downgrade_detection() {
        let engine = CryptoAgilityEngine::new();
        let client_offered = [0x0001, 0x0002];
        let server_supported = [0x0001, 0x0002];

        let honest_client_digest = compute_prologue_digest(
            &client_offered,
            &server_supported,
            CipherSuiteId::DefaultNoiseXX,
            3,
        );
        let honest_server_digest = compute_prologue_digest(
            &client_offered,
            &server_supported,
            CipherSuiteId::DefaultNoiseXX,
            3,
        );

        // Honest match passes
        assert!(engine
            .verify_prologue(&honest_client_digest, &honest_server_digest)
            .is_ok());

        // Attacker stripped suite 0x0002 from client advertisement
        let tampered_offered = [0x0001];
        let mitm_server_digest = compute_prologue_digest(
            &tampered_offered,
            &server_supported,
            CipherSuiteId::DefaultNoiseXX,
            3,
        );

        // Prologue mismatch detected!
        let verify_res = engine.verify_prologue(&honest_client_digest, &mitm_server_digest);
        assert_eq!(verify_res, Err(AgilityError::PrologueMismatch));
    }

    #[test]
    fn test_wire_descriptor_codec_and_tamper_rejection() {
        let client_hgei = HgeiV3::from_inception_bytes(b"ed25519-client-seed");
        let server_hgei = HgeiV3::from_inception_bytes(b"ed25519-server-seed");
        let shared_key = [0x42u8; 32];
        let session_id = [0x77u8; 32];
        let prologue_digest = [0x99u8; 32];

        let desc = CryptoAgilityDescriptor::new(
            session_id,
            client_hgei,
            server_hgei,
            CipherSuiteId::DefaultNoiseXX,
            0x4A4A,
            1_700_000_000,
            prologue_digest,
            &shared_key,
        );

        let wire_bytes = desc.to_wire_bytes();
        assert_eq!(wire_bytes.len(), WIRE_LEN);
        assert_eq!(&wire_bytes[0..4], &AGILITY_MAGIC);

        // Decode correctly
        let decoded = CryptoAgilityDescriptor::from_wire_bytes(&wire_bytes, &shared_key).unwrap();
        assert_eq!(decoded, desc);

        // 1-bit tampering rejects
        let mut tampered = wire_bytes;
        tampered[101] ^= 0x01; // tamper with selected suite byte
        let err = CryptoAgilityDescriptor::from_wire_bytes(&tampered, &shared_key).unwrap_err();
        assert_eq!(err, AgilityError::AuthenticationFailed);

        // Invalid magic rejects
        let mut bad_magic = wire_bytes;
        bad_magic[0] ^= 0xFF;
        let err_magic =
            CryptoAgilityDescriptor::from_wire_bytes(&bad_magic, &shared_key).unwrap_err();
        assert_eq!(err_magic, AgilityError::InvalidMagic);
    }
}
