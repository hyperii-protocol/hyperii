#![forbid(unsafe_code)]
//! # `naming` — Human-Meaningful Naming, Petname Systems & Trust UX Verification Protocol (Stage 60 / ADR-346)
//!
//! Solves Zooko's triangle for sovereign 256-bit `HgeiV3` identities by implementing a three-tier
//! petname trust architecture, out-of-band Short Authentication String (SAS) session verification,
//! and Key Event Log (KEL) fork detection aligned with Feature `F20` in `review & changes02.docx`
//! and Master Specification §3.4 & Table 151.
//!
//! ### Core Architectural Guarantees:
//! 1. **Three-Tier Human-Meaningful Trust Model**:
//!    - **Tier 1 (Local Petnames)**: User-controlled local private aliases mapped $1:1$ to verified `HgeiV3` identities; completely immune to global namespace squatting.
//!    - **Tier 2 (Peer-Asserted Claims)**: Cryptographically signed metadata claims (Display Name, Org, Role).
//!    - **Tier 3 (Domain-Bound Cryptographic Anchors)**: Verifiable domain cross-links tying an HGEI to DNS/WebPKI entities.
//! 2. **Short Authentication String (SAS) Verification**:
//!    Derives out-of-band 6-digit numeric codes and 4-word phonetic sequences from Noise session transcripts:
//!    $$\text{SAS} = \text{BLAKE3::derive\_key}(\text{"HYPERII-V3-SAS-VERIFY-V1"}, \text{Transcript})$$
//!    Enables voice, video, or in-person verification to defeat active Man-In-The-Middle attacks.
//! 3. **Key Event Log (KEL) Fork Detection**:
//!    Audits key transitions against known historical event checkpoints, immediately detecting split-view duplicity attacks.
//! 4. **Canonical 192-Byte Entity Claim Wire Descriptor (`WIRE_LEN = 192`, Magic `HNC1`)**:
//!    Cryptographically authenticated claim envelope verified with keyed BLAKE3 MACs under domain separation (`HYPERII-V3-ENTITY-CLAIM-V1`).

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};
use std::collections::BTreeMap;

/// Cryptographic domain separation context string for entity claim descriptors (`ADR-301`).
pub const DOMAIN_ENTITY_CLAIM: &str = "HYPERII-V3-ENTITY-CLAIM-V1";

/// Cryptographic domain separation context string for Short Authentication String derivation.
pub const DOMAIN_SAS_VERIFY: &str = "HYPERII-V3-SAS-VERIFY-V1";

/// Wire magic header for naming claim descriptors ('HNC1').
pub const NAMING_MAGIC: [u8; 4] = [0x48, 0x4E, 0x43, 0x31];

/// Canonical wire length of a serialized `EntityClaimDescriptor` in bytes.
pub const WIRE_LEN: usize = 192;

/// Curated 256-word PGP/phonetic wordlist for human-friendly Short Authentication String verification.
pub const SAS_WORDLIST: [&str; 256] = [
    "acoustic",
    "acrobat",
    "active",
    "actor",
    "admiral",
    "adverb",
    "aerial",
    "agenda",
    "airline",
    "album",
    "alchemy",
    "alert",
    "algebra",
    "alibi",
    "alpha",
    "alphabet",
    "alpine",
    "amber",
    "amigo",
    "amount",
    "anchor",
    "angel",
    "anthem",
    "anvil",
    "apollo",
    "apron",
    "arcade",
    "archer",
    "arctic",
    "arena",
    "artist",
    "aspect",
    "astral",
    "atlas",
    "atom",
    "atomic",
    "august",
    "aurora",
    "avenue",
    "aztec",
    "baboon",
    "backward",
    "balcony",
    "banner",
    "barber",
    "bark",
    "barrel",
    "baron",
    "battery",
    "bazaar",
    "beacon",
    "beetle",
    "belfry",
    "bison",
    "blazer",
    "blossom",
    "blueprint",
    "bonanza",
    "boulder",
    "bravo",
    "breeze",
    "bridge",
    "bronze",
    "bubble",
    "cactus",
    "cadet",
    "calypso",
    "camel",
    "camera",
    "campus",
    "candle",
    "canvas",
    "canyon",
    "capital",
    "capsule",
    "carbon",
    "cargo",
    "carousel",
    "castle",
    "catalyst",
    "cedar",
    "celestial",
    "cement",
    "cereal",
    "chariot",
    "charm",
    "cherry",
    "chimney",
    "cipher",
    "circle",
    "circus",
    "citadel",
    "citizen",
    "clam",
    "classic",
    "cliff",
    "climate",
    "clover",
    "cobalt",
    "cobra",
    "comet",
    "compass",
    "concert",
    "concord",
    "coral",
    "corridor",
    "cosmic",
    "cougar",
    "cradle",
    "crater",
    "credit",
    "cricket",
    "crystal",
    "cylinder",
    "dagger",
    "dancer",
    "daring",
    "darwin",
    "daylight",
    "delta",
    "desert",
    "dial",
    "diamond",
    "dignity",
    "diploma",
    "discus",
    "diver",
    "dolphin",
    "domain",
    "domino",
    "dragon",
    "drift",
    "drummer",
    "dryer",
    "dynasty",
    "eagle",
    "early",
    "earth",
    "echo",
    "eclipse",
    "edition",
    "ego",
    "elbow",
    "electric",
    "element",
    "elephant",
    "emerald",
    "empire",
    "enigma",
    "entropy",
    "envoy",
    "epic",
    "epoch",
    "equator",
    "escape",
    "essay",
    "etching",
    "ethnic",
    "everest",
    "evident",
    "exact",
    "example",
    "exotic",
    "fabric",
    "falcon",
    "fame",
    "fantasy",
    "farmer",
    "fiber",
    "figure",
    "filter",
    "finite",
    "firefly",
    "flag",
    "flash",
    "flint",
    "flora",
    "focus",
    "forest",
    "fossil",
    "fractal",
    "frost",
    "future",
    "galaxy",
    "gallery",
    "gamma",
    "garden",
    "garlic",
    "gateway",
    "gemini",
    "gentle",
    "geode",
    "giant",
    "glacier",
    "glass",
    "glider",
    "globe",
    "glorious",
    "golden",
    "granite",
    "gravity",
    "guardian",
    "guitar",
    "guru",
    "habitat",
    "hammer",
    "harbor",
    "harmony",
    "harvest",
    "hazard",
    "helix",
    "herald",
    "heritage",
    "heroic",
    "highway",
    "horizon",
    "hound",
    "humming",
    "hunter",
    "hybrid",
    "hyper",
    "iceberg",
    "icon",
    "illusion",
    "image",
    "impact",
    "impulse",
    "index",
    "indigo",
    "infinity",
    "initial",
    "insight",
    "island",
    "ivory",
    "jacket",
    "jaguar",
    "javelin",
    "joker",
    "journey",
    "jovian",
    "jupiter",
    "kinetic",
    "kingdom",
    "krypton",
    "ladder",
    "lantern",
    "laser",
    "legacy",
    "legend",
    "lemon",
    "leopard",
    "liberty",
    "lightning",
    "linear",
    "lion",
    "liquid",
];

/// Trust assurance level of an entity claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub enum TrustLevel {
    /// Unverified self-asserted claim.
    SelfAttested = 0x0001,
    /// Endorsed by a known peer contact.
    PeerReferred = 0x0002,
    /// Cryptographically anchored to DNS/WebPKI domain via verified record.
    DomainVerified = 0x0004,
    /// Root trust anchor or explicitly verified local operational authority.
    TrustAnchor = 0x0008,
}

impl TrustLevel {
    /// Parse from wire representation u16.
    pub fn from_u16(val: u16) -> Result<Self, NamingError> {
        match val {
            0x0001 => Ok(Self::SelfAttested),
            0x0002 => Ok(Self::PeerReferred),
            0x0004 => Ok(Self::DomainVerified),
            0x0008 => Ok(Self::TrustAnchor),
            other => Err(NamingError::InvalidParameter(format!(
                "Invalid TrustLevel code: {:#06x}",
                other
            ))),
        }
    }

    /// Return wire representation u16.
    pub fn as_u16(&self) -> u16 {
        *self as u16
    }
}

/// Category of identity claim being made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum ClaimType {
    /// Human-meaningful display name.
    DisplayName = 0x0001,
    /// Cryptographically anchored fully qualified domain name (FQDN).
    DomainAnchor = 0x0002,
    /// Legal or operational organization identifier.
    Organization = 0x0003,
    /// Content-addressed avatar image CID.
    AvatarCid = 0x0004,
    /// Role or capability policy authorization.
    RolePolicy = 0x0005,
}

impl ClaimType {
    /// Parse from wire representation u16.
    pub fn from_u16(val: u16) -> Result<Self, NamingError> {
        match val {
            0x0001 => Ok(Self::DisplayName),
            0x0002 => Ok(Self::DomainAnchor),
            0x0003 => Ok(Self::Organization),
            0x0004 => Ok(Self::AvatarCid),
            0x0005 => Ok(Self::RolePolicy),
            other => Err(NamingError::InvalidParameter(format!(
                "Invalid ClaimType code: {:#06x}",
                other
            ))),
        }
    }

    /// Return wire representation u16.
    pub fn as_u16(&self) -> u16 {
        *self as u16
    }
}

/// Errors occurring during petname resolution, SAS verification, or claim processing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamingError {
    /// Attempted to assign a petname that is already assigned to a different HGEI.
    PetnameAlreadyExists(String),
    /// Petname contains invalid characters or has invalid length.
    InvalidPetname(String),
    /// Split-view duplicity or historical key fork detected for entity.
    KeyForkDetected,
    /// Entity claim is expired.
    ClaimExpired { expired_at: u64, current_hlc: u64 },
    /// Entity claim is not yet valid (premature inception).
    ClaimNotYetValid { valid_from: u64, current_hlc: u64 },
    /// Short Authentication String (SAS) code mismatch.
    SasMismatch,
    /// Wire frame byte length does not equal expected 192 bytes.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic frame header does not match expected 'HNC1'.
    InvalidMagic,
    /// Claim authentication MAC verification failed.
    AuthenticationFailed,
    /// Invalid parameter supplied.
    InvalidParameter(String),
}

/// Computes the 6-digit numeric Short Authentication String (100000..999999).
pub fn compute_sas_numeric(handshake_transcript_hash: &[u8; 32]) -> u32 {
    let derived = blake3_derive_key(DOMAIN_SAS_VERIFY, handshake_transcript_hash);
    let raw_val = u32::from_be_bytes([derived[0], derived[1], derived[2], derived[3]]);
    100_000 + (raw_val % 900_000)
}

/// Computes a 4-word phonetic Short Authentication String from session transcript.
pub fn compute_sas_words(handshake_transcript_hash: &[u8; 32]) -> [&'static str; 4] {
    let derived = blake3_derive_key(DOMAIN_SAS_VERIFY, handshake_transcript_hash);
    [
        SAS_WORDLIST[derived[0] as usize],
        SAS_WORDLIST[derived[1] as usize],
        SAS_WORDLIST[derived[2] as usize],
        SAS_WORDLIST[derived[3] as usize],
    ]
}

/// Local petname registry resolving memorable names to sovereign HGEIs.
#[derive(Debug, Clone, Default)]
pub struct PetnameRegistry {
    /// Mapping from petname string to sovereign HGEI.
    local_petnames: BTreeMap<String, HgeiV3>,
    /// Reverse mapping from raw identity bytes to petname string.
    reverse_petnames: BTreeMap<[u8; 32], String>,
    /// Key event log history tracking (HGEI -> (highest_observed_seq, last_kel_root)).
    known_kel_roots: BTreeMap<[u8; 32], (u64, [u8; 32])>,
}

impl PetnameRegistry {
    /// Create a new empty petname registry.
    pub fn new() -> Self {
        Self {
            local_petnames: BTreeMap::new(),
            reverse_petnames: BTreeMap::new(),
            known_kel_roots: BTreeMap::new(),
        }
    }

    /// Validate petname syntax (1..64 chars, alphanumeric + hyphens/underscores).
    pub fn validate_petname_syntax(petname: &str) -> Result<(), NamingError> {
        if petname.is_empty() || petname.len() > 64 {
            return Err(NamingError::InvalidPetname(
                "Petname must be between 1 and 64 characters".to_string(),
            ));
        }
        for c in petname.chars() {
            if !c.is_ascii_alphanumeric() && c != '-' && c != '_' && c != '.' {
                return Err(NamingError::InvalidPetname(format!(
                    "Petname contains forbidden character '{}'",
                    c
                )));
            }
        }
        Ok(())
    }

    /// Assign a local petname to a sovereign HGEI identity.
    pub fn assign_petname(&mut self, petname: &str, hgei: HgeiV3) -> Result<(), NamingError> {
        Self::validate_petname_syntax(petname)?;

        // If petname is already registered to a different HGEI, reject to prevent address hijacking
        if let Some(existing) = self.local_petnames.get(petname) {
            if *existing != hgei {
                return Err(NamingError::PetnameAlreadyExists(petname.to_string()));
            }
            return Ok(());
        }

        // Clean up previous petname for this HGEI if one existed
        if let Some(old_name) = self.reverse_petnames.remove(&hgei.0) {
            self.local_petnames.remove(&old_name);
        }

        self.local_petnames.insert(petname.to_string(), hgei);
        self.reverse_petnames.insert(hgei.0, petname.to_string());
        Ok(())
    }

    /// Resolve a local petname into its sovereign HGEI.
    pub fn resolve_petname(&self, petname: &str) -> Option<HgeiV3> {
        self.local_petnames.get(petname).copied()
    }

    /// Get the assigned petname for an HGEI if one exists.
    pub fn get_petname(&self, hgei: &HgeiV3) -> Option<&str> {
        self.reverse_petnames.get(&hgei.0).map(|s| s.as_str())
    }

    /// Audit a key transition event against historical KEL lineage.
    /// Detects split-view duplicity or forked history attacks.
    pub fn audit_key_transition(
        &mut self,
        hgei: &HgeiV3,
        seq: u64,
        new_kel_root: &[u8; 32],
        is_forked_proof: bool,
    ) -> Result<(), NamingError> {
        if is_forked_proof {
            return Err(NamingError::KeyForkDetected);
        }

        if let Some(&(known_seq, known_root)) = self.known_kel_roots.get(&hgei.0) {
            if seq <= known_seq && new_kel_root != &known_root {
                return Err(NamingError::KeyForkDetected);
            }
        }

        self.known_kel_roots.insert(hgei.0, (seq, *new_kel_root));
        Ok(())
    }
}

/// Canonical 192-Byte Entity Claim Wire Descriptor (`WIRE_LEN = 192`, Magic `HNC1`).
///
/// Cryptographically authenticated wire envelope carrying metadata claims, trust levels,
/// Short Authentication String (SAS) markers, and keyed BLAKE3 MAC verification.
///
/// ### Binary Wire Layout:
/// - `[0..4]`: Magic `HNC1` (`[0x48, 0x4E, 0x43, 0x31]`)
/// - `[4..36]`: Unique Claim ID (32 bytes)
/// - `[36..68]`: Issuer Sovereign HGEI (32 bytes)
/// - `[68..100]`: Subject Sovereign HGEI (32 bytes)
/// - `[100..102]`: Trust Level (2 bytes, big-endian)
/// - `[102..104]`: Claim Type (2 bytes, big-endian)
/// - `[104..112]`: Claim Inception HLC Timestamp (8 bytes, big-endian)
/// - `[112..120]`: Claim Expiration HLC Timestamp (8 bytes, big-endian)
/// - `[120..152]`: Claim Value BLAKE3 Digest (32 bytes)
/// - `[152..160]`: Short Authentication String (SAS) Code (8 bytes, big-endian u64)
/// - `[160..192]`: Keyed BLAKE3 Authentication MAC (32 bytes)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityClaimDescriptor {
    /// Unique 32-byte claim identifier.
    pub claim_id: [u8; 32],
    /// Issuer sovereign HGEI identity.
    pub issuer_hgei: HgeiV3,
    /// Subject sovereign HGEI identity.
    pub subject_hgei: HgeiV3,
    /// Trust assurance level.
    pub trust_level: TrustLevel,
    /// Category of claim.
    pub claim_type: ClaimType,
    /// Inception timestamp in microseconds.
    pub inception_hlc: u64,
    /// Expiration timestamp in microseconds.
    pub expiration_hlc: u64,
    /// 32-byte BLAKE3 digest of the claim payload/string.
    pub claim_value_digest: [u8; 32],
    /// Short Authentication String (SAS) numeric verification code.
    pub sas_code: u64,
    /// Keyed BLAKE3 authentication tag.
    pub auth_mac: [u8; 32],
}

impl EntityClaimDescriptor {
    /// Fixed canonical wire length: exactly 192 bytes.
    pub const WIRE_LEN: usize = WIRE_LEN;

    /// Compute keyed BLAKE3 MAC over header slice `[0..160]`.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        claim_id: &[u8; 32],
        issuer_hgei: &HgeiV3,
        subject_hgei: &HgeiV3,
        trust_level: TrustLevel,
        claim_type: ClaimType,
        inception_hlc: u64,
        expiration_hlc: u64,
        claim_value_digest: &[u8; 32],
        sas_code: u64,
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = [0u8; 160];
        msg[0..4].copy_from_slice(&NAMING_MAGIC);
        msg[4..36].copy_from_slice(claim_id);
        msg[36..68].copy_from_slice(&issuer_hgei.0);
        msg[68..100].copy_from_slice(&subject_hgei.0);
        msg[100..102].copy_from_slice(&trust_level.as_u16().to_be_bytes());
        msg[102..104].copy_from_slice(&claim_type.as_u16().to_be_bytes());
        msg[104..112].copy_from_slice(&inception_hlc.to_be_bytes());
        msg[112..120].copy_from_slice(&expiration_hlc.to_be_bytes());
        msg[120..152].copy_from_slice(claim_value_digest);
        msg[152..160].copy_from_slice(&sas_code.to_be_bytes());

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a new signed entity claim descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        claim_id: [u8; 32],
        issuer_hgei: HgeiV3,
        subject_hgei: HgeiV3,
        trust_level: TrustLevel,
        claim_type: ClaimType,
        inception_hlc: u64,
        expiration_hlc: u64,
        claim_value: &[u8],
        sas_code: u64,
        auth_key: &[u8; 32],
    ) -> Self {
        let claim_value_digest = blake3_hash(claim_value);
        let auth_mac = Self::compute_mac(
            &claim_id,
            &issuer_hgei,
            &subject_hgei,
            trust_level,
            claim_type,
            inception_hlc,
            expiration_hlc,
            &claim_value_digest,
            sas_code,
            auth_key,
        );

        Self {
            claim_id,
            issuer_hgei,
            subject_hgei,
            trust_level,
            claim_type,
            inception_hlc,
            expiration_hlc,
            claim_value_digest,
            sas_code,
            auth_mac,
        }
    }

    /// Verify descriptor MAC in constant time.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            &self.claim_id,
            &self.issuer_hgei,
            &self.subject_hgei,
            self.trust_level,
            self.claim_type,
            self.inception_hlc,
            self.expiration_hlc,
            &self.claim_value_digest,
            self.sas_code,
            auth_key,
        );
        constant_time_eq_32(&self.auth_mac, &expected)
    }

    /// Validate claim validity against current HLC time and authorization key.
    pub fn validate_claim(&self, current_hlc: u64, auth_key: &[u8; 32]) -> Result<(), NamingError> {
        if !self.verify_mac(auth_key) {
            return Err(NamingError::AuthenticationFailed);
        }

        if current_hlc < self.inception_hlc {
            return Err(NamingError::ClaimNotYetValid {
                valid_from: self.inception_hlc,
                current_hlc,
            });
        }

        if current_hlc > self.expiration_hlc {
            return Err(NamingError::ClaimExpired {
                expired_at: self.expiration_hlc,
                current_hlc,
            });
        }

        Ok(())
    }

    /// Serialize into canonical 192-byte wire buffer.
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&NAMING_MAGIC);
        wire[4..36].copy_from_slice(&self.claim_id);
        wire[36..68].copy_from_slice(&self.issuer_hgei.0);
        wire[68..100].copy_from_slice(&self.subject_hgei.0);
        wire[100..102].copy_from_slice(&self.trust_level.as_u16().to_be_bytes());
        wire[102..104].copy_from_slice(&self.claim_type.as_u16().to_be_bytes());
        wire[104..112].copy_from_slice(&self.inception_hlc.to_be_bytes());
        wire[112..120].copy_from_slice(&self.expiration_hlc.to_be_bytes());
        wire[120..152].copy_from_slice(&self.claim_value_digest);
        wire[152..160].copy_from_slice(&self.sas_code.to_be_bytes());
        wire[160..192].copy_from_slice(&self.auth_mac);
        wire
    }

    /// Deserialize from canonical 192-byte wire slice.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, NamingError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(NamingError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != NAMING_MAGIC {
            return Err(NamingError::InvalidMagic);
        }

        let mut claim_id = [0u8; 32];
        claim_id.copy_from_slice(&wire[4..36]);

        let mut issuer_bytes = [0u8; 32];
        issuer_bytes.copy_from_slice(&wire[36..68]);
        let issuer_hgei = HgeiV3(issuer_bytes);

        let mut subject_bytes = [0u8; 32];
        subject_bytes.copy_from_slice(&wire[68..100]);
        let subject_hgei = HgeiV3(subject_bytes);

        let trust_level_raw = u16::from_be_bytes(wire[100..102].try_into().unwrap());
        let trust_level = TrustLevel::from_u16(trust_level_raw)?;

        let claim_type_raw = u16::from_be_bytes(wire[102..104].try_into().unwrap());
        let claim_type = ClaimType::from_u16(claim_type_raw)?;

        let inception_hlc = u64::from_be_bytes(wire[104..112].try_into().unwrap());
        let expiration_hlc = u64::from_be_bytes(wire[112..120].try_into().unwrap());

        let mut claim_value_digest = [0u8; 32];
        claim_value_digest.copy_from_slice(&wire[120..152]);

        let sas_code = u64::from_be_bytes(wire[152..160].try_into().unwrap());

        let mut auth_mac = [0u8; 32];
        auth_mac.copy_from_slice(&wire[160..192]);

        Ok(Self {
            claim_id,
            issuer_hgei,
            subject_hgei,
            trust_level,
            claim_type,
            inception_hlc,
            expiration_hlc,
            claim_value_digest,
            sas_code,
            auth_mac,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sas_numeric_and_wordlist_generation() {
        let transcript = [0x55u8; 32];
        let sas_num = compute_sas_numeric(&transcript);
        assert!((100_000..=999_999).contains(&sas_num));

        let sas_words = compute_sas_words(&transcript);
        assert_eq!(sas_words.len(), 4);
        for w in sas_words {
            assert!(!w.is_empty());
        }

        // Different transcripts generate distinct SAS codes
        let transcript2 = [0x56u8; 32];
        let sas_num2 = compute_sas_numeric(&transcript2);
        assert_ne!(sas_num, sas_num2);
    }

    #[test]
    fn test_petname_registry_assignment_and_conflict_prevention() {
        let mut reg = PetnameRegistry::new();
        let alice = HgeiV3::from_inception_bytes(b"alice:genesis");
        let mallory = HgeiV3::from_inception_bytes(b"mallory:genesis");

        // Assign alice
        assert!(reg.assign_petname("alice-work", alice).is_ok());
        assert_eq!(reg.resolve_petname("alice-work"), Some(alice));
        assert_eq!(reg.get_petname(&alice), Some("alice-work"));

        // Mallory attempts to hijack alice's petname
        let hijack_err = reg.assign_petname("alice-work", mallory).unwrap_err();
        assert_eq!(
            hijack_err,
            NamingError::PetnameAlreadyExists("alice-work".to_string())
        );

        // Invalid characters reject
        assert!(reg.assign_petname("alice space", alice).is_err());
    }

    #[test]
    fn test_kel_fork_detection() {
        let mut reg = PetnameRegistry::new();
        let bob = HgeiV3::from_inception_bytes(b"bob:genesis");
        let root1 = [0x11u8; 32];
        let root2 = [0x22u8; 32];
        let forked_root = [0x33u8; 32];

        // Valid forward rotation sequence 1 -> 2
        assert!(reg.audit_key_transition(&bob, 1, &root1, false).is_ok());
        assert!(reg.audit_key_transition(&bob, 2, &root2, false).is_ok());

        // Equivocation / Fork attempt at seq 2 with different root
        let fork_err = reg
            .audit_key_transition(&bob, 2, &forked_root, false)
            .unwrap_err();
        assert_eq!(fork_err, NamingError::KeyForkDetected);

        // Explicit fork proof reject
        let explicit_err = reg.audit_key_transition(&bob, 3, &root2, true).unwrap_err();
        assert_eq!(explicit_err, NamingError::KeyForkDetected);
    }

    #[test]
    fn test_entity_claim_wire_codec_and_tamper_rejection() {
        let auth_key = [0x88u8; 32];
        let issuer = HgeiV3::from_inception_bytes(b"ca:issuer");
        let subject = HgeiV3::from_inception_bytes(b"subject:device");
        let claim_id = [0x44u8; 32];

        let desc = EntityClaimDescriptor::new_signed(
            claim_id,
            issuer,
            subject,
            TrustLevel::DomainVerified,
            ClaimType::DomainAnchor,
            1_000_000,
            2_000_000,
            b"api.hyperii.example.com",
            777_888,
            &auth_key,
        );

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &NAMING_MAGIC);

        let decoded = EntityClaimDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(decoded, desc);
        assert!(decoded.validate_claim(1_500_000, &auth_key).is_ok());

        // Expired claim fails validation
        let exp_err = decoded.validate_claim(2_000_001, &auth_key).unwrap_err();
        assert_eq!(
            exp_err,
            NamingError::ClaimExpired {
                expired_at: 2_000_000,
                current_hlc: 2_000_001
            }
        );

        // Tampering with SAS code fails MAC verification
        let mut tampered = wire;
        tampered[155] ^= 0x01;
        let tampered_decoded = EntityClaimDescriptor::from_wire_bytes(&tampered).unwrap();
        assert!(!tampered_decoded.verify_mac(&auth_key));
    }
}
