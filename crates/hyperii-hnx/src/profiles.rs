#![forbid(unsafe_code)]
//! # `profiles` — Normative Conformance Profiles & Negotiated Substrate Dialects (Stage 57 / ADR-343)
//!
//! Provides the 4 normative HyperII Conformance Profiles (`HyperII-Micro`, `HyperII-Standard`,
//! `HyperII-Edge-DC`, `HyperII-Regulated`), automated handshake capability negotiation, memory/resource
//! budget enforcement, and canonical 160-byte wire descriptor authentication aligned with `F16` in
//! `review & changes02.docx` and Section 2.3 of the Master Specification.
//!
//! ### Core Architectural Invariants:
//! 1. **Four Unified Profiles (`ADR-016`)**:
//!    - **Micro (`0x0001`)**: Constrained IoT MCUs (ESP32, nRF5340, Zephyr, `no_std`). Single-path,
//!      `HES-Compact`, sleepy-node polling. Hard resource budget: RAM $\le 48\ \text{KiB}$, Flash $\le 128\ \text{KiB}$.
//!    - **Standard (`0x0002`)**: Default profile for 95% of deployments. Hybrid `X-Wing` (`X25519` + `ML-KEM-768`),
//!      full primitives (`GET`, `ACT`, `FLOW`, `SIGNAL`, `WATCH`, `TASK`, `BLOB`, `SYNC`), `CPCP`, `FLIP`, `BADP`.
//!    - **Edge-DC (`0x0004`)**: High-throughput core gateways, routers, AI clusters. All Standard features +
//!      `HES-Aligned` (64-byte cacheline-aligned structs & AVX-512 SoA tensor columns), AF_XDP ring DCID steering, SmartNIC offload.
//!    - **Regulated (`0x0008`)**: Finance, healthcare, defense, sovereign cloud (FIPS 140-3 / CNSA 2.0).
//!      `ML-KEM-1024`, `ML-DSA-87`, mandatory signed `OP_RECEIPT`s, `HSS-Attest` hardware enclave quotes, sovereign data residency.
//! 2. **Transcript-Bound Profile Negotiation**:
//!    Client and server negotiate mutually supported profiles during handshake. The agreed profile is cryptographically
//!    bound into the session descriptor, preventing profile downgrade attacks.
//! 3. **Resource Budget Enforcement**:
//!    Guarantees that memory allocation, maximum packet size, and cryptographic features never exceed target device limits.
//! 4. **Canonical 160-Byte Wire Descriptor (`WIRE_LEN = 160`, Magic `HCP1`)**:
//!    Signed wire frame certifying profile negotiation authenticated via keyed BLAKE3 MAC under
//!    domain separation `HYPERII-V3-PROFILE-NEGOTIATION-V1` (`ADR-301`).

use hyperii_crypto::{blake3_keyed_hash, constant_time_eq_32, HgeiV3};

/// Domain separation context string for profile negotiation descriptors (`ADR-301`).
pub const DOMAIN_PROFILE_NEGOTIATION: &str = "HYPERII-V3-PROFILE-NEGOTIATION-V1";

/// Wire magic prefix for profile negotiation descriptors ('HCP1').
pub const PROFILE_MAGIC: [u8; 4] = [0x48, 0x43, 0x50, 0x31];

/// The 4 normative HyperII v3 Conformance Profiles (`ADR-016`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ConformanceProfile {
    /// Constrained IoT devices (RAM <= 48 KiB, Flash <= 128 KiB, HES-Compact).
    Micro = 0x0001,
    /// Default general-purpose profile (backend services, desktop, mobile, WebAssembly).
    Standard = 0x0002,
    /// High-throughput edge routers and datacenter clusters (HES-Aligned, AF_XDP, SmartNIC).
    EdgeDc = 0x0004,
    /// Regulated high-assurance environments (FIPS 140-3, CNSA 2.0, hardware enclave attestation).
    Regulated = 0x0008,
}

impl ConformanceProfile {
    /// Parse from wire representation.
    pub fn from_u16(value: u16) -> Option<Self> {
        match value {
            0x0001 => Some(Self::Micro),
            0x0002 => Some(Self::Standard),
            0x0004 => Some(Self::EdgeDc),
            0x0008 => Some(Self::Regulated),
            _ => None,
        }
    }

    /// Profile display name.
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Micro => "HyperII-Micro",
            Self::Standard => "HyperII-Standard",
            Self::EdgeDc => "HyperII-Edge-DC",
            Self::Regulated => "HyperII-Regulated",
        }
    }

    /// Default resource and capability budget for this profile.
    pub fn resource_budget(&self) -> ProfileResourceBudget {
        match self {
            Self::Micro => ProfileResourceBudget {
                max_ram_bytes: 48 * 1024, // 48 KiB
                max_packet_bytes: 1200,   // 1200 B (RFC 7228 / LoRa / BLE MTU friendly)
                requires_hw_enclave: false,
                requires_signed_receipts: false,
                allows_delegated_pq: true,
                supports_zero_copy_aligned: false,
            },
            Self::Standard => ProfileResourceBudget {
                max_ram_bytes: 64 * 1024 * 1024, // 64 MiB
                max_packet_bytes: 65535,         // 64 KiB
                requires_hw_enclave: false,
                requires_signed_receipts: false,
                allows_delegated_pq: false,
                supports_zero_copy_aligned: true,
            },
            Self::EdgeDc => ProfileResourceBudget {
                max_ram_bytes: 4 * 1024 * 1024 * 1024, // 4 GiB
                max_packet_bytes: 1048576,             // 1 MiB (Jumbo frames / batch)
                requires_hw_enclave: false,
                requires_signed_receipts: false,
                allows_delegated_pq: false,
                supports_zero_copy_aligned: true,
            },
            Self::Regulated => ProfileResourceBudget {
                max_ram_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB
                max_packet_bytes: 65535,               // 64 KiB
                requires_hw_enclave: true,
                requires_signed_receipts: true,
                allows_delegated_pq: false,
                supports_zero_copy_aligned: true,
            },
        }
    }
}

/// Bitmask representing a set of supported or offered conformance profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProfileBitmask(pub u16);

impl ProfileBitmask {
    /// Construct bitmask from raw bits.
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    /// Single profile bitmask.
    pub const fn single(profile: ConformanceProfile) -> Self {
        Self(profile as u16)
    }

    /// Check if a specific profile is included in the bitmask.
    pub fn contains(&self, profile: ConformanceProfile) -> bool {
        (self.0 & (profile as u16)) != 0
    }

    /// Add a profile to the bitmask.
    pub fn insert(&mut self, profile: ConformanceProfile) {
        self.0 |= profile as u16;
    }

    /// Compute intersection with another bitmask.
    pub fn intersection(&self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Check if bitmask is empty (no profiles).
    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }

    /// Select the highest priority profile from the bitmask.
    /// Priority order: Regulated > EdgeDc > Standard > Micro.
    pub fn highest_priority_profile(&self) -> Option<ConformanceProfile> {
        if self.contains(ConformanceProfile::Regulated) {
            Some(ConformanceProfile::Regulated)
        } else if self.contains(ConformanceProfile::EdgeDc) {
            Some(ConformanceProfile::EdgeDc)
        } else if self.contains(ConformanceProfile::Standard) {
            Some(ConformanceProfile::Standard)
        } else if self.contains(ConformanceProfile::Micro) {
            Some(ConformanceProfile::Micro)
        } else {
            None
        }
    }
}

/// Resource constraints and requirements for a conformance profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileResourceBudget {
    /// Maximum allowed RAM allocation in bytes.
    pub max_ram_bytes: u64,
    /// Maximum allowed transmission unit / packet size in bytes.
    pub max_packet_bytes: u32,
    /// Whether hardware enclave attestation (TPM 2.0 / RATS) is strictly required.
    pub requires_hw_enclave: bool,
    /// Whether non-repudiation signed receipts are strictly mandatory.
    pub requires_signed_receipts: bool,
    /// Whether delegated post-quantum KEM offload via a local gateway is permitted.
    pub allows_delegated_pq: bool,
    /// Whether zero-copy 64-byte aligned structs (HES-Aligned) are supported.
    pub supports_zero_copy_aligned: bool,
}

/// Errors occurring during profile negotiation or resource validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileError {
    /// Wire frame length mismatch.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic frame header mismatch.
    InvalidMagic,
    /// Authentication MAC verification failure.
    AuthenticationFailed,
    /// No mutually compatible profile between client and server.
    IncompatibleProfiles {
        offered: ProfileBitmask,
        supported: ProfileBitmask,
    },
    /// Invalid profile code received.
    InvalidProfileCode(u16),
    /// Memory or buffer limit exceeded for the negotiated profile.
    ResourceBudgetExceeded {
        requested: u64,
        limit: u64,
        resource: &'static str,
    },
    /// Profile requirement violated (e.g. missing enclave attestation in Regulated profile).
    PolicyViolation(String),
}

/// State engine managing profile negotiation and resource limits.
#[derive(Debug, Clone)]
pub struct ProfileNegotiationEngine {
    /// Local supported profiles bitmask.
    pub local_supported: ProfileBitmask,
    /// Symmetric authentication key.
    auth_key: [u8; 32],
}

impl ProfileNegotiationEngine {
    /// Instantiate a new profile negotiation engine.
    pub fn new(local_supported: ProfileBitmask, auth_key: [u8; 32]) -> Self {
        Self {
            local_supported,
            auth_key,
        }
    }

    /// Negotiate the optimal conformance profile given client offers.
    pub fn negotiate_profile(
        &self,
        client_offered: ProfileBitmask,
    ) -> Result<ConformanceProfile, ProfileError> {
        let mutual = self.local_supported.intersection(client_offered);
        mutual
            .highest_priority_profile()
            .ok_or(ProfileError::IncompatibleProfiles {
                offered: client_offered,
                supported: self.local_supported,
            })
    }

    /// Validate resource allocations against profile bounds.
    pub fn validate_resources(
        profile: ConformanceProfile,
        ram_bytes: u64,
        packet_bytes: u32,
    ) -> Result<(), ProfileError> {
        let budget = profile.resource_budget();

        if ram_bytes > budget.max_ram_bytes {
            return Err(ProfileError::ResourceBudgetExceeded {
                requested: ram_bytes,
                limit: budget.max_ram_bytes,
                resource: "RAM",
            });
        }

        if packet_bytes > budget.max_packet_bytes {
            return Err(ProfileError::ResourceBudgetExceeded {
                requested: packet_bytes as u64,
                limit: budget.max_packet_bytes as u64,
                resource: "PacketSize",
            });
        }

        Ok(())
    }

    /// Construct a signed profile negotiation descriptor for session establishment.
    #[allow(clippy::too_many_arguments)]
    pub fn create_negotiation_descriptor(
        &self,
        session_id: [u8; 32],
        client_hgei: HgeiV3,
        server_hgei: HgeiV3,
        client_offered: ProfileBitmask,
        selected_profile: ConformanceProfile,
        negotiation_hlc: u64,
        feature_flags: u32,
    ) -> ProfileNegotiationDescriptor {
        let budget = selected_profile.resource_budget();
        ProfileNegotiationDescriptor::new_signed(
            session_id,
            client_hgei,
            server_hgei,
            client_offered.0,
            selected_profile as u16,
            negotiation_hlc,
            budget.max_packet_bytes,
            feature_flags,
            [0u8; 8],
            &self.auth_key,
        )
    }
}

/// Canonical 160-byte wire descriptor certifying profile negotiation (`ADR-343`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileNegotiationDescriptor {
    /// Unique 32-byte session identifier.
    pub session_id: [u8; 32],
    /// Client endpoint sovereign HGEI identity.
    pub client_hgei: HgeiV3,
    /// Server endpoint sovereign HGEI identity.
    pub server_hgei: HgeiV3,
    /// Client offered profiles bitmask.
    pub client_offered_bitmask: u16,
    /// Server selected conformance profile.
    pub selected_profile: u16,
    /// Monotonic negotiation HLC timestamp.
    pub negotiation_hlc: u64,
    /// Negotiated maximum payload / MTU size in bytes.
    pub max_payload_bytes: u32,
    /// Profile-specific feature flags (e.g. zero-copy aligned, hardware enclave).
    pub feature_flags: u32,
    /// Reserved configuration bytes.
    pub reserved: [u8; 8],
    /// Keyed BLAKE3 MAC authenticating the descriptor.
    pub profile_auth_mac: [u8; 32],
}

impl ProfileNegotiationDescriptor {
    /// Fixed canonical wire length: exactly 160 bytes.
    pub const WIRE_LEN: usize = 160;

    /// Compute keyed BLAKE3 MAC over wire slice `[0..128]`.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        session_id: &[u8; 32],
        client_hgei: &HgeiV3,
        server_hgei: &HgeiV3,
        client_offered_bitmask: u16,
        selected_profile: u16,
        negotiation_hlc: u64,
        max_payload_bytes: u32,
        feature_flags: u32,
        reserved: &[u8; 8],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = [0u8; 128];
        msg[0..4].copy_from_slice(&PROFILE_MAGIC);
        msg[4..36].copy_from_slice(session_id);
        msg[36..68].copy_from_slice(&client_hgei.0);
        msg[68..100].copy_from_slice(&server_hgei.0);
        msg[100..102].copy_from_slice(&client_offered_bitmask.to_be_bytes());
        msg[102..104].copy_from_slice(&selected_profile.to_be_bytes());
        msg[104..112].copy_from_slice(&negotiation_hlc.to_be_bytes());
        msg[112..116].copy_from_slice(&max_payload_bytes.to_be_bytes());
        msg[116..120].copy_from_slice(&feature_flags.to_be_bytes());
        msg[120..128].copy_from_slice(reserved);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a new signed profile negotiation descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        session_id: [u8; 32],
        client_hgei: HgeiV3,
        server_hgei: HgeiV3,
        client_offered_bitmask: u16,
        selected_profile: u16,
        negotiation_hlc: u64,
        max_payload_bytes: u32,
        feature_flags: u32,
        reserved: [u8; 8],
        auth_key: &[u8; 32],
    ) -> Self {
        let mac = Self::compute_mac(
            &session_id,
            &client_hgei,
            &server_hgei,
            client_offered_bitmask,
            selected_profile,
            negotiation_hlc,
            max_payload_bytes,
            feature_flags,
            &reserved,
            auth_key,
        );

        Self {
            session_id,
            client_hgei,
            server_hgei,
            client_offered_bitmask,
            selected_profile,
            negotiation_hlc,
            max_payload_bytes,
            feature_flags,
            reserved,
            profile_auth_mac: mac,
        }
    }

    /// Verify descriptor MAC in constant time.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            &self.session_id,
            &self.client_hgei,
            &self.server_hgei,
            self.client_offered_bitmask,
            self.selected_profile,
            self.negotiation_hlc,
            self.max_payload_bytes,
            self.feature_flags,
            &self.reserved,
            auth_key,
        );
        constant_time_eq_32(&self.profile_auth_mac, &expected)
    }

    /// Serialize into canonical 160-byte wire buffer.
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&PROFILE_MAGIC);
        wire[4..36].copy_from_slice(&self.session_id);
        wire[36..68].copy_from_slice(&self.client_hgei.0);
        wire[68..100].copy_from_slice(&self.server_hgei.0);
        wire[100..102].copy_from_slice(&self.client_offered_bitmask.to_be_bytes());
        wire[102..104].copy_from_slice(&self.selected_profile.to_be_bytes());
        wire[104..112].copy_from_slice(&self.negotiation_hlc.to_be_bytes());
        wire[112..116].copy_from_slice(&self.max_payload_bytes.to_be_bytes());
        wire[116..120].copy_from_slice(&self.feature_flags.to_be_bytes());
        wire[120..128].copy_from_slice(&self.reserved);
        wire[128..160].copy_from_slice(&self.profile_auth_mac);
        wire
    }

    /// Deserialize from canonical 160-byte wire slice.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, ProfileError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(ProfileError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != PROFILE_MAGIC {
            return Err(ProfileError::InvalidMagic);
        }

        let mut session_id = [0u8; 32];
        session_id.copy_from_slice(&wire[4..36]);

        let mut client_bytes = [0u8; 32];
        client_bytes.copy_from_slice(&wire[36..68]);
        let client_hgei = HgeiV3(client_bytes);

        let mut server_bytes = [0u8; 32];
        server_bytes.copy_from_slice(&wire[68..100]);
        let server_hgei = HgeiV3(server_bytes);

        let client_offered_bitmask = u16::from_be_bytes(wire[100..102].try_into().unwrap());
        let selected_profile = u16::from_be_bytes(wire[102..104].try_into().unwrap());
        let negotiation_hlc = u64::from_be_bytes(wire[104..112].try_into().unwrap());
        let max_payload_bytes = u32::from_be_bytes(wire[112..116].try_into().unwrap());
        let feature_flags = u32::from_be_bytes(wire[116..120].try_into().unwrap());

        let mut reserved = [0u8; 8];
        reserved.copy_from_slice(&wire[120..128]);

        let mut profile_auth_mac = [0u8; 32];
        profile_auth_mac.copy_from_slice(&wire[128..160]);

        Ok(Self {
            session_id,
            client_hgei,
            server_hgei,
            client_offered_bitmask,
            selected_profile,
            negotiation_hlc,
            max_payload_bytes,
            feature_flags,
            reserved,
            profile_auth_mac,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_profile_bitmask_operations_and_priority() {
        let mut mask = ProfileBitmask::default();
        assert!(mask.is_empty());
        assert_eq!(mask.highest_priority_profile(), None);

        mask.insert(ConformanceProfile::Micro);
        assert!(mask.contains(ConformanceProfile::Micro));
        assert_eq!(
            mask.highest_priority_profile(),
            Some(ConformanceProfile::Micro)
        );

        mask.insert(ConformanceProfile::Standard);
        assert_eq!(
            mask.highest_priority_profile(),
            Some(ConformanceProfile::Standard)
        );

        mask.insert(ConformanceProfile::EdgeDc);
        assert_eq!(
            mask.highest_priority_profile(),
            Some(ConformanceProfile::EdgeDc)
        );

        mask.insert(ConformanceProfile::Regulated);
        assert_eq!(
            mask.highest_priority_profile(),
            Some(ConformanceProfile::Regulated)
        );
    }

    #[test]
    fn test_negotiation_success_and_incompatible_rejection() {
        let auth_key = [0x42u8; 32];
        let mut server_mask = ProfileBitmask::default();
        server_mask.insert(ConformanceProfile::Standard);
        server_mask.insert(ConformanceProfile::EdgeDc);

        let engine = ProfileNegotiationEngine::new(server_mask, auth_key);

        // Case 1: Client offers Micro and Standard -> negotiates Standard
        let mut client1 = ProfileBitmask::default();
        client1.insert(ConformanceProfile::Micro);
        client1.insert(ConformanceProfile::Standard);
        let selected = engine.negotiate_profile(client1).unwrap();
        assert_eq!(selected, ConformanceProfile::Standard);

        // Case 2: Client offers only Micro -> Incompatible error
        let client2 = ProfileBitmask::single(ConformanceProfile::Micro);
        let err = engine.negotiate_profile(client2).unwrap_err();
        assert!(matches!(err, ProfileError::IncompatibleProfiles { .. }));
    }

    #[test]
    fn test_resource_budget_bounds_enforcement() {
        // Micro profile: RAM limit 48 KiB, packet limit 1200 B
        assert!(ProfileNegotiationEngine::validate_resources(
            ConformanceProfile::Micro,
            32 * 1024,
            1100
        )
        .is_ok());

        let err_ram = ProfileNegotiationEngine::validate_resources(
            ConformanceProfile::Micro,
            64 * 1024, // Exceeds 48 KiB
            1000,
        )
        .unwrap_err();
        assert!(matches!(
            err_ram,
            ProfileError::ResourceBudgetExceeded {
                resource: "RAM",
                ..
            }
        ));

        let err_packet = ProfileNegotiationEngine::validate_resources(
            ConformanceProfile::Micro,
            32 * 1024,
            1500, // Exceeds 1200 B
        )
        .unwrap_err();
        assert!(matches!(
            err_packet,
            ProfileError::ResourceBudgetExceeded {
                resource: "PacketSize",
                ..
            }
        ));
    }

    #[test]
    fn test_160_byte_wire_codec_and_tamper_rejection() {
        let auth_key = [0x55u8; 32];
        let session_id = [0x11; 32];
        let client_hgei = HgeiV3([0xAA; 32]);
        let server_hgei = HgeiV3([0xBB; 32]);

        let desc = ProfileNegotiationDescriptor::new_signed(
            session_id,
            client_hgei,
            server_hgei,
            ConformanceProfile::Standard as u16 | ConformanceProfile::EdgeDc as u16,
            ConformanceProfile::EdgeDc as u16,
            1_000_000,
            1048576,
            0x01,
            [0; 8],
            &auth_key,
        );

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), ProfileNegotiationDescriptor::WIRE_LEN);
        assert_eq!(wire.len(), 160);
        assert_eq!(&wire[0..4], &PROFILE_MAGIC);

        let decoded = ProfileNegotiationDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(decoded.session_id, session_id);
        assert_eq!(decoded.client_hgei, client_hgei);
        assert_eq!(decoded.server_hgei, server_hgei);
        assert_eq!(decoded.selected_profile, ConformanceProfile::EdgeDc as u16);
        assert!(decoded.verify_mac(&auth_key));

        // Wrong secret verification fails
        let wrong_key = [0x99u8; 32];
        assert!(!decoded.verify_mac(&wrong_key));

        // Tamper selected profile
        let mut tampered = wire;
        tampered[103] ^= 0x01;
        let dec_tampered = ProfileNegotiationDescriptor::from_wire_bytes(&tampered).unwrap();
        assert!(!dec_tampered.verify_mac(&auth_key));
    }
}
