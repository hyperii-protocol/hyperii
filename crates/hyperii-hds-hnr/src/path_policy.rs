#![forbid(unsafe_code)]
//! # `path_policy` — Policy-Aware, Path-Aware Routing & Sovereign Jurisdiction Residency Enforcement (Stage 54 / ADR-340)
//!
//! Provides SCION-inspired Path-Aware Routing (PAPR), sovereign jurisdiction boundary enforcement,
//! and carbon-efficiency path optimization aligned with `F11` in `review & changes02.docx`.
//!
//! ### Core Architectural Guarantees:
//! 1. **SCION-Inspired Path-Aware Routing (PAPR)**:
//!    Endpoints select, verify, and switch between cryptographically authenticated path segments rather than
//!    trusting opaque single-path BGP forwarding. Intermediate relays issue authenticated 48-byte `PathHopToken`s.
//! 2. **Sovereign Jurisdiction Residency Bitmask**:
//!    Enforces strict geopolitical boundary containment (`EU_GDPR`, `US_FEDRAMP`, `APAC_STRICT`, `CH_BANK_SECRECY`,
//!    `NEUTRAL_INTERNATIONAL`). Paths violating residency mandates are rejected at path selection time.
//! 3. **Carbon-Efficiency Tiering (`CarbonEfficiencyTier`)**:
//!    Multi-criteria routing engine scoring paths by carbon footprint tier (100% Renewable, Low-Carbon, Standard Grid)
//!    and latency budget constraints.
//! 4. **Canonical 240-Byte Wire Descriptor (`WIRE_LEN = 240`, Magic `HPA1`)**:
//!    Authenticates end-to-end path policies with keyed BLAKE3 MACs and Merkle commitments over hop sequences.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};
use std::collections::HashMap;

/// Domain separation context string for path policy descriptors (`ADR-301`).
pub const DOMAIN_PATH_POLICY: &str = "HYPERII-V3-PATH-POLICY-V1";

/// Domain separation context string for path hop tokens (`ADR-340`).
pub const DOMAIN_PATH_HOP: &str = "HYPERII-V3-PATH-HOP-V1";

/// Wire magic prefix for policy routing descriptors ('HPA1').
pub const PATH_POLICY_MAGIC: [u8; 4] = [0x48, 0x50, 0x41, 0x31];

/// Sovereign geopolitical jurisdiction classification bitflags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JurisdictionClass(pub u64);

impl JurisdictionClass {
    /// European Union GDPR strict residency boundary (Adequacy Decision required).
    pub const EU_GDPR: Self = Self(1 << 0);
    /// United States FedRAMP High / ITAR sovereign boundary.
    pub const US_FEDRAMP: Self = Self(1 << 1);
    /// Asia-Pacific strict sovereign data residency (JP, SG, AU).
    pub const APAC_STRICT: Self = Self(1 << 2);
    /// Swiss Banking Secrecy / FINMA high-assurance zone.
    pub const CH_BANK_SECRECY: Self = Self(1 << 3);
    /// Neutral International open peering and transit zone.
    pub const NEUTRAL_INTERNATIONAL: Self = Self(1 << 4);

    /// Combined all-sovereign mask.
    pub const ALL_SOVEREIGN: Self = Self((1 << 5) - 1);

    /// Check if this class contains a specific single jurisdiction flag.
    #[inline]
    pub fn contains(&self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Check if this hop jurisdiction is compliant with an allowed jurisdiction bitmask.
    #[inline]
    pub fn is_allowed_by(&self, allowed_mask: u64) -> bool {
        (self.0 & !allowed_mask) == 0
    }

    /// Bitwise OR combination of jurisdictions.
    #[inline]
    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Carbon-efficiency classification tier for green routing SLAs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum CarbonEfficiencyTier {
    /// 100% Renewable (Hydro / Solar / Wind / Zero-Emission Nuclear).
    Renewable100Pct = 0x01,
    /// Low-Carbon (< 100g CO2eq/kWh).
    LowCarbon = 0x02,
    /// Standard Grid (Mixed fossil / conventional electrical grid).
    GridStandard = 0x03,
}

impl CarbonEfficiencyTier {
    /// Parse from raw u8.
    pub fn from_u8(val: u8) -> Result<Self, PolicyError> {
        match val {
            0x01 => Ok(Self::Renewable100Pct),
            0x02 => Ok(Self::LowCarbon),
            0x03 => Ok(Self::GridStandard),
            other => Err(PolicyError::InvalidParameter(format!(
                "Invalid CarbonEfficiencyTier byte: {:#04x}",
                other
            ))),
        }
    }
}

/// Errors occurring during path-aware routing, residency evaluation, or hop validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Wire format length mismatch.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic header mismatch.
    InvalidMagic,
    /// Authorization MAC verification failed.
    AuthenticationFailed,
    /// Path violates sovereign jurisdiction boundary constraints.
    JurisdictionViolation {
        hop_index: usize,
        hop_jurisdiction: u64,
        allowed_mask: u64,
    },
    /// Path exceeds acceptable latency budget.
    LatencyBudgetExceeded {
        actual_latency_us: u64,
        budget_us: u64,
    },
    /// Path does not meet carbon efficiency tier requirement.
    CarbonEfficiencyExceeded {
        actual_tier: u8,
        required_max_tier: u8,
    },
    /// Path descriptor has expired according to current temporal epoch.
    PathExpired {
        expiration_epoch: u64,
        current_epoch: u64,
    },
    /// Merkle commitment of path hops does not match descriptor root.
    PathCommitmentMismatch,
    /// Hop token authentication MAC verification failed.
    HopTokenMacInvalid { hop_index: usize },
    /// No compliant path available satisfying constraints.
    NoCompliantPathFound,
    /// Invalid parameter value.
    InvalidParameter(String),
}

/// Canonical 48-byte relay hop token issued by intermediate autonomous relays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathHopToken {
    /// Relay node's sovereign HGEI identifier.
    pub hop_hgei: HgeiV3,
    /// Ingress interface index.
    pub ingress_if: u16,
    /// Egress interface index.
    pub egress_if: u16,
    /// Jurisdiction classification bitflags.
    pub jurisdiction: JurisdictionClass,
    /// Carbon efficiency tier.
    pub carbon_tier: CarbonEfficiencyTier,
    /// Estimated forwarding latency for this hop in microseconds.
    pub hop_latency_us: u32,
    /// Truncated 8-byte keyed BLAKE3 MAC authenticating the hop token.
    pub hop_mac: [u8; 8],
}

impl PathHopToken {
    /// Wire length of a single serialized hop token: exactly 48 bytes.
    pub const WIRE_LEN: usize = 48;

    /// Compute truncated 8-byte hop MAC using the relay's local secret.
    pub fn compute_hop_mac(
        hop_hgei: &HgeiV3,
        ingress_if: u16,
        egress_if: u16,
        jurisdiction: JurisdictionClass,
        carbon_tier: CarbonEfficiencyTier,
        hop_latency_us: u32,
        relay_secret: &[u8; 32],
    ) -> [u8; 8] {
        let mut msg = [0u8; 48];
        msg[0..32].copy_from_slice(&hop_hgei.0);
        msg[32..34].copy_from_slice(&ingress_if.to_be_bytes());
        msg[34..36].copy_from_slice(&egress_if.to_be_bytes());
        msg[36..44].copy_from_slice(&jurisdiction.0.to_be_bytes());
        msg[44] = carbon_tier as u8;
        msg[45..48].copy_from_slice(&hop_latency_us.to_be_bytes()[1..4]);

        let full_mac = blake3_keyed_hash(relay_secret, &msg);
        let mut truncated = [0u8; 8];
        truncated.copy_from_slice(&full_mac[0..8]);
        truncated
    }

    /// Construct a new signed hop token.
    pub fn new_signed(
        hop_hgei: HgeiV3,
        ingress_if: u16,
        egress_if: u16,
        jurisdiction: JurisdictionClass,
        carbon_tier: CarbonEfficiencyTier,
        hop_latency_us: u32,
        relay_secret: &[u8; 32],
    ) -> Self {
        let mac = Self::compute_hop_mac(
            &hop_hgei,
            ingress_if,
            egress_if,
            jurisdiction,
            carbon_tier,
            hop_latency_us,
            relay_secret,
        );

        Self {
            hop_hgei,
            ingress_if,
            egress_if,
            jurisdiction,
            carbon_tier,
            hop_latency_us,
            hop_mac: mac,
        }
    }

    /// Verify hop token MAC.
    pub fn verify_hop_mac(&self, relay_secret: &[u8; 32]) -> bool {
        let expected = Self::compute_hop_mac(
            &self.hop_hgei,
            self.ingress_if,
            self.egress_if,
            self.jurisdiction,
            self.carbon_tier,
            self.hop_latency_us,
            relay_secret,
        );
        let mut diff = 0u8;
        for (a, b) in self.hop_mac.iter().zip(expected.iter()) {
            diff |= *a ^ *b;
        }
        diff == 0
    }

    /// Serialize hop token into canonical 48 bytes.
    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..32].copy_from_slice(&self.hop_hgei.0);
        wire[32..34].copy_from_slice(&self.ingress_if.to_be_bytes());
        wire[34..36].copy_from_slice(&self.egress_if.to_be_bytes());
        wire[36..38].copy_from_slice(&(self.jurisdiction.0 as u16).to_be_bytes());
        wire[38] = self.carbon_tier as u8;
        wire[39] = (self.hop_latency_us.min(255)) as u8;
        wire[40..48].copy_from_slice(&self.hop_mac);
        wire
    }

    /// Deserialize hop token from canonical 48 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        if bytes.len() != Self::WIRE_LEN {
            return Err(PolicyError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: bytes.len(),
            });
        }
        let mut hop_hgei_bytes = [0u8; 32];
        hop_hgei_bytes.copy_from_slice(&bytes[0..32]);
        let hop_hgei = HgeiV3(hop_hgei_bytes);
        let ingress_if = u16::from_be_bytes([bytes[32], bytes[33]]);
        let egress_if = u16::from_be_bytes([bytes[34], bytes[35]]);
        let jurisdiction_u16 = u16::from_be_bytes([bytes[36], bytes[37]]);
        let jurisdiction = JurisdictionClass(jurisdiction_u16 as u64);
        let carbon_tier = CarbonEfficiencyTier::from_u8(bytes[38])?;
        let hop_latency_us = bytes[39] as u32;
        let mut hop_mac = [0u8; 8];
        hop_mac.copy_from_slice(&bytes[40..48]);
        Ok(Self {
            hop_hgei,
            ingress_if,
            egress_if,
            jurisdiction,
            carbon_tier,
            hop_latency_us,
            hop_mac,
        })
    }
}

/// Compute a Merkle commitment root over an ordered sequence of hop tokens.
pub fn compute_path_merkle_root(hops: &[PathHopToken]) -> [u8; 32] {
    if hops.is_empty() {
        return [0u8; 32];
    }

    let mut current_hashes: Vec<[u8; 32]> =
        hops.iter().map(|h| blake3_hash(&h.to_bytes())).collect();

    while current_hashes.len() > 1 {
        let mut next_level = Vec::with_capacity(current_hashes.len().div_ceil(2));
        for chunk in current_hashes.chunks(2) {
            if chunk.len() == 2 {
                let mut concat = [0u8; 64];
                concat[0..32].copy_from_slice(&chunk[0]);
                concat[32..64].copy_from_slice(&chunk[1]);
                next_level.push(blake3_hash(&concat));
            } else {
                next_level.push(chunk[0]);
            }
        }
        current_hashes = next_level;
    }

    current_hashes[0]
}

/// Canonical 240-byte wire descriptor certifying an authenticated policy route (`ADR-340`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRoutingDescriptor {
    /// Globally unique 32-byte path identifier.
    pub path_id: [u8; 32],
    /// Originating ingress node HGEI.
    pub origin_hgei: HgeiV3,
    /// Destination egress node HGEI.
    pub egress_hgei: HgeiV3,
    /// Bitmask of permitted sovereign jurisdictions.
    pub allowed_jurisdiction_mask: u64,
    /// Maximum allowed end-to-end latency budget in microseconds.
    pub max_latency_budget_us: u64,
    /// Monotonic Hybrid Logical Clock creation timestamp.
    pub creation_hlc: u64,
    /// Expiration temporal epoch.
    pub expiration_epoch: u64,
    /// Total hop count along the path.
    pub hop_count: u32,
    /// Policy flags (e.g. maximum carbon tier, strict auditing).
    pub policy_flags: u32,
    /// Merkle commitment root over ordered `PathHopToken`s.
    pub path_commitment_merkle_root: [u8; 32],
    /// Reserved bytes for future cryptographic extensions.
    pub reserved: [u8; 36],
    /// Keyed BLAKE3 MAC authenticating the descriptor.
    pub path_auth_mac: [u8; 32],
}

impl PolicyRoutingDescriptor {
    /// Fixed canonical wire length in bytes: exactly 240 bytes.
    pub const WIRE_LEN: usize = 240;

    /// Compute keyed BLAKE3 MAC over wire fields `[0..208]`.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        path_id: &[u8; 32],
        origin_hgei: &HgeiV3,
        egress_hgei: &HgeiV3,
        allowed_jurisdiction_mask: u64,
        max_latency_budget_us: u64,
        creation_hlc: u64,
        expiration_epoch: u64,
        hop_count: u32,
        policy_flags: u32,
        path_commitment_merkle_root: &[u8; 32],
        reserved: &[u8; 36],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = [0u8; 208];
        msg[0..4].copy_from_slice(&PATH_POLICY_MAGIC);
        msg[4..36].copy_from_slice(path_id);
        msg[36..68].copy_from_slice(&origin_hgei.0);
        msg[68..100].copy_from_slice(&egress_hgei.0);
        msg[100..108].copy_from_slice(&allowed_jurisdiction_mask.to_be_bytes());
        msg[108..116].copy_from_slice(&max_latency_budget_us.to_be_bytes());
        msg[116..124].copy_from_slice(&creation_hlc.to_be_bytes());
        msg[124..132].copy_from_slice(&expiration_epoch.to_be_bytes());
        msg[132..136].copy_from_slice(&hop_count.to_be_bytes());
        msg[136..140].copy_from_slice(&policy_flags.to_be_bytes());
        msg[140..172].copy_from_slice(path_commitment_merkle_root);
        msg[172..208].copy_from_slice(reserved);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a new signed policy routing descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        path_id: [u8; 32],
        origin_hgei: HgeiV3,
        egress_hgei: HgeiV3,
        allowed_jurisdiction_mask: u64,
        max_latency_budget_us: u64,
        creation_hlc: u64,
        expiration_epoch: u64,
        hop_count: u32,
        policy_flags: u32,
        path_commitment_merkle_root: [u8; 32],
        reserved: [u8; 36],
        auth_key: &[u8; 32],
    ) -> Self {
        let mac = Self::compute_mac(
            &path_id,
            &origin_hgei,
            &egress_hgei,
            allowed_jurisdiction_mask,
            max_latency_budget_us,
            creation_hlc,
            expiration_epoch,
            hop_count,
            policy_flags,
            &path_commitment_merkle_root,
            &reserved,
            auth_key,
        );

        Self {
            path_id,
            origin_hgei,
            egress_hgei,
            allowed_jurisdiction_mask,
            max_latency_budget_us,
            creation_hlc,
            expiration_epoch,
            hop_count,
            policy_flags,
            path_commitment_merkle_root,
            reserved,
            path_auth_mac: mac,
        }
    }

    /// Verify descriptor MAC in constant time.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            &self.path_id,
            &self.origin_hgei,
            &self.egress_hgei,
            self.allowed_jurisdiction_mask,
            self.max_latency_budget_us,
            self.creation_hlc,
            self.expiration_epoch,
            self.hop_count,
            self.policy_flags,
            &self.path_commitment_merkle_root,
            &self.reserved,
            auth_key,
        );
        constant_time_eq_32(&self.path_auth_mac, &expected)
    }

    /// Serialize into canonical 240-byte wire buffer.
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&PATH_POLICY_MAGIC);
        wire[4..36].copy_from_slice(&self.path_id);
        wire[36..68].copy_from_slice(&self.origin_hgei.0);
        wire[68..100].copy_from_slice(&self.egress_hgei.0);
        wire[100..108].copy_from_slice(&self.allowed_jurisdiction_mask.to_be_bytes());
        wire[108..116].copy_from_slice(&self.max_latency_budget_us.to_be_bytes());
        wire[116..124].copy_from_slice(&self.creation_hlc.to_be_bytes());
        wire[124..132].copy_from_slice(&self.expiration_epoch.to_be_bytes());
        wire[132..136].copy_from_slice(&self.hop_count.to_be_bytes());
        wire[136..140].copy_from_slice(&self.policy_flags.to_be_bytes());
        wire[140..172].copy_from_slice(&self.path_commitment_merkle_root);
        wire[172..208].copy_from_slice(&self.reserved);
        wire[208..240].copy_from_slice(&self.path_auth_mac);
        wire
    }

    /// Deserialize from canonical 240-byte wire slice.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, PolicyError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(PolicyError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != PATH_POLICY_MAGIC {
            return Err(PolicyError::InvalidMagic);
        }

        let mut path_id = [0u8; 32];
        path_id.copy_from_slice(&wire[4..36]);

        let mut origin_bytes = [0u8; 32];
        origin_bytes.copy_from_slice(&wire[36..68]);
        let origin_hgei = HgeiV3(origin_bytes);

        let mut egress_bytes = [0u8; 32];
        egress_bytes.copy_from_slice(&wire[68..100]);
        let egress_hgei = HgeiV3(egress_bytes);

        let allowed_jurisdiction_mask = u64::from_be_bytes(wire[100..108].try_into().unwrap());
        let max_latency_budget_us = u64::from_be_bytes(wire[108..116].try_into().unwrap());
        let creation_hlc = u64::from_be_bytes(wire[116..124].try_into().unwrap());
        let expiration_epoch = u64::from_be_bytes(wire[124..132].try_into().unwrap());
        let hop_count = u32::from_be_bytes(wire[132..136].try_into().unwrap());
        let policy_flags = u32::from_be_bytes(wire[136..140].try_into().unwrap());

        let mut path_commitment_merkle_root = [0u8; 32];
        path_commitment_merkle_root.copy_from_slice(&wire[140..172]);

        let mut reserved = [0u8; 36];
        reserved.copy_from_slice(&wire[172..208]);

        let mut path_auth_mac = [0u8; 32];
        path_auth_mac.copy_from_slice(&wire[208..240]);

        Ok(Self {
            path_id,
            origin_hgei,
            egress_hgei,
            allowed_jurisdiction_mask,
            max_latency_budget_us,
            creation_hlc,
            expiration_epoch,
            hop_count,
            policy_flags,
            path_commitment_merkle_root,
            reserved,
            path_auth_mac,
        })
    }
}

/// A candidate end-to-end path registered in the router's path store.
#[derive(Debug, Clone)]
pub struct PathCandidate {
    /// Canonical descriptor.
    pub descriptor: PolicyRoutingDescriptor,
    /// Complete sequence of authenticated hop tokens.
    pub hops: Vec<PathHopToken>,
}

/// Sovereign policy-aware router managing path discovery, filtering, and residency verification.
pub struct PolicyAwareRouter {
    /// Authentication key used for path descriptor MACs.
    auth_key: [u8; 32],
    /// Registered candidate paths keyed by path_id.
    paths: HashMap<[u8; 32], PathCandidate>,
}

impl PolicyAwareRouter {
    /// Instantiate a new policy router.
    pub fn new(auth_key: [u8; 32]) -> Self {
        Self {
            auth_key,
            paths: HashMap::new(),
        }
    }

    /// Register a candidate path and verify its internal consistency.
    pub fn register_path(
        &mut self,
        descriptor: PolicyRoutingDescriptor,
        hops: Vec<PathHopToken>,
    ) -> Result<(), PolicyError> {
        // 1. Verify descriptor MAC
        if !descriptor.verify_mac(&self.auth_key) {
            return Err(PolicyError::AuthenticationFailed);
        }

        // 2. Verify hop count parity
        if descriptor.hop_count as usize != hops.len() {
            return Err(PolicyError::InvalidParameter(format!(
                "Hop count mismatch: descriptor has {}, vector has {}",
                descriptor.hop_count,
                hops.len()
            )));
        }

        // 3. Verify Merkle commitment
        let root = compute_path_merkle_root(&hops);
        if !constant_time_eq_32(&root, &descriptor.path_commitment_merkle_root) {
            return Err(PolicyError::PathCommitmentMismatch);
        }

        self.paths
            .insert(descriptor.path_id, PathCandidate { descriptor, hops });

        Ok(())
    }

    /// Select the optimal compliant path from origin to egress satisfying all policy constraints.
    pub fn select_optimal_path(
        &self,
        origin: &HgeiV3,
        egress: &HgeiV3,
        allowed_jurisdiction_mask: u64,
        max_latency_us: u64,
        max_carbon_tier: CarbonEfficiencyTier,
        current_epoch: u64,
    ) -> Result<&PathCandidate, PolicyError> {
        let mut best_candidate: Option<(&PathCandidate, u64)> = None;

        for candidate in self.paths.values() {
            // 1. Origin and Egress match
            if candidate.descriptor.origin_hgei != *origin
                || candidate.descriptor.egress_hgei != *egress
            {
                continue;
            }

            // 2. Expiration check
            if current_epoch >= candidate.descriptor.expiration_epoch {
                continue;
            }

            // 3. Hop-by-hop jurisdiction residency audit
            let mut jurisdiction_ok = true;
            for hop in &candidate.hops {
                if !hop.jurisdiction.is_allowed_by(allowed_jurisdiction_mask) {
                    jurisdiction_ok = false;
                    break;
                }
                // Also check descriptor's own allowed mask
                if !hop
                    .jurisdiction
                    .is_allowed_by(candidate.descriptor.allowed_jurisdiction_mask)
                {
                    jurisdiction_ok = false;
                    break;
                }
            }
            if !jurisdiction_ok {
                continue;
            }

            // 4. Carbon Tier constraint
            let carbon_ok = candidate
                .hops
                .iter()
                .all(|h| (h.carbon_tier as u8) <= (max_carbon_tier as u8));
            if !carbon_ok {
                continue;
            }

            // 5. Aggregate Latency calculation
            let total_latency_us: u64 =
                candidate.hops.iter().map(|h| h.hop_latency_us as u64).sum();
            if total_latency_us > max_latency_us
                || total_latency_us > candidate.descriptor.max_latency_budget_us
            {
                continue;
            }

            // Score candidate by latency (lower is better)
            match best_candidate {
                None => best_candidate = Some((candidate, total_latency_us)),
                Some((_, best_lat)) => {
                    if total_latency_us < best_lat {
                        best_candidate = Some((candidate, total_latency_us));
                    }
                }
            }
        }

        best_candidate
            .map(|(c, _)| c)
            .ok_or(PolicyError::NoCompliantPathFound)
    }

    /// Audit a path for strict compliance against a required jurisdiction mask.
    pub fn audit_path_jurisdiction(
        &self,
        path_id: &[u8; 32],
        allowed_mask: u64,
    ) -> Result<bool, PolicyError> {
        let candidate = self
            .paths
            .get(path_id)
            .ok_or(PolicyError::NoCompliantPathFound)?;

        for (idx, hop) in candidate.hops.iter().enumerate() {
            if !hop.jurisdiction.is_allowed_by(allowed_mask) {
                return Err(PolicyError::JurisdictionViolation {
                    hop_index: idx,
                    hop_jurisdiction: hop.jurisdiction.0,
                    allowed_mask,
                });
            }
        }

        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_jurisdiction_bitmask_and_containment() {
        let eu = JurisdictionClass::EU_GDPR;
        let us = JurisdictionClass::US_FEDRAMP;
        let apac = JurisdictionClass::APAC_STRICT;

        assert!(eu.contains(JurisdictionClass::EU_GDPR));
        assert!(!eu.contains(us));

        let union = eu.union(us);
        assert!(union.contains(eu));
        assert!(union.contains(us));
        assert!(!union.contains(apac));

        // Allowed mask checks
        let mask = JurisdictionClass::EU_GDPR.0 | JurisdictionClass::CH_BANK_SECRECY.0;
        assert!(eu.is_allowed_by(mask));
        assert!(JurisdictionClass::CH_BANK_SECRECY.is_allowed_by(mask));
        assert!(!us.is_allowed_by(mask));
    }

    #[test]
    fn test_hop_token_mac_and_merkle_commitment() {
        let relay_secret = [0x55u8; 32];
        let relay_hgei = HgeiV3([0x01; 32]);

        let hop1 = PathHopToken::new_signed(
            relay_hgei,
            1,
            2,
            JurisdictionClass::EU_GDPR,
            CarbonEfficiencyTier::Renewable100Pct,
            150,
            &relay_secret,
        );

        assert!(hop1.verify_hop_mac(&relay_secret));
        assert!(!hop1.verify_hop_mac(&[0x66u8; 32]));

        let bytes1 = hop1.to_bytes();
        assert_eq!(bytes1.len(), PathHopToken::WIRE_LEN);
        let recovered1 = PathHopToken::from_bytes(&bytes1).expect("hop decode succeeds");
        assert_eq!(recovered1.hop_hgei, hop1.hop_hgei);
        assert_eq!(recovered1.ingress_if, hop1.ingress_if);
        assert_eq!(recovered1.egress_if, hop1.egress_if);
        assert_eq!(recovered1.carbon_tier, hop1.carbon_tier);
        assert_eq!(recovered1.hop_mac, hop1.hop_mac);

        let hop2 = PathHopToken::new_signed(
            HgeiV3([0x02; 32]),
            1,
            3,
            JurisdictionClass::EU_GDPR,
            CarbonEfficiencyTier::LowCarbon,
            200,
            &relay_secret,
        );

        let hops = vec![hop1, hop2];
        let root = compute_path_merkle_root(&hops);
        assert_ne!(root, [0u8; 32]);

        // Determinism
        let root2 = compute_path_merkle_root(&hops);
        assert_eq!(root, root2);
    }

    #[test]
    fn test_policy_routing_descriptor_wire_codec_and_mac_tampering() {
        let auth_key = [0x33u8; 32];
        let origin = HgeiV3([0xAA; 32]);
        let egress = HgeiV3([0xBB; 32]);
        let merkle_root = [0xEE; 32];

        let desc = PolicyRoutingDescriptor::new_signed(
            [0x11; 32],
            origin,
            egress,
            JurisdictionClass::EU_GDPR.0,
            50000,
            1001,
            500,
            3,
            0x00,
            merkle_root,
            [0; 36],
            &auth_key,
        );

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), PolicyRoutingDescriptor::WIRE_LEN);
        assert_eq!(wire.len(), 240);

        let decoded = PolicyRoutingDescriptor::from_wire_bytes(&wire).expect("decoding succeeds");
        assert_eq!(decoded.path_id, [0x11; 32]);
        assert_eq!(decoded.origin_hgei, origin);
        assert_eq!(decoded.egress_hgei, egress);
        assert_eq!(decoded.hop_count, 3);
        assert!(decoded.verify_mac(&auth_key));

        // Tamper magic
        let mut corrupt_magic = wire;
        corrupt_magic[0] ^= 0x55;
        assert_eq!(
            PolicyRoutingDescriptor::from_wire_bytes(&corrupt_magic),
            Err(PolicyError::InvalidMagic)
        );

        // Tamper MAC
        let mut corrupt_mac = wire;
        corrupt_mac[220] ^= 0x01;
        let parsed_corrupt = PolicyRoutingDescriptor::from_wire_bytes(&corrupt_mac).unwrap();
        assert!(!parsed_corrupt.verify_mac(&auth_key));
    }
}
