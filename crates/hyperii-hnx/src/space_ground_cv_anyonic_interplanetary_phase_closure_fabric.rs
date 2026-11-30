#![forbid(unsafe_code)]

//! Stage 400 (`HAOV` — **Master Horizon Stage 400 / 400**): Trans-Atmospheric Coherent
//! Space-to-Ground Continuous-Variable Topological Anyonic Inter-Planetary Autonomous
//! Global Multi-Station Quantum-Classical Orchestration & Master Orbital-Terrestrial Phase
//! Closure Mesh Fabric (`ADR-631`, `CONF-382`, Chapter 384).
//!
//! Enforces orbital-terrestrial phase closure fidelity, multi-station quorum agreement,
//! end-to-end quantum-classical link margin, topological CV state coherence, residual phase
//! closure error and inter-station handover skew bounds, and `< 10.00 ms` SLO gates over
//! canonical 240-byte wire frames authenticated under `HYPERII-V3-HAOV-PHASE-CLOSURE-V1`.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 400 (`HAOV`).
pub const HAOV_MAGIC: [u8; 4] = [0x48, 0x41, 0x4F, 0x56];
/// Wire protocol version for Stage 400 descriptors.
pub const HAOV_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HaovDescriptor`].
pub const HAOV_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 400 descriptors.
pub const HAOV_FLAG_PHASE_CLOSURE_LOCKED: u8 = 0x01;
pub const HAOV_FLAG_MULTI_STATION_SYNCED: u8 = 0x02;
pub const HAOV_FLAG_HORIZON_QUORUM_SEALED: u8 = 0x04;
pub const HAOV_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HAOV_DEFAULT_FLAGS: u8 = HAOV_FLAG_PHASE_CLOSURE_LOCKED
    | HAOV_FLAG_MULTI_STATION_SYNCED
    | HAOV_FLAG_HORIZON_QUORUM_SEALED
    | HAOV_FLAG_PQ_AUTHENTICATED;

/// Supported global multi-station orbital-terrestrial phase closure profiles.
pub const PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM: u16 = 0x0201;
pub const PROFILE_ORBITAL_TERRESTRIAL_CARRIER_TIE: u16 = 0x0202;
pub const PROFILE_CONTINUOUS_VARIABLE_HANDOFF_MESH: u16 = 0x0203;

/// Maximum permitted master phase-closure fabric execution latency (10.00 ms).
pub const MAX_HAOV_LATENCY_NS: u64 = 10_000_000;
/// Minimum required orbital-terrestrial phase closure fidelity (0.995000 = 995,000 ppm).
pub const MIN_HAOV_ORBITAL_TERRESTRIAL_CLOSURE_PPM: u32 = 995_000;
/// Minimum required multi-station quorum fidelity (0.996000 = 996,000 ppm).
pub const MIN_HAOV_MULTI_STATION_QUORUM_FIDELITY_PPM: u32 = 996_000;
/// Minimum required end-to-end link margin (34.50 dB = 3,450 x100).
pub const MIN_HAOV_END_TO_END_LINK_MARGIN_DB_X100: u32 = 3_450;
/// Minimum required topological CV state coherence (0.994000 = 994,000 ppm).
pub const MIN_HAOV_TOPOLOGICAL_CV_COHERENCE_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 400 keyed MACs.
pub const HAOV_DOMAIN_CONTEXT: &str = "HYPERII-V3-HAOV-PHASE-CLOSURE-V1";

/// Error variants surfaced by Stage 400 master orbital-terrestrial phase closure engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaovError {
    InvalidLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    InvalidFlags(u8),
    UnknownProfile(u16),
    NonMonotonicEpoch {
        last_epoch: u32,
        provided_epoch: u32,
    },
    EmptyClosureNodeSet,
    ClosureOutOfBounds {
        index: usize,
        field: &'static str,
        value: u32,
    },
    ThresholdBelowMinimum {
        index: usize,
        field: &'static str,
        value: u32,
        minimum: u32,
    },
    LatencySloExceeded {
        latency_ns: u64,
        max_ns: u64,
    },
    InvalidMerkleRoot,
    InvalidTelemetryDigest,
    InvalidPostStateRoot,
    InvalidMac,
}

impl fmt::Display for HaovError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HAOV descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid HAOV magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HAOV wire version: {v}"),
            Self::InvalidFlags(flags) => write!(f, "invalid HAOV descriptor flags: 0x{flags:02x}"),
            Self::UnknownProfile(id) => {
                write!(f, "unknown HAOV phase-closure profile: 0x{id:04x}")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HAOV epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyClosureNodeSet => {
                write!(f, "HAOV phase-closure station node batch cannot be empty")
            }
            Self::ClosureOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HAOV node[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HAOV node[{index}] field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HAOV latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HAOV phase-closure Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HAOV telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HAOV latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HAOV keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for HaovError {}

/// Global multi-station orbital-terrestrial phase closure telemetry record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaovPhaseClosureNode {
    pub station_node_id: u32,
    pub orbital_terrestrial_closure_ppm: u32,
    pub multi_station_quorum_fidelity_ppm: u32,
    pub end_to_end_link_margin_db_x100: u32,
    pub topological_cv_state_coherence_ppm: u32,
    pub residual_phase_closure_err_mrad: u32,
    pub inter_station_handover_skew_ns: u32,
    pub closure_telemetry_digest: [u8; 32],
}

impl HaovPhaseClosureNode {
    /// Computes the canonical 68-byte domain-separated BLAKE3 Merkle leaf hash.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HAOVLEAF");
        buf[8..12].copy_from_slice(&self.station_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.orbital_terrestrial_closure_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.multi_station_quorum_fidelity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.end_to_end_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.topological_cv_state_coherence_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.residual_phase_closure_err_mrad.to_le_bytes());
        buf[32..36].copy_from_slice(&self.inter_station_handover_skew_ns.to_le_bytes());
        buf[36..68].copy_from_slice(&self.closure_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 400 (`HAOV`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HaovDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_orbital_terrestrial_closure_ppm: u32,
    pub mean_multi_station_quorum_fidelity_ppm: u32,
    pub mean_end_to_end_link_margin_db_x100: u32,
    pub mean_topological_cv_state_coherence_ppm: u32,
    pub mean_residual_phase_closure_err_mrad: u32,
    pub mean_inter_station_handover_skew_ns: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub closure_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HaovDescriptor>() == HAOV_DESCRIPTOR_BYTES);

/// Validated master phase-closure orchestration batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaovValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_nodes_count: u32,
    pub mean_orbital_terrestrial_closure_ppm: u32,
    pub mean_multi_station_quorum_fidelity_ppm: u32,
    pub mean_end_to_end_link_margin_db_x100: u32,
    pub mean_topological_cv_state_coherence_ppm: u32,
    pub mean_residual_phase_closure_err_mrad: u32,
    pub mean_inter_station_handover_skew_ns: u32,
    pub closure_merkle_root: [u8; 32],
}

/// Validates whether a Stage 400 master phase-closure profile identifier is supported.
#[must_use]
pub const fn is_valid_haov_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM
            | PROFILE_ORBITAL_TERRESTRIAL_CARRIER_TIE
            | PROFILE_CONTINUOUS_VARIABLE_HANDOFF_MESH
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over phase-closure nodes.
#[must_use]
pub fn derive_merkle_root_haov(nodes: &[HaovPhaseClosureNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HAOV-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HaovPhaseClosureNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HAOV");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over phase-closure means and metadata.
#[must_use]
pub fn derive_telemetry_digest_haov(
    profile_id: u16,
    epoch: u32,
    evaluated_nodes_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    closure_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HAOV-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_nodes_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(closure_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_haov(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    closure_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HAOV-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(closure_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HAOV_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_haov_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HAOV_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_haov_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HaovError> {
    if value > max_allowed {
        return Err(HaovError::ClosureOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HaovError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

fn check_haov_range_bound(
    index: usize,
    field: &'static str,
    value: u32,
    min_allowed: u32,
    max_allowed: u32,
) -> Result<(), HaovError> {
    if !(min_allowed..=max_allowed).contains(&value) {
        return Err(HaovError::ClosureOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

impl HaovDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HAOV_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HAOV_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_nodes_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_orbital_terrestrial_closure_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_multi_station_quorum_fidelity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_end_to_end_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_topological_cv_state_coherence_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_residual_phase_closure_err_mrad.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_inter_station_handover_skew_ns.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.closure_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses and cryptographically verifies a serialized 240-byte Stage 400 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HaovPhaseClosureNode]>,
    ) -> Result<Self, HaovError> {
        if bytes.len() != HAOV_DESCRIPTOR_BYTES {
            return Err(HaovError::InvalidLength {
                expected: HAOV_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != HAOV_MAGIC {
            return Err(HaovError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != HAOV_WIRE_VERSION {
            return Err(HaovError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != HAOV_DEFAULT_FLAGS {
            return Err(HaovError::InvalidFlags(flags));
        }

        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        if !is_valid_haov_profile(profile_id) {
            return Err(HaovError::UnknownProfile(profile_id));
        }

        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_nodes_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if evaluated_nodes_count == 0 {
            return Err(HaovError::EmptyClosureNodeSet);
        }

        let mean_orbital_terrestrial_closure_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_multi_station_quorum_fidelity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_end_to_end_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_topological_cv_state_coherence_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_residual_phase_closure_err_mrad =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_inter_station_handover_skew_ns =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);
        if execution_latency_ns > MAX_HAOV_LATENCY_NS {
            return Err(HaovError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOV_LATENCY_NS,
            });
        }

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut closure_merkle_root = [0u8; 32];
        closure_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_orbital_terrestrial_closure_ppm,
            mean_multi_station_quorum_fidelity_ppm,
            mean_end_to_end_link_margin_db_x100,
            mean_topological_cv_state_coherence_ppm,
            mean_residual_phase_closure_err_mrad,
            mean_inter_station_handover_skew_ns,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            closure_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        };

        if let Some(nodes) = expected_nodes {
            if nodes.len() != evaluated_nodes_count as usize {
                return Err(HaovError::InvalidMerkleRoot);
            }
            if derive_merkle_root_haov(nodes) != desc.closure_merkle_root {
                return Err(HaovError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_haov(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_nodes_count,
            [
                desc.mean_orbital_terrestrial_closure_ppm,
                desc.mean_multi_station_quorum_fidelity_ppm,
                desc.mean_end_to_end_link_margin_db_x100,
                desc.mean_topological_cv_state_coherence_ppm,
                desc.mean_residual_phase_closure_err_mrad,
                desc.mean_inter_station_handover_skew_ns,
            ],
            desc.execution_latency_ns,
            &desc.closure_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HaovError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_haov(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.closure_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HaovError::InvalidPostStateRoot);
        }

        let expected_mac = compute_haov_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HaovError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 400 Master Orbital-Terrestrial Phase Closure Fabric.
#[derive(Debug, Clone)]
pub struct HaovPhaseClosureEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HaovPhaseClosureEngine {
    /// Initializes a new phase closure fabric engine with genesis root `HAOV-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HAOV-GENESIS-ROOT-V1"),
            total_latched_operations: 0,
            mac_key,
            tx_master_hgei,
            rx_target_hgei,
        }
    }

    #[must_use]
    pub const fn last_epoch(&self) -> u32 {
        self.last_epoch
    }

    #[must_use]
    pub const fn last_state_root(&self) -> [u8; 32] {
        self.last_state_root
    }

    #[must_use]
    pub const fn total_latched_operations(&self) -> u64 {
        self.total_latched_operations
    }

    #[must_use]
    pub const fn mac_key(&self) -> [u8; 32] {
        self.mac_key
    }

    /// Step 1: Validates profile, strict monotonic epoch, closure bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaovPhaseClosureNode],
    ) -> Result<HaovValidatedBatch, HaovError> {
        if !is_valid_haov_profile(profile_id) {
            return Err(HaovError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HaovError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HaovError::EmptyClosureNodeSet);
        }

        let mut sum_close: u64 = 0;
        let mut sum_quorum: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_coher: u64 = 0;
        let mut sum_err: u64 = 0;
        let mut sum_skew: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_haov_min_bound(
                index,
                "orbital_terrestrial_closure_ppm",
                node.orbital_terrestrial_closure_ppm,
                MIN_HAOV_ORBITAL_TERRESTRIAL_CLOSURE_PPM,
                1_000_000,
            )?;
            check_haov_min_bound(
                index,
                "multi_station_quorum_fidelity_ppm",
                node.multi_station_quorum_fidelity_ppm,
                MIN_HAOV_MULTI_STATION_QUORUM_FIDELITY_PPM,
                1_000_000,
            )?;
            check_haov_min_bound(
                index,
                "end_to_end_link_margin_db_x100",
                node.end_to_end_link_margin_db_x100,
                MIN_HAOV_END_TO_END_LINK_MARGIN_DB_X100,
                8_100,
            )?;
            check_haov_min_bound(
                index,
                "topological_cv_state_coherence_ppm",
                node.topological_cv_state_coherence_ppm,
                MIN_HAOV_TOPOLOGICAL_CV_COHERENCE_PPM,
                1_000_000,
            )?;
            check_haov_range_bound(
                index,
                "residual_phase_closure_err_mrad",
                node.residual_phase_closure_err_mrad,
                2,
                340,
            )?;
            check_haov_range_bound(
                index,
                "inter_station_handover_skew_ns",
                node.inter_station_handover_skew_ns,
                15,
                2_400,
            )?;

            sum_close += u64::from(node.orbital_terrestrial_closure_ppm);
            sum_quorum += u64::from(node.multi_station_quorum_fidelity_ppm);
            sum_margin += u64::from(node.end_to_end_link_margin_db_x100);
            sum_coher += u64::from(node.topological_cv_state_coherence_ppm);
            sum_err += u64::from(node.residual_phase_closure_err_mrad);
            sum_skew += u64::from(node.inter_station_handover_skew_ns);
        }

        let count_u64 = nodes.len() as u64;
        let evaluated_nodes_count = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
        let closure_merkle_root = derive_merkle_root_haov(nodes);

        Ok(HaovValidatedBatch {
            profile_id,
            epoch,
            evaluated_nodes_count,
            mean_orbital_terrestrial_closure_ppm: (sum_close / count_u64) as u32,
            mean_multi_station_quorum_fidelity_ppm: (sum_quorum / count_u64) as u32,
            mean_end_to_end_link_margin_db_x100: (sum_margin / count_u64) as u32,
            mean_topological_cv_state_coherence_ppm: (sum_coher / count_u64) as u32,
            mean_residual_phase_closure_err_mrad: (sum_err / count_u64) as u32,
            mean_inter_station_handover_skew_ns: (sum_skew / count_u64) as u32,
            closure_merkle_root,
        })
    }

    /// Step 2: Synthesizes and authenticates a 240-byte descriptor after checking the SLO gate.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HaovValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HaovDescriptor, HaovError> {
        if execution_latency_ns > MAX_HAOV_LATENCY_NS {
            return Err(HaovError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HAOV_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_haov(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_nodes_count,
            [
                batch.mean_orbital_terrestrial_closure_ppm,
                batch.mean_multi_station_quorum_fidelity_ppm,
                batch.mean_end_to_end_link_margin_db_x100,
                batch.mean_topological_cv_state_coherence_ppm,
                batch.mean_residual_phase_closure_err_mrad,
                batch.mean_inter_station_handover_skew_ns,
            ],
            execution_latency_ns,
            &batch.closure_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_haov(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.closure_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HaovDescriptor {
            magic: HAOV_MAGIC,
            version: HAOV_WIRE_VERSION,
            flags: HAOV_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_nodes_count: batch.evaluated_nodes_count,
            mean_orbital_terrestrial_closure_ppm: batch.mean_orbital_terrestrial_closure_ppm,
            mean_multi_station_quorum_fidelity_ppm: batch.mean_multi_station_quorum_fidelity_ppm,
            mean_end_to_end_link_margin_db_x100: batch.mean_end_to_end_link_margin_db_x100,
            mean_topological_cv_state_coherence_ppm: batch.mean_topological_cv_state_coherence_ppm,
            mean_residual_phase_closure_err_mrad: batch.mean_residual_phase_closure_err_mrad,
            mean_inter_station_handover_skew_ns: batch.mean_inter_station_handover_skew_ns,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            closure_merkle_root: batch.closure_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let wire = desc.to_bytes();
        desc.keyed_blake3_mac = compute_haov_mac(&self.mac_key, &wire[0..208]);
        Ok(desc)
    }

    /// Step 3: Verifies all cryptographic invariants and latches state monotonically.
    pub fn step3_verify_and_latch(
        &mut self,
        desc: &HaovDescriptor,
        nodes: &[HaovPhaseClosureNode],
    ) -> Result<[u8; HAOV_DESCRIPTOR_BYTES], HaovError> {
        if desc.epoch <= self.last_epoch {
            return Err(HaovError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: desc.epoch,
            });
        }
        if desc.tx_master_hgei != self.tx_master_hgei || desc.rx_target_hgei != self.rx_target_hgei
        {
            return Err(HaovError::InvalidPostStateRoot);
        }

        let wire = desc.to_bytes();
        let verified =
            HaovDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_operations += 1;
        Ok(wire)
    }

    /// Executes the full 3-step pipeline atomically and returns the descriptor and wire frame.
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HaovPhaseClosureNode],
        execution_latency_ns: u64,
    ) -> Result<(HaovDescriptor, [u8; HAOV_DESCRIPTOR_BYTES]), HaovError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Constructs a deterministic compliant [`HaovPhaseClosureNode`] fixture for tests and CLI demos.
#[must_use]
pub fn make_test_haov_node(index: u32, epoch: u32) -> HaovPhaseClosureNode {
    let i = index;
    let e = epoch;
    let mut seed = Vec::with_capacity(24);
    seed.extend_from_slice(b"HAOV-NODE-TELEMETRY-V1");
    seed.extend_from_slice(&i.to_le_bytes());
    seed.extend_from_slice(&e.to_le_bytes());

    HaovPhaseClosureNode {
        station_node_id: 40_000 + i,
        orbital_terrestrial_closure_ppm: 997_620 + (i * 19 + e * 7) % 2_180,
        multi_station_quorum_fidelity_ppm: 998_230 + (i * 17 + e * 5) % 1_570,
        end_to_end_link_margin_db_x100: 4_550 + (i * 49 + e * 23) % 1_990,
        topological_cv_state_coherence_ppm: 996_840 + (i * 23 + e * 11) % 2_860,
        residual_phase_closure_err_mrad: 12 + (i * 29 + e * 13) % 160,
        inter_station_handover_skew_ns: 45 + (i * 67 + e * 23) % 1_100,
        closure_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HaovPhaseClosureEngine {
        HaovPhaseClosureEngine::new(
            blake3_hash(b"HAOV-UNIT-MAC-KEY"),
            blake3_hash(b"HAOV-UNIT-TX-HGEI"),
            blake3_hash(b"HAOV-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn haov_descriptor_size_profiles_and_roundtrip_latch() {
        assert_eq!(core::mem::size_of::<HaovDescriptor>(), 240);
        assert!(is_valid_haov_profile(PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM));
        assert!(is_valid_haov_profile(
            PROFILE_ORBITAL_TERRESTRIAL_CARRIER_TIE
        ));
        assert!(is_valid_haov_profile(
            PROFILE_CONTINUOUS_VARIABLE_HANDOFF_MESH
        ));
        assert!(!is_valid_haov_profile(0x0299));

        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM,
            PROFILE_ORBITAL_TERRESTRIAL_CARRIER_TIE,
            PROFILE_CONTINUOUS_VARIABLE_HANDOFF_MESH,
        ];

        for (idx, profile) in profiles.iter().enumerate() {
            let epoch = (idx + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HaovPhaseClosureNode> =
                (0..6).map(|i| make_test_haov_node(i, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, 240_000 + (idx as u64 * 10_000))
                .expect("valid profile latch must succeed");
            assert_eq!(wire.len(), HAOV_DESCRIPTOR_BYTES);
            assert_eq!(desc.magic, HAOV_MAGIC);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);

            let parsed =
                HaovDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("serialized HAOV descriptor must verify");
            assert_eq!(parsed, desc);
        }
        assert_eq!(engine.last_epoch(), 3);
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn haov_rejects_thresholds_bounds_and_slo_without_mutation() {
        let mut engine = test_engine();
        let base_root = engine.last_state_root();
        let valid_nodes: Vec<HaovPhaseClosureNode> =
            (0..4).map(|i| make_test_haov_node(i, 1)).collect();

        assert_eq!(
            engine.execute_and_latch(0x02FF, 1, &valid_nodes, 160_000),
            Err(HaovError::UnknownProfile(0x02FF))
        );
        assert_eq!(
            engine.execute_and_latch(PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM, 1, &[], 160_000),
            Err(HaovError::EmptyClosureNodeSet)
        );
        assert_eq!(
            engine.execute_and_latch(
                PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM,
                1,
                &valid_nodes,
                MAX_HAOV_LATENCY_NS + 1,
            ),
            Err(HaovError::LatencySloExceeded {
                latency_ns: MAX_HAOV_LATENCY_NS + 1,
                max_ns: MAX_HAOV_LATENCY_NS,
            })
        );

        let mut low_close = valid_nodes.clone();
        low_close[1].orbital_terrestrial_closure_ppm = MIN_HAOV_ORBITAL_TERRESTRIAL_CLOSURE_PPM - 1;
        assert_eq!(
            engine.execute_and_latch(PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM, 1, &low_close, 160_000),
            Err(HaovError::ThresholdBelowMinimum {
                index: 1,
                field: "orbital_terrestrial_closure_ppm",
                value: MIN_HAOV_ORBITAL_TERRESTRIAL_CLOSURE_PPM - 1,
                minimum: MIN_HAOV_ORBITAL_TERRESTRIAL_CLOSURE_PPM,
            })
        );

        let mut high_err = valid_nodes.clone();
        high_err[2].residual_phase_closure_err_mrad = 341;
        assert_eq!(
            engine.execute_and_latch(
                PROFILE_ORBITAL_TERRESTRIAL_CARRIER_TIE,
                1,
                &high_err,
                160_000
            ),
            Err(HaovError::ClosureOutOfBounds {
                index: 2,
                field: "residual_phase_closure_err_mrad",
                value: 341,
            })
        );

        let mut low_skew = valid_nodes;
        low_skew[0].inter_station_handover_skew_ns = 14;
        assert_eq!(
            engine.execute_and_latch(
                PROFILE_CONTINUOUS_VARIABLE_HANDOFF_MESH,
                1,
                &low_skew,
                160_000
            ),
            Err(HaovError::ClosureOutOfBounds {
                index: 0,
                field: "inter_station_handover_skew_ns",
                value: 14,
            })
        );

        assert_eq!(engine.last_epoch(), 0);
        assert_eq!(engine.last_state_root(), base_root);
        assert_eq!(engine.total_latched_operations(), 0);
    }

    #[test]
    fn haov_merkle_root_deterministic_for_empty_single_odd_even_and_order() {
        let empty_root = derive_merkle_root_haov(&[]);
        assert_eq!(empty_root, blake3_hash(b"HAOV-EMPTY-MERKLE"));

        let single: Vec<HaovPhaseClosureNode> = vec![make_test_haov_node(0, 1)];
        let single_root = derive_merkle_root_haov(&single);
        assert_eq!(single_root, single[0].leaf_hash());
        assert_ne!(single_root, empty_root);

        let odd5: Vec<HaovPhaseClosureNode> = (0..5).map(|i| make_test_haov_node(i, 2)).collect();
        let odd5_root = derive_merkle_root_haov(&odd5);
        assert_eq!(odd5_root, derive_merkle_root_haov(&odd5));
        let mut odd5_rev = odd5;
        odd5_rev.reverse();
        assert_ne!(odd5_root, derive_merkle_root_haov(&odd5_rev));

        let even8: Vec<HaovPhaseClosureNode> = (0..8).map(|i| make_test_haov_node(i, 3)).collect();
        let even8_root = derive_merkle_root_haov(&even8);
        assert_eq!(even8_root, derive_merkle_root_haov(&even8));
        assert_ne!(even8_root, odd5_root);
    }

    #[test]
    fn haov_exhaustive_bounds_byte_offsets_and_stateless_verify() {
        let mut engine = test_engine();
        let valid: Vec<HaovPhaseClosureNode> = (0..3).map(|i| make_test_haov_node(i, 1)).collect();

        let mut bad = valid.clone();
        bad[0].orbital_terrestrial_closure_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM, 1, &bad),
            Err(HaovError::ClosureOutOfBounds {
                field: "orbital_terrestrial_closure_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].multi_station_quorum_fidelity_ppm = MIN_HAOV_MULTI_STATION_QUORUM_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM, 1, &bad),
            Err(HaovError::ThresholdBelowMinimum {
                field: "multi_station_quorum_fidelity_ppm",
                ..
            })
        ));
        bad[0].multi_station_quorum_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM, 1, &bad),
            Err(HaovError::ClosureOutOfBounds {
                field: "multi_station_quorum_fidelity_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].end_to_end_link_margin_db_x100 = MIN_HAOV_END_TO_END_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM, 1, &bad),
            Err(HaovError::ThresholdBelowMinimum {
                field: "end_to_end_link_margin_db_x100",
                ..
            })
        ));
        bad[0].end_to_end_link_margin_db_x100 = 8_101;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM, 1, &bad),
            Err(HaovError::ClosureOutOfBounds {
                field: "end_to_end_link_margin_db_x100",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].topological_cv_state_coherence_ppm = MIN_HAOV_TOPOLOGICAL_CV_COHERENCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM, 1, &bad),
            Err(HaovError::ThresholdBelowMinimum {
                field: "topological_cv_state_coherence_ppm",
                ..
            })
        ));
        bad[0].topological_cv_state_coherence_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM, 1, &bad),
            Err(HaovError::ClosureOutOfBounds {
                field: "topological_cv_state_coherence_ppm",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].residual_phase_closure_err_mrad = 1;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM, 1, &bad),
            Err(HaovError::ClosureOutOfBounds {
                field: "residual_phase_closure_err_mrad",
                ..
            })
        ));

        let mut bad = valid.clone();
        bad[0].inter_station_handover_skew_ns = 2_401;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_GLOBAL_PHASE_CLOSURE_QUORUM, 1, &bad),
            Err(HaovError::ClosureOutOfBounds {
                field: "inter_station_handover_skew_ns",
                ..
            })
        ));

        let genesis = engine.last_state_root();
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_CONTINUOUS_VARIABLE_HANDOFF_MESH, 4, &valid, 260_000)
            .expect("valid latch must succeed");

        assert_eq!(&wire[0..4], &HAOV_MAGIC);
        assert_eq!(wire[4], HAOV_WIRE_VERSION);
        assert_eq!(wire[5], HAOV_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_CONTINUOUS_VARIABLE_HANDOFF_MESH
        );
        assert_eq!(
            u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]),
            4
        );
        assert_eq!(
            u64::from_le_bytes(wire[40..48].try_into().expect("8-byte latency")),
            desc.execution_latency_ns
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.closure_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);

        assert_eq!(
            HaovDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("stateless verify without node slice must pass"),
            desc
        );
    }

    #[test]
    fn haov_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let min_node = HaovPhaseClosureNode {
            station_node_id: 1,
            orbital_terrestrial_closure_ppm: MIN_HAOV_ORBITAL_TERRESTRIAL_CLOSURE_PPM,
            multi_station_quorum_fidelity_ppm: MIN_HAOV_MULTI_STATION_QUORUM_FIDELITY_PPM,
            end_to_end_link_margin_db_x100: MIN_HAOV_END_TO_END_LINK_MARGIN_DB_X100,
            topological_cv_state_coherence_ppm: MIN_HAOV_TOPOLOGICAL_CV_COHERENCE_PPM,
            residual_phase_closure_err_mrad: 2,
            inter_station_handover_skew_ns: 15,
            closure_telemetry_digest: blake3_hash(b"HAOV-MIN-BOUNDARY"),
        };
        let max_node = HaovPhaseClosureNode {
            station_node_id: 2,
            orbital_terrestrial_closure_ppm: 1_000_000,
            multi_station_quorum_fidelity_ppm: 1_000_000,
            end_to_end_link_margin_db_x100: 8_100,
            topological_cv_state_coherence_ppm: 1_000_000,
            residual_phase_closure_err_mrad: 340,
            inter_station_handover_skew_ns: 2_400,
            closure_telemetry_digest: blake3_hash(b"HAOV-MAX-BOUNDARY"),
        };
        let nodes = [min_node, max_node];

        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_ORBITAL_TERRESTRIAL_CARRIER_TIE,
                1,
                &nodes,
                MAX_HAOV_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.evaluated_nodes_count, 2);
        assert_eq!(desc.mean_orbital_terrestrial_closure_ppm, 997_500);
        assert_eq!(desc.mean_multi_station_quorum_fidelity_ppm, 998_000);
        assert_eq!(desc.mean_end_to_end_link_margin_db_x100, 5_775);
        assert_eq!(desc.mean_topological_cv_state_coherence_ppm, 997_000);
        assert_eq!(desc.mean_residual_phase_closure_err_mrad, 171);
        assert_eq!(desc.mean_inter_station_handover_skew_ns, 1_207);
        assert_eq!(desc.execution_latency_ns, MAX_HAOV_LATENCY_NS);

        assert_eq!(
            HaovDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes))
                .expect("boundary wire must verify"),
            desc
        );
    }
}
