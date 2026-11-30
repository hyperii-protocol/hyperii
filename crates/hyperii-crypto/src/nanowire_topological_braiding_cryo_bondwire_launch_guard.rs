#![forbid(unsafe_code)]

//! Stage 375 (`SNBW`): Cryogenic Multi-Channel Superconducting Nanowire Topological
//! Anyonic Braiding Sub-Kelvin Al/NbTi Bondwire Array & CPW Launch Impedance-Match
//! Guard Engine (`ADR-606`, `CONF-357`, Chapter 359).
//!
//! Enforces CPW launch return loss, bondwire array differential balance, mutual-coupling
//! isolation, cryo supercurrent continuity, bondwire loop length and parasitic mutual
//! inductance bounds, and `< 10.00 ms` SLO gates over canonical 240-byte wire frames
//! authenticated under `HYPERII-V3-SNBW-BONDWIRE-LAUNCH-V1`.

use core::fmt;

use crate::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 375 (`SNBW`).
pub const SNBW_MAGIC: [u8; 4] = [0x53, 0x4E, 0x42, 0x57];
/// Wire protocol version for Stage 375 descriptors.
pub const SNBW_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`SnbwDescriptor`].
pub const SNBW_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 375 descriptors.
pub const SNBW_FLAG_CPW_LAUNCH_MATCHED: u8 = 0x01;
pub const SNBW_FLAG_BONDWIRE_BRIDGED: u8 = 0x02;
pub const SNBW_FLAG_MUTUAL_COUPLE_NULLED: u8 = 0x04;
pub const SNBW_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const SNBW_DEFAULT_FLAGS: u8 = SNBW_FLAG_CPW_LAUNCH_MATCHED
    | SNBW_FLAG_BONDWIRE_BRIDGED
    | SNBW_FLAG_MUTUAL_COUPLE_NULLED
    | SNBW_FLAG_PQ_AUTHENTICATED;

/// Supported cryogenic bondwire array & CPW launch impedance-match profiles.
pub const PROFILE_DUAL_GROUND_WEDGE_BONDWIRE: u16 = 0x0101;
pub const PROFILE_RIBBON_TAPER_CPW_LAUNCH: u16 = 0x0102;
pub const PROFILE_AIRBRIDGE_CROSS_BOND_GUARD: u16 = 0x0103;

/// Maximum permitted bondwire & CPW launch guard execution latency (10.00 ms).
pub const MAX_SNBW_LATENCY_NS: u64 = 10_000_000;
/// Minimum required CPW launch return loss (36.00 dB = 3,600 x100).
pub const MIN_SNBW_CPW_RETURN_LOSS_DB_X100: u32 = 3_600;
/// Minimum required bondwire array differential balance (0.996000 = 996,000 ppm).
pub const MIN_SNBW_ARRAY_BALANCE_PPM: u32 = 996_000;
/// Minimum required port-to-port mutual coupling isolation (0.995000 = 995,000 ppm).
pub const MIN_SNBW_MUTUAL_ISOLATION_PPM: u32 = 995_000;
/// Minimum required cryo supercurrent continuity across bond pads (0.994000 = 994,000 ppm).
pub const MIN_SNBW_SUPERCURRENT_CONTINUITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 375 keyed MACs.
pub const SNBW_DOMAIN_CONTEXT: &str = "HYPERII-V3-SNBW-BONDWIRE-LAUNCH-V1";

/// Error variants surfaced by Stage 375 bondwire & CPW launch guard engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnbwError {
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
    EmptyLaunchNodeSet,
    LaunchOutOfBounds {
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

impl fmt::Display for SnbwError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid SNBW descriptor length: expected {expected}, actual {actual}"
                )
            }
            Self::InvalidMagic(magic) => write!(f, "invalid SNBW magic bytes: {magic:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported SNBW wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid SNBW flags: {fl:#04x}"),
            Self::UnknownProfile(pid) => write!(f, "unknown SNBW profile ID: {pid:#06x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => {
                write!(
                    f,
                    "SNBW non-monotonic epoch: last={last_epoch}, provided={provided_epoch}"
                )
            }
            Self::EmptyLaunchNodeSet => {
                write!(f, "SNBW bondwire launch node slice must not be empty")
            }
            Self::LaunchOutOfBounds {
                index,
                field,
                value,
            } => {
                write!(
                    f,
                    "SNBW launch node {index} field `{field}` out of bounds: {value}"
                )
            }
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => {
                write!(
                    f,
                    "SNBW launch node {index} `{field}`={value} below minimum {minimum}"
                )
            }
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "SNBW latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "SNBW bondwire Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "SNBW telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "SNBW latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "SNBW keyed BLAKE3 MAC authentication failed"),
        }
    }
}

impl std::error::Error for SnbwError {}

/// Single cryogenic bondwire array & CPW launch telemetry sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnbwBondwireLaunchNode {
    pub bondwire_node_id: u32,
    pub cpw_return_loss_db_x100: u32,
    pub bondwire_array_balance_ppm: u32,
    pub mutual_coupling_isolation_ppm: u32,
    pub cryo_supercurrent_continuity_ppm: u32,
    pub bondwire_loop_length_um: u32,
    pub parasitic_mutual_inductance_ph: u32,
    pub launch_telemetry_digest: [u8; 32],
}

impl SnbwBondwireLaunchNode {
    /// Computes the domain-separated 32-byte BLAKE3 leaf digest for Merkle aggregation.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"SNBWLEAF");
        buf[8..12].copy_from_slice(&self.bondwire_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.cpw_return_loss_db_x100.to_le_bytes());
        buf[16..20].copy_from_slice(&self.bondwire_array_balance_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.mutual_coupling_isolation_ppm.to_le_bytes());
        buf[24..28].copy_from_slice(&self.cryo_supercurrent_continuity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.bondwire_loop_length_um.to_le_bytes());
        buf[32..36].copy_from_slice(&self.parasitic_mutual_inductance_ph.to_le_bytes());
        buf[36..68].copy_from_slice(&self.launch_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 375 (`SNBW`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnbwDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_launches_count: u32,
    pub mean_cpw_return_loss_db_x100: u32,
    pub mean_bondwire_array_balance_ppm: u32,
    pub mean_mutual_coupling_isolation_ppm: u32,
    pub mean_cryo_supercurrent_continuity_ppm: u32,
    pub mean_bondwire_loop_length_um: u32,
    pub mean_parasitic_mutual_inductance_ph: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub launch_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<SnbwDescriptor>() == SNBW_DESCRIPTOR_BYTES);

/// Validated bondwire & CPW launch guard batch summary produced by Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnbwValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_launches_count: u32,
    pub mean_cpw_return_loss_db_x100: u32,
    pub mean_bondwire_array_balance_ppm: u32,
    pub mean_mutual_coupling_isolation_ppm: u32,
    pub mean_cryo_supercurrent_continuity_ppm: u32,
    pub mean_bondwire_loop_length_um: u32,
    pub mean_parasitic_mutual_inductance_ph: u32,
    pub launch_merkle_root: [u8; 32],
}

/// Validates whether a Stage 375 bondwire launch profile identifier is supported.
#[must_use]
pub const fn is_valid_snbw_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_DUAL_GROUND_WEDGE_BONDWIRE
            | PROFILE_RIBBON_TAPER_CPW_LAUNCH
            | PROFILE_AIRBRIDGE_CROSS_BOND_GUARD
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over bondwire launch nodes.
#[must_use]
pub fn derive_merkle_root_snbw(nodes: &[SnbwBondwireLaunchNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"SNBW-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes
        .iter()
        .map(SnbwBondwireLaunchNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"SNBW");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over bondwire launch means and metadata.
#[must_use]
pub fn derive_telemetry_digest_snbw(
    profile_id: u16,
    epoch: u32,
    evaluated_launches_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    launch_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"SNBW-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_launches_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(launch_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_snbw(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    launch_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"SNBW-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(launch_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`SNBW_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_snbw_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, SNBW_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_snbw_min_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), SnbwError> {
    if value > max_allowed {
        return Err(SnbwError::LaunchOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(SnbwError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl SnbwDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SNBW_DESCRIPTOR_BYTES] {
        let mut out = [0u8; SNBW_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_launches_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_cpw_return_loss_db_x100.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_bondwire_array_balance_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_mutual_coupling_isolation_ppm.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_cryo_supercurrent_continuity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_bondwire_loop_length_um.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_parasitic_mutual_inductance_ph.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.launch_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, SnbwError> {
        if bytes.len() != SNBW_DESCRIPTOR_BYTES {
            return Err(SnbwError::InvalidLength {
                expected: SNBW_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_launches_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_cpw_return_loss_db_x100 =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_bondwire_array_balance_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_mutual_coupling_isolation_ppm =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_cryo_supercurrent_continuity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_bondwire_loop_length_um =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_parasitic_mutual_inductance_ph =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut launch_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        launch_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_launches_count,
            mean_cpw_return_loss_db_x100,
            mean_bondwire_array_balance_ppm,
            mean_mutual_coupling_isolation_ppm,
            mean_cryo_supercurrent_continuity_ppm,
            mean_bondwire_loop_length_um,
            mean_parasitic_mutual_inductance_ph,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            launch_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 375 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[SnbwBondwireLaunchNode]>,
    ) -> Result<Self, SnbwError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != SNBW_MAGIC {
            return Err(SnbwError::InvalidMagic(desc.magic));
        }
        if desc.version != SNBW_WIRE_VERSION {
            return Err(SnbwError::UnsupportedVersion(desc.version));
        }
        if desc.flags != SNBW_DEFAULT_FLAGS {
            return Err(SnbwError::InvalidFlags(desc.flags));
        }
        if !is_valid_snbw_profile(desc.profile_id) {
            return Err(SnbwError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_launches_count == 0 {
            return Err(SnbwError::EmptyLaunchNodeSet);
        }
        if desc.execution_latency_ns > MAX_SNBW_LATENCY_NS {
            return Err(SnbwError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_SNBW_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_launches_count as usize {
                return Err(SnbwError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_snbw(nodes);
            if desc.launch_merkle_root != expected_merkle {
                return Err(SnbwError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_snbw(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_launches_count,
            [
                desc.mean_cpw_return_loss_db_x100,
                desc.mean_bondwire_array_balance_ppm,
                desc.mean_mutual_coupling_isolation_ppm,
                desc.mean_cryo_supercurrent_continuity_ppm,
                desc.mean_bondwire_loop_length_um,
                desc.mean_parasitic_mutual_inductance_ph,
            ],
            desc.execution_latency_ns,
            &desc.launch_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(SnbwError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_snbw(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.launch_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(SnbwError::InvalidPostStateRoot);
        }

        let expected_mac = compute_snbw_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(SnbwError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 375 Bondwire Array & CPW Launch Guard.
#[derive(Debug, Clone)]
pub struct SnbwBondwireLaunchEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl SnbwBondwireLaunchEngine {
    /// Initializes a new bondwire launch guard engine with genesis root `SNBW-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"SNBW-GENESIS-ROOT-V1"),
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

    /// Step 1: Validates profile, strict monotonic epoch, bondwire launch bounds, and Merkle root.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnbwBondwireLaunchNode],
    ) -> Result<SnbwValidatedBatch, SnbwError> {
        if !is_valid_snbw_profile(profile_id) {
            return Err(SnbwError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(SnbwError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(SnbwError::EmptyLaunchNodeSet);
        }

        let mut sum_rl: u64 = 0;
        let mut sum_bal: u64 = 0;
        let mut sum_iso: u64 = 0;
        let mut sum_cont: u64 = 0;
        let mut sum_len: u64 = 0;
        let mut sum_ind: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_snbw_min_bound(
                index,
                "cpw_return_loss_db_x100",
                node.cpw_return_loss_db_x100,
                MIN_SNBW_CPW_RETURN_LOSS_DB_X100,
                7_800,
            )?;
            check_snbw_min_bound(
                index,
                "bondwire_array_balance_ppm",
                node.bondwire_array_balance_ppm,
                MIN_SNBW_ARRAY_BALANCE_PPM,
                1_000_000,
            )?;
            check_snbw_min_bound(
                index,
                "mutual_coupling_isolation_ppm",
                node.mutual_coupling_isolation_ppm,
                MIN_SNBW_MUTUAL_ISOLATION_PPM,
                1_000_000,
            )?;
            check_snbw_min_bound(
                index,
                "cryo_supercurrent_continuity_ppm",
                node.cryo_supercurrent_continuity_ppm,
                MIN_SNBW_SUPERCURRENT_CONTINUITY_PPM,
                1_000_000,
            )?;
            if !(80..=950).contains(&node.bondwire_loop_length_um) {
                return Err(SnbwError::LaunchOutOfBounds {
                    index,
                    field: "bondwire_loop_length_um",
                    value: node.bondwire_loop_length_um,
                });
            }
            if !(5..=240).contains(&node.parasitic_mutual_inductance_ph) {
                return Err(SnbwError::LaunchOutOfBounds {
                    index,
                    field: "parasitic_mutual_inductance_ph",
                    value: node.parasitic_mutual_inductance_ph,
                });
            }

            sum_rl += u64::from(node.cpw_return_loss_db_x100);
            sum_bal += u64::from(node.bondwire_array_balance_ppm);
            sum_iso += u64::from(node.mutual_coupling_isolation_ppm);
            sum_cont += u64::from(node.cryo_supercurrent_continuity_ppm);
            sum_len += u64::from(node.bondwire_loop_length_um);
            sum_ind += u64::from(node.parasitic_mutual_inductance_ph);
        }

        let count = nodes.len() as u64;
        Ok(SnbwValidatedBatch {
            profile_id,
            epoch,
            evaluated_launches_count: nodes.len() as u32,
            mean_cpw_return_loss_db_x100: (sum_rl / count) as u32,
            mean_bondwire_array_balance_ppm: (sum_bal / count) as u32,
            mean_mutual_coupling_isolation_ppm: (sum_iso / count) as u32,
            mean_cryo_supercurrent_continuity_ppm: (sum_cont / count) as u32,
            mean_bondwire_loop_length_um: (sum_len / count) as u32,
            mean_parasitic_mutual_inductance_ph: (sum_ind / count) as u32,
            launch_merkle_root: derive_merkle_root_snbw(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `SnbwDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &SnbwValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<SnbwDescriptor, SnbwError> {
        if execution_latency_ns > MAX_SNBW_LATENCY_NS {
            return Err(SnbwError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_SNBW_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_snbw(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_launches_count,
            [
                batch.mean_cpw_return_loss_db_x100,
                batch.mean_bondwire_array_balance_ppm,
                batch.mean_mutual_coupling_isolation_ppm,
                batch.mean_cryo_supercurrent_continuity_ppm,
                batch.mean_bondwire_loop_length_um,
                batch.mean_parasitic_mutual_inductance_ph,
            ],
            execution_latency_ns,
            &batch.launch_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_snbw(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.launch_merkle_root,
            &telemetry_digest,
        );

        let mut desc = SnbwDescriptor {
            magic: SNBW_MAGIC,
            version: SNBW_WIRE_VERSION,
            flags: SNBW_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_launches_count: batch.evaluated_launches_count,
            mean_cpw_return_loss_db_x100: batch.mean_cpw_return_loss_db_x100,
            mean_bondwire_array_balance_ppm: batch.mean_bondwire_array_balance_ppm,
            mean_mutual_coupling_isolation_ppm: batch.mean_mutual_coupling_isolation_ppm,
            mean_cryo_supercurrent_continuity_ppm: batch.mean_cryo_supercurrent_continuity_ppm,
            mean_bondwire_loop_length_um: batch.mean_bondwire_loop_length_um,
            mean_parasitic_mutual_inductance_ph: batch.mean_parasitic_mutual_inductance_ph,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            launch_merkle_root: batch.launch_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_snbw_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &SnbwDescriptor,
        nodes: &[SnbwBondwireLaunchNode],
    ) -> Result<[u8; SNBW_DESCRIPTOR_BYTES], SnbwError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(SnbwError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            SnbwDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_operations += 1;
        Ok(wire)
    }

    /// Executes the full 3-step pipeline (validate -> synthesize -> verify & latch).
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        nodes: &[SnbwBondwireLaunchNode],
        execution_latency_ns: u64,
    ) -> Result<(SnbwDescriptor, [u8; SNBW_DESCRIPTOR_BYTES]), SnbwError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a cryogenic bondwire launch node for tests and CLI sweeps.
#[must_use]
pub fn make_test_snbw_node(index: u32, epoch: u32) -> SnbwBondwireLaunchNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"SNBWNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    SnbwBondwireLaunchNode {
        bondwire_node_id: index + 1,
        cpw_return_loss_db_x100: 4_480 + (index * 53 + epoch * 19) % 1_620,
        bondwire_array_balance_ppm: 998_360 + (index * 23 + epoch * 7) % 1_460,
        mutual_coupling_isolation_ppm: 997_620 + (index * 19 + epoch * 11) % 2_090,
        cryo_supercurrent_continuity_ppm: 996_860 + (index * 27 + epoch * 13) % 2_840,
        bondwire_loop_length_um: 140 + (index * 37 + epoch * 17) % 480,
        parasitic_mutual_inductance_ph: 14 + (index * 11 + epoch * 7) % 120,
        launch_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> SnbwBondwireLaunchEngine {
        SnbwBondwireLaunchEngine::new(
            blake3_hash(b"SNBW-UNIT-MAC-KEY"),
            blake3_hash(b"SNBW-UNIT-TX-HGEI"),
            blake3_hash(b"SNBW-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn snbw_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<SnbwDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_DUAL_GROUND_WEDGE_BONDWIRE,
            PROFILE_RIBBON_TAPER_CPW_LAUNCH,
            PROFILE_AIRBRIDGE_CROSS_BOND_GUARD,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<SnbwBondwireLaunchNode> = (0..(3 + step as u32))
                .map(|idx| make_test_snbw_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_SNBW_LATENCY_NS
            } else {
                180_000 + (step as u64) * 25_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 375 SNBW latch must succeed");
            assert_eq!(desc.magic, SNBW_MAGIC);
            assert_eq!(desc.version, SNBW_WIRE_VERSION);
            assert_eq!(desc.flags, SNBW_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_operations(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                SnbwDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn snbw_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xAAAA, 1, &[make_test_snbw_node(0, 1)]),
            Err(SnbwError::UnknownProfile(0xAAAA))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_GROUND_WEDGE_BONDWIRE, 1, &[]),
            Err(SnbwError::EmptyLaunchNodeSet)
        ));

        let mut low_rl = vec![make_test_snbw_node(0, 1), make_test_snbw_node(1, 1)];
        low_rl[1].cpw_return_loss_db_x100 = MIN_SNBW_CPW_RETURN_LOSS_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_RIBBON_TAPER_CPW_LAUNCH, 1, &low_rl, 140_000),
            Err(SnbwError::ThresholdBelowMinimum {
                index: 1,
                field: "cpw_return_loss_db_x100",
                ..
            })
        ));

        let mut low_iso = vec![make_test_snbw_node(0, 1)];
        low_iso[0].mutual_coupling_isolation_ppm = MIN_SNBW_MUTUAL_ISOLATION_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_AIRBRIDGE_CROSS_BOND_GUARD, 1, &low_iso, 140_000),
            Err(SnbwError::ThresholdBelowMinimum {
                field: "mutual_coupling_isolation_ppm",
                ..
            })
        ));

        let mut high_ind = vec![make_test_snbw_node(0, 1)];
        high_ind[0].parasitic_mutual_inductance_ph = 241;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_AIRBRIDGE_CROSS_BOND_GUARD, 1, &high_ind, 140_000),
            Err(SnbwError::LaunchOutOfBounds {
                field: "parasitic_mutual_inductance_ph",
                ..
            })
        ));

        let good = vec![make_test_snbw_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_DUAL_GROUND_WEDGE_BONDWIRE,
                1,
                &good,
                MAX_SNBW_LATENCY_NS + 1
            ),
            Err(SnbwError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            SnbwDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(SnbwError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn snbw_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_snbw_node(0, 3)];
        assert_eq!(
            derive_merkle_root_snbw(&single),
            derive_merkle_root_snbw(&single)
        );
        let five: Vec<SnbwBondwireLaunchNode> =
            (0..5).map(|idx| make_test_snbw_node(idx, 3)).collect();
        let eight: Vec<SnbwBondwireLaunchNode> =
            (0..8).map(|idx| make_test_snbw_node(idx, 3)).collect();
        let r5 = derive_merkle_root_snbw(&five);
        let r8 = derive_merkle_root_snbw(&eight);
        assert_ne!(r5, derive_merkle_root_snbw(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_snbw(&reversed), r5);
        assert_eq!(
            derive_merkle_root_snbw(&[]),
            blake3_hash(b"SNBW-EMPTY-MERKLE")
        );
    }

    #[test]
    fn snbw_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_snbw_node(0, 1);
        n.cpw_return_loss_db_x100 = 7_801;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_GROUND_WEDGE_BONDWIRE, 1, &[n]),
            Err(SnbwError::LaunchOutOfBounds {
                field: "cpw_return_loss_db_x100",
                ..
            })
        ));

        let mut n = make_test_snbw_node(0, 1);
        n.bondwire_array_balance_ppm = MIN_SNBW_ARRAY_BALANCE_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_DUAL_GROUND_WEDGE_BONDWIRE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnbwError::ThresholdBelowMinimum {
                field: "bondwire_array_balance_ppm",
                ..
            })
        ));
        n.bondwire_array_balance_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_GROUND_WEDGE_BONDWIRE, 1, &[n]),
            Err(SnbwError::LaunchOutOfBounds {
                field: "bondwire_array_balance_ppm",
                ..
            })
        ));

        let mut n = make_test_snbw_node(0, 1);
        n.mutual_coupling_isolation_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_GROUND_WEDGE_BONDWIRE, 1, &[n]),
            Err(SnbwError::LaunchOutOfBounds {
                field: "mutual_coupling_isolation_ppm",
                ..
            })
        ));

        let mut n = make_test_snbw_node(0, 1);
        n.cryo_supercurrent_continuity_ppm = MIN_SNBW_SUPERCURRENT_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_DUAL_GROUND_WEDGE_BONDWIRE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnbwError::ThresholdBelowMinimum {
                field: "cryo_supercurrent_continuity_ppm",
                ..
            })
        ));
        n.cryo_supercurrent_continuity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_GROUND_WEDGE_BONDWIRE, 1, &[n]),
            Err(SnbwError::LaunchOutOfBounds {
                field: "cryo_supercurrent_continuity_ppm",
                ..
            })
        ));

        let mut n = make_test_snbw_node(0, 1);
        n.bondwire_loop_length_um = 79;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_DUAL_GROUND_WEDGE_BONDWIRE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(SnbwError::LaunchOutOfBounds {
                field: "bondwire_loop_length_um",
                ..
            })
        ));
        n.bondwire_loop_length_um = 951;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_GROUND_WEDGE_BONDWIRE, 1, &[n]),
            Err(SnbwError::LaunchOutOfBounds {
                field: "bondwire_loop_length_um",
                ..
            })
        ));

        let mut n = make_test_snbw_node(0, 1);
        n.parasitic_mutual_inductance_ph = 4;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_DUAL_GROUND_WEDGE_BONDWIRE, 1, &[n]),
            Err(SnbwError::LaunchOutOfBounds {
                field: "parasitic_mutual_inductance_ph",
                ..
            })
        ));

        let nodes = vec![make_test_snbw_node(0, 1), make_test_snbw_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_RIBBON_TAPER_CPW_LAUNCH, 1, &nodes, 200_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"SNBW");
        assert_eq!(wire[4], SNBW_WIRE_VERSION);
        assert_eq!(wire[5], SNBW_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_RIBBON_TAPER_CPW_LAUNCH
        );
        assert_eq!(
            u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]),
            1
        );
        assert_eq!(
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]),
            2
        );
        assert_eq!(
            u64::from_le_bytes(wire[40..48].try_into().unwrap()),
            200_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.launch_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            SnbwDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn snbw_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = SnbwBondwireLaunchNode {
            bondwire_node_id: 1,
            cpw_return_loss_db_x100: MIN_SNBW_CPW_RETURN_LOSS_DB_X100,
            bondwire_array_balance_ppm: MIN_SNBW_ARRAY_BALANCE_PPM,
            mutual_coupling_isolation_ppm: MIN_SNBW_MUTUAL_ISOLATION_PPM,
            cryo_supercurrent_continuity_ppm: MIN_SNBW_SUPERCURRENT_CONTINUITY_PPM,
            bondwire_loop_length_um: 80,
            parasitic_mutual_inductance_ph: 5,
            launch_telemetry_digest: blake3_hash(b"MIN-BONDWIRE"),
        };
        let max_node = SnbwBondwireLaunchNode {
            bondwire_node_id: 2,
            cpw_return_loss_db_x100: 7_800,
            bondwire_array_balance_ppm: 1_000_000,
            mutual_coupling_isolation_ppm: 1_000_000,
            cryo_supercurrent_continuity_ppm: 1_000_000,
            bondwire_loop_length_um: 950,
            parasitic_mutual_inductance_ph: 240,
            launch_telemetry_digest: blake3_hash(b"MAX-BONDWIRE"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_AIRBRIDGE_CROSS_BOND_GUARD,
                1,
                &[min_node, max_node],
                MAX_SNBW_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_cpw_return_loss_db_x100, 5_700);
        assert_eq!(desc.mean_bondwire_array_balance_ppm, 998_000);
        assert_eq!(desc.mean_mutual_coupling_isolation_ppm, 997_500);
        assert_eq!(desc.mean_cryo_supercurrent_continuity_ppm, 997_000);
        assert_eq!(desc.mean_bondwire_loop_length_um, 515);
        assert_eq!(desc.mean_parasitic_mutual_inductance_ph, 122);
        assert_eq!(desc.execution_latency_ns, MAX_SNBW_LATENCY_NS);
    }
}
