#![forbid(unsafe_code)]

//! Stage 336 (`HANO` — ADR-567 / CONF-318 / Chapter 320):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Outer-Planet Kuiper Deep-Space Store-and-Forward Optical
//! Bundle Trunk Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across outer-planet optical trunk nodes, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANO`), keyed BLAKE3 authentication bound
//! to `HYPERII-V3-HANO-OUTER-PLANET-OPTICAL-TRUNK-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 336 (`HANO`).
pub const HANO_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x4F];
/// Wire protocol version for Stage 336 descriptors.
pub const HANO_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanoDescriptor`].
pub const HANO_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 336 descriptors.
pub const HANO_FLAG_OUTER_PLANET_TRUNK_LOCKED: u8 = 0x01;
pub const HANO_FLAG_CUSTODY_BUNDLE_SEALED: u8 = 0x02;
pub const HANO_FLAG_KUIPER_APERTURE_PHASED: u8 = 0x04;
pub const HANO_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANO_DEFAULT_FLAGS: u8 = HANO_FLAG_OUTER_PLANET_TRUNK_LOCKED
    | HANO_FLAG_CUSTODY_BUNDLE_SEALED
    | HANO_FLAG_KUIPER_APERTURE_PHASED
    | HANO_FLAG_PQ_AUTHENTICATED;

/// Supported outer-planet Kuiper deep-space store-and-forward optical trunk profiles.
pub const PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK: u16 = 0x0201;
pub const PROFILE_OUTER_SYSTEM_STORE_FORWARD_RELAY: u16 = 0x0202;
pub const PROFILE_PHOTON_COUNTING_DEEP_SPACE_TRUNK: u16 = 0x0203;

/// Maximum permitted outer-planet optical trunk latency (10.00 ms).
pub const MAX_HANO_LATENCY_NS: u64 = 10_000_000;
/// Minimum required outer-planet custody bundle transfer fidelity (0.995000 = 995,000 ppm).
pub const MIN_HANO_BUNDLE_CUSTODY_FIDELITY_PPM: u32 = 995_000;
/// Minimum required photon-counting pulse position modulation timing lock (0.996000 = 996,000 ppm).
pub const MIN_HANO_PHOTON_TIMING_LOCK_PPM: u32 = 996_000;
/// Minimum required outer-planet optical trunk link margin (18.50 dB = 1,850 x100).
pub const MIN_HANO_DEEP_SPACE_TRUNK_MARGIN_DB_X100: u32 = 1_850;
/// Minimum required store-and-forward bundle storage integrity (0.994000 = 994,000 ppm).
pub const MIN_HANO_STORE_FORWARD_INTEGRITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 336 keyed MACs.
pub const HANO_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANO-OUTER-PLANET-OPTICAL-TRUNK-V1";

/// Error variants surfaced by Stage 336 outer-planet optical trunk synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanoError {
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
    EmptyOuterPlanetTrunkSet,
    TrunkOutOfBounds {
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

impl fmt::Display for HanoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANO byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANO magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANO wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANO header flags: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANO trunk profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANO epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyOuterPlanetTrunkSet => {
                write!(f, "empty HANO outer-planet optical trunk node set")
            }
            Self::TrunkOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANO trunk {index} field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANO trunk {index} field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANO latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANO Merkle root verification failed"),
            Self::InvalidTelemetryDigest => {
                write!(f, "HANO telemetry digest verification failed")
            }
            Self::InvalidPostStateRoot => {
                write!(f, "HANO post-state root verification failed")
            }
            Self::InvalidMac => write!(f, "HANO keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for HanoError {}

/// Per-trunk outer-planet Kuiper store-and-forward optical bundle telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanoOuterPlanetTrunkNode {
    pub trunk_id: u32,
    pub bundle_custody_fidelity_ppm: u32,
    pub photon_timing_lock_ppm: u32,
    pub deep_space_trunk_margin_db_x100: u32,
    pub store_forward_integrity_ppm: u32,
    pub one_way_light_time_sec: u32,
    pub burst_ppm_timing_skew_ps: u32,
    pub outer_ephemeris_trunk_digest: [u8; 32],
}

impl HanoOuterPlanetTrunkNode {
    /// Deterministic BLAKE3 leaf hash representing this outer-planet optical trunk node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANOLEAF");
        buf[8..12].copy_from_slice(&self.trunk_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.bundle_custody_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.photon_timing_lock_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.deep_space_trunk_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.store_forward_integrity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.one_way_light_time_sec.to_le_bytes());
        buf[32..36].copy_from_slice(&self.burst_ppm_timing_skew_ps.to_le_bytes());
        buf[36..68].copy_from_slice(&self.outer_ephemeris_trunk_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 336 (`HANO`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanoDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_trunks_count: u32,
    pub mean_bundle_custody_fidelity_ppm: u32,
    pub mean_photon_timing_lock_ppm: u32,
    pub mean_deep_space_trunk_margin_db_x100: u32,
    pub mean_store_forward_integrity_ppm: u32,
    pub mean_one_way_light_time_sec: u32,
    pub mean_burst_ppm_timing_skew_ps: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub trunk_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanoDescriptor>() == HANO_DESCRIPTOR_BYTES);

/// Validated outer-planet optical trunk batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanoValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_trunks_count: u32,
    pub mean_bundle_custody_fidelity_ppm: u32,
    pub mean_photon_timing_lock_ppm: u32,
    pub mean_deep_space_trunk_margin_db_x100: u32,
    pub mean_store_forward_integrity_ppm: u32,
    pub mean_one_way_light_time_sec: u32,
    pub mean_burst_ppm_timing_skew_ps: u32,
    pub trunk_merkle_root: [u8; 32],
}

/// Validates whether a Stage 336 outer-planet optical trunk profile identifier is supported.
#[must_use]
pub const fn is_valid_hano_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK
            | PROFILE_OUTER_SYSTEM_STORE_FORWARD_RELAY
            | PROFILE_PHOTON_COUNTING_DEEP_SPACE_TRUNK
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over optical trunk nodes.
#[must_use]
pub fn derive_merkle_root_hano(trunks: &[HanoOuterPlanetTrunkNode]) -> [u8; 32] {
    if trunks.is_empty() {
        return blake3_hash(b"HANO-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = trunks
        .iter()
        .map(HanoOuterPlanetTrunkNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut msg = [0u8; 72];
            msg[0..8].copy_from_slice(b"HANONODE");
            msg[8..40].copy_from_slice(&left);
            msg[40..72].copy_from_slice(&right);
            next_level.push(blake3_hash(&msg));
        }
        level = next_level;
    }
    level[0]
}

/// Derives the domain-separated BLAKE3 telemetry digest over aggregated trunk metrics.
#[must_use]
pub fn derive_telemetry_digest_hano(
    profile_id: u16,
    epoch: u32,
    evaluated_trunks_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    trunk_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 86];
    buf[0..12].copy_from_slice(b"HANO-TELEM01");
    buf[12..14].copy_from_slice(&profile_id.to_le_bytes());
    buf[14..18].copy_from_slice(&epoch.to_le_bytes());
    buf[18..22].copy_from_slice(&evaluated_trunks_count.to_le_bytes());
    for (idx, val) in means.iter().enumerate() {
        let start = 22 + idx * 4;
        buf[start..start + 4].copy_from_slice(&val.to_le_bytes());
    }
    buf[46..54].copy_from_slice(&execution_latency_ns.to_le_bytes());
    buf[54..86].copy_from_slice(trunk_merkle_root);
    blake3_hash(&buf)
}

/// Derives the chained latched post-state BLAKE3 root for Stage 336 epochs.
#[must_use]
pub fn derive_post_state_root_hano(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    trunk_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 176];
    buf[0..12].copy_from_slice(b"HANO-STATE01");
    buf[12..44].copy_from_slice(prev_state_root);
    buf[44..76].copy_from_slice(tx_master_hgei);
    buf[76..108].copy_from_slice(rx_target_hgei);
    buf[108..112].copy_from_slice(&epoch.to_le_bytes());
    buf[112..144].copy_from_slice(trunk_merkle_root);
    buf[144..176].copy_from_slice(telemetry_digest);
    blake3_hash(&buf)
}

/// Computes the Stage 336 keyed BLAKE3 MAC over header+body bytes (`[0..208]`).
#[must_use]
pub fn compute_hano_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(HANO_DOMAIN_CONTEXT.len() + 1 + payload_0_to_208.len());
    msg.extend_from_slice(HANO_DOMAIN_CONTEXT.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &msg)
}

impl HanoDescriptor {
    /// Serializes the Stage 336 descriptor into its canonical 240-byte little-endian frame.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANO_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANO_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_trunks_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_bundle_custody_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_photon_timing_lock_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_deep_space_trunk_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_store_forward_integrity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_one_way_light_time_sec.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_burst_ppm_timing_skew_ps.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.trunk_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a raw 240-byte slice without verifying cryptographic tags.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanoError> {
        if bytes.len() != HANO_DESCRIPTOR_BYTES {
            return Err(HanoError::InvalidLength {
                expected: HANO_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_trunks_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_bundle_custody_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_photon_timing_lock_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_deep_space_trunk_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_store_forward_integrity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_one_way_light_time_sec =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_burst_ppm_timing_skew_ps =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut trunk_merkle_root = [0u8; 32];
        trunk_merkle_root.copy_from_slice(&bytes[112..144]);
        let mut telemetry_digest = [0u8; 32];
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        let mut latched_post_state_root = [0u8; 32];
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        let mut keyed_blake3_mac = [0u8; 32];
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_trunks_count,
            mean_bundle_custody_fidelity_ppm,
            mean_photon_timing_lock_ppm,
            mean_deep_space_trunk_margin_db_x100,
            mean_store_forward_integrity_ppm,
            mean_one_way_light_time_sec,
            mean_burst_ppm_timing_skew_ps,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            trunk_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 336 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_trunks: Option<&[HanoOuterPlanetTrunkNode]>,
    ) -> Result<Self, HanoError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANO_MAGIC {
            return Err(HanoError::InvalidMagic(desc.magic));
        }
        if desc.version != HANO_WIRE_VERSION {
            return Err(HanoError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANO_DEFAULT_FLAGS {
            return Err(HanoError::InvalidFlags(desc.flags));
        }
        if !is_valid_hano_profile(desc.profile_id) {
            return Err(HanoError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_trunks_count == 0 {
            return Err(HanoError::EmptyOuterPlanetTrunkSet);
        }
        if desc.execution_latency_ns > MAX_HANO_LATENCY_NS {
            return Err(HanoError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANO_LATENCY_NS,
            });
        }

        if let Some(trunks) = expected_trunks {
            if trunks.len() != desc.evaluated_trunks_count as usize {
                return Err(HanoError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hano(trunks);
            if desc.trunk_merkle_root != expected_merkle {
                return Err(HanoError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hano(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_trunks_count,
            [
                desc.mean_bundle_custody_fidelity_ppm,
                desc.mean_photon_timing_lock_ppm,
                desc.mean_deep_space_trunk_margin_db_x100,
                desc.mean_store_forward_integrity_ppm,
                desc.mean_one_way_light_time_sec,
                desc.mean_burst_ppm_timing_skew_ps,
            ],
            desc.execution_latency_ns,
            &desc.trunk_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanoError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hano(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.trunk_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanoError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hano_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanoError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Canonical 3-step state machine for Stage 336 (`HANO`).
#[derive(Debug, Clone)]
pub struct HanoOuterPlanetTrunkEngine {
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
}

impl HanoOuterPlanetTrunkEngine {
    /// Creates a new Stage 336 engine initialized at genesis epoch 0.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        let mut init_buf = [0u8; 76];
        init_buf[0..12].copy_from_slice(b"HANO-GENESIS");
        init_buf[12..44].copy_from_slice(&tx_master_hgei);
        init_buf[44..76].copy_from_slice(&rx_target_hgei);
        Self {
            mac_key,
            tx_master_hgei,
            rx_target_hgei,
            last_epoch: 0,
            last_state_root: blake3_hash(&init_buf),
            total_latched_operations: 0,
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

    /// Step 1: Validate profile, monotonic epoch, and outer-planet optical trunk thresholds.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        trunks: &[HanoOuterPlanetTrunkNode],
    ) -> Result<HanoValidatedBatch, HanoError> {
        if !is_valid_hano_profile(profile_id) {
            return Err(HanoError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanoError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if trunks.is_empty() {
            return Err(HanoError::EmptyOuterPlanetTrunkSet);
        }

        let mut sum_cust: u64 = 0;
        let mut sum_phot: u64 = 0;
        let mut sum_marg: u64 = 0;
        let mut sum_stor: u64 = 0;
        let mut sum_owlt: u64 = 0;
        let mut sum_skew: u64 = 0;

        for (index, t) in trunks.iter().enumerate() {
            check_hano_bound(
                index,
                "bundle_custody_fidelity_ppm",
                t.bundle_custody_fidelity_ppm,
                MIN_HANO_BUNDLE_CUSTODY_FIDELITY_PPM,
                1_000_000,
            )?;
            check_hano_bound(
                index,
                "photon_timing_lock_ppm",
                t.photon_timing_lock_ppm,
                MIN_HANO_PHOTON_TIMING_LOCK_PPM,
                1_000_000,
            )?;
            check_hano_bound(
                index,
                "deep_space_trunk_margin_db_x100",
                t.deep_space_trunk_margin_db_x100,
                MIN_HANO_DEEP_SPACE_TRUNK_MARGIN_DB_X100,
                5_600,
            )?;
            check_hano_bound(
                index,
                "store_forward_integrity_ppm",
                t.store_forward_integrity_ppm,
                MIN_HANO_STORE_FORWARD_INTEGRITY_PPM,
                1_000_000,
            )?;
            if !(1_200..=28_000).contains(&t.one_way_light_time_sec) {
                return Err(HanoError::TrunkOutOfBounds {
                    index,
                    field: "one_way_light_time_sec",
                    value: t.one_way_light_time_sec,
                });
            }
            if !(10..=2_200).contains(&t.burst_ppm_timing_skew_ps) {
                return Err(HanoError::TrunkOutOfBounds {
                    index,
                    field: "burst_ppm_timing_skew_ps",
                    value: t.burst_ppm_timing_skew_ps,
                });
            }

            sum_cust += u64::from(t.bundle_custody_fidelity_ppm);
            sum_phot += u64::from(t.photon_timing_lock_ppm);
            sum_marg += u64::from(t.deep_space_trunk_margin_db_x100);
            sum_stor += u64::from(t.store_forward_integrity_ppm);
            sum_owlt += u64::from(t.one_way_light_time_sec);
            sum_skew += u64::from(t.burst_ppm_timing_skew_ps);
        }

        let count = trunks.len() as u64;
        Ok(HanoValidatedBatch {
            profile_id,
            epoch,
            evaluated_trunks_count: trunks.len() as u32,
            mean_bundle_custody_fidelity_ppm: (sum_cust / count) as u32,
            mean_photon_timing_lock_ppm: (sum_phot / count) as u32,
            mean_deep_space_trunk_margin_db_x100: (sum_marg / count) as u32,
            mean_store_forward_integrity_ppm: (sum_stor / count) as u32,
            mean_one_way_light_time_sec: (sum_owlt / count) as u32,
            mean_burst_ppm_timing_skew_ps: (sum_skew / count) as u32,
            trunk_merkle_root: derive_merkle_root_hano(trunks),
        })
    }

    /// Step 2: Enforce 10 ms latency SLO and synthesize a MAC-signed 240B descriptor.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanoValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanoDescriptor, HanoError> {
        if execution_latency_ns > MAX_HANO_LATENCY_NS {
            return Err(HanoError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANO_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hano(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_trunks_count,
            [
                batch.mean_bundle_custody_fidelity_ppm,
                batch.mean_photon_timing_lock_ppm,
                batch.mean_deep_space_trunk_margin_db_x100,
                batch.mean_store_forward_integrity_ppm,
                batch.mean_one_way_light_time_sec,
                batch.mean_burst_ppm_timing_skew_ps,
            ],
            execution_latency_ns,
            &batch.trunk_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hano(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.trunk_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanoDescriptor {
            magic: HANO_MAGIC,
            version: HANO_WIRE_VERSION,
            flags: HANO_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_trunks_count: batch.evaluated_trunks_count,
            mean_bundle_custody_fidelity_ppm: batch.mean_bundle_custody_fidelity_ppm,
            mean_photon_timing_lock_ppm: batch.mean_photon_timing_lock_ppm,
            mean_deep_space_trunk_margin_db_x100: batch.mean_deep_space_trunk_margin_db_x100,
            mean_store_forward_integrity_ppm: batch.mean_store_forward_integrity_ppm,
            mean_one_way_light_time_sec: batch.mean_one_way_light_time_sec,
            mean_burst_ppm_timing_skew_ps: batch.mean_burst_ppm_timing_skew_ps,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            trunk_merkle_root: batch.trunk_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_before_mac = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hano_mac(&self.mac_key, &raw_before_mac[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verify serialized frame and commit atomic monotonic epoch state latch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanoDescriptor,
        trunks: &[HanoOuterPlanetTrunkNode],
    ) -> Result<[u8; HANO_DESCRIPTOR_BYTES], HanoError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanoError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = HanoDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(trunks),
        )?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_operations = self.total_latched_operations.saturating_add(1);
        Ok(wire)
    }

    /// Executes the full 3-step pipeline atomically.
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        trunks: &[HanoOuterPlanetTrunkNode],
        execution_latency_ns: u64,
    ) -> Result<(HanoDescriptor, [u8; HANO_DESCRIPTOR_BYTES]), HanoError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, trunks)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, trunks)?;
        Ok((desc, wire))
    }
}

fn check_hano_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    maximum: u32,
) -> Result<(), HanoError> {
    if value < minimum {
        return Err(HanoError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    if value > maximum {
        return Err(HanoError::TrunkOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

/// Deterministic Stage 336 outer-planet optical trunk fixture for tests and CLI certification.
#[must_use]
pub fn make_test_hano_node(index: u32, epoch: u32) -> HanoOuterPlanetTrunkNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANOTRK0");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanoOuterPlanetTrunkNode {
        trunk_id: 40_000 + index,
        bundle_custody_fidelity_ppm: 997_400 + (index % 5) * 390,
        photon_timing_lock_ppm: 998_100 + (index % 4) * 340,
        deep_space_trunk_margin_db_x100: 2_650 + (index % 7) * 240,
        store_forward_integrity_ppm: 996_800 + (index % 6) * 410,
        one_way_light_time_sec: 3_600 + (index % 6) * 1_850,
        burst_ppm_timing_skew_ps: 115 + (index % 7) * 75,
        outer_ephemeris_trunk_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanoOuterPlanetTrunkEngine {
        HanoOuterPlanetTrunkEngine::new(
            blake3_hash(b"HANO-UNIT-MAC-KEY"),
            blake3_hash(b"HANO-UNIT-TX-HGEI"),
            blake3_hash(b"HANO-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hano_three_step_lifecycle_and_epoch_chain() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
            PROFILE_OUTER_SYSTEM_STORE_FORWARD_RELAY,
            PROFILE_PHOTON_COUNTING_DEEP_SPACE_TRUNK,
        ];

        for (i, profile) in profiles.iter().enumerate() {
            let epoch = (i + 1) as u32;
            let prev_root = engine.last_state_root();
            let trunks: Vec<HanoOuterPlanetTrunkNode> =
                (0..4).map(|idx| make_test_hano_node(idx, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &trunks, 260_000)
                .expect("HANO lifecycle must succeed");
            assert_eq!(desc.magic, HANO_MAGIC);
            assert_eq!(desc.version, HANO_WIRE_VERSION);
            assert_eq!(desc.flags, HANO_DEFAULT_FLAGS);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);
            assert!(desc.execution_latency_ns <= MAX_HANO_LATENCY_NS);

            let verified =
                HanoDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&trunks))
                    .expect("HANO verify_bytes must succeed");
            assert_eq!(verified, desc);
            assert_eq!(engine.last_epoch(), epoch);
        }
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn hano_rejects_invalid_profile_epochs_thresholds_and_latency_slo() {
        let mut engine = test_engine();
        assert_eq!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_hano_node(0, 1)]),
            Err(HanoError::UnknownProfile(0xBBBB))
        );
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK, 1, &[]),
            Err(HanoError::EmptyOuterPlanetTrunkSet)
        );

        let mut low_cust = vec![make_test_hano_node(0, 1), make_test_hano_node(1, 1)];
        low_cust[1].bundle_custody_fidelity_ppm = MIN_HANO_BUNDLE_CUSTODY_FIDELITY_PPM - 1;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK, 1, &low_cust),
            Err(HanoError::ThresholdBelowMinimum {
                index: 1,
                field: "bundle_custody_fidelity_ppm",
                value: MIN_HANO_BUNDLE_CUSTODY_FIDELITY_PPM - 1,
                minimum: MIN_HANO_BUNDLE_CUSTODY_FIDELITY_PPM,
            })
        );

        let mut bad_owlt = vec![make_test_hano_node(0, 1)];
        bad_owlt[0].one_way_light_time_sec = 28_001;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK, 1, &bad_owlt),
            Err(HanoError::TrunkOutOfBounds {
                index: 0,
                field: "one_way_light_time_sec",
                value: 28_001,
            })
        );

        let good = vec![make_test_hano_node(0, 1)];
        let batch = engine
            .step1_validate_nodes(PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK, 1, &good)
            .expect("valid step1 batch");
        assert_eq!(
            engine.step2_synthesize_descriptor(&batch, MAX_HANO_LATENCY_NS + 1),
            Err(HanoError::LatencySloExceeded {
                latency_ns: MAX_HANO_LATENCY_NS + 1,
                max_ns: MAX_HANO_LATENCY_NS,
            })
        );

        engine
            .execute_and_latch(
                PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
                2,
                &good,
                215_000,
            )
            .expect("epoch 2 latch succeeds");
        assert_eq!(
            engine.execute_and_latch(
                PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
                2,
                &good,
                215_000,
            ),
            Err(HanoError::NonMonotonicEpoch {
                last_epoch: 2,
                provided_epoch: 2,
            })
        );
    }

    #[test]
    fn hano_merkle_root_handles_single_odd_even_empty_and_order() {
        assert_eq!(
            derive_merkle_root_hano(&[]),
            blake3_hash(b"HANO-EMPTY-MERKLE")
        );
        let single = vec![make_test_hano_node(0, 3)];
        let single_root = derive_merkle_root_hano(&single);
        assert_eq!(single_root, single[0].leaf_hash());

        let odd3: Vec<HanoOuterPlanetTrunkNode> =
            (0..3).map(|idx| make_test_hano_node(idx, 3)).collect();
        let odd5: Vec<HanoOuterPlanetTrunkNode> =
            (0..5).map(|idx| make_test_hano_node(idx, 3)).collect();
        let even8: Vec<HanoOuterPlanetTrunkNode> =
            (0..8).map(|idx| make_test_hano_node(idx, 3)).collect();
        let r_odd_1 = derive_merkle_root_hano(&odd5);
        let r_odd_2 = derive_merkle_root_hano(&odd5);
        assert_eq!(r_odd_1, r_odd_2);
        assert_ne!(derive_merkle_root_hano(&odd3), r_odd_1);
        assert_ne!(r_odd_1, derive_merkle_root_hano(&even8));

        let mut swapped = vec![make_test_hano_node(0, 3), make_test_hano_node(1, 3)];
        let r_orig = derive_merkle_root_hano(&swapped);
        swapped.swap(0, 1);
        assert_ne!(r_orig, derive_merkle_root_hano(&swapped));
    }

    #[test]
    fn hano_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hano_node(0, 1);
        n.bundle_custody_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK, 1, &[n]),
            Err(HanoError::TrunkOutOfBounds {
                field: "bundle_custody_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_hano_node(0, 1);
        n.photon_timing_lock_ppm = MIN_HANO_PHOTON_TIMING_LOCK_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanoError::ThresholdBelowMinimum {
                field: "photon_timing_lock_ppm",
                ..
            })
        ));
        n.photon_timing_lock_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanoError::TrunkOutOfBounds {
                field: "photon_timing_lock_ppm",
                ..
            })
        ));

        let mut n = make_test_hano_node(0, 1);
        n.deep_space_trunk_margin_db_x100 = MIN_HANO_DEEP_SPACE_TRUNK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanoError::ThresholdBelowMinimum {
                field: "deep_space_trunk_margin_db_x100",
                ..
            })
        ));
        n.deep_space_trunk_margin_db_x100 = 5_601;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanoError::TrunkOutOfBounds {
                field: "deep_space_trunk_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hano_node(0, 1);
        n.store_forward_integrity_ppm = MIN_HANO_STORE_FORWARD_INTEGRITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanoError::ThresholdBelowMinimum {
                field: "store_forward_integrity_ppm",
                ..
            })
        ));
        n.store_forward_integrity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanoError::TrunkOutOfBounds {
                field: "store_forward_integrity_ppm",
                ..
            })
        ));

        let mut n = make_test_hano_node(0, 1);
        n.one_way_light_time_sec = 1_199;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK, 1, &[n]),
            Err(HanoError::TrunkOutOfBounds {
                field: "one_way_light_time_sec",
                ..
            })
        ));

        let mut n = make_test_hano_node(0, 1);
        n.burst_ppm_timing_skew_ps = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanoError::TrunkOutOfBounds {
                field: "burst_ppm_timing_skew_ps",
                ..
            })
        ));
        n.burst_ppm_timing_skew_ps = 2_201;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_JOVIAN_KUIPER_OPTICAL_CUSTODY_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanoError::TrunkOutOfBounds {
                field: "burst_ppm_timing_skew_ps",
                ..
            })
        ));

        let trunks = vec![make_test_hano_node(0, 1), make_test_hano_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_OUTER_SYSTEM_STORE_FORWARD_RELAY,
                1,
                &trunks,
                270_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANO");
        assert_eq!(wire[4], HANO_WIRE_VERSION);
        assert_eq!(wire[5], HANO_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_OUTER_SYSTEM_STORE_FORWARD_RELAY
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
            270_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.trunk_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanoDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_trunks must succeed"),
            desc
        );
    }

    #[test]
    fn hano_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HanoOuterPlanetTrunkNode {
            trunk_id: 1,
            bundle_custody_fidelity_ppm: MIN_HANO_BUNDLE_CUSTODY_FIDELITY_PPM,
            photon_timing_lock_ppm: MIN_HANO_PHOTON_TIMING_LOCK_PPM,
            deep_space_trunk_margin_db_x100: MIN_HANO_DEEP_SPACE_TRUNK_MARGIN_DB_X100,
            store_forward_integrity_ppm: MIN_HANO_STORE_FORWARD_INTEGRITY_PPM,
            one_way_light_time_sec: 1_200,
            burst_ppm_timing_skew_ps: 10,
            outer_ephemeris_trunk_digest: blake3_hash(b"MIN-TRUNK"),
        };
        let max_node = HanoOuterPlanetTrunkNode {
            trunk_id: 2,
            bundle_custody_fidelity_ppm: 1_000_000,
            photon_timing_lock_ppm: 1_000_000,
            deep_space_trunk_margin_db_x100: 5_600,
            store_forward_integrity_ppm: 1_000_000,
            one_way_light_time_sec: 28_000,
            burst_ppm_timing_skew_ps: 2_200,
            outer_ephemeris_trunk_digest: blake3_hash(b"MAX-TRUNK"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_PHOTON_COUNTING_DEEP_SPACE_TRUNK,
                1,
                &[min_node, max_node],
                MAX_HANO_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_bundle_custody_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_photon_timing_lock_ppm, 998_000);
        assert_eq!(desc.mean_deep_space_trunk_margin_db_x100, 3_725);
        assert_eq!(desc.mean_store_forward_integrity_ppm, 997_000);
        assert_eq!(desc.mean_one_way_light_time_sec, 14_600);
        assert_eq!(desc.mean_burst_ppm_timing_skew_ps, 1_105);
        assert_eq!(desc.execution_latency_ns, MAX_HANO_LATENCY_NS);
    }
}
