#![forbid(unsafe_code)]

//! Stage 338 (`HANP` — ADR-569 / CONF-320 / Chapter 322):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Planetary Periapsis Optical Burst Dump & High-Flux Doppler
//! Acquisition Mesh Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across periapsis optical burst dump nodes, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANP`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-HANP-PERIAPSIS-OPTICAL-DUMP-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 338 (`HANP`).
pub const HANP_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x50];
/// Wire protocol version for Stage 338 descriptors.
pub const HANP_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanpDescriptor`].
pub const HANP_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 338 descriptors.
pub const HANP_FLAG_PERIAPSIS_DUMP_LOCKED: u8 = 0x01;
pub const HANP_FLAG_DOPPLER_TRACK_SYNCHRONIZED: u8 = 0x02;
pub const HANP_FLAG_HIGH_FLUX_FEC_ARBITRATED: u8 = 0x04;
pub const HANP_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANP_DEFAULT_FLAGS: u8 = HANP_FLAG_PERIAPSIS_DUMP_LOCKED
    | HANP_FLAG_DOPPLER_TRACK_SYNCHRONIZED
    | HANP_FLAG_HIGH_FLUX_FEC_ARBITRATED
    | HANP_FLAG_PQ_AUTHENTICATED;

/// Supported planetary periapsis optical burst dump & Doppler acquisition profiles.
pub const PROFILE_PERIAPSIS_FLYBY_BURST_DUMP: u16 = 0x0201;
pub const PROFILE_HIGH_FLUX_DOPPLER_TRACK_LOCK: u16 = 0x0202;
pub const PROFILE_ORBITAL_APOAPSIS_DOWNLINK_FLUSH: u16 = 0x0203;

/// Maximum permitted periapsis dump execution latency (10.00 ms).
pub const MAX_HANP_LATENCY_NS: u64 = 10_000_000;
/// Minimum required periapsis optical burst dump fidelity (0.995000 = 995,000 ppm).
pub const MIN_HANP_DUMP_FIDELITY_PPM: u32 = 995_000;
/// Minimum required high-velocity Doppler tracking lock (0.996000 = 996,000 ppm).
pub const MIN_HANP_DOPPLER_TRACKING_PPM: u32 = 996_000;
/// Minimum required burst optical link margin (19.50 dB = 1,950 x100).
pub const MIN_HANP_LINK_MARGIN_DB_X100: u32 = 1_950;
/// Minimum required onboard downlink buffer drain continuity (0.994000 = 994,000 ppm).
pub const MIN_HANP_BUFFER_DRAIN_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 338 keyed MACs.
pub const HANP_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANP-PERIAPSIS-OPTICAL-DUMP-V1";

/// Error variants surfaced by Stage 338 periapsis optical burst dump synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanpError {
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
    EmptyPeriapsisDumpSet,
    DumpOutOfBounds {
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

impl fmt::Display for HanpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANP byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANP magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANP wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANP flags bitmask: 0x{fl:02x}"),
            Self::UnknownProfile(p) => {
                write!(f, "unknown HANP periapsis dump profile: 0x{p:04x}")
            }
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANP epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyPeriapsisDumpSet => {
                write!(f, "HANP periapsis dump node set cannot be empty")
            }
            Self::DumpOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANP dump[{index}] field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANP dump[{index}] field '{field}' below threshold: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANP execution latency {latency_ns} ns exceeds max SLO {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANP periapsis dump Merkle root mismatch"),
            Self::InvalidTelemetryDigest => write!(f, "HANP telemetry digest mismatch"),
            Self::InvalidPostStateRoot => write!(f, "HANP latched post-state root mismatch"),
            Self::InvalidMac => write!(f, "HANP keyed BLAKE3 authentication MAC mismatch"),
        }
    }
}

impl std::error::Error for HanpError {}

/// Per-node periapsis optical burst dump & high-flux Doppler acquisition telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanpPeriapsisDumpNode {
    pub dump_node_id: u32,
    pub periapsis_dump_fidelity_ppm: u32,
    pub doppler_shift_tracking_ppm: u32,
    pub burst_optical_link_margin_db_x100: u32,
    pub downlink_buffer_drain_ppm: u32,
    pub peak_burst_throughput_gbps: u32,
    pub doppler_slew_rate_hz_s: u32,
    pub periapsis_telemetry_digest: [u8; 32],
}

impl HanpPeriapsisDumpNode {
    /// Deterministic BLAKE3 leaf hash representing this periapsis dump node.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANPLEAF");
        buf[8..12].copy_from_slice(&self.dump_node_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.periapsis_dump_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.doppler_shift_tracking_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.burst_optical_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.downlink_buffer_drain_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.peak_burst_throughput_gbps.to_le_bytes());
        buf[32..36].copy_from_slice(&self.doppler_slew_rate_hz_s.to_le_bytes());
        buf[36..68].copy_from_slice(&self.periapsis_telemetry_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 338 (`HANP`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanpDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_dumps_count: u32,
    pub mean_periapsis_dump_fidelity_ppm: u32,
    pub mean_doppler_shift_tracking_ppm: u32,
    pub mean_burst_optical_link_margin_db_x100: u32,
    pub mean_downlink_buffer_drain_ppm: u32,
    pub mean_peak_burst_throughput_gbps: u32,
    pub mean_doppler_slew_rate_hz_s: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub dump_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanpDescriptor>() == HANP_DESCRIPTOR_BYTES);

/// Validated periapsis optical dump batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanpValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_dumps_count: u32,
    pub mean_periapsis_dump_fidelity_ppm: u32,
    pub mean_doppler_shift_tracking_ppm: u32,
    pub mean_burst_optical_link_margin_db_x100: u32,
    pub mean_downlink_buffer_drain_ppm: u32,
    pub mean_peak_burst_throughput_gbps: u32,
    pub mean_doppler_slew_rate_hz_s: u32,
    pub dump_merkle_root: [u8; 32],
}

/// Validates whether a Stage 338 periapsis dump profile identifier is supported.
#[must_use]
pub const fn is_valid_hanp_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_PERIAPSIS_FLYBY_BURST_DUMP
            | PROFILE_HIGH_FLUX_DOPPLER_TRACK_LOCK
            | PROFILE_ORBITAL_APOAPSIS_DOWNLINK_FLUSH
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over periapsis dump nodes.
#[must_use]
pub fn derive_merkle_root_hanp(nodes: &[HanpPeriapsisDumpNode]) -> [u8; 32] {
    if nodes.is_empty() {
        return blake3_hash(b"HANP-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = nodes.iter().map(HanpPeriapsisDumpNode::leaf_hash).collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut combined = [0u8; 68];
            combined[0..4].copy_from_slice(b"HANP");
            combined[4..36].copy_from_slice(&left);
            combined[36..68].copy_from_slice(&right);
            next_level.push(blake3_hash(&combined));
        }
        level = next_level;
    }
    level[0]
}

/// Computes the deterministic telemetry digest over periapsis dump means and metadata.
#[must_use]
pub fn derive_telemetry_digest_hanp(
    profile_id: u16,
    epoch: u32,
    evaluated_dumps_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    dump_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(88);
    preimage.extend_from_slice(b"HANP-TELEMETRY-V1");
    preimage.extend_from_slice(&profile_id.to_le_bytes());
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(&evaluated_dumps_count.to_le_bytes());
    for val in means {
        preimage.extend_from_slice(&val.to_le_bytes());
    }
    preimage.extend_from_slice(&execution_latency_ns.to_le_bytes());
    preimage.extend_from_slice(dump_merkle_root);
    blake3_hash(&preimage)
}

/// Computes the latched post-state root binding HGEI identities, prior root, and telemetry.
#[must_use]
pub fn derive_post_state_root_hanp(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    dump_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(b"HANP-POST-STATE-V1");
    preimage.extend_from_slice(prev_state_root);
    preimage.extend_from_slice(tx_master_hgei);
    preimage.extend_from_slice(rx_target_hgei);
    preimage.extend_from_slice(&epoch.to_le_bytes());
    preimage.extend_from_slice(dump_merkle_root);
    preimage.extend_from_slice(telemetry_digest);
    blake3_hash(&preimage)
}

/// Computes the keyed BLAKE3 MAC bound to [`HANP_DOMAIN_CONTEXT`] over bytes `[0..208]`.
#[must_use]
pub fn compute_hanp_mac(mac_key: &[u8; 32], payload: &[u8]) -> [u8; 32] {
    let derived_key = blake3_keyed_hash(mac_key, HANP_DOMAIN_CONTEXT.as_bytes());
    blake3_keyed_hash(&derived_key, payload)
}

fn check_hanp_threshold_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    max_allowed: u32,
) -> Result<(), HanpError> {
    if value > max_allowed {
        return Err(HanpError::DumpOutOfBounds {
            index,
            field,
            value,
        });
    }
    if value < minimum {
        return Err(HanpError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    Ok(())
}

impl HanpDescriptor {
    /// Serializes the descriptor into a canonical little-endian 240-byte wire array.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANP_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANP_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_dumps_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_periapsis_dump_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_doppler_shift_tracking_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_burst_optical_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_downlink_buffer_drain_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_peak_burst_throughput_gbps.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_doppler_slew_rate_hz_s.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.dump_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a canonical 240-byte wire buffer without cryptographic checks.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanpError> {
        if bytes.len() != HANP_DESCRIPTOR_BYTES {
            return Err(HanpError::InvalidLength {
                expected: HANP_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_dumps_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_periapsis_dump_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_doppler_shift_tracking_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_burst_optical_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_downlink_buffer_drain_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_peak_burst_throughput_gbps =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_doppler_slew_rate_hz_s =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        let mut rx_target_hgei = [0u8; 32];
        let mut dump_merkle_root = [0u8; 32];
        let mut telemetry_digest = [0u8; 32];
        let mut latched_post_state_root = [0u8; 32];
        let mut keyed_blake3_mac = [0u8; 32];

        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        dump_merkle_root.copy_from_slice(&bytes[112..144]);
        telemetry_digest.copy_from_slice(&bytes[144..176]);
        latched_post_state_root.copy_from_slice(&bytes[176..208]);
        keyed_blake3_mac.copy_from_slice(&bytes[208..240]);

        Ok(Self {
            magic,
            version,
            flags,
            profile_id,
            epoch,
            evaluated_dumps_count,
            mean_periapsis_dump_fidelity_ppm,
            mean_doppler_shift_tracking_ppm,
            mean_burst_optical_link_margin_db_x100,
            mean_downlink_buffer_drain_ppm,
            mean_peak_burst_throughput_gbps,
            mean_doppler_slew_rate_hz_s,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            dump_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 338 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_nodes: Option<&[HanpPeriapsisDumpNode]>,
    ) -> Result<Self, HanpError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANP_MAGIC {
            return Err(HanpError::InvalidMagic(desc.magic));
        }
        if desc.version != HANP_WIRE_VERSION {
            return Err(HanpError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANP_DEFAULT_FLAGS {
            return Err(HanpError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanp_profile(desc.profile_id) {
            return Err(HanpError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_dumps_count == 0 {
            return Err(HanpError::EmptyPeriapsisDumpSet);
        }
        if desc.execution_latency_ns > MAX_HANP_LATENCY_NS {
            return Err(HanpError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANP_LATENCY_NS,
            });
        }

        if let Some(nodes) = expected_nodes {
            if nodes.len() != desc.evaluated_dumps_count as usize {
                return Err(HanpError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanp(nodes);
            if desc.dump_merkle_root != expected_merkle {
                return Err(HanpError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanp(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_dumps_count,
            [
                desc.mean_periapsis_dump_fidelity_ppm,
                desc.mean_doppler_shift_tracking_ppm,
                desc.mean_burst_optical_link_margin_db_x100,
                desc.mean_downlink_buffer_drain_ppm,
                desc.mean_peak_burst_throughput_gbps,
                desc.mean_doppler_slew_rate_hz_s,
            ],
            desc.execution_latency_ns,
            &desc.dump_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanpError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanp(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.dump_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanpError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanp_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanpError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Deterministic 3-step engine for Stage 338 Periapsis Optical Burst Dump Fabric.
#[derive(Debug, Clone)]
pub struct HanpPeriapsisDumpEngine {
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_frames: u64,
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
}

impl HanpPeriapsisDumpEngine {
    /// Initializes a new periapsis dump engine with genesis root `HANP-GENESIS-ROOT-V1`.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        Self {
            last_epoch: 0,
            last_state_root: blake3_hash(b"HANP-GENESIS-ROOT-V1"),
            total_latched_frames: 0,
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
    pub const fn total_latched_frames(&self) -> u64 {
        self.total_latched_frames
    }

    #[must_use]
    pub const fn mac_key(&self) -> [u8; 32] {
        self.mac_key
    }

    /// Step 1: Validates profile, strict monotonic epoch, periapsis dump bounds, and means.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HanpPeriapsisDumpNode],
    ) -> Result<HanpValidatedBatch, HanpError> {
        if !is_valid_hanp_profile(profile_id) {
            return Err(HanpError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanpError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if nodes.is_empty() {
            return Err(HanpError::EmptyPeriapsisDumpSet);
        }

        let mut sum_fidelity: u64 = 0;
        let mut sum_doppler: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_drain: u64 = 0;
        let mut sum_throughput: u64 = 0;
        let mut sum_slew: u64 = 0;

        for (index, node) in nodes.iter().enumerate() {
            check_hanp_threshold_bound(
                index,
                "periapsis_dump_fidelity_ppm",
                node.periapsis_dump_fidelity_ppm,
                MIN_HANP_DUMP_FIDELITY_PPM,
                1_000_000,
            )?;
            check_hanp_threshold_bound(
                index,
                "doppler_shift_tracking_ppm",
                node.doppler_shift_tracking_ppm,
                MIN_HANP_DOPPLER_TRACKING_PPM,
                1_000_000,
            )?;
            check_hanp_threshold_bound(
                index,
                "burst_optical_link_margin_db_x100",
                node.burst_optical_link_margin_db_x100,
                MIN_HANP_LINK_MARGIN_DB_X100,
                5_500,
            )?;
            check_hanp_threshold_bound(
                index,
                "downlink_buffer_drain_ppm",
                node.downlink_buffer_drain_ppm,
                MIN_HANP_BUFFER_DRAIN_PPM,
                1_000_000,
            )?;
            if !(10..=1_200).contains(&node.peak_burst_throughput_gbps) {
                return Err(HanpError::DumpOutOfBounds {
                    index,
                    field: "peak_burst_throughput_gbps",
                    value: node.peak_burst_throughput_gbps,
                });
            }
            if !(50..=45_000).contains(&node.doppler_slew_rate_hz_s) {
                return Err(HanpError::DumpOutOfBounds {
                    index,
                    field: "doppler_slew_rate_hz_s",
                    value: node.doppler_slew_rate_hz_s,
                });
            }

            sum_fidelity += u64::from(node.periapsis_dump_fidelity_ppm);
            sum_doppler += u64::from(node.doppler_shift_tracking_ppm);
            sum_margin += u64::from(node.burst_optical_link_margin_db_x100);
            sum_drain += u64::from(node.downlink_buffer_drain_ppm);
            sum_throughput += u64::from(node.peak_burst_throughput_gbps);
            sum_slew += u64::from(node.doppler_slew_rate_hz_s);
        }

        let count = nodes.len() as u64;
        Ok(HanpValidatedBatch {
            profile_id,
            epoch,
            evaluated_dumps_count: nodes.len() as u32,
            mean_periapsis_dump_fidelity_ppm: (sum_fidelity / count) as u32,
            mean_doppler_shift_tracking_ppm: (sum_doppler / count) as u32,
            mean_burst_optical_link_margin_db_x100: (sum_margin / count) as u32,
            mean_downlink_buffer_drain_ppm: (sum_drain / count) as u32,
            mean_peak_burst_throughput_gbps: (sum_throughput / count) as u32,
            mean_doppler_slew_rate_hz_s: (sum_slew / count) as u32,
            dump_merkle_root: derive_merkle_root_hanp(nodes),
        })
    }

    /// Step 2: Synthesizes the 240-byte authenticated `HanpDescriptor` under the 10 ms SLO.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanpValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanpDescriptor, HanpError> {
        if execution_latency_ns > MAX_HANP_LATENCY_NS {
            return Err(HanpError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANP_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanp(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_dumps_count,
            [
                batch.mean_periapsis_dump_fidelity_ppm,
                batch.mean_doppler_shift_tracking_ppm,
                batch.mean_burst_optical_link_margin_db_x100,
                batch.mean_downlink_buffer_drain_ppm,
                batch.mean_peak_burst_throughput_gbps,
                batch.mean_doppler_slew_rate_hz_s,
            ],
            execution_latency_ns,
            &batch.dump_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanp(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.dump_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanpDescriptor {
            magic: HANP_MAGIC,
            version: HANP_WIRE_VERSION,
            flags: HANP_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_dumps_count: batch.evaluated_dumps_count,
            mean_periapsis_dump_fidelity_ppm: batch.mean_periapsis_dump_fidelity_ppm,
            mean_doppler_shift_tracking_ppm: batch.mean_doppler_shift_tracking_ppm,
            mean_burst_optical_link_margin_db_x100: batch.mean_burst_optical_link_margin_db_x100,
            mean_downlink_buffer_drain_ppm: batch.mean_downlink_buffer_drain_ppm,
            mean_peak_burst_throughput_gbps: batch.mean_peak_burst_throughput_gbps,
            mean_doppler_slew_rate_hz_s: batch.mean_doppler_slew_rate_hz_s,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            dump_merkle_root: batch.dump_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let unsigned = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanp_mac(&self.mac_key, &unsigned[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verifies the wire frame against prior engine state and atomically latches the epoch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanpDescriptor,
        nodes: &[HanpPeriapsisDumpNode],
    ) -> Result<[u8; HANP_DESCRIPTOR_BYTES], HanpError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanpError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified =
            HanpDescriptor::verify_bytes(&wire, &self.mac_key, &self.last_state_root, Some(nodes))?;

        self.last_epoch = verified.epoch;
        self.last_state_root = verified.latched_post_state_root;
        self.total_latched_frames += 1;
        Ok(wire)
    }

    /// Executes the full 3-step pipeline (validate -> synthesize -> verify & latch).
    pub fn execute_and_latch(
        &mut self,
        profile_id: u16,
        epoch: u32,
        nodes: &[HanpPeriapsisDumpNode],
        execution_latency_ns: u64,
    ) -> Result<(HanpDescriptor, [u8; HANP_DESCRIPTOR_BYTES]), HanpError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, nodes)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, nodes)?;
        Ok((desc, wire))
    }
}

/// Deterministic helper producing a periapsis optical burst dump node for tests and CLI sweeps.
#[must_use]
pub fn make_test_hanp_node(index: u32, epoch: u32) -> HanpPeriapsisDumpNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANPNODE");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanpPeriapsisDumpNode {
        dump_node_id: index + 1,
        periapsis_dump_fidelity_ppm: 997_600 + (index * 19 + epoch * 7) % 2_200,
        doppler_shift_tracking_ppm: 998_100 + (index * 17 + epoch * 5) % 1_800,
        burst_optical_link_margin_db_x100: 2_590 + (index * 47 + epoch * 23) % 910,
        downlink_buffer_drain_ppm: 997_200 + (index * 23 + epoch * 11) % 2_500,
        peak_burst_throughput_gbps: 240 + (index * 35 + epoch * 13) % 480,
        doppler_slew_rate_hz_s: 3_200 + (index * 410 + epoch * 190) % 12_000,
        periapsis_telemetry_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanpPeriapsisDumpEngine {
        HanpPeriapsisDumpEngine::new(
            blake3_hash(b"HANP-UNIT-MAC-KEY"),
            blake3_hash(b"HANP-UNIT-TX-HGEI"),
            blake3_hash(b"HANP-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanp_descriptor_layout_all_profiles_and_roundtrip_latch_succeeds() {
        assert_eq!(core::mem::size_of::<HanpDescriptor>(), 240);
        let mut engine = test_engine();
        let profiles = [
            PROFILE_PERIAPSIS_FLYBY_BURST_DUMP,
            PROFILE_HIGH_FLUX_DOPPLER_TRACK_LOCK,
            PROFILE_ORBITAL_APOAPSIS_DOWNLINK_FLUSH,
        ];

        for (step, profile) in profiles.iter().enumerate() {
            let epoch = (step + 1) as u32;
            let prev_root = engine.last_state_root();
            let nodes: Vec<HanpPeriapsisDumpNode> = (0..(3 + step as u32))
                .map(|idx| make_test_hanp_node(idx, epoch))
                .collect();
            let latency = if step == 2 {
                MAX_HANP_LATENCY_NS
            } else {
                265_000 + (step as u64) * 30_000
            };

            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &nodes, latency)
                .expect("valid Stage 338 HANP latch must succeed");
            assert_eq!(desc.magic, HANP_MAGIC);
            assert_eq!(desc.version, HANP_WIRE_VERSION);
            assert_eq!(desc.flags, HANP_DEFAULT_FLAGS);
            assert_eq!(desc.profile_id, *profile);
            assert_eq!(engine.last_epoch(), epoch);
            assert_eq!(engine.total_latched_frames(), u64::from(epoch));
            assert_ne!(engine.last_state_root(), prev_root);

            let parsed =
                HanpDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&nodes))
                    .expect("wire descriptor must verify against chained state root");
            assert_eq!(parsed, desc);
        }
    }

    #[test]
    fn hanp_rejects_boundary_violations_thresholds_and_bad_lengths() {
        let mut engine = test_engine();
        assert!(matches!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_hanp_node(0, 1)]),
            Err(HanpError::UnknownProfile(0xBBBB))
        ));
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PERIAPSIS_FLYBY_BURST_DUMP, 1, &[]),
            Err(HanpError::EmptyPeriapsisDumpSet)
        ));

        let mut low_fid = vec![make_test_hanp_node(0, 1), make_test_hanp_node(1, 1)];
        low_fid[1].periapsis_dump_fidelity_ppm = MIN_HANP_DUMP_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.execute_and_latch(PROFILE_HIGH_FLUX_DOPPLER_TRACK_LOCK, 1, &low_fid, 150_000),
            Err(HanpError::ThresholdBelowMinimum {
                index: 1,
                field: "periapsis_dump_fidelity_ppm",
                ..
            })
        ));

        let mut low_margin = vec![make_test_hanp_node(0, 1)];
        low_margin[0].burst_optical_link_margin_db_x100 = MIN_HANP_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ORBITAL_APOAPSIS_DOWNLINK_FLUSH,
                1,
                &low_margin,
                150_000
            ),
            Err(HanpError::ThresholdBelowMinimum {
                field: "burst_optical_link_margin_db_x100",
                ..
            })
        ));

        let mut high_slew = vec![make_test_hanp_node(0, 1)];
        high_slew[0].doppler_slew_rate_hz_s = 45_001;
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_ORBITAL_APOAPSIS_DOWNLINK_FLUSH,
                1,
                &high_slew,
                150_000
            ),
            Err(HanpError::DumpOutOfBounds {
                field: "doppler_slew_rate_hz_s",
                ..
            })
        ));

        let good = vec![make_test_hanp_node(0, 1)];
        assert!(matches!(
            engine.execute_and_latch(
                PROFILE_PERIAPSIS_FLYBY_BURST_DUMP,
                1,
                &good,
                MAX_HANP_LATENCY_NS + 1
            ),
            Err(HanpError::LatencySloExceeded { .. })
        ));
        assert!(matches!(
            HanpDescriptor::from_bytes_unchecked(&[0u8; 239]),
            Err(HanpError::InvalidLength {
                expected: 240,
                actual: 239
            })
        ));
        assert_eq!(engine.last_epoch(), 0);
    }

    #[test]
    fn hanp_merkle_tree_handles_single_even_and_odd_leaf_counts_deterministically() {
        let single = vec![make_test_hanp_node(0, 3)];
        assert_eq!(
            derive_merkle_root_hanp(&single),
            derive_merkle_root_hanp(&single)
        );
        let five: Vec<HanpPeriapsisDumpNode> =
            (0..5).map(|idx| make_test_hanp_node(idx, 3)).collect();
        let eight: Vec<HanpPeriapsisDumpNode> =
            (0..8).map(|idx| make_test_hanp_node(idx, 3)).collect();
        let r5 = derive_merkle_root_hanp(&five);
        let r8 = derive_merkle_root_hanp(&eight);
        assert_ne!(r5, derive_merkle_root_hanp(&single));
        assert_ne!(r5, r8);
        assert_ne!(r8, [0u8; 32]);

        let mut reversed = five.clone();
        reversed.reverse();
        assert_ne!(derive_merkle_root_hanp(&reversed), r5);
        assert_eq!(
            derive_merkle_root_hanp(&[]),
            blake3_hash(b"HANP-EMPTY-MERKLE")
        );
    }

    #[test]
    fn hanp_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hanp_node(0, 1);
        n.periapsis_dump_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PERIAPSIS_FLYBY_BURST_DUMP, 1, &[n]),
            Err(HanpError::DumpOutOfBounds {
                field: "periapsis_dump_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_hanp_node(0, 1);
        n.doppler_shift_tracking_ppm = MIN_HANP_DOPPLER_TRACKING_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PERIAPSIS_FLYBY_BURST_DUMP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanpError::ThresholdBelowMinimum {
                field: "doppler_shift_tracking_ppm",
                ..
            })
        ));
        n.doppler_shift_tracking_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PERIAPSIS_FLYBY_BURST_DUMP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanpError::DumpOutOfBounds {
                field: "doppler_shift_tracking_ppm",
                ..
            })
        ));

        let mut n = make_test_hanp_node(0, 1);
        n.burst_optical_link_margin_db_x100 = 5_501;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PERIAPSIS_FLYBY_BURST_DUMP, 1, &[n]),
            Err(HanpError::DumpOutOfBounds {
                field: "burst_optical_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hanp_node(0, 1);
        n.downlink_buffer_drain_ppm = MIN_HANP_BUFFER_DRAIN_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PERIAPSIS_FLYBY_BURST_DUMP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanpError::ThresholdBelowMinimum {
                field: "downlink_buffer_drain_ppm",
                ..
            })
        ));
        n.downlink_buffer_drain_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PERIAPSIS_FLYBY_BURST_DUMP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanpError::DumpOutOfBounds {
                field: "downlink_buffer_drain_ppm",
                ..
            })
        ));

        let mut n = make_test_hanp_node(0, 1);
        n.peak_burst_throughput_gbps = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PERIAPSIS_FLYBY_BURST_DUMP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanpError::DumpOutOfBounds {
                field: "peak_burst_throughput_gbps",
                ..
            })
        ));
        n.peak_burst_throughput_gbps = 1_201;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_PERIAPSIS_FLYBY_BURST_DUMP,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanpError::DumpOutOfBounds {
                field: "peak_burst_throughput_gbps",
                ..
            })
        ));

        let mut n = make_test_hanp_node(0, 1);
        n.doppler_slew_rate_hz_s = 49;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_PERIAPSIS_FLYBY_BURST_DUMP, 1, &[n]),
            Err(HanpError::DumpOutOfBounds {
                field: "doppler_slew_rate_hz_s",
                ..
            })
        ));

        let nodes = vec![make_test_hanp_node(0, 1), make_test_hanp_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_HIGH_FLUX_DOPPLER_TRACK_LOCK, 1, &nodes, 255_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANP");
        assert_eq!(wire[4], HANP_WIRE_VERSION);
        assert_eq!(wire[5], HANP_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_HIGH_FLUX_DOPPLER_TRACK_LOCK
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
            255_000
        );
        assert_eq!(&wire[48..80], &desc.tx_master_hgei);
        assert_eq!(&wire[80..112], &desc.rx_target_hgei);
        assert_eq!(&wire[112..144], &desc.dump_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanpDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_nodes must succeed"),
            desc
        );
    }

    #[test]
    fn hanp_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HanpPeriapsisDumpNode {
            dump_node_id: 1,
            periapsis_dump_fidelity_ppm: MIN_HANP_DUMP_FIDELITY_PPM,
            doppler_shift_tracking_ppm: MIN_HANP_DOPPLER_TRACKING_PPM,
            burst_optical_link_margin_db_x100: MIN_HANP_LINK_MARGIN_DB_X100,
            downlink_buffer_drain_ppm: MIN_HANP_BUFFER_DRAIN_PPM,
            peak_burst_throughput_gbps: 10,
            doppler_slew_rate_hz_s: 50,
            periapsis_telemetry_digest: blake3_hash(b"MIN-PERIAPSIS-DUMP"),
        };
        let max_node = HanpPeriapsisDumpNode {
            dump_node_id: 2,
            periapsis_dump_fidelity_ppm: 1_000_000,
            doppler_shift_tracking_ppm: 1_000_000,
            burst_optical_link_margin_db_x100: 5_500,
            downlink_buffer_drain_ppm: 1_000_000,
            peak_burst_throughput_gbps: 1_200,
            doppler_slew_rate_hz_s: 45_000,
            periapsis_telemetry_digest: blake3_hash(b"MAX-PERIAPSIS-DUMP"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_ORBITAL_APOAPSIS_DOWNLINK_FLUSH,
                1,
                &[min_node, max_node],
                MAX_HANP_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_periapsis_dump_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_doppler_shift_tracking_ppm, 998_000);
        assert_eq!(desc.mean_burst_optical_link_margin_db_x100, 3_725);
        assert_eq!(desc.mean_downlink_buffer_drain_ppm, 997_000);
        assert_eq!(desc.mean_peak_burst_throughput_gbps, 605);
        assert_eq!(desc.mean_doppler_slew_rate_hz_s, 22_525);
        assert_eq!(desc.execution_latency_ns, MAX_HANP_LATENCY_NS);
    }
}
