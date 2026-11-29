#![forbid(unsafe_code)]

//! Stage 334 (`HANN` — ADR-565 / CONF-316 / Chapter 318):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Solar-Sail Ephemeris Relay & Deep-Space Occultation
//! Navigation Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across occultation navigation beacons, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANN`), keyed BLAKE3 authentication bound
//! to `HYPERII-V3-HANN-OCCULTATION-NAVIGATION-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 334 (`HANN`).
pub const HANN_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x4E];
/// Wire protocol version for Stage 334 descriptors.
pub const HANN_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HannDescriptor`].
pub const HANN_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 334 descriptors.
pub const HANN_FLAG_OCCULTATION_NAV_LOCKED: u8 = 0x01;
pub const HANN_FLAG_EPHEMERIS_RELAY_SYNCED: u8 = 0x02;
pub const HANN_FLAG_SOLAR_PRESSURE_COMPENSATED: u8 = 0x04;
pub const HANN_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANN_DEFAULT_FLAGS: u8 = HANN_FLAG_OCCULTATION_NAV_LOCKED
    | HANN_FLAG_EPHEMERIS_RELAY_SYNCED
    | HANN_FLAG_SOLAR_PRESSURE_COMPENSATED
    | HANN_FLAG_PQ_AUTHENTICATED;

/// Supported solar-sail ephemeris & deep-space occultation navigation profiles.
pub const PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY: u16 = 0x0201;
pub const PROFILE_GRAVITY_ASSIST_OCCULTATION_FIX: u16 = 0x0202;
pub const PROFILE_OPTICAL_PULSAR_EPHEMERIS_SYNC: u16 = 0x0203;

/// Maximum permitted occultation navigation fabric latency (10.00 ms).
pub const MAX_HANN_LATENCY_NS: u64 = 10_000_000;
/// Minimum required occultation optical beacon tracking fidelity (0.995000 = 995,000 ppm).
pub const MIN_HANN_OCCULTATION_TRACKING_PPM: u32 = 995_000;
/// Minimum required ephemeris relay handoff fidelity (0.996000 = 996,000 ppm).
pub const MIN_HANN_EPHEMERIS_HANDOFF_FIDELITY_PPM: u32 = 996_000;
/// Minimum required autonomous navigation beacon link margin (19.00 dB = 1,900 x100).
pub const MIN_HANN_NAV_BEACON_MARGIN_DB_X100: u32 = 1_900;
/// Minimum required solar radiation pressure trim stability (0.994000 = 994,000 ppm).
pub const MIN_HANN_SRP_TRIM_STABILITY_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 334 keyed MACs.
pub const HANN_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANN-OCCULTATION-NAVIGATION-V1";

/// Error variants surfaced by Stage 334 occultation navigation synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HannError {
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
    EmptyOccultationBeaconSet,
    BeaconOutOfBounds {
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

impl fmt::Display for HannError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANN byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANN magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANN wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANN header flags: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANN navigation profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANN epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyOccultationBeaconSet => {
                write!(f, "empty HANN occultation navigation beacon set")
            }
            Self::BeaconOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANN beacon {index} field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANN beacon {index} field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANN latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANN Merkle root verification failed"),
            Self::InvalidTelemetryDigest => {
                write!(f, "HANN telemetry digest verification failed")
            }
            Self::InvalidPostStateRoot => {
                write!(f, "HANN post-state root verification failed")
            }
            Self::InvalidMac => write!(f, "HANN keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for HannError {}

/// Per-beacon solar-sail ephemeris & occultation navigation telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HannOccultationNavNode {
    pub beacon_id: u32,
    pub occultation_tracking_ppm: u32,
    pub ephemeris_handoff_fidelity_ppm: u32,
    pub nav_beacon_margin_db_x100: u32,
    pub srp_trim_stability_ppm: u32,
    pub angular_fix_residual_nrad: u32,
    pub heliocentric_clock_drift_ppb: u32,
    pub ephemeris_nav_digest: [u8; 32],
}

impl HannOccultationNavNode {
    /// Deterministic BLAKE3 leaf hash representing this occultation navigation beacon.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANNLEAF");
        buf[8..12].copy_from_slice(&self.beacon_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.occultation_tracking_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.ephemeris_handoff_fidelity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.nav_beacon_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.srp_trim_stability_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.angular_fix_residual_nrad.to_le_bytes());
        buf[32..36].copy_from_slice(&self.heliocentric_clock_drift_ppb.to_le_bytes());
        buf[36..68].copy_from_slice(&self.ephemeris_nav_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 334 (`HANN`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HannDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_beacons_count: u32,
    pub mean_occultation_tracking_ppm: u32,
    pub mean_ephemeris_handoff_fidelity_ppm: u32,
    pub mean_nav_beacon_margin_db_x100: u32,
    pub mean_srp_trim_stability_ppm: u32,
    pub mean_angular_fix_residual_nrad: u32,
    pub mean_heliocentric_clock_drift_ppb: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub beacon_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HannDescriptor>() == HANN_DESCRIPTOR_BYTES);

/// Validated occultation navigation batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HannValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_beacons_count: u32,
    pub mean_occultation_tracking_ppm: u32,
    pub mean_ephemeris_handoff_fidelity_ppm: u32,
    pub mean_nav_beacon_margin_db_x100: u32,
    pub mean_srp_trim_stability_ppm: u32,
    pub mean_angular_fix_residual_nrad: u32,
    pub mean_heliocentric_clock_drift_ppb: u32,
    pub beacon_merkle_root: [u8; 32],
}

/// Validates whether a Stage 334 occultation navigation profile identifier is supported.
#[must_use]
pub const fn is_valid_hann_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY
            | PROFILE_GRAVITY_ASSIST_OCCULTATION_FIX
            | PROFILE_OPTICAL_PULSAR_EPHEMERIS_SYNC
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over occultation beacons.
#[must_use]
pub fn derive_merkle_root_hann(beacons: &[HannOccultationNavNode]) -> [u8; 32] {
    if beacons.is_empty() {
        return blake3_hash(b"HANN-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = beacons
        .iter()
        .map(HannOccultationNavNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut msg = [0u8; 72];
            msg[0..8].copy_from_slice(b"HANNNODE");
            msg[8..40].copy_from_slice(&left);
            msg[40..72].copy_from_slice(&right);
            next_level.push(blake3_hash(&msg));
        }
        level = next_level;
    }
    level[0]
}

/// Derives the domain-separated BLAKE3 telemetry digest over aggregated navigation metrics.
#[must_use]
pub fn derive_telemetry_digest_hann(
    profile_id: u16,
    epoch: u32,
    evaluated_beacons_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    beacon_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 86];
    buf[0..12].copy_from_slice(b"HANN-TELEM01");
    buf[12..14].copy_from_slice(&profile_id.to_le_bytes());
    buf[14..18].copy_from_slice(&epoch.to_le_bytes());
    buf[18..22].copy_from_slice(&evaluated_beacons_count.to_le_bytes());
    for (idx, val) in means.iter().enumerate() {
        let start = 22 + idx * 4;
        buf[start..start + 4].copy_from_slice(&val.to_le_bytes());
    }
    buf[46..54].copy_from_slice(&execution_latency_ns.to_le_bytes());
    buf[54..86].copy_from_slice(beacon_merkle_root);
    blake3_hash(&buf)
}

/// Derives the chained latched post-state BLAKE3 root for Stage 334 epochs.
#[must_use]
pub fn derive_post_state_root_hann(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    beacon_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 176];
    buf[0..12].copy_from_slice(b"HANN-STATE01");
    buf[12..44].copy_from_slice(prev_state_root);
    buf[44..76].copy_from_slice(tx_master_hgei);
    buf[76..108].copy_from_slice(rx_target_hgei);
    buf[108..112].copy_from_slice(&epoch.to_le_bytes());
    buf[112..144].copy_from_slice(beacon_merkle_root);
    buf[144..176].copy_from_slice(telemetry_digest);
    blake3_hash(&buf)
}

/// Computes the Stage 334 keyed BLAKE3 MAC over header+body bytes (`[0..208]`).
#[must_use]
pub fn compute_hann_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(HANN_DOMAIN_CONTEXT.len() + 1 + payload_0_to_208.len());
    msg.extend_from_slice(HANN_DOMAIN_CONTEXT.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &msg)
}

impl HannDescriptor {
    /// Serializes the Stage 334 descriptor into its canonical 240-byte little-endian frame.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANN_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANN_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_beacons_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_occultation_tracking_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_ephemeris_handoff_fidelity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_nav_beacon_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_srp_trim_stability_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_angular_fix_residual_nrad.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_heliocentric_clock_drift_ppb.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.beacon_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a raw 240-byte slice without verifying cryptographic tags.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HannError> {
        if bytes.len() != HANN_DESCRIPTOR_BYTES {
            return Err(HannError::InvalidLength {
                expected: HANN_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_beacons_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_occultation_tracking_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_ephemeris_handoff_fidelity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_nav_beacon_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_srp_trim_stability_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_angular_fix_residual_nrad =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_heliocentric_clock_drift_ppb =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut beacon_merkle_root = [0u8; 32];
        beacon_merkle_root.copy_from_slice(&bytes[112..144]);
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
            evaluated_beacons_count,
            mean_occultation_tracking_ppm,
            mean_ephemeris_handoff_fidelity_ppm,
            mean_nav_beacon_margin_db_x100,
            mean_srp_trim_stability_ppm,
            mean_angular_fix_residual_nrad,
            mean_heliocentric_clock_drift_ppb,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            beacon_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 334 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_beacons: Option<&[HannOccultationNavNode]>,
    ) -> Result<Self, HannError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANN_MAGIC {
            return Err(HannError::InvalidMagic(desc.magic));
        }
        if desc.version != HANN_WIRE_VERSION {
            return Err(HannError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANN_DEFAULT_FLAGS {
            return Err(HannError::InvalidFlags(desc.flags));
        }
        if !is_valid_hann_profile(desc.profile_id) {
            return Err(HannError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_beacons_count == 0 {
            return Err(HannError::EmptyOccultationBeaconSet);
        }
        if desc.execution_latency_ns > MAX_HANN_LATENCY_NS {
            return Err(HannError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANN_LATENCY_NS,
            });
        }

        if let Some(beacons) = expected_beacons {
            if beacons.len() != desc.evaluated_beacons_count as usize {
                return Err(HannError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hann(beacons);
            if desc.beacon_merkle_root != expected_merkle {
                return Err(HannError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hann(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_beacons_count,
            [
                desc.mean_occultation_tracking_ppm,
                desc.mean_ephemeris_handoff_fidelity_ppm,
                desc.mean_nav_beacon_margin_db_x100,
                desc.mean_srp_trim_stability_ppm,
                desc.mean_angular_fix_residual_nrad,
                desc.mean_heliocentric_clock_drift_ppb,
            ],
            desc.execution_latency_ns,
            &desc.beacon_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HannError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hann(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.beacon_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HannError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hann_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HannError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Canonical 3-step state machine for Stage 334 (`HANN`).
#[derive(Debug, Clone)]
pub struct HannOccultationNavEngine {
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
}

impl HannOccultationNavEngine {
    /// Creates a new Stage 334 engine initialized at genesis epoch 0.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        let mut init_buf = [0u8; 76];
        init_buf[0..12].copy_from_slice(b"HANN-GENESIS");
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

    /// Step 1: Validate profile, monotonic epoch, and occultation navigation beacon thresholds.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        beacons: &[HannOccultationNavNode],
    ) -> Result<HannValidatedBatch, HannError> {
        if !is_valid_hann_profile(profile_id) {
            return Err(HannError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HannError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if beacons.is_empty() {
            return Err(HannError::EmptyOccultationBeaconSet);
        }

        let mut sum_track: u64 = 0;
        let mut sum_eph: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_srp: u64 = 0;
        let mut sum_ang: u64 = 0;
        let mut sum_drift: u64 = 0;

        for (index, b) in beacons.iter().enumerate() {
            check_hann_bound(
                index,
                "occultation_tracking_ppm",
                b.occultation_tracking_ppm,
                MIN_HANN_OCCULTATION_TRACKING_PPM,
                1_000_000,
            )?;
            check_hann_bound(
                index,
                "ephemeris_handoff_fidelity_ppm",
                b.ephemeris_handoff_fidelity_ppm,
                MIN_HANN_EPHEMERIS_HANDOFF_FIDELITY_PPM,
                1_000_000,
            )?;
            check_hann_bound(
                index,
                "nav_beacon_margin_db_x100",
                b.nav_beacon_margin_db_x100,
                MIN_HANN_NAV_BEACON_MARGIN_DB_X100,
                5_800,
            )?;
            check_hann_bound(
                index,
                "srp_trim_stability_ppm",
                b.srp_trim_stability_ppm,
                MIN_HANN_SRP_TRIM_STABILITY_PPM,
                1_000_000,
            )?;
            if !(5..=1_400).contains(&b.angular_fix_residual_nrad) {
                return Err(HannError::BeaconOutOfBounds {
                    index,
                    field: "angular_fix_residual_nrad",
                    value: b.angular_fix_residual_nrad,
                });
            }
            if !(2..=1_600).contains(&b.heliocentric_clock_drift_ppb) {
                return Err(HannError::BeaconOutOfBounds {
                    index,
                    field: "heliocentric_clock_drift_ppb",
                    value: b.heliocentric_clock_drift_ppb,
                });
            }

            sum_track += u64::from(b.occultation_tracking_ppm);
            sum_eph += u64::from(b.ephemeris_handoff_fidelity_ppm);
            sum_margin += u64::from(b.nav_beacon_margin_db_x100);
            sum_srp += u64::from(b.srp_trim_stability_ppm);
            sum_ang += u64::from(b.angular_fix_residual_nrad);
            sum_drift += u64::from(b.heliocentric_clock_drift_ppb);
        }

        let count = beacons.len() as u64;
        Ok(HannValidatedBatch {
            profile_id,
            epoch,
            evaluated_beacons_count: beacons.len() as u32,
            mean_occultation_tracking_ppm: (sum_track / count) as u32,
            mean_ephemeris_handoff_fidelity_ppm: (sum_eph / count) as u32,
            mean_nav_beacon_margin_db_x100: (sum_margin / count) as u32,
            mean_srp_trim_stability_ppm: (sum_srp / count) as u32,
            mean_angular_fix_residual_nrad: (sum_ang / count) as u32,
            mean_heliocentric_clock_drift_ppb: (sum_drift / count) as u32,
            beacon_merkle_root: derive_merkle_root_hann(beacons),
        })
    }

    /// Step 2: Enforce 10 ms latency SLO and synthesize a MAC-signed 240B descriptor.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HannValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HannDescriptor, HannError> {
        if execution_latency_ns > MAX_HANN_LATENCY_NS {
            return Err(HannError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANN_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hann(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_beacons_count,
            [
                batch.mean_occultation_tracking_ppm,
                batch.mean_ephemeris_handoff_fidelity_ppm,
                batch.mean_nav_beacon_margin_db_x100,
                batch.mean_srp_trim_stability_ppm,
                batch.mean_angular_fix_residual_nrad,
                batch.mean_heliocentric_clock_drift_ppb,
            ],
            execution_latency_ns,
            &batch.beacon_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hann(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.beacon_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HannDescriptor {
            magic: HANN_MAGIC,
            version: HANN_WIRE_VERSION,
            flags: HANN_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_beacons_count: batch.evaluated_beacons_count,
            mean_occultation_tracking_ppm: batch.mean_occultation_tracking_ppm,
            mean_ephemeris_handoff_fidelity_ppm: batch.mean_ephemeris_handoff_fidelity_ppm,
            mean_nav_beacon_margin_db_x100: batch.mean_nav_beacon_margin_db_x100,
            mean_srp_trim_stability_ppm: batch.mean_srp_trim_stability_ppm,
            mean_angular_fix_residual_nrad: batch.mean_angular_fix_residual_nrad,
            mean_heliocentric_clock_drift_ppb: batch.mean_heliocentric_clock_drift_ppb,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            beacon_merkle_root: batch.beacon_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_before_mac = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hann_mac(&self.mac_key, &raw_before_mac[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verify serialized frame and commit atomic monotonic epoch state latch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HannDescriptor,
        beacons: &[HannOccultationNavNode],
    ) -> Result<[u8; HANN_DESCRIPTOR_BYTES], HannError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HannError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = HannDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(beacons),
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
        beacons: &[HannOccultationNavNode],
        execution_latency_ns: u64,
    ) -> Result<(HannDescriptor, [u8; HANN_DESCRIPTOR_BYTES]), HannError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, beacons)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, beacons)?;
        Ok((desc, wire))
    }
}

fn check_hann_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    maximum: u32,
) -> Result<(), HannError> {
    if value < minimum {
        return Err(HannError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    if value > maximum {
        return Err(HannError::BeaconOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

/// Deterministic Stage 334 occultation navigation beacon fixture for tests and CLI certification.
#[must_use]
pub fn make_test_hann_node(index: u32, epoch: u32) -> HannOccultationNavNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANNNAV0");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HannOccultationNavNode {
        beacon_id: 38_000 + index,
        occultation_tracking_ppm: 997_300 + (index % 5) * 410,
        ephemeris_handoff_fidelity_ppm: 998_000 + (index % 4) * 350,
        nav_beacon_margin_db_x100: 2_750 + (index % 7) * 240,
        srp_trim_stability_ppm: 996_700 + (index % 6) * 420,
        angular_fix_residual_nrad: 90 + (index % 6) * 45,
        heliocentric_clock_drift_ppb: 65 + (index % 7) * 50,
        ephemeris_nav_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HannOccultationNavEngine {
        HannOccultationNavEngine::new(
            blake3_hash(b"HANN-UNIT-MAC-KEY"),
            blake3_hash(b"HANN-UNIT-TX-HGEI"),
            blake3_hash(b"HANN-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hann_three_step_lifecycle_and_epoch_chain() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY,
            PROFILE_GRAVITY_ASSIST_OCCULTATION_FIX,
            PROFILE_OPTICAL_PULSAR_EPHEMERIS_SYNC,
        ];

        for (i, profile) in profiles.iter().enumerate() {
            let epoch = (i + 1) as u32;
            let prev_root = engine.last_state_root();
            let beacons: Vec<HannOccultationNavNode> =
                (0..4).map(|idx| make_test_hann_node(idx, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &beacons, 250_000)
                .expect("HANN lifecycle must succeed");
            assert_eq!(desc.magic, HANN_MAGIC);
            assert_eq!(desc.version, HANN_WIRE_VERSION);
            assert_eq!(desc.flags, HANN_DEFAULT_FLAGS);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);
            assert!(desc.execution_latency_ns <= MAX_HANN_LATENCY_NS);

            let verified =
                HannDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&beacons))
                    .expect("HANN verify_bytes must succeed");
            assert_eq!(verified, desc);
            assert_eq!(engine.last_epoch(), epoch);
        }
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn hann_rejects_invalid_profile_epochs_thresholds_and_latency_slo() {
        let mut engine = test_engine();
        assert_eq!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_hann_node(0, 1)]),
            Err(HannError::UnknownProfile(0xBBBB))
        );
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY, 1, &[]),
            Err(HannError::EmptyOccultationBeaconSet)
        );

        let mut low_track = vec![make_test_hann_node(0, 1), make_test_hann_node(1, 1)];
        low_track[1].occultation_tracking_ppm = MIN_HANN_OCCULTATION_TRACKING_PPM - 1;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY, 1, &low_track),
            Err(HannError::ThresholdBelowMinimum {
                index: 1,
                field: "occultation_tracking_ppm",
                value: MIN_HANN_OCCULTATION_TRACKING_PPM - 1,
                minimum: MIN_HANN_OCCULTATION_TRACKING_PPM,
            })
        );

        let mut high_ang = vec![make_test_hann_node(0, 1)];
        high_ang[0].angular_fix_residual_nrad = 1_401;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY, 1, &high_ang),
            Err(HannError::BeaconOutOfBounds {
                index: 0,
                field: "angular_fix_residual_nrad",
                value: 1_401,
            })
        );

        let good = vec![make_test_hann_node(0, 1)];
        let batch = engine
            .step1_validate_nodes(PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY, 1, &good)
            .expect("valid step1 batch");
        assert_eq!(
            engine.step2_synthesize_descriptor(&batch, MAX_HANN_LATENCY_NS + 1),
            Err(HannError::LatencySloExceeded {
                latency_ns: MAX_HANN_LATENCY_NS + 1,
                max_ns: MAX_HANN_LATENCY_NS,
            })
        );

        engine
            .execute_and_latch(PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY, 2, &good, 215_000)
            .expect("epoch 2 latch succeeds");
        assert_eq!(
            engine.execute_and_latch(PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY, 2, &good, 215_000),
            Err(HannError::NonMonotonicEpoch {
                last_epoch: 2,
                provided_epoch: 2,
            })
        );
    }

    #[test]
    fn hann_merkle_root_handles_single_odd_even_empty_and_order() {
        assert_eq!(
            derive_merkle_root_hann(&[]),
            blake3_hash(b"HANN-EMPTY-MERKLE")
        );
        let single = vec![make_test_hann_node(0, 3)];
        let single_root = derive_merkle_root_hann(&single);
        assert_eq!(single_root, single[0].leaf_hash());

        let odd3: Vec<HannOccultationNavNode> =
            (0..3).map(|idx| make_test_hann_node(idx, 3)).collect();
        let odd5: Vec<HannOccultationNavNode> =
            (0..5).map(|idx| make_test_hann_node(idx, 3)).collect();
        let even8: Vec<HannOccultationNavNode> =
            (0..8).map(|idx| make_test_hann_node(idx, 3)).collect();
        let r_odd_1 = derive_merkle_root_hann(&odd5);
        let r_odd_2 = derive_merkle_root_hann(&odd5);
        assert_eq!(r_odd_1, r_odd_2);
        assert_ne!(derive_merkle_root_hann(&odd3), r_odd_1);
        assert_ne!(r_odd_1, derive_merkle_root_hann(&even8));

        let mut swapped = vec![make_test_hann_node(0, 3), make_test_hann_node(1, 3)];
        let r_orig = derive_merkle_root_hann(&swapped);
        swapped.swap(0, 1);
        assert_ne!(r_orig, derive_merkle_root_hann(&swapped));
    }

    #[test]
    fn hann_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hann_node(0, 1);
        n.occultation_tracking_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY, 1, &[n]),
            Err(HannError::BeaconOutOfBounds {
                field: "occultation_tracking_ppm",
                ..
            })
        ));

        let mut n = make_test_hann_node(0, 1);
        n.ephemeris_handoff_fidelity_ppm = MIN_HANN_EPHEMERIS_HANDOFF_FIDELITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HannError::ThresholdBelowMinimum {
                field: "ephemeris_handoff_fidelity_ppm",
                ..
            })
        ));
        n.ephemeris_handoff_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HannError::BeaconOutOfBounds {
                field: "ephemeris_handoff_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_hann_node(0, 1);
        n.nav_beacon_margin_db_x100 = MIN_HANN_NAV_BEACON_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HannError::ThresholdBelowMinimum {
                field: "nav_beacon_margin_db_x100",
                ..
            })
        ));
        n.nav_beacon_margin_db_x100 = 5_801;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HannError::BeaconOutOfBounds {
                field: "nav_beacon_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hann_node(0, 1);
        n.srp_trim_stability_ppm = MIN_HANN_SRP_TRIM_STABILITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HannError::ThresholdBelowMinimum {
                field: "srp_trim_stability_ppm",
                ..
            })
        ));
        n.srp_trim_stability_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HannError::BeaconOutOfBounds {
                field: "srp_trim_stability_ppm",
                ..
            })
        ));

        let mut n = make_test_hann_node(0, 1);
        n.angular_fix_residual_nrad = 4;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY, 1, &[n]),
            Err(HannError::BeaconOutOfBounds {
                field: "angular_fix_residual_nrad",
                ..
            })
        ));

        let mut n = make_test_hann_node(0, 1);
        n.heliocentric_clock_drift_ppb = 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HannError::BeaconOutOfBounds {
                field: "heliocentric_clock_drift_ppb",
                ..
            })
        ));
        n.heliocentric_clock_drift_ppb = 1_601;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_SOLAR_SAIL_HELIOCENTRIC_RELAY,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HannError::BeaconOutOfBounds {
                field: "heliocentric_clock_drift_ppb",
                ..
            })
        ));

        let beacons = vec![make_test_hann_node(0, 1), make_test_hann_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_GRAVITY_ASSIST_OCCULTATION_FIX, 1, &beacons, 270_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANN");
        assert_eq!(wire[4], HANN_WIRE_VERSION);
        assert_eq!(wire[5], HANN_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_GRAVITY_ASSIST_OCCULTATION_FIX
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
        assert_eq!(&wire[112..144], &desc.beacon_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HannDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_beacons must succeed"),
            desc
        );
    }

    #[test]
    fn hann_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HannOccultationNavNode {
            beacon_id: 1,
            occultation_tracking_ppm: MIN_HANN_OCCULTATION_TRACKING_PPM,
            ephemeris_handoff_fidelity_ppm: MIN_HANN_EPHEMERIS_HANDOFF_FIDELITY_PPM,
            nav_beacon_margin_db_x100: MIN_HANN_NAV_BEACON_MARGIN_DB_X100,
            srp_trim_stability_ppm: MIN_HANN_SRP_TRIM_STABILITY_PPM,
            angular_fix_residual_nrad: 5,
            heliocentric_clock_drift_ppb: 2,
            ephemeris_nav_digest: blake3_hash(b"MIN-BEACON"),
        };
        let max_node = HannOccultationNavNode {
            beacon_id: 2,
            occultation_tracking_ppm: 1_000_000,
            ephemeris_handoff_fidelity_ppm: 1_000_000,
            nav_beacon_margin_db_x100: 5_800,
            srp_trim_stability_ppm: 1_000_000,
            angular_fix_residual_nrad: 1_400,
            heliocentric_clock_drift_ppb: 1_600,
            ephemeris_nav_digest: blake3_hash(b"MAX-BEACON"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_OPTICAL_PULSAR_EPHEMERIS_SYNC,
                1,
                &[min_node, max_node],
                MAX_HANN_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_occultation_tracking_ppm, 997_500);
        assert_eq!(desc.mean_ephemeris_handoff_fidelity_ppm, 998_000);
        assert_eq!(desc.mean_nav_beacon_margin_db_x100, 3_850);
        assert_eq!(desc.mean_srp_trim_stability_ppm, 997_000);
        assert_eq!(desc.mean_angular_fix_residual_nrad, 702);
        assert_eq!(desc.mean_heliocentric_clock_drift_ppb, 801);
        assert_eq!(desc.execution_latency_ns, MAX_HANN_LATENCY_NS);
    }
}
