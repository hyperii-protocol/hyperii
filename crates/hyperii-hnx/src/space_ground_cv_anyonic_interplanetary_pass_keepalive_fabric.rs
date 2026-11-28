#![forbid(unsafe_code)]

//! Stage 328 (`HANK` — ADR-559 / CONF-310 / Chapter 312):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Orbital Pass Handshake, Pre-Pass Slew Acquisition &
//! Multi-Station Keep-Alive Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across deep-space keep-alive stations, a fixed 240-byte
//! zero-padding `#[repr(C)]` wire descriptor (`HANK`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-HANK-PASS-KEEPALIVE-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 328 (`HANK`).
pub const HANK_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x4B];
/// Wire protocol version for Stage 328 descriptors.
pub const HANK_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HankDescriptor`].
pub const HANK_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 328 descriptors.
pub const HANK_FLAG_PREPASS_SLEW_LOCKED: u8 = 0x01;
pub const HANK_FLAG_KEEPALIVE_QUORUM_ACTIVE: u8 = 0x02;
pub const HANK_FLAG_EPHEMERIS_HANDSHAKE_SYNCED: u8 = 0x04;
pub const HANK_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANK_DEFAULT_FLAGS: u8 = HANK_FLAG_PREPASS_SLEW_LOCKED
    | HANK_FLAG_KEEPALIVE_QUORUM_ACTIVE
    | HANK_FLAG_EPHEMERIS_HANDSHAKE_SYNCED
    | HANK_FLAG_PQ_AUTHENTICATED;

/// Supported orbital pass handshake & multi-station keep-alive profiles.
pub const PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE: u16 = 0x0201;
pub const PROFILE_MULTI_STATION_KEEPALIVE_QUORUM: u16 = 0x0202;
pub const PROFILE_CONTINUOUS_HORIZON_HANDOFF_LOCK: u16 = 0x0203;

/// Maximum permitted pass keep-alive fabric execution latency (10.00 ms).
pub const MAX_HANK_LATENCY_NS: u64 = 10_000_000;
/// Minimum required pre-pass slew acquisition readiness (0.995000 = 995,000 ppm).
pub const MIN_HANK_SLEW_READINESS_PPM: u32 = 995_000;
/// Minimum required multi-station keep-alive quorum continuity (0.996000 = 996,000 ppm).
pub const MIN_HANK_KEEPALIVE_QUORUM_PPM: u32 = 996_000;
/// Minimum required orbital handshake link margin (16.00 dB = 1,600 x100).
pub const MIN_HANK_HANDSHAKE_MARGIN_DB_X100: u32 = 1_600;
/// Minimum required ephemeris handshake synchronization fidelity (0.994000 = 994,000 ppm).
pub const MIN_HANK_EPHEMERIS_SYNC_PPM: u32 = 994_000;

/// Cryptographic domain separation string for Stage 328 keyed MACs.
pub const HANK_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANK-PASS-KEEPALIVE-V1";

/// Error variants surfaced by Stage 328 orbital pass keep-alive synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HankError {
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
    EmptyPassStationSet,
    StationOutOfBounds {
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

impl fmt::Display for HankError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANK byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANK magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANK wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANK header flags: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANK pass keep-alive profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANK epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyPassStationSet => write!(f, "empty HANK pass station set"),
            Self::StationOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANK station {index} field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANK station {index} field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANK latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANK Merkle root verification failed"),
            Self::InvalidTelemetryDigest => {
                write!(f, "HANK telemetry digest verification failed")
            }
            Self::InvalidPostStateRoot => {
                write!(f, "HANK post-state root verification failed")
            }
            Self::InvalidMac => write!(f, "HANK keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for HankError {}

/// Per-station orbital pass handshake & multi-station keep-alive telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HankPassKeepaliveNode {
    pub station_id: u32,
    pub prepass_slew_readiness_ppm: u32,
    pub keepalive_quorum_continuity_ppm: u32,
    pub handshake_link_margin_db_x100: u32,
    pub ephemeris_sync_fidelity_ppm: u32,
    pub horizon_acquisition_window_ms: u32,
    pub roundtrip_keepalive_jitter_us: u32,
    pub pass_keepalive_schedule_digest: [u8; 32],
}

impl HankPassKeepaliveNode {
    /// Deterministic BLAKE3 leaf hash representing this pass keep-alive station.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANKLEAF");
        buf[8..12].copy_from_slice(&self.station_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.prepass_slew_readiness_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.keepalive_quorum_continuity_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.handshake_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.ephemeris_sync_fidelity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.horizon_acquisition_window_ms.to_le_bytes());
        buf[32..36].copy_from_slice(&self.roundtrip_keepalive_jitter_us.to_le_bytes());
        buf[36..68].copy_from_slice(&self.pass_keepalive_schedule_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 328 (`HANK`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HankDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_stations_count: u32,
    pub mean_prepass_slew_readiness_ppm: u32,
    pub mean_keepalive_quorum_continuity_ppm: u32,
    pub mean_handshake_link_margin_db_x100: u32,
    pub mean_ephemeris_sync_fidelity_ppm: u32,
    pub mean_horizon_acquisition_window_ms: u32,
    pub mean_roundtrip_keepalive_jitter_us: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub pass_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HankDescriptor>() == HANK_DESCRIPTOR_BYTES);

/// Validated pass keep-alive station batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HankValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_stations_count: u32,
    pub mean_prepass_slew_readiness_ppm: u32,
    pub mean_keepalive_quorum_continuity_ppm: u32,
    pub mean_handshake_link_margin_db_x100: u32,
    pub mean_ephemeris_sync_fidelity_ppm: u32,
    pub mean_horizon_acquisition_window_ms: u32,
    pub mean_roundtrip_keepalive_jitter_us: u32,
    pub pass_merkle_root: [u8; 32],
}

/// Validates whether a Stage 328 pass keep-alive profile identifier is supported.
#[must_use]
pub const fn is_valid_hank_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE
            | PROFILE_MULTI_STATION_KEEPALIVE_QUORUM
            | PROFILE_CONTINUOUS_HORIZON_HANDOFF_LOCK
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over pass keep-alive stations.
#[must_use]
pub fn derive_merkle_root_hank(stations: &[HankPassKeepaliveNode]) -> [u8; 32] {
    if stations.is_empty() {
        return blake3_hash(b"HANK-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = stations
        .iter()
        .map(HankPassKeepaliveNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut msg = [0u8; 72];
            msg[0..8].copy_from_slice(b"HANKNODE");
            msg[8..40].copy_from_slice(&left);
            msg[40..72].copy_from_slice(&right);
            next_level.push(blake3_hash(&msg));
        }
        level = next_level;
    }
    level[0]
}

/// Derives the domain-separated BLAKE3 telemetry digest over aggregated pass keep-alive metrics.
#[must_use]
pub fn derive_telemetry_digest_hank(
    profile_id: u16,
    epoch: u32,
    evaluated_stations_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    pass_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 86];
    buf[0..12].copy_from_slice(b"HANK-TELEM01");
    buf[12..14].copy_from_slice(&profile_id.to_le_bytes());
    buf[14..18].copy_from_slice(&epoch.to_le_bytes());
    buf[18..22].copy_from_slice(&evaluated_stations_count.to_le_bytes());
    for (idx, val) in means.iter().enumerate() {
        let start = 22 + idx * 4;
        buf[start..start + 4].copy_from_slice(&val.to_le_bytes());
    }
    buf[46..54].copy_from_slice(&execution_latency_ns.to_le_bytes());
    buf[54..86].copy_from_slice(pass_merkle_root);
    blake3_hash(&buf)
}

/// Derives the chained latched post-state BLAKE3 root for Stage 328 epochs.
#[must_use]
pub fn derive_post_state_root_hank(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    pass_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 176];
    buf[0..12].copy_from_slice(b"HANK-STATE01");
    buf[12..44].copy_from_slice(prev_state_root);
    buf[44..76].copy_from_slice(tx_master_hgei);
    buf[76..108].copy_from_slice(rx_target_hgei);
    buf[108..112].copy_from_slice(&epoch.to_le_bytes());
    buf[112..144].copy_from_slice(pass_merkle_root);
    buf[144..176].copy_from_slice(telemetry_digest);
    blake3_hash(&buf)
}

/// Computes the Stage 328 keyed BLAKE3 MAC over header+body bytes (`[0..208]`).
#[must_use]
pub fn compute_hank_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(HANK_DOMAIN_CONTEXT.len() + 1 + payload_0_to_208.len());
    msg.extend_from_slice(HANK_DOMAIN_CONTEXT.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &msg)
}

impl HankDescriptor {
    /// Serializes the Stage 328 descriptor into its canonical 240-byte little-endian frame.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANK_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANK_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_stations_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_prepass_slew_readiness_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_keepalive_quorum_continuity_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_handshake_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_ephemeris_sync_fidelity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_horizon_acquisition_window_ms.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_roundtrip_keepalive_jitter_us.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.pass_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a raw 240-byte slice without verifying cryptographic tags.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HankError> {
        if bytes.len() != HANK_DESCRIPTOR_BYTES {
            return Err(HankError::InvalidLength {
                expected: HANK_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_stations_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_prepass_slew_readiness_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_keepalive_quorum_continuity_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_handshake_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_ephemeris_sync_fidelity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_horizon_acquisition_window_ms =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_roundtrip_keepalive_jitter_us =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut pass_merkle_root = [0u8; 32];
        pass_merkle_root.copy_from_slice(&bytes[112..144]);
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
            evaluated_stations_count,
            mean_prepass_slew_readiness_ppm,
            mean_keepalive_quorum_continuity_ppm,
            mean_handshake_link_margin_db_x100,
            mean_ephemeris_sync_fidelity_ppm,
            mean_horizon_acquisition_window_ms,
            mean_roundtrip_keepalive_jitter_us,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            pass_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 328 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_stations: Option<&[HankPassKeepaliveNode]>,
    ) -> Result<Self, HankError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANK_MAGIC {
            return Err(HankError::InvalidMagic(desc.magic));
        }
        if desc.version != HANK_WIRE_VERSION {
            return Err(HankError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANK_DEFAULT_FLAGS {
            return Err(HankError::InvalidFlags(desc.flags));
        }
        if !is_valid_hank_profile(desc.profile_id) {
            return Err(HankError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_stations_count == 0 {
            return Err(HankError::EmptyPassStationSet);
        }
        if desc.execution_latency_ns > MAX_HANK_LATENCY_NS {
            return Err(HankError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANK_LATENCY_NS,
            });
        }

        if let Some(stations) = expected_stations {
            if stations.len() != desc.evaluated_stations_count as usize {
                return Err(HankError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hank(stations);
            if desc.pass_merkle_root != expected_merkle {
                return Err(HankError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hank(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_stations_count,
            [
                desc.mean_prepass_slew_readiness_ppm,
                desc.mean_keepalive_quorum_continuity_ppm,
                desc.mean_handshake_link_margin_db_x100,
                desc.mean_ephemeris_sync_fidelity_ppm,
                desc.mean_horizon_acquisition_window_ms,
                desc.mean_roundtrip_keepalive_jitter_us,
            ],
            desc.execution_latency_ns,
            &desc.pass_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HankError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hank(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.pass_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HankError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hank_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HankError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Canonical 3-step state machine for Stage 328 (`HANK`).
#[derive(Debug, Clone)]
pub struct HankPassKeepaliveEngine {
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
}

impl HankPassKeepaliveEngine {
    /// Creates a new Stage 328 engine initialized at genesis epoch 0.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        let mut init_buf = [0u8; 76];
        init_buf[0..12].copy_from_slice(b"HANK-GENESIS");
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

    /// Step 1: Validate profile, monotonic epoch, and pass keep-alive station thresholds.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        stations: &[HankPassKeepaliveNode],
    ) -> Result<HankValidatedBatch, HankError> {
        if !is_valid_hank_profile(profile_id) {
            return Err(HankError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HankError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if stations.is_empty() {
            return Err(HankError::EmptyPassStationSet);
        }

        let mut sum_slew: u64 = 0;
        let mut sum_quorum: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_ephem: u64 = 0;
        let mut sum_win: u64 = 0;
        let mut sum_jitter: u64 = 0;

        for (index, st) in stations.iter().enumerate() {
            check_hank_bound(
                index,
                "prepass_slew_readiness_ppm",
                st.prepass_slew_readiness_ppm,
                MIN_HANK_SLEW_READINESS_PPM,
                1_000_000,
            )?;
            check_hank_bound(
                index,
                "keepalive_quorum_continuity_ppm",
                st.keepalive_quorum_continuity_ppm,
                MIN_HANK_KEEPALIVE_QUORUM_PPM,
                1_000_000,
            )?;
            check_hank_bound(
                index,
                "handshake_link_margin_db_x100",
                st.handshake_link_margin_db_x100,
                MIN_HANK_HANDSHAKE_MARGIN_DB_X100,
                5_000,
            )?;
            check_hank_bound(
                index,
                "ephemeris_sync_fidelity_ppm",
                st.ephemeris_sync_fidelity_ppm,
                MIN_HANK_EPHEMERIS_SYNC_PPM,
                1_000_000,
            )?;
            if !(100..=15_000).contains(&st.horizon_acquisition_window_ms) {
                return Err(HankError::StationOutOfBounds {
                    index,
                    field: "horizon_acquisition_window_ms",
                    value: st.horizon_acquisition_window_ms,
                });
            }
            if !(10..=2_500).contains(&st.roundtrip_keepalive_jitter_us) {
                return Err(HankError::StationOutOfBounds {
                    index,
                    field: "roundtrip_keepalive_jitter_us",
                    value: st.roundtrip_keepalive_jitter_us,
                });
            }

            sum_slew += u64::from(st.prepass_slew_readiness_ppm);
            sum_quorum += u64::from(st.keepalive_quorum_continuity_ppm);
            sum_margin += u64::from(st.handshake_link_margin_db_x100);
            sum_ephem += u64::from(st.ephemeris_sync_fidelity_ppm);
            sum_win += u64::from(st.horizon_acquisition_window_ms);
            sum_jitter += u64::from(st.roundtrip_keepalive_jitter_us);
        }

        let count = stations.len() as u64;
        Ok(HankValidatedBatch {
            profile_id,
            epoch,
            evaluated_stations_count: stations.len() as u32,
            mean_prepass_slew_readiness_ppm: (sum_slew / count) as u32,
            mean_keepalive_quorum_continuity_ppm: (sum_quorum / count) as u32,
            mean_handshake_link_margin_db_x100: (sum_margin / count) as u32,
            mean_ephemeris_sync_fidelity_ppm: (sum_ephem / count) as u32,
            mean_horizon_acquisition_window_ms: (sum_win / count) as u32,
            mean_roundtrip_keepalive_jitter_us: (sum_jitter / count) as u32,
            pass_merkle_root: derive_merkle_root_hank(stations),
        })
    }

    /// Step 2: Enforce 10 ms latency SLO and synthesize a MAC-signed 240B descriptor.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HankValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HankDescriptor, HankError> {
        if execution_latency_ns > MAX_HANK_LATENCY_NS {
            return Err(HankError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANK_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hank(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_stations_count,
            [
                batch.mean_prepass_slew_readiness_ppm,
                batch.mean_keepalive_quorum_continuity_ppm,
                batch.mean_handshake_link_margin_db_x100,
                batch.mean_ephemeris_sync_fidelity_ppm,
                batch.mean_horizon_acquisition_window_ms,
                batch.mean_roundtrip_keepalive_jitter_us,
            ],
            execution_latency_ns,
            &batch.pass_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hank(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.pass_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HankDescriptor {
            magic: HANK_MAGIC,
            version: HANK_WIRE_VERSION,
            flags: HANK_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_stations_count: batch.evaluated_stations_count,
            mean_prepass_slew_readiness_ppm: batch.mean_prepass_slew_readiness_ppm,
            mean_keepalive_quorum_continuity_ppm: batch.mean_keepalive_quorum_continuity_ppm,
            mean_handshake_link_margin_db_x100: batch.mean_handshake_link_margin_db_x100,
            mean_ephemeris_sync_fidelity_ppm: batch.mean_ephemeris_sync_fidelity_ppm,
            mean_horizon_acquisition_window_ms: batch.mean_horizon_acquisition_window_ms,
            mean_roundtrip_keepalive_jitter_us: batch.mean_roundtrip_keepalive_jitter_us,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            pass_merkle_root: batch.pass_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_before_mac = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hank_mac(&self.mac_key, &raw_before_mac[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verify serialized frame and commit atomic monotonic epoch state latch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HankDescriptor,
        stations: &[HankPassKeepaliveNode],
    ) -> Result<[u8; HANK_DESCRIPTOR_BYTES], HankError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HankError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = HankDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(stations),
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
        stations: &[HankPassKeepaliveNode],
        execution_latency_ns: u64,
    ) -> Result<(HankDescriptor, [u8; HANK_DESCRIPTOR_BYTES]), HankError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, stations)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, stations)?;
        Ok((desc, wire))
    }
}

fn check_hank_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    maximum: u32,
) -> Result<(), HankError> {
    if value < minimum {
        return Err(HankError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    if value > maximum {
        return Err(HankError::StationOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

/// Deterministic Stage 328 orbital pass keep-alive station fixture for tests and CLI certification.
#[must_use]
pub fn make_test_hank_node(index: u32, epoch: u32) -> HankPassKeepaliveNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANKSTTN");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HankPassKeepaliveNode {
        station_id: 30_000 + index,
        prepass_slew_readiness_ppm: 997_300 + (index % 5) * 420,
        keepalive_quorum_continuity_ppm: 997_800 + (index % 4) * 400,
        handshake_link_margin_db_x100: 2_350 + (index % 7) * 190,
        ephemeris_sync_fidelity_ppm: 996_900 + (index % 6) * 380,
        horizon_acquisition_window_ms: 1_200 + (index % 6) * 450,
        roundtrip_keepalive_jitter_us: 145 + (index % 7) * 85,
        pass_keepalive_schedule_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HankPassKeepaliveEngine {
        HankPassKeepaliveEngine::new(
            blake3_hash(b"HANK-UNIT-MAC-KEY"),
            blake3_hash(b"HANK-UNIT-TX-HGEI"),
            blake3_hash(b"HANK-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hank_three_step_lifecycle_and_epoch_chain() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
            PROFILE_MULTI_STATION_KEEPALIVE_QUORUM,
            PROFILE_CONTINUOUS_HORIZON_HANDOFF_LOCK,
        ];

        for (i, profile) in profiles.iter().enumerate() {
            let epoch = (i + 1) as u32;
            let prev_root = engine.last_state_root();
            let stations: Vec<HankPassKeepaliveNode> =
                (0..4).map(|idx| make_test_hank_node(idx, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &stations, 275_000)
                .expect("HANK lifecycle must succeed");
            assert_eq!(desc.magic, HANK_MAGIC);
            assert_eq!(desc.version, HANK_WIRE_VERSION);
            assert_eq!(desc.flags, HANK_DEFAULT_FLAGS);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);
            assert!(desc.execution_latency_ns <= MAX_HANK_LATENCY_NS);

            let verified =
                HankDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&stations))
                    .expect("HANK verify_bytes must succeed");
            assert_eq!(verified, desc);
            assert_eq!(engine.last_epoch(), epoch);
        }
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn hank_rejects_invalid_profile_epochs_thresholds_and_latency_slo() {
        let mut engine = test_engine();
        assert_eq!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_hank_node(0, 1)]),
            Err(HankError::UnknownProfile(0xBBBB))
        );
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE, 1, &[]),
            Err(HankError::EmptyPassStationSet)
        );

        let mut low_slew = vec![make_test_hank_node(0, 1), make_test_hank_node(1, 1)];
        low_slew[1].prepass_slew_readiness_ppm = MIN_HANK_SLEW_READINESS_PPM - 1;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE, 1, &low_slew),
            Err(HankError::ThresholdBelowMinimum {
                index: 1,
                field: "prepass_slew_readiness_ppm",
                value: MIN_HANK_SLEW_READINESS_PPM - 1,
                minimum: MIN_HANK_SLEW_READINESS_PPM,
            })
        );

        let mut bad_win = vec![make_test_hank_node(0, 1)];
        bad_win[0].horizon_acquisition_window_ms = 15_001;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE, 1, &bad_win),
            Err(HankError::StationOutOfBounds {
                index: 0,
                field: "horizon_acquisition_window_ms",
                value: 15_001,
            })
        );

        let good = vec![make_test_hank_node(0, 1)];
        let batch = engine
            .step1_validate_nodes(PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE, 1, &good)
            .expect("valid step1 batch");
        assert_eq!(
            engine.step2_synthesize_descriptor(&batch, MAX_HANK_LATENCY_NS + 1),
            Err(HankError::LatencySloExceeded {
                latency_ns: MAX_HANK_LATENCY_NS + 1,
                max_ns: MAX_HANK_LATENCY_NS,
            })
        );

        engine
            .execute_and_latch(PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE, 2, &good, 210_000)
            .expect("epoch 2 latch succeeds");
        assert_eq!(
            engine.execute_and_latch(PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE, 2, &good, 210_000),
            Err(HankError::NonMonotonicEpoch {
                last_epoch: 2,
                provided_epoch: 2,
            })
        );
    }

    #[test]
    fn hank_merkle_root_handles_single_odd_even_empty_and_order() {
        assert_eq!(
            derive_merkle_root_hank(&[]),
            blake3_hash(b"HANK-EMPTY-MERKLE")
        );
        let single = vec![make_test_hank_node(0, 3)];
        let single_root = derive_merkle_root_hank(&single);
        assert_eq!(single_root, single[0].leaf_hash());

        let odd: Vec<HankPassKeepaliveNode> =
            (0..5).map(|idx| make_test_hank_node(idx, 3)).collect();
        let even: Vec<HankPassKeepaliveNode> =
            (0..8).map(|idx| make_test_hank_node(idx, 3)).collect();
        let r_odd_1 = derive_merkle_root_hank(&odd);
        let r_odd_2 = derive_merkle_root_hank(&odd);
        let r_even = derive_merkle_root_hank(&even);
        assert_eq!(r_odd_1, r_odd_2);
        assert_ne!(r_odd_1, r_even);

        let mut swapped = vec![make_test_hank_node(0, 3), make_test_hank_node(1, 3)];
        let r_orig = derive_merkle_root_hank(&swapped);
        swapped.swap(0, 1);
        assert_ne!(r_orig, derive_merkle_root_hank(&swapped));
    }

    #[test]
    fn hank_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hank_node(0, 1);
        n.prepass_slew_readiness_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE, 1, &[n]),
            Err(HankError::StationOutOfBounds {
                field: "prepass_slew_readiness_ppm",
                ..
            })
        ));

        let mut n = make_test_hank_node(0, 1);
        n.keepalive_quorum_continuity_ppm = MIN_HANK_KEEPALIVE_QUORUM_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HankError::ThresholdBelowMinimum {
                field: "keepalive_quorum_continuity_ppm",
                ..
            })
        ));
        n.keepalive_quorum_continuity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HankError::StationOutOfBounds {
                field: "keepalive_quorum_continuity_ppm",
                ..
            })
        ));

        let mut n = make_test_hank_node(0, 1);
        n.handshake_link_margin_db_x100 = MIN_HANK_HANDSHAKE_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HankError::ThresholdBelowMinimum {
                field: "handshake_link_margin_db_x100",
                ..
            })
        ));
        n.handshake_link_margin_db_x100 = 5_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HankError::StationOutOfBounds {
                field: "handshake_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hank_node(0, 1);
        n.ephemeris_sync_fidelity_ppm = MIN_HANK_EPHEMERIS_SYNC_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HankError::ThresholdBelowMinimum {
                field: "ephemeris_sync_fidelity_ppm",
                ..
            })
        ));
        n.ephemeris_sync_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HankError::StationOutOfBounds {
                field: "ephemeris_sync_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_hank_node(0, 1);
        n.horizon_acquisition_window_ms = 99;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE, 1, &[n]),
            Err(HankError::StationOutOfBounds {
                field: "horizon_acquisition_window_ms",
                ..
            })
        ));

        let mut n = make_test_hank_node(0, 1);
        n.roundtrip_keepalive_jitter_us = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HankError::StationOutOfBounds {
                field: "roundtrip_keepalive_jitter_us",
                ..
            })
        ));
        n.roundtrip_keepalive_jitter_us = 2_501;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_ORBITAL_PREPASS_SLEW_HANDSHAKE,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HankError::StationOutOfBounds {
                field: "roundtrip_keepalive_jitter_us",
                ..
            })
        ));

        let stations = vec![make_test_hank_node(0, 1), make_test_hank_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(
                PROFILE_MULTI_STATION_KEEPALIVE_QUORUM,
                1,
                &stations,
                265_000,
            )
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANK");
        assert_eq!(wire[4], HANK_WIRE_VERSION);
        assert_eq!(wire[5], HANK_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_MULTI_STATION_KEEPALIVE_QUORUM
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
            265_000
        );
        assert_eq!(&wire[112..144], &desc.pass_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HankDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_stations must succeed"),
            desc
        );
    }
}
