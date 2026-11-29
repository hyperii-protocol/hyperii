#![forbid(unsafe_code)]

//! Stage 330 (`HANL` — ADR-561 / CONF-312 / Chapter 314):
//! Trans-Atmospheric Coherent Space-to-Ground Continuous-Variable Topological Anyonic
//! Inter-Planetary Autonomous Cislunar Libration-Orbit Relay & Optical Trunk Routing
//! Fabric.
//!
//! Enforces strict monotonic epoch progression, deterministic recursive `.div_ceil(2)`
//! Merkle aggregation across cislunar relay hops, a fixed 240-byte zero-padding
//! `#[repr(C)]` wire descriptor (`HANL`), keyed BLAKE3 authentication bound to
//! `HYPERII-V3-HANL-CISLUNAR-RELAY-V1`, and a 10.00 ms SLO.

use core::fmt;

use hyperii_crypto::{blake3_hash, blake3_keyed_hash};

/// 4-byte wire magic header for Stage 330 (`HANL`).
pub const HANL_MAGIC: [u8; 4] = [0x48, 0x41, 0x4E, 0x4C];
/// Wire protocol version for Stage 330 descriptors.
pub const HANL_WIRE_VERSION: u8 = 1;
/// Total serialized byte length of [`HanlDescriptor`].
pub const HANL_DESCRIPTOR_BYTES: usize = 240;

/// Bitmask flags enforced on Stage 330 descriptors.
pub const HANL_FLAG_LIBRATION_ORBIT_LOCKED: u8 = 0x01;
pub const HANL_FLAG_TRUNK_ROUTING_ACTIVE: u8 = 0x02;
pub const HANL_FLAG_EARTH_MOON_DOD_SYNCED: u8 = 0x04;
pub const HANL_FLAG_PQ_AUTHENTICATED: u8 = 0x08;
pub const HANL_DEFAULT_FLAGS: u8 = HANL_FLAG_LIBRATION_ORBIT_LOCKED
    | HANL_FLAG_TRUNK_ROUTING_ACTIVE
    | HANL_FLAG_EARTH_MOON_DOD_SYNCED
    | HANL_FLAG_PQ_AUTHENTICATED;

/// Supported cislunar libration-orbit relay & optical trunk routing profiles.
pub const PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK: u16 = 0x0201;
pub const PROFILE_CISLUNAR_DUAL_HOP_RELAY_MESH: u16 = 0x0202;
pub const PROFILE_LUNAR_SOUTH_POLE_COHERENT_FEEDER: u16 = 0x0203;

/// Maximum permitted cislunar relay fabric execution latency (10.00 ms).
pub const MAX_HANL_LATENCY_NS: u64 = 10_000_000;
/// Minimum required optical trunk transmission fidelity (0.995000 = 995,000 ppm).
pub const MIN_HANL_TRUNK_FIDELITY_PPM: u32 = 995_000;
/// Minimum required EML-1/EML-2 libration stationkeeping accuracy (0.994000 = 994,000 ppm).
pub const MIN_HANL_STATIONKEEPING_PPM: u32 = 994_000;
/// Minimum required cislunar optical link margin (17.00 dB = 1,700 x100).
pub const MIN_HANL_LINK_MARGIN_DB_X100: u32 = 1_700;
/// Minimum required Earth-Moon relay handoff continuity (0.996000 = 996,000 ppm).
pub const MIN_HANL_HANDOFF_CONTINUITY_PPM: u32 = 996_000;

/// Cryptographic domain separation string for Stage 330 keyed MACs.
pub const HANL_DOMAIN_CONTEXT: &str = "HYPERII-V3-HANL-CISLUNAR-RELAY-V1";

/// Error variants surfaced by Stage 330 cislunar relay synthesis and verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HanlError {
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
    EmptyCislunarRelaySet,
    RelayOutOfBounds {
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

impl fmt::Display for HanlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "invalid HANL byte length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid HANL magic header: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported HANL wire version: {v}"),
            Self::InvalidFlags(fl) => write!(f, "invalid HANL header flags: 0x{fl:02x}"),
            Self::UnknownProfile(p) => write!(f, "unknown HANL cislunar relay profile: 0x{p:04x}"),
            Self::NonMonotonicEpoch {
                last_epoch,
                provided_epoch,
            } => write!(
                f,
                "non-monotonic HANL epoch: last={last_epoch}, provided={provided_epoch}"
            ),
            Self::EmptyCislunarRelaySet => write!(f, "empty HANL cislunar relay node set"),
            Self::RelayOutOfBounds {
                index,
                field,
                value,
            } => write!(
                f,
                "HANL relay {index} field '{field}' out of bounds: {value}"
            ),
            Self::ThresholdBelowMinimum {
                index,
                field,
                value,
                minimum,
            } => write!(
                f,
                "HANL relay {index} field '{field}' below minimum: {value} < {minimum}"
            ),
            Self::LatencySloExceeded { latency_ns, max_ns } => {
                write!(
                    f,
                    "HANL latency SLO exceeded: {latency_ns} ns > {max_ns} ns"
                )
            }
            Self::InvalidMerkleRoot => write!(f, "HANL Merkle root verification failed"),
            Self::InvalidTelemetryDigest => {
                write!(f, "HANL telemetry digest verification failed")
            }
            Self::InvalidPostStateRoot => {
                write!(f, "HANL post-state root verification failed")
            }
            Self::InvalidMac => write!(f, "HANL keyed BLAKE3 MAC verification failed"),
        }
    }
}

impl std::error::Error for HanlError {}

/// Per-hop cislunar libration-orbit relay & optical trunk routing telemetry sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanlCislunarRelayNode {
    pub relay_id: u32,
    pub optical_trunk_fidelity_ppm: u32,
    pub libration_stationkeeping_ppm: u32,
    pub cislunar_link_margin_db_x100: u32,
    pub earth_moon_handoff_continuity_ppm: u32,
    pub orbital_propagation_rtt_ms: u32,
    pub residual_doppler_skew_ppb: u32,
    pub libration_ephemeris_digest: [u8; 32],
}

impl HanlCislunarRelayNode {
    /// Deterministic BLAKE3 leaf hash representing this cislunar relay hop.
    #[must_use]
    pub fn leaf_hash(&self) -> [u8; 32] {
        let mut buf = [0u8; 68];
        buf[0..8].copy_from_slice(b"HANLLEAF");
        buf[8..12].copy_from_slice(&self.relay_id.to_le_bytes());
        buf[12..16].copy_from_slice(&self.optical_trunk_fidelity_ppm.to_le_bytes());
        buf[16..20].copy_from_slice(&self.libration_stationkeeping_ppm.to_le_bytes());
        buf[20..24].copy_from_slice(&self.cislunar_link_margin_db_x100.to_le_bytes());
        buf[24..28].copy_from_slice(&self.earth_moon_handoff_continuity_ppm.to_le_bytes());
        buf[28..32].copy_from_slice(&self.orbital_propagation_rtt_ms.to_le_bytes());
        buf[32..36].copy_from_slice(&self.residual_doppler_skew_ppb.to_le_bytes());
        buf[36..68].copy_from_slice(&self.libration_ephemeris_digest);
        blake3_hash(&buf)
    }
}

/// Canonical 240-byte zero-padding `#[repr(C)]` wire descriptor for Stage 330 (`HANL`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HanlDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub flags: u8,
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_relays_count: u32,
    pub mean_optical_trunk_fidelity_ppm: u32,
    pub mean_libration_stationkeeping_ppm: u32,
    pub mean_cislunar_link_margin_db_x100: u32,
    pub mean_earth_moon_handoff_continuity_ppm: u32,
    pub mean_orbital_propagation_rtt_ms: u32,
    pub mean_residual_doppler_skew_ppb: u32,
    pub execution_latency_ns: u64,
    pub tx_master_hgei: [u8; 32],
    pub rx_target_hgei: [u8; 32],
    pub relay_merkle_root: [u8; 32],
    pub telemetry_digest: [u8; 32],
    pub latched_post_state_root: [u8; 32],
    pub keyed_blake3_mac: [u8; 32],
}

const _: () = assert!(core::mem::size_of::<HanlDescriptor>() == HANL_DESCRIPTOR_BYTES);

/// Validated cislunar relay hop batch summary produced by Step 1 before descriptor synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HanlValidatedBatch {
    pub profile_id: u16,
    pub epoch: u32,
    pub evaluated_relays_count: u32,
    pub mean_optical_trunk_fidelity_ppm: u32,
    pub mean_libration_stationkeeping_ppm: u32,
    pub mean_cislunar_link_margin_db_x100: u32,
    pub mean_earth_moon_handoff_continuity_ppm: u32,
    pub mean_orbital_propagation_rtt_ms: u32,
    pub mean_residual_doppler_skew_ppb: u32,
    pub relay_merkle_root: [u8; 32],
}

/// Validates whether a Stage 330 cislunar relay profile identifier is supported.
#[must_use]
pub const fn is_valid_hanl_profile(profile_id: u16) -> bool {
    matches!(
        profile_id,
        PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK
            | PROFILE_CISLUNAR_DUAL_HOP_RELAY_MESH
            | PROFILE_LUNAR_SOUTH_POLE_COHERENT_FEEDER
    )
}

/// Builds a deterministic `.div_ceil(2)` pairwise BLAKE3 Merkle root over cislunar relay hops.
#[must_use]
pub fn derive_merkle_root_hanl(relays: &[HanlCislunarRelayNode]) -> [u8; 32] {
    if relays.is_empty() {
        return blake3_hash(b"HANL-EMPTY-MERKLE");
    }

    let mut level: Vec<[u8; 32]> = relays
        .iter()
        .map(HanlCislunarRelayNode::leaf_hash)
        .collect();
    while level.len() > 1 {
        let next_len = level.len().div_ceil(2);
        let mut next_level = Vec::with_capacity(next_len);
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            let mut msg = [0u8; 72];
            msg[0..8].copy_from_slice(b"HANLNODE");
            msg[8..40].copy_from_slice(&left);
            msg[40..72].copy_from_slice(&right);
            next_level.push(blake3_hash(&msg));
        }
        level = next_level;
    }
    level[0]
}

/// Derives the domain-separated BLAKE3 telemetry digest over aggregated cislunar metrics.
#[must_use]
pub fn derive_telemetry_digest_hanl(
    profile_id: u16,
    epoch: u32,
    evaluated_relays_count: u32,
    means: [u32; 6],
    execution_latency_ns: u64,
    relay_merkle_root: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 86];
    buf[0..12].copy_from_slice(b"HANL-TELEM01");
    buf[12..14].copy_from_slice(&profile_id.to_le_bytes());
    buf[14..18].copy_from_slice(&epoch.to_le_bytes());
    buf[18..22].copy_from_slice(&evaluated_relays_count.to_le_bytes());
    for (idx, val) in means.iter().enumerate() {
        let start = 22 + idx * 4;
        buf[start..start + 4].copy_from_slice(&val.to_le_bytes());
    }
    buf[46..54].copy_from_slice(&execution_latency_ns.to_le_bytes());
    buf[54..86].copy_from_slice(relay_merkle_root);
    blake3_hash(&buf)
}

/// Derives the chained latched post-state BLAKE3 root for Stage 330 epochs.
#[must_use]
pub fn derive_post_state_root_hanl(
    prev_state_root: &[u8; 32],
    tx_master_hgei: &[u8; 32],
    rx_target_hgei: &[u8; 32],
    epoch: u32,
    relay_merkle_root: &[u8; 32],
    telemetry_digest: &[u8; 32],
) -> [u8; 32] {
    let mut buf = [0u8; 176];
    buf[0..12].copy_from_slice(b"HANL-STATE01");
    buf[12..44].copy_from_slice(prev_state_root);
    buf[44..76].copy_from_slice(tx_master_hgei);
    buf[76..108].copy_from_slice(rx_target_hgei);
    buf[108..112].copy_from_slice(&epoch.to_le_bytes());
    buf[112..144].copy_from_slice(relay_merkle_root);
    buf[144..176].copy_from_slice(telemetry_digest);
    blake3_hash(&buf)
}

/// Computes the Stage 330 keyed BLAKE3 MAC over header+body bytes (`[0..208]`).
#[must_use]
pub fn compute_hanl_mac(mac_key: &[u8; 32], payload_0_to_208: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(HANL_DOMAIN_CONTEXT.len() + 1 + payload_0_to_208.len());
    msg.extend_from_slice(HANL_DOMAIN_CONTEXT.as_bytes());
    msg.push(0x00);
    msg.extend_from_slice(payload_0_to_208);
    blake3_keyed_hash(mac_key, &msg)
}

impl HanlDescriptor {
    /// Serializes the Stage 330 descriptor into its canonical 240-byte little-endian frame.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; HANL_DESCRIPTOR_BYTES] {
        let mut out = [0u8; HANL_DESCRIPTOR_BYTES];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.flags;
        out[6..8].copy_from_slice(&self.profile_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        out[12..16].copy_from_slice(&self.evaluated_relays_count.to_le_bytes());
        out[16..20].copy_from_slice(&self.mean_optical_trunk_fidelity_ppm.to_le_bytes());
        out[20..24].copy_from_slice(&self.mean_libration_stationkeeping_ppm.to_le_bytes());
        out[24..28].copy_from_slice(&self.mean_cislunar_link_margin_db_x100.to_le_bytes());
        out[28..32].copy_from_slice(&self.mean_earth_moon_handoff_continuity_ppm.to_le_bytes());
        out[32..36].copy_from_slice(&self.mean_orbital_propagation_rtt_ms.to_le_bytes());
        out[36..40].copy_from_slice(&self.mean_residual_doppler_skew_ppb.to_le_bytes());
        out[40..48].copy_from_slice(&self.execution_latency_ns.to_le_bytes());
        out[48..80].copy_from_slice(&self.tx_master_hgei);
        out[80..112].copy_from_slice(&self.rx_target_hgei);
        out[112..144].copy_from_slice(&self.relay_merkle_root);
        out[144..176].copy_from_slice(&self.telemetry_digest);
        out[176..208].copy_from_slice(&self.latched_post_state_root);
        out[208..240].copy_from_slice(&self.keyed_blake3_mac);
        out
    }

    /// Parses a raw 240-byte slice without verifying cryptographic tags.
    pub fn from_bytes_unchecked(bytes: &[u8]) -> Result<Self, HanlError> {
        if bytes.len() != HANL_DESCRIPTOR_BYTES {
            return Err(HanlError::InvalidLength {
                expected: HANL_DESCRIPTOR_BYTES,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let flags = bytes[5];
        let profile_id = u16::from_le_bytes([bytes[6], bytes[7]]);
        let epoch = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let evaluated_relays_count =
            u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let mean_optical_trunk_fidelity_ppm =
            u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let mean_libration_stationkeeping_ppm =
            u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        let mean_cislunar_link_margin_db_x100 =
            u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let mean_earth_moon_handoff_continuity_ppm =
            u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        let mean_orbital_propagation_rtt_ms =
            u32::from_le_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);
        let mean_residual_doppler_skew_ppb =
            u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let execution_latency_ns = u64::from_le_bytes([
            bytes[40], bytes[41], bytes[42], bytes[43], bytes[44], bytes[45], bytes[46], bytes[47],
        ]);

        let mut tx_master_hgei = [0u8; 32];
        tx_master_hgei.copy_from_slice(&bytes[48..80]);
        let mut rx_target_hgei = [0u8; 32];
        rx_target_hgei.copy_from_slice(&bytes[80..112]);
        let mut relay_merkle_root = [0u8; 32];
        relay_merkle_root.copy_from_slice(&bytes[112..144]);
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
            evaluated_relays_count,
            mean_optical_trunk_fidelity_ppm,
            mean_libration_stationkeeping_ppm,
            mean_cislunar_link_margin_db_x100,
            mean_earth_moon_handoff_continuity_ppm,
            mean_orbital_propagation_rtt_ms,
            mean_residual_doppler_skew_ppb,
            execution_latency_ns,
            tx_master_hgei,
            rx_target_hgei,
            relay_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac,
        })
    }

    /// Parses and cryptographically verifies a 240-byte Stage 330 wire frame.
    pub fn verify_bytes(
        bytes: &[u8],
        mac_key: &[u8; 32],
        prev_state_root: &[u8; 32],
        expected_relays: Option<&[HanlCislunarRelayNode]>,
    ) -> Result<Self, HanlError> {
        let desc = Self::from_bytes_unchecked(bytes)?;

        if desc.magic != HANL_MAGIC {
            return Err(HanlError::InvalidMagic(desc.magic));
        }
        if desc.version != HANL_WIRE_VERSION {
            return Err(HanlError::UnsupportedVersion(desc.version));
        }
        if desc.flags != HANL_DEFAULT_FLAGS {
            return Err(HanlError::InvalidFlags(desc.flags));
        }
        if !is_valid_hanl_profile(desc.profile_id) {
            return Err(HanlError::UnknownProfile(desc.profile_id));
        }
        if desc.evaluated_relays_count == 0 {
            return Err(HanlError::EmptyCislunarRelaySet);
        }
        if desc.execution_latency_ns > MAX_HANL_LATENCY_NS {
            return Err(HanlError::LatencySloExceeded {
                latency_ns: desc.execution_latency_ns,
                max_ns: MAX_HANL_LATENCY_NS,
            });
        }

        if let Some(relays) = expected_relays {
            if relays.len() != desc.evaluated_relays_count as usize {
                return Err(HanlError::InvalidMerkleRoot);
            }
            let expected_merkle = derive_merkle_root_hanl(relays);
            if desc.relay_merkle_root != expected_merkle {
                return Err(HanlError::InvalidMerkleRoot);
            }
        }

        let expected_telemetry = derive_telemetry_digest_hanl(
            desc.profile_id,
            desc.epoch,
            desc.evaluated_relays_count,
            [
                desc.mean_optical_trunk_fidelity_ppm,
                desc.mean_libration_stationkeeping_ppm,
                desc.mean_cislunar_link_margin_db_x100,
                desc.mean_earth_moon_handoff_continuity_ppm,
                desc.mean_orbital_propagation_rtt_ms,
                desc.mean_residual_doppler_skew_ppb,
            ],
            desc.execution_latency_ns,
            &desc.relay_merkle_root,
        );
        if desc.telemetry_digest != expected_telemetry {
            return Err(HanlError::InvalidTelemetryDigest);
        }

        let expected_post_state = derive_post_state_root_hanl(
            prev_state_root,
            &desc.tx_master_hgei,
            &desc.rx_target_hgei,
            desc.epoch,
            &desc.relay_merkle_root,
            &desc.telemetry_digest,
        );
        if desc.latched_post_state_root != expected_post_state {
            return Err(HanlError::InvalidPostStateRoot);
        }

        let expected_mac = compute_hanl_mac(mac_key, &bytes[0..208]);
        if desc.keyed_blake3_mac != expected_mac {
            return Err(HanlError::InvalidMac);
        }

        Ok(desc)
    }
}

/// Canonical 3-step state machine for Stage 330 (`HANL`).
#[derive(Debug, Clone)]
pub struct HanlCislunarRelayEngine {
    mac_key: [u8; 32],
    tx_master_hgei: [u8; 32],
    rx_target_hgei: [u8; 32],
    last_epoch: u32,
    last_state_root: [u8; 32],
    total_latched_operations: u64,
}

impl HanlCislunarRelayEngine {
    /// Creates a new Stage 330 engine initialized at genesis epoch 0.
    #[must_use]
    pub fn new(mac_key: [u8; 32], tx_master_hgei: [u8; 32], rx_target_hgei: [u8; 32]) -> Self {
        let mut init_buf = [0u8; 76];
        init_buf[0..12].copy_from_slice(b"HANL-GENESIS");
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

    /// Step 1: Validate profile, monotonic epoch, and cislunar relay thresholds.
    pub fn step1_validate_nodes(
        &self,
        profile_id: u16,
        epoch: u32,
        relays: &[HanlCislunarRelayNode],
    ) -> Result<HanlValidatedBatch, HanlError> {
        if !is_valid_hanl_profile(profile_id) {
            return Err(HanlError::UnknownProfile(profile_id));
        }
        if epoch <= self.last_epoch {
            return Err(HanlError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: epoch,
            });
        }
        if relays.is_empty() {
            return Err(HanlError::EmptyCislunarRelaySet);
        }

        let mut sum_trunk: u64 = 0;
        let mut sum_station: u64 = 0;
        let mut sum_margin: u64 = 0;
        let mut sum_handoff: u64 = 0;
        let mut sum_rtt: u64 = 0;
        let mut sum_doppler: u64 = 0;

        for (index, r) in relays.iter().enumerate() {
            check_hanl_bound(
                index,
                "optical_trunk_fidelity_ppm",
                r.optical_trunk_fidelity_ppm,
                MIN_HANL_TRUNK_FIDELITY_PPM,
                1_000_000,
            )?;
            check_hanl_bound(
                index,
                "libration_stationkeeping_ppm",
                r.libration_stationkeeping_ppm,
                MIN_HANL_STATIONKEEPING_PPM,
                1_000_000,
            )?;
            check_hanl_bound(
                index,
                "cislunar_link_margin_db_x100",
                r.cislunar_link_margin_db_x100,
                MIN_HANL_LINK_MARGIN_DB_X100,
                5_500,
            )?;
            check_hanl_bound(
                index,
                "earth_moon_handoff_continuity_ppm",
                r.earth_moon_handoff_continuity_ppm,
                MIN_HANL_HANDOFF_CONTINUITY_PPM,
                1_000_000,
            )?;
            if !(2_200..=3_100).contains(&r.orbital_propagation_rtt_ms) {
                return Err(HanlError::RelayOutOfBounds {
                    index,
                    field: "orbital_propagation_rtt_ms",
                    value: r.orbital_propagation_rtt_ms,
                });
            }
            if !(10..=2_500).contains(&r.residual_doppler_skew_ppb) {
                return Err(HanlError::RelayOutOfBounds {
                    index,
                    field: "residual_doppler_skew_ppb",
                    value: r.residual_doppler_skew_ppb,
                });
            }

            sum_trunk += u64::from(r.optical_trunk_fidelity_ppm);
            sum_station += u64::from(r.libration_stationkeeping_ppm);
            sum_margin += u64::from(r.cislunar_link_margin_db_x100);
            sum_handoff += u64::from(r.earth_moon_handoff_continuity_ppm);
            sum_rtt += u64::from(r.orbital_propagation_rtt_ms);
            sum_doppler += u64::from(r.residual_doppler_skew_ppb);
        }

        let count = relays.len() as u64;
        Ok(HanlValidatedBatch {
            profile_id,
            epoch,
            evaluated_relays_count: relays.len() as u32,
            mean_optical_trunk_fidelity_ppm: (sum_trunk / count) as u32,
            mean_libration_stationkeeping_ppm: (sum_station / count) as u32,
            mean_cislunar_link_margin_db_x100: (sum_margin / count) as u32,
            mean_earth_moon_handoff_continuity_ppm: (sum_handoff / count) as u32,
            mean_orbital_propagation_rtt_ms: (sum_rtt / count) as u32,
            mean_residual_doppler_skew_ppb: (sum_doppler / count) as u32,
            relay_merkle_root: derive_merkle_root_hanl(relays),
        })
    }

    /// Step 2: Enforce 10 ms latency SLO and synthesize a MAC-signed 240B descriptor.
    pub fn step2_synthesize_descriptor(
        &self,
        batch: &HanlValidatedBatch,
        execution_latency_ns: u64,
    ) -> Result<HanlDescriptor, HanlError> {
        if execution_latency_ns > MAX_HANL_LATENCY_NS {
            return Err(HanlError::LatencySloExceeded {
                latency_ns: execution_latency_ns,
                max_ns: MAX_HANL_LATENCY_NS,
            });
        }

        let telemetry_digest = derive_telemetry_digest_hanl(
            batch.profile_id,
            batch.epoch,
            batch.evaluated_relays_count,
            [
                batch.mean_optical_trunk_fidelity_ppm,
                batch.mean_libration_stationkeeping_ppm,
                batch.mean_cislunar_link_margin_db_x100,
                batch.mean_earth_moon_handoff_continuity_ppm,
                batch.mean_orbital_propagation_rtt_ms,
                batch.mean_residual_doppler_skew_ppb,
            ],
            execution_latency_ns,
            &batch.relay_merkle_root,
        );

        let latched_post_state_root = derive_post_state_root_hanl(
            &self.last_state_root,
            &self.tx_master_hgei,
            &self.rx_target_hgei,
            batch.epoch,
            &batch.relay_merkle_root,
            &telemetry_digest,
        );

        let mut desc = HanlDescriptor {
            magic: HANL_MAGIC,
            version: HANL_WIRE_VERSION,
            flags: HANL_DEFAULT_FLAGS,
            profile_id: batch.profile_id,
            epoch: batch.epoch,
            evaluated_relays_count: batch.evaluated_relays_count,
            mean_optical_trunk_fidelity_ppm: batch.mean_optical_trunk_fidelity_ppm,
            mean_libration_stationkeeping_ppm: batch.mean_libration_stationkeeping_ppm,
            mean_cislunar_link_margin_db_x100: batch.mean_cislunar_link_margin_db_x100,
            mean_earth_moon_handoff_continuity_ppm: batch.mean_earth_moon_handoff_continuity_ppm,
            mean_orbital_propagation_rtt_ms: batch.mean_orbital_propagation_rtt_ms,
            mean_residual_doppler_skew_ppb: batch.mean_residual_doppler_skew_ppb,
            execution_latency_ns,
            tx_master_hgei: self.tx_master_hgei,
            rx_target_hgei: self.rx_target_hgei,
            relay_merkle_root: batch.relay_merkle_root,
            telemetry_digest,
            latched_post_state_root,
            keyed_blake3_mac: [0u8; 32],
        };

        let raw_before_mac = desc.to_bytes();
        desc.keyed_blake3_mac = compute_hanl_mac(&self.mac_key, &raw_before_mac[0..208]);
        Ok(desc)
    }

    /// Step 3: Re-verify serialized frame and commit atomic monotonic epoch state latch.
    pub fn step3_verify_and_latch(
        &mut self,
        descriptor: &HanlDescriptor,
        relays: &[HanlCislunarRelayNode],
    ) -> Result<[u8; HANL_DESCRIPTOR_BYTES], HanlError> {
        if descriptor.epoch <= self.last_epoch {
            return Err(HanlError::NonMonotonicEpoch {
                last_epoch: self.last_epoch,
                provided_epoch: descriptor.epoch,
            });
        }

        let wire = descriptor.to_bytes();
        let verified = HanlDescriptor::verify_bytes(
            &wire,
            &self.mac_key,
            &self.last_state_root,
            Some(relays),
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
        relays: &[HanlCislunarRelayNode],
        execution_latency_ns: u64,
    ) -> Result<(HanlDescriptor, [u8; HANL_DESCRIPTOR_BYTES]), HanlError> {
        let batch = self.step1_validate_nodes(profile_id, epoch, relays)?;
        let desc = self.step2_synthesize_descriptor(&batch, execution_latency_ns)?;
        let wire = self.step3_verify_and_latch(&desc, relays)?;
        Ok((desc, wire))
    }
}

fn check_hanl_bound(
    index: usize,
    field: &'static str,
    value: u32,
    minimum: u32,
    maximum: u32,
) -> Result<(), HanlError> {
    if value < minimum {
        return Err(HanlError::ThresholdBelowMinimum {
            index,
            field,
            value,
            minimum,
        });
    }
    if value > maximum {
        return Err(HanlError::RelayOutOfBounds {
            index,
            field,
            value,
        });
    }
    Ok(())
}

/// Deterministic Stage 330 cislunar relay node fixture for tests and CLI certification.
#[must_use]
pub fn make_test_hanl_node(index: u32, epoch: u32) -> HanlCislunarRelayNode {
    let mut seed = [0u8; 16];
    seed[0..8].copy_from_slice(b"HANLRLY0");
    seed[8..12].copy_from_slice(&index.to_le_bytes());
    seed[12..16].copy_from_slice(&epoch.to_le_bytes());
    HanlCislunarRelayNode {
        relay_id: 34_000 + index,
        optical_trunk_fidelity_ppm: 997_400 + (index % 5) * 390,
        libration_stationkeeping_ppm: 996_800 + (index % 6) * 410,
        cislunar_link_margin_db_x100: 2_450 + (index % 7) * 210,
        earth_moon_handoff_continuity_ppm: 997_900 + (index % 4) * 380,
        orbital_propagation_rtt_ms: 2_520 + (index % 6) * 45,
        residual_doppler_skew_ppb: 135 + (index % 7) * 75,
        libration_ephemeris_digest: blake3_hash(&seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_engine() -> HanlCislunarRelayEngine {
        HanlCislunarRelayEngine::new(
            blake3_hash(b"HANL-UNIT-MAC-KEY"),
            blake3_hash(b"HANL-UNIT-TX-HGEI"),
            blake3_hash(b"HANL-UNIT-RX-HGEI"),
        )
    }

    #[test]
    fn hanl_three_step_lifecycle_and_epoch_chain() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();
        let profiles = [
            PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK,
            PROFILE_CISLUNAR_DUAL_HOP_RELAY_MESH,
            PROFILE_LUNAR_SOUTH_POLE_COHERENT_FEEDER,
        ];

        for (i, profile) in profiles.iter().enumerate() {
            let epoch = (i + 1) as u32;
            let prev_root = engine.last_state_root();
            let relays: Vec<HanlCislunarRelayNode> =
                (0..4).map(|idx| make_test_hanl_node(idx, epoch)).collect();
            let (desc, wire) = engine
                .execute_and_latch(*profile, epoch, &relays, 285_000)
                .expect("HANL lifecycle must succeed");
            assert_eq!(desc.magic, HANL_MAGIC);
            assert_eq!(desc.version, HANL_WIRE_VERSION);
            assert_eq!(desc.flags, HANL_DEFAULT_FLAGS);
            assert_eq!(desc.epoch, epoch);
            assert_ne!(desc.latched_post_state_root, genesis);
            assert!(desc.execution_latency_ns <= MAX_HANL_LATENCY_NS);

            let verified =
                HanlDescriptor::verify_bytes(&wire, &engine.mac_key(), &prev_root, Some(&relays))
                    .expect("HANL verify_bytes must succeed");
            assert_eq!(verified, desc);
            assert_eq!(engine.last_epoch(), epoch);
        }
        assert_eq!(engine.total_latched_operations(), 3);
    }

    #[test]
    fn hanl_rejects_invalid_profile_epochs_thresholds_and_latency_slo() {
        let mut engine = test_engine();
        assert_eq!(
            engine.step1_validate_nodes(0xBBBB, 1, &[make_test_hanl_node(0, 1)]),
            Err(HanlError::UnknownProfile(0xBBBB))
        );
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK, 1, &[]),
            Err(HanlError::EmptyCislunarRelaySet)
        );

        let mut low_trunk = vec![make_test_hanl_node(0, 1), make_test_hanl_node(1, 1)];
        low_trunk[1].optical_trunk_fidelity_ppm = MIN_HANL_TRUNK_FIDELITY_PPM - 1;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK, 1, &low_trunk),
            Err(HanlError::ThresholdBelowMinimum {
                index: 1,
                field: "optical_trunk_fidelity_ppm",
                value: MIN_HANL_TRUNK_FIDELITY_PPM - 1,
                minimum: MIN_HANL_TRUNK_FIDELITY_PPM,
            })
        );

        let mut bad_rtt = vec![make_test_hanl_node(0, 1)];
        bad_rtt[0].orbital_propagation_rtt_ms = 3_101;
        assert_eq!(
            engine.step1_validate_nodes(PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK, 1, &bad_rtt),
            Err(HanlError::RelayOutOfBounds {
                index: 0,
                field: "orbital_propagation_rtt_ms",
                value: 3_101,
            })
        );

        let good = vec![make_test_hanl_node(0, 1)];
        let batch = engine
            .step1_validate_nodes(PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK, 1, &good)
            .expect("valid step1 batch");
        assert_eq!(
            engine.step2_synthesize_descriptor(&batch, MAX_HANL_LATENCY_NS + 1),
            Err(HanlError::LatencySloExceeded {
                latency_ns: MAX_HANL_LATENCY_NS + 1,
                max_ns: MAX_HANL_LATENCY_NS,
            })
        );

        engine
            .execute_and_latch(PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK, 2, &good, 215_000)
            .expect("epoch 2 latch succeeds");
        assert_eq!(
            engine.execute_and_latch(PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK, 2, &good, 215_000),
            Err(HanlError::NonMonotonicEpoch {
                last_epoch: 2,
                provided_epoch: 2,
            })
        );
    }

    #[test]
    fn hanl_merkle_root_handles_single_odd_even_empty_and_order() {
        assert_eq!(
            derive_merkle_root_hanl(&[]),
            blake3_hash(b"HANL-EMPTY-MERKLE")
        );
        let single = vec![make_test_hanl_node(0, 3)];
        let single_root = derive_merkle_root_hanl(&single);
        assert_eq!(single_root, single[0].leaf_hash());

        let odd: Vec<HanlCislunarRelayNode> =
            (0..5).map(|idx| make_test_hanl_node(idx, 3)).collect();
        let even: Vec<HanlCislunarRelayNode> =
            (0..8).map(|idx| make_test_hanl_node(idx, 3)).collect();
        let r_odd_1 = derive_merkle_root_hanl(&odd);
        let r_odd_2 = derive_merkle_root_hanl(&odd);
        let r_even = derive_merkle_root_hanl(&even);
        assert_eq!(r_odd_1, r_odd_2);
        assert_ne!(r_odd_1, r_even);

        let mut swapped = vec![make_test_hanl_node(0, 3), make_test_hanl_node(1, 3)];
        let r_orig = derive_merkle_root_hanl(&swapped);
        swapped.swap(0, 1);
        assert_ne!(r_orig, derive_merkle_root_hanl(&swapped));
    }

    #[test]
    fn hanl_exhaustive_all_fields_bounds_and_wire_offset_layout() {
        let mut engine = test_engine();
        let genesis = engine.last_state_root();

        let mut n = make_test_hanl_node(0, 1);
        n.optical_trunk_fidelity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK, 1, &[n]),
            Err(HanlError::RelayOutOfBounds {
                field: "optical_trunk_fidelity_ppm",
                ..
            })
        ));

        let mut n = make_test_hanl_node(0, 1);
        n.libration_stationkeeping_ppm = MIN_HANL_STATIONKEEPING_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanlError::ThresholdBelowMinimum {
                field: "libration_stationkeeping_ppm",
                ..
            })
        ));
        n.libration_stationkeeping_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanlError::RelayOutOfBounds {
                field: "libration_stationkeeping_ppm",
                ..
            })
        ));

        let mut n = make_test_hanl_node(0, 1);
        n.cislunar_link_margin_db_x100 = MIN_HANL_LINK_MARGIN_DB_X100 - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanlError::ThresholdBelowMinimum {
                field: "cislunar_link_margin_db_x100",
                ..
            })
        ));
        n.cislunar_link_margin_db_x100 = 5_501;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanlError::RelayOutOfBounds {
                field: "cislunar_link_margin_db_x100",
                ..
            })
        ));

        let mut n = make_test_hanl_node(0, 1);
        n.earth_moon_handoff_continuity_ppm = MIN_HANL_HANDOFF_CONTINUITY_PPM - 1;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanlError::ThresholdBelowMinimum {
                field: "earth_moon_handoff_continuity_ppm",
                ..
            })
        ));
        n.earth_moon_handoff_continuity_ppm = 1_000_001;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanlError::RelayOutOfBounds {
                field: "earth_moon_handoff_continuity_ppm",
                ..
            })
        ));

        let mut n = make_test_hanl_node(0, 1);
        n.orbital_propagation_rtt_ms = 2_199;
        assert!(matches!(
            engine.step1_validate_nodes(PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK, 1, &[n]),
            Err(HanlError::RelayOutOfBounds {
                field: "orbital_propagation_rtt_ms",
                ..
            })
        ));

        let mut n = make_test_hanl_node(0, 1);
        n.residual_doppler_skew_ppb = 9;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanlError::RelayOutOfBounds {
                field: "residual_doppler_skew_ppb",
                ..
            })
        ));
        n.residual_doppler_skew_ppb = 2_501;
        assert!(matches!(
            engine.step1_validate_nodes(
                PROFILE_EML2_HALO_ORBIT_OPTICAL_TRUNK,
                1,
                core::slice::from_ref(&n)
            ),
            Err(HanlError::RelayOutOfBounds {
                field: "residual_doppler_skew_ppb",
                ..
            })
        ));

        let relays = vec![make_test_hanl_node(0, 1), make_test_hanl_node(1, 1)];
        let (desc, wire) = engine
            .execute_and_latch(PROFILE_CISLUNAR_DUAL_HOP_RELAY_MESH, 1, &relays, 270_000)
            .expect("valid latch");
        assert_eq!(&wire[0..4], b"HANL");
        assert_eq!(wire[4], HANL_WIRE_VERSION);
        assert_eq!(wire[5], HANL_DEFAULT_FLAGS);
        assert_eq!(
            u16::from_le_bytes([wire[6], wire[7]]),
            PROFILE_CISLUNAR_DUAL_HOP_RELAY_MESH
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
        assert_eq!(&wire[112..144], &desc.relay_merkle_root);
        assert_eq!(&wire[144..176], &desc.telemetry_digest);
        assert_eq!(&wire[176..208], &desc.latched_post_state_root);
        assert_eq!(&wire[208..240], &desc.keyed_blake3_mac);
        assert_eq!(
            HanlDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, None)
                .expect("verify_bytes without expected_relays must succeed"),
            desc
        );
    }

    #[test]
    fn hanl_exact_boundary_acceptance_and_mean_aggregation() {
        let mut engine = test_engine();
        let min_node = HanlCislunarRelayNode {
            relay_id: 1,
            optical_trunk_fidelity_ppm: MIN_HANL_TRUNK_FIDELITY_PPM,
            libration_stationkeeping_ppm: MIN_HANL_STATIONKEEPING_PPM,
            cislunar_link_margin_db_x100: MIN_HANL_LINK_MARGIN_DB_X100,
            earth_moon_handoff_continuity_ppm: MIN_HANL_HANDOFF_CONTINUITY_PPM,
            orbital_propagation_rtt_ms: 2_200,
            residual_doppler_skew_ppb: 10,
            libration_ephemeris_digest: blake3_hash(b"MIN-RELAY"),
        };
        let max_node = HanlCislunarRelayNode {
            relay_id: 2,
            optical_trunk_fidelity_ppm: 1_000_000,
            libration_stationkeeping_ppm: 1_000_000,
            cislunar_link_margin_db_x100: 5_500,
            earth_moon_handoff_continuity_ppm: 1_000_000,
            orbital_propagation_rtt_ms: 3_100,
            residual_doppler_skew_ppb: 2_500,
            libration_ephemeris_digest: blake3_hash(b"MAX-RELAY"),
        };

        let (desc, _) = engine
            .execute_and_latch(
                PROFILE_LUNAR_SOUTH_POLE_COHERENT_FEEDER,
                1,
                &[min_node, max_node],
                MAX_HANL_LATENCY_NS,
            )
            .expect("exact min/max boundaries and SLO ceiling must be accepted");

        assert_eq!(desc.mean_optical_trunk_fidelity_ppm, 997_500);
        assert_eq!(desc.mean_libration_stationkeeping_ppm, 997_000);
        assert_eq!(desc.mean_cislunar_link_margin_db_x100, 3_600);
        assert_eq!(desc.mean_earth_moon_handoff_continuity_ppm, 998_000);
        assert_eq!(desc.mean_orbital_propagation_rtt_ms, 2_650);
        assert_eq!(desc.mean_residual_doppler_skew_ppb, 1_255);
        assert_eq!(desc.execution_latency_ns, MAX_HANL_LATENCY_NS);
    }
}
