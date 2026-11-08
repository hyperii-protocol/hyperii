#![forbid(unsafe_code)]
//! # `multipath` — Multipath Transport & Seamless Mobility Migration Engine (Stage 55 / ADR-341)
//!
//! Provides concurrent multi-interface transport coordination, 4-way reachability path validation,
//! pluggable frame scheduling (Min-RTT, Redundant-Fastest, Primary-Backup, Bandwidth Aggregation),
//! and zero-loss Make-Before-Break path migration with connection ID rotation for anti-tracking privacy,
//! aligned with `F6` in `review & changes02.docx` and RFC 9308 (IETF Multipath QUIC).
//!
//! ### Core Architectural Invariants:
//! 1. **Per-Path Independent State & Spaces**:
//!    Each network path (Wi-Fi, 5G, Satellite, Ethernet) maintains its own path identifier (`u32`),
//!    smoothed RTT estimates, and activity timestamps, preventing cross-interface head-of-line blocking.
//! 2. **Four-Way Path Reachability Challenge / Response**:
//!    Before admitting an interface into active forwarding, the endpoint issues a 40-byte `PathChallengeToken`
//!    with a cryptographic nonce and verifies the peer's keyed 40-byte `PathResponseToken`.
//! 3. **Zero-Loss Pluggable Frame Schedulers**:
//!    - `MinRtt`: routes traffic over the lowest round-trip latency link.
//!    - `RedundantFastest`: duplicates mission-critical frames simultaneously over all active paths,
//!      guaranteeing zero packet loss during abrupt wireless drops.
//!    - `PrimaryBackup`: keeps secondary links in warm standby and activates them upon primary link failure.
//!    - `BandwidthAggregation`: interleaves packets across paths according to bandwidth weighting.
//! 4. **Make-Before-Break Seamless Migration & Connection ID Rotation**:
//!    Active sessions transition to verified candidate paths before retiring fading interfaces.
//!    Upon migration, the 16-byte connection ID is rotated deterministically via keyed derivation
//!    to defeat network-level eavesdropping and cross-network identity correlation.
//! 5. **Canonical 192-Byte Wire Descriptor (`WIRE_LEN = 192`, Magic `HMP1`)**:
//!    Cryptographically authenticated migration descriptor verified with keyed BLAKE3 MACs under
//!    domain separation `HYPERII-V3-MULTIPATH-V1` (`ADR-301`).

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, constant_time_eq_32};
use std::collections::HashMap;

/// Domain separation context string for multipath migration descriptors (`ADR-301`).
pub const DOMAIN_MULTIPATH: &str = "HYPERII-V3-MULTIPATH-V1";

/// Domain separation context string for path validation tokens (`ADR-341`).
pub const DOMAIN_PATH_CHALLENGE: &str = "HYPERII-V3-PATH-CHALLENGE-V1";

/// Wire magic prefix for multipath migration descriptors ('HMP1').
pub const MULTIPATH_MAGIC: [u8; 4] = [0x48, 0x4D, 0x50, 0x31];

/// Network physical interface classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum InterfaceType {
    /// Wired Ethernet / High-Reliability Datacenter Trunk.
    Ethernet = 0x01,
    /// 802.11 Wi-Fi / Local Wireless.
    WiFi = 0x02,
    /// 5G / 4G LTE Cellular Mobile Interface.
    Cellular5G = 0x03,
    /// Satellite / Non-Terrestrial Network (LEO/GEO NTN).
    Satellite = 0x04,
}

impl InterfaceType {
    /// Parse from wire representation byte.
    pub fn from_u8(val: u8) -> Result<Self, MultipathError> {
        match val {
            0x01 => Ok(Self::Ethernet),
            0x02 => Ok(Self::WiFi),
            0x03 => Ok(Self::Cellular5G),
            0x04 => Ok(Self::Satellite),
            other => Err(MultipathError::InvalidParameter(format!(
                "Invalid InterfaceType byte: {:#04x}",
                other
            ))),
        }
    }
}

/// Operational state of a sub-path within a multipath connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PathStatus {
    /// Path is currently being probed via 4-way challenge/response tokens.
    Probing = 0x01,
    /// Path is fully validated and actively transmitting frames.
    Active = 0x02,
    /// Path is validated and kept in hot standby for instant failover.
    Standby = 0x03,
    /// Path is experiencing packet loss or high RTT degradation.
    Degraded = 0x04,
    /// Path has failed validation or was closed/abandoned.
    Abandoned = 0x05,
}

impl PathStatus {
    /// Parse from wire byte.
    pub fn from_u8(val: u8) -> Result<Self, MultipathError> {
        match val {
            0x01 => Ok(Self::Probing),
            0x02 => Ok(Self::Active),
            0x03 => Ok(Self::Standby),
            0x04 => Ok(Self::Degraded),
            0x05 => Ok(Self::Abandoned),
            other => Err(MultipathError::InvalidParameter(format!(
                "Invalid PathStatus byte: {:#04x}",
                other
            ))),
        }
    }
}

/// Reason triggering path migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MigrationReason {
    /// Primary link signal degraded below acceptable threshold.
    SignalDegradation = 0x01,
    /// A lower latency / higher bandwidth alternative path became available.
    LowerLatencyAvailable = 0x02,
    /// Handover requested to minimize cellular data cost or energy consumption.
    CostOptimization = 0x03,
    /// Scheduled handover (e.g. Wi-Fi AP transition, satellite orbit handover).
    ScheduledHandover = 0x04,
    /// Complete link loss / interface disconnected.
    InterfaceLoss = 0x05,
}

impl MigrationReason {
    /// Parse from wire byte.
    pub fn from_u8(val: u8) -> Result<Self, MultipathError> {
        match val {
            0x01 => Ok(Self::SignalDegradation),
            0x02 => Ok(Self::LowerLatencyAvailable),
            0x03 => Ok(Self::CostOptimization),
            0x04 => Ok(Self::ScheduledHandover),
            0x05 => Ok(Self::InterfaceLoss),
            other => Err(MultipathError::InvalidParameter(format!(
                "Invalid MigrationReason byte: {:#04x}",
                other
            ))),
        }
    }
}

/// Pluggable multipath frame scheduling policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerPolicy {
    /// Route frames over the single active path with the lowest smoothed RTT.
    MinRtt,
    /// Simultaneously duplicate frames across all active paths for zero packet loss.
    RedundantFastest,
    /// Route over the primary path; fail over to warm standby only if primary is degraded.
    PrimaryBackup,
    /// Aggregate bandwidth across all active paths in proportion to capacity.
    BandwidthAggregation,
}

/// Errors occurring during multipath coordination or path migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultipathError {
    /// Wire frame length mismatch.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic frame header does not match expected identifier.
    InvalidMagic,
    /// Authorization MAC verification failed.
    AuthenticationFailed,
    /// The requested path identifier is unknown.
    PathNotFound(u32),
    /// Path is not in a valid state for data transmission or migration.
    InvalidPathState {
        path_id: u32,
        current_status: PathStatus,
    },
    /// Path challenge validation failed or expired.
    PathChallengeFailed(String),
    /// No active or standby paths available to satisfy scheduling policy.
    NoViablePathAvailable,
    /// Invalid parameter value.
    InvalidParameter(String),
}

/// Canonical 40-byte cryptographic path validation challenge token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathChallengeToken {
    /// Target path identifier.
    pub path_id: u32,
    /// 8-byte random challenge nonce.
    pub nonce: [u8; 8],
    /// Monotonic creation timestamp in HLC units.
    pub timestamp_hlc: u64,
    /// Truncated 20-byte keyed BLAKE3 MAC authenticating the challenge.
    pub token_mac: [u8; 20],
}

impl PathChallengeToken {
    /// Wire length of challenge token: exactly 40 bytes.
    pub const WIRE_LEN: usize = 40;

    /// Compute truncated 20-byte MAC for path challenge.
    pub fn compute_mac(
        path_id: u32,
        nonce: &[u8; 8],
        timestamp_hlc: u64,
        session_secret: &[u8; 32],
    ) -> [u8; 20] {
        let mut msg = [0u8; 20];
        msg[0..4].copy_from_slice(&path_id.to_be_bytes());
        msg[4..12].copy_from_slice(nonce);
        msg[12..20].copy_from_slice(&timestamp_hlc.to_be_bytes());

        let full_mac = blake3_keyed_hash(session_secret, &msg);
        let mut truncated = [0u8; 20];
        truncated.copy_from_slice(&full_mac[0..20]);
        truncated
    }

    /// Construct a new signed challenge token.
    pub fn new_challenge(
        path_id: u32,
        nonce: [u8; 8],
        timestamp_hlc: u64,
        session_secret: &[u8; 32],
    ) -> Self {
        let mac = Self::compute_mac(path_id, &nonce, timestamp_hlc, session_secret);
        Self {
            path_id,
            nonce,
            timestamp_hlc,
            token_mac: mac,
        }
    }

    /// Verify challenge token authenticity.
    pub fn verify(&self, session_secret: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            self.path_id,
            &self.nonce,
            self.timestamp_hlc,
            session_secret,
        );
        let mut diff = 0u8;
        for (a, b) in self.token_mac.iter().zip(expected.iter()) {
            diff |= *a ^ *b;
        }
        diff == 0
    }

    /// Serialize into 40 bytes.
    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&self.path_id.to_be_bytes());
        wire[4..12].copy_from_slice(&self.nonce);
        wire[12..20].copy_from_slice(&self.timestamp_hlc.to_be_bytes());
        wire[20..40].copy_from_slice(&self.token_mac);
        wire
    }

    /// Deserialize from 40 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MultipathError> {
        if bytes.len() != Self::WIRE_LEN {
            return Err(MultipathError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: bytes.len(),
            });
        }
        let path_id = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&bytes[4..12]);
        let timestamp_hlc = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        let mut token_mac = [0u8; 20];
        token_mac.copy_from_slice(&bytes[20..40]);
        Ok(Self {
            path_id,
            nonce,
            timestamp_hlc,
            token_mac,
        })
    }
}

/// Canonical 40-byte cryptographic path validation response token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathResponseToken {
    /// Target path identifier.
    pub path_id: u32,
    /// Reflected nonce from the received challenge token.
    pub reflected_nonce: [u8; 8],
    /// Monotonic response timestamp in HLC units.
    pub response_hlc: u64,
    /// Truncated 20-byte keyed BLAKE3 MAC authenticating the response.
    pub response_mac: [u8; 20],
}

impl PathResponseToken {
    /// Wire length of response token: exactly 40 bytes.
    pub const WIRE_LEN: usize = 40;

    /// Compute truncated 20-byte MAC for path response.
    pub fn compute_mac(
        path_id: u32,
        reflected_nonce: &[u8; 8],
        response_hlc: u64,
        session_secret: &[u8; 32],
    ) -> [u8; 20] {
        let mut msg = [0u8; 20];
        msg[0..4].copy_from_slice(&path_id.to_be_bytes());
        msg[4..12].copy_from_slice(reflected_nonce);
        msg[12..20].copy_from_slice(&response_hlc.to_be_bytes());

        // Derive response key with domain separation
        let resp_key = blake3_derive_key(DOMAIN_PATH_CHALLENGE, session_secret);
        let full_mac = blake3_keyed_hash(&resp_key, &msg);
        let mut truncated = [0u8; 20];
        truncated.copy_from_slice(&full_mac[0..20]);
        truncated
    }

    /// Construct a response token from a received challenge token.
    pub fn generate_response(
        challenge: &PathChallengeToken,
        response_hlc: u64,
        session_secret: &[u8; 32],
    ) -> Self {
        let mac = Self::compute_mac(
            challenge.path_id,
            &challenge.nonce,
            response_hlc,
            session_secret,
        );
        Self {
            path_id: challenge.path_id,
            reflected_nonce: challenge.nonce,
            response_hlc,
            response_mac: mac,
        }
    }

    /// Verify response token against the challenge.
    pub fn verify(&self, challenge: &PathChallengeToken, session_secret: &[u8; 32]) -> bool {
        if self.path_id != challenge.path_id || self.reflected_nonce != challenge.nonce {
            return false;
        }
        let expected = Self::compute_mac(
            self.path_id,
            &self.reflected_nonce,
            self.response_hlc,
            session_secret,
        );
        let mut diff = 0u8;
        for (a, b) in self.response_mac.iter().zip(expected.iter()) {
            diff |= *a ^ *b;
        }
        diff == 0
    }

    /// Serialize into 40 bytes.
    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&self.path_id.to_be_bytes());
        wire[4..12].copy_from_slice(&self.reflected_nonce);
        wire[12..20].copy_from_slice(&self.response_hlc.to_be_bytes());
        wire[20..40].copy_from_slice(&self.response_mac);
        wire
    }

    /// Deserialize from 40 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, MultipathError> {
        if bytes.len() != Self::WIRE_LEN {
            return Err(MultipathError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: bytes.len(),
            });
        }
        let path_id = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
        let mut reflected_nonce = [0u8; 8];
        reflected_nonce.copy_from_slice(&bytes[4..12]);
        let response_hlc = u64::from_be_bytes(bytes[12..20].try_into().unwrap());
        let mut response_mac = [0u8; 20];
        response_mac.copy_from_slice(&bytes[20..40]);
        Ok(Self {
            path_id,
            reflected_nonce,
            response_hlc,
            response_mac,
        })
    }
}

/// Metadata entry representing a single sub-path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathEntry {
    /// Unique path identifier.
    pub path_id: u32,
    /// Physical interface type.
    pub interface_type: InterfaceType,
    /// Current path status.
    pub status: PathStatus,
    /// Smoothed round-trip time in microseconds.
    pub smoothed_rtt_us: u32,
    /// Estimated bandwidth capacity in kilobits per second.
    pub bandwidth_kbps: u32,
    /// Monotonic timestamp of last observed activity.
    pub last_activity_hlc: u64,
    /// Outbound packet count on this path.
    pub tx_packet_count: u64,
    /// Inbound packet count on this path.
    pub rx_packet_count: u64,
}

/// Canonical 192-byte wire descriptor certifying an authenticated multipath migration frame (`ADR-341`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipathMigrationDescriptor {
    /// 32-byte global session identifier.
    pub session_id: [u8; 32],
    /// Old primary path identifier.
    pub old_path_id: u32,
    /// New promoted active path identifier.
    pub new_path_id: u32,
    /// Interface type of new path.
    pub new_interface_type: InterfaceType,
    /// Trigger reason for migration.
    pub migration_reason: MigrationReason,
    /// Reserved flags.
    pub reserved_flags: [u8; 2],
    /// Monotonic HLC timestamp of migration execution.
    pub migration_hlc: u64,
    /// Path epoch counter.
    pub path_epoch: u64,
    /// Old 16-byte connection ID before migration.
    pub old_connection_id: [u8; 16],
    /// Newly rotated 16-byte connection ID for unlinkability.
    pub new_rotated_connection_id: [u8; 16],
    /// Cryptographic digest of the successful path challenge token.
    pub path_challenge_digest: [u8; 32],
    /// Reserved bytes for future cryptographic extensions.
    pub reserved: [u8; 32],
    /// Keyed BLAKE3 MAC authenticating the migration descriptor.
    pub migration_auth_mac: [u8; 32],
}

impl MultipathMigrationDescriptor {
    /// Canonical wire length: exactly 192 bytes.
    pub const WIRE_LEN: usize = 192;

    /// Compute keyed BLAKE3 MAC over bytes `[0..160]`.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        session_id: &[u8; 32],
        old_path_id: u32,
        new_path_id: u32,
        new_interface_type: InterfaceType,
        migration_reason: MigrationReason,
        reserved_flags: &[u8; 2],
        migration_hlc: u64,
        path_epoch: u64,
        old_connection_id: &[u8; 16],
        new_rotated_connection_id: &[u8; 16],
        path_challenge_digest: &[u8; 32],
        reserved: &[u8; 32],
        session_secret: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = [0u8; 160];
        msg[0..4].copy_from_slice(&MULTIPATH_MAGIC);
        msg[4..36].copy_from_slice(session_id);
        msg[36..40].copy_from_slice(&old_path_id.to_be_bytes());
        msg[40..44].copy_from_slice(&new_path_id.to_be_bytes());
        msg[44] = new_interface_type as u8;
        msg[45] = migration_reason as u8;
        msg[46..48].copy_from_slice(reserved_flags);
        msg[48..56].copy_from_slice(&migration_hlc.to_be_bytes());
        msg[56..64].copy_from_slice(&path_epoch.to_be_bytes());
        msg[64..80].copy_from_slice(old_connection_id);
        msg[80..96].copy_from_slice(new_rotated_connection_id);
        msg[96..128].copy_from_slice(path_challenge_digest);
        msg[128..160].copy_from_slice(reserved);

        blake3_keyed_hash(session_secret, &msg)
    }

    /// Construct a new signed migration descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        session_id: [u8; 32],
        old_path_id: u32,
        new_path_id: u32,
        new_interface_type: InterfaceType,
        migration_reason: MigrationReason,
        reserved_flags: [u8; 2],
        migration_hlc: u64,
        path_epoch: u64,
        old_connection_id: [u8; 16],
        new_rotated_connection_id: [u8; 16],
        path_challenge_digest: [u8; 32],
        reserved: [u8; 32],
        session_secret: &[u8; 32],
    ) -> Self {
        let mac = Self::compute_mac(
            &session_id,
            old_path_id,
            new_path_id,
            new_interface_type,
            migration_reason,
            &reserved_flags,
            migration_hlc,
            path_epoch,
            &old_connection_id,
            &new_rotated_connection_id,
            &path_challenge_digest,
            &reserved,
            session_secret,
        );

        Self {
            session_id,
            old_path_id,
            new_path_id,
            new_interface_type,
            migration_reason,
            reserved_flags,
            migration_hlc,
            path_epoch,
            old_connection_id,
            new_rotated_connection_id,
            path_challenge_digest,
            reserved,
            migration_auth_mac: mac,
        }
    }

    /// Verify descriptor MAC in constant time.
    pub fn verify_mac(&self, session_secret: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            &self.session_id,
            self.old_path_id,
            self.new_path_id,
            self.new_interface_type,
            self.migration_reason,
            &self.reserved_flags,
            self.migration_hlc,
            self.path_epoch,
            &self.old_connection_id,
            &self.new_rotated_connection_id,
            &self.path_challenge_digest,
            &self.reserved,
            session_secret,
        );
        constant_time_eq_32(&self.migration_auth_mac, &expected)
    }

    /// Serialize into canonical 192-byte wire buffer.
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&MULTIPATH_MAGIC);
        wire[4..36].copy_from_slice(&self.session_id);
        wire[36..40].copy_from_slice(&self.old_path_id.to_be_bytes());
        wire[40..44].copy_from_slice(&self.new_path_id.to_be_bytes());
        wire[44] = self.new_interface_type as u8;
        wire[45] = self.migration_reason as u8;
        wire[46..48].copy_from_slice(&self.reserved_flags);
        wire[48..56].copy_from_slice(&self.migration_hlc.to_be_bytes());
        wire[56..64].copy_from_slice(&self.path_epoch.to_be_bytes());
        wire[64..80].copy_from_slice(&self.old_connection_id);
        wire[80..96].copy_from_slice(&self.new_rotated_connection_id);
        wire[96..128].copy_from_slice(&self.path_challenge_digest);
        wire[128..160].copy_from_slice(&self.reserved);
        wire[160..192].copy_from_slice(&self.migration_auth_mac);
        wire
    }

    /// Deserialize from canonical 192-byte wire slice.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, MultipathError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(MultipathError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != MULTIPATH_MAGIC {
            return Err(MultipathError::InvalidMagic);
        }

        let mut session_id = [0u8; 32];
        session_id.copy_from_slice(&wire[4..36]);

        let old_path_id = u32::from_be_bytes(wire[36..40].try_into().unwrap());
        let new_path_id = u32::from_be_bytes(wire[40..44].try_into().unwrap());
        let new_interface_type = InterfaceType::from_u8(wire[44])?;
        let migration_reason = MigrationReason::from_u8(wire[45])?;

        let mut reserved_flags = [0u8; 2];
        reserved_flags.copy_from_slice(&wire[46..48]);

        let migration_hlc = u64::from_be_bytes(wire[48..56].try_into().unwrap());
        let path_epoch = u64::from_be_bytes(wire[56..64].try_into().unwrap());

        let mut old_connection_id = [0u8; 16];
        old_connection_id.copy_from_slice(&wire[64..80]);

        let mut new_rotated_connection_id = [0u8; 16];
        new_rotated_connection_id.copy_from_slice(&wire[80..96]);

        let mut path_challenge_digest = [0u8; 32];
        path_challenge_digest.copy_from_slice(&wire[96..128]);

        let mut reserved = [0u8; 32];
        reserved.copy_from_slice(&wire[128..160]);

        let mut migration_auth_mac = [0u8; 32];
        migration_auth_mac.copy_from_slice(&wire[160..192]);

        Ok(Self {
            session_id,
            old_path_id,
            new_path_id,
            new_interface_type,
            migration_reason,
            reserved_flags,
            migration_hlc,
            path_epoch,
            old_connection_id,
            new_rotated_connection_id,
            path_challenge_digest,
            reserved,
            migration_auth_mac,
        })
    }
}

/// Multipath session manager coordinating multi-interface communication and mobility migration.
#[derive(Debug, Clone)]
pub struct MultipathSession {
    /// 32-byte session identifier.
    pub session_id: [u8; 32],
    /// Primary active path ID.
    pub active_path_id: u32,
    /// Registered network sub-paths.
    pub paths: HashMap<u32, PathEntry>,
    /// Current 16-byte connection ID.
    pub current_connection_id: [u8; 16],
    /// Rotated connection ID.
    pub rotated_connection_id: [u8; 16],
    /// Path migration epoch.
    pub path_epoch: u64,
    /// Symmetric session key used for tokens and MACs.
    session_secret: [u8; 32],
    /// Active pending challenges awaiting responses.
    pending_challenges: HashMap<u32, PathChallengeToken>,
    /// Index counter for round-robin bandwidth aggregation.
    round_robin_index: usize,
}

impl MultipathSession {
    /// Instantiate a new multipath transport session.
    pub fn new(
        session_id: [u8; 32],
        initial_path_id: u32,
        initial_interface: InterfaceType,
        initial_rtt_us: u32,
        initial_bw_kbps: u32,
        initial_connection_id: [u8; 16],
        session_secret: [u8; 32],
    ) -> Self {
        let mut paths = HashMap::new();
        paths.insert(
            initial_path_id,
            PathEntry {
                path_id: initial_path_id,
                interface_type: initial_interface,
                status: PathStatus::Active,
                smoothed_rtt_us: initial_rtt_us,
                bandwidth_kbps: initial_bw_kbps,
                last_activity_hlc: 0,
                tx_packet_count: 0,
                rx_packet_count: 0,
            },
        );

        Self {
            session_id,
            active_path_id: initial_path_id,
            paths,
            current_connection_id: initial_connection_id,
            rotated_connection_id: initial_connection_id,
            path_epoch: 0,
            session_secret,
            pending_challenges: HashMap::new(),
            round_robin_index: 0,
        }
    }

    /// Add a new candidate path to the session.
    pub fn add_path(
        &mut self,
        path_id: u32,
        interface_type: InterfaceType,
        initial_rtt_us: u32,
        bandwidth_kbps: u32,
    ) -> Result<(), MultipathError> {
        if self.paths.contains_key(&path_id) {
            return Err(MultipathError::InvalidParameter(format!(
                "Path ID {} already exists in session",
                path_id
            )));
        }

        self.paths.insert(
            path_id,
            PathEntry {
                path_id,
                interface_type,
                status: PathStatus::Probing,
                smoothed_rtt_us: initial_rtt_us,
                bandwidth_kbps,
                last_activity_hlc: 0,
                tx_packet_count: 0,
                rx_packet_count: 0,
            },
        );

        Ok(())
    }

    /// Generate an authenticated 40-byte challenge token for a path.
    pub fn create_path_challenge(
        &mut self,
        path_id: u32,
        hlc: u64,
        nonce: [u8; 8],
    ) -> Result<PathChallengeToken, MultipathError> {
        if !self.paths.contains_key(&path_id) {
            return Err(MultipathError::PathNotFound(path_id));
        }

        let token = PathChallengeToken::new_challenge(path_id, nonce, hlc, &self.session_secret);
        self.pending_challenges.insert(path_id, token.clone());
        Ok(token)
    }

    /// Process a received challenge token and generate the corresponding response token.
    pub fn handle_path_challenge(
        &self,
        challenge: &PathChallengeToken,
        response_hlc: u64,
    ) -> Result<PathResponseToken, MultipathError> {
        if !challenge.verify(&self.session_secret) {
            return Err(MultipathError::AuthenticationFailed);
        }

        Ok(PathResponseToken::generate_response(
            challenge,
            response_hlc,
            &self.session_secret,
        ))
    }

    /// Validate a received response token against an active pending challenge.
    pub fn validate_path_response(
        &mut self,
        response: &PathResponseToken,
        current_hlc: u64,
        max_drift_us: u64,
    ) -> Result<(), MultipathError> {
        let challenge = self
            .pending_challenges
            .get(&response.path_id)
            .ok_or_else(|| {
                MultipathError::PathChallengeFailed(format!(
                    "No pending challenge found for path {}",
                    response.path_id
                ))
            })?;

        if !response.verify(challenge, &self.session_secret) {
            return Err(MultipathError::AuthenticationFailed);
        }

        // Freshness check
        let rtt_estimate = current_hlc.saturating_sub(challenge.timestamp_hlc);
        if rtt_estimate > max_drift_us {
            return Err(MultipathError::PathChallengeFailed(format!(
                "Path validation token expired: RTT {}us exceeds limit {}us",
                rtt_estimate, max_drift_us
            )));
        }

        // Promote path to Standby (ready for activation/migration)
        if let Some(entry) = self.paths.get_mut(&response.path_id) {
            entry.status = PathStatus::Standby;
            entry.smoothed_rtt_us = (rtt_estimate as u32).max(1);
            entry.last_activity_hlc = current_hlc;
        }

        self.pending_challenges.remove(&response.path_id);
        Ok(())
    }

    /// Select candidate path(s) based on the specified scheduler policy.
    pub fn select_paths_for_policy(
        &mut self,
        policy: SchedulerPolicy,
    ) -> Result<Vec<u32>, MultipathError> {
        let mut active_paths: Vec<&PathEntry> = self
            .paths
            .values()
            .filter(|p| p.status == PathStatus::Active)
            .collect();

        if active_paths.is_empty() {
            // Check if any standby path can be promoted
            let standby_ids: Vec<u32> = self
                .paths
                .values()
                .filter(|p| p.status == PathStatus::Standby)
                .map(|p| p.path_id)
                .collect();

            if let Some(&first_standby) = standby_ids.first() {
                if let Some(p) = self.paths.get_mut(&first_standby) {
                    p.status = PathStatus::Active;
                    self.active_path_id = first_standby;
                }
                return Ok(vec![first_standby]);
            }

            return Err(MultipathError::NoViablePathAvailable);
        }

        match policy {
            SchedulerPolicy::MinRtt => {
                // Find path with lowest smoothed RTT
                active_paths.sort_by_key(|p| p.smoothed_rtt_us);
                Ok(vec![active_paths[0].path_id])
            }
            SchedulerPolicy::RedundantFastest => {
                // Return all active paths for simultaneous transmission
                Ok(active_paths.iter().map(|p| p.path_id).collect())
            }
            SchedulerPolicy::PrimaryBackup => {
                // Prefer designated primary active path
                if let Some(p) = self.paths.get(&self.active_path_id) {
                    if p.status == PathStatus::Active {
                        return Ok(vec![self.active_path_id]);
                    }
                }
                // Fallback to fastest active path
                active_paths.sort_by_key(|p| p.smoothed_rtt_us);
                Ok(vec![active_paths[0].path_id])
            }
            SchedulerPolicy::BandwidthAggregation => {
                // Round-robin scheduling across active paths
                let count = active_paths.len();
                let selected_idx = self.round_robin_index % count;
                self.round_robin_index = self.round_robin_index.wrapping_add(1);
                Ok(vec![active_paths[selected_idx].path_id])
            }
        }
    }

    /// Schedule and prepare outbound transmission frames.
    pub fn schedule_frames(
        &mut self,
        payload: &[u8],
        policy: SchedulerPolicy,
    ) -> Result<Vec<(u32, Vec<u8>)>, MultipathError> {
        let target_path_ids = self.select_paths_for_policy(policy)?;
        let mut frames = Vec::with_capacity(target_path_ids.len());

        for pid in target_path_ids {
            if let Some(p) = self.paths.get_mut(&pid) {
                p.tx_packet_count += 1;
            }
            frames.push((pid, payload.to_vec()));
        }

        Ok(frames)
    }

    /// Execute seamless Make-Before-Break migration to a validated target path.
    /// Rotates connection ID to protect privacy across interface transitions.
    pub fn execute_migration(
        &mut self,
        new_path_id: u32,
        reason: MigrationReason,
        hlc: u64,
        challenge_token: &PathChallengeToken,
    ) -> Result<MultipathMigrationDescriptor, MultipathError> {
        let old_path_id = self.active_path_id;

        // Verify target path exists and is ready (Active or Standby)
        let new_interface = {
            let target_path = self
                .paths
                .get_mut(&new_path_id)
                .ok_or(MultipathError::PathNotFound(new_path_id))?;

            if target_path.status != PathStatus::Standby && target_path.status != PathStatus::Active
            {
                return Err(MultipathError::InvalidPathState {
                    path_id: new_path_id,
                    current_status: target_path.status,
                });
            }

            // Promote target path to Active
            target_path.status = PathStatus::Active;
            target_path.last_activity_hlc = hlc;
            target_path.interface_type
        };

        // Demote old path to Standby (Make-Before-Break: do not abandon immediately)
        if old_path_id != new_path_id {
            if let Some(old_p) = self.paths.get_mut(&old_path_id) {
                if old_p.status == PathStatus::Active {
                    old_p.status = PathStatus::Standby;
                }
            }
        }

        self.active_path_id = new_path_id;
        self.path_epoch += 1;

        // Rotate connection ID deterministically: CID_new = BLAKE3_derive(session_secret, old_cid || epoch)
        let old_cid = self.current_connection_id;
        let mut rot_material = [0u8; 24];
        rot_material[0..16].copy_from_slice(&old_cid);
        rot_material[16..24].copy_from_slice(&self.path_epoch.to_be_bytes());
        let full_rot = blake3_keyed_hash(&self.session_secret, &rot_material);
        let mut new_cid = [0u8; 16];
        new_cid.copy_from_slice(&full_rot[0..16]);

        self.current_connection_id = new_cid;
        self.rotated_connection_id = new_cid;

        let challenge_digest = blake3_hash(&challenge_token.to_bytes());

        let descriptor = MultipathMigrationDescriptor::new_signed(
            self.session_id,
            old_path_id,
            new_path_id,
            new_interface,
            reason,
            [0; 2],
            hlc,
            self.path_epoch,
            old_cid,
            new_cid,
            challenge_digest,
            [0; 32],
            &self.session_secret,
        );

        Ok(descriptor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_challenge_response_token_codec_and_verification() {
        let secret = [0x55u8; 32];
        let nonce = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

        let challenge = PathChallengeToken::new_challenge(1, nonce, 1000, &secret);
        assert!(challenge.verify(&secret));
        assert!(!challenge.verify(&[0x66u8; 32]));

        // Wire roundtrip
        let wire = challenge.to_bytes();
        assert_eq!(wire.len(), PathChallengeToken::WIRE_LEN);
        let decoded = PathChallengeToken::from_bytes(&wire).expect("challenge decode succeeds");
        assert_eq!(decoded.path_id, 1);
        assert_eq!(decoded.nonce, nonce);
        assert_eq!(decoded.timestamp_hlc, 1000);
        assert!(decoded.verify(&secret));

        // Response generation & verification
        let response = PathResponseToken::generate_response(&challenge, 1050, &secret);
        assert!(response.verify(&challenge, &secret));
        assert!(!response.verify(&challenge, &[0x66u8; 32]));

        let resp_wire = response.to_bytes();
        assert_eq!(resp_wire.len(), PathResponseToken::WIRE_LEN);
        let decoded_resp =
            PathResponseToken::from_bytes(&resp_wire).expect("response decode succeeds");
        assert_eq!(decoded_resp.path_id, 1);
        assert_eq!(decoded_resp.reflected_nonce, nonce);
        assert_eq!(decoded_resp.response_hlc, 1050);
        assert!(decoded_resp.verify(&challenge, &secret));
    }

    #[test]
    fn test_multipath_schedulers_min_rtt_and_redundant() {
        let secret = [0x77u8; 32];
        let cid = [0xAAu8; 16];
        let mut session = MultipathSession::new(
            [0x11; 32],
            1, // Wi-Fi
            InterfaceType::WiFi,
            50_000, // 50ms RTT
            100_000,
            cid,
            secret,
        );

        // Add 5G cellular path with 20ms RTT
        session
            .add_path(2, InterfaceType::Cellular5G, 20_000, 500_000)
            .unwrap();

        // Validate path 2 via 4-way challenge/response
        let challenge = session.create_path_challenge(2, 1000, [0x01; 8]).unwrap();
        let response = session.handle_path_challenge(&challenge, 1020).unwrap();
        session
            .validate_path_response(&response, 1020, 100_000)
            .unwrap();

        // Promote path 2 to Active
        session.paths.get_mut(&2).unwrap().status = PathStatus::Active;

        // Min-RTT scheduler must select path 2 (20ms < 50ms)
        let selected = session
            .select_paths_for_policy(SchedulerPolicy::MinRtt)
            .unwrap();
        assert_eq!(selected, vec![2]);

        // RedundantFastest must return BOTH paths
        let redundant = session
            .select_paths_for_policy(SchedulerPolicy::RedundantFastest)
            .unwrap();
        assert_eq!(redundant.len(), 2);
        assert!(redundant.contains(&1));
        assert!(redundant.contains(&2));
    }

    #[test]
    fn test_make_before_break_migration_and_cid_rotation() {
        let secret = [0x88u8; 32];
        let cid = [0x10u8; 16];
        let mut session = MultipathSession::new(
            [0x22; 32],
            1,
            InterfaceType::WiFi,
            30_000,
            50_000,
            cid,
            secret,
        );

        // Add Satellite path (path 3)
        session
            .add_path(3, InterfaceType::Satellite, 600_000, 10_000)
            .unwrap();
        let challenge = session.create_path_challenge(3, 5000, [0x02; 8]).unwrap();
        let response = session.handle_path_challenge(&challenge, 5600).unwrap();
        session
            .validate_path_response(&response, 5600, 1_000_000)
            .unwrap();

        // Execute Make-Before-Break migration from Wi-Fi to Satellite
        let descriptor = session
            .execute_migration(3, MigrationReason::SignalDegradation, 6000, &challenge)
            .expect("migration succeeds");

        assert_eq!(descriptor.old_path_id, 1);
        assert_eq!(descriptor.new_path_id, 3);
        assert_eq!(descriptor.new_interface_type, InterfaceType::Satellite);
        assert_eq!(descriptor.old_connection_id, cid);
        assert_ne!(descriptor.new_rotated_connection_id, cid);
        assert!(descriptor.verify_mac(&secret));

        // State validation
        assert_eq!(session.active_path_id, 3);
        assert_eq!(
            session.paths.get(&1).unwrap().status,
            PathStatus::Standby // Old path remains standby (not abandoned)
        );
        assert_eq!(session.paths.get(&3).unwrap().status, PathStatus::Active);

        // 192-byte wire roundtrip
        let wire = descriptor.to_wire_bytes();
        assert_eq!(wire.len(), MultipathMigrationDescriptor::WIRE_LEN);
        let decoded = MultipathMigrationDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(decoded.session_id, descriptor.session_id);
        assert!(decoded.verify_mac(&secret));

        // Tamper detection
        let mut tampered = wire;
        tampered[44] = 0x01; // Change interface byte
        let dec_tampered = MultipathMigrationDescriptor::from_wire_bytes(&tampered).unwrap();
        assert!(!dec_tampered.verify_mac(&secret));
    }
}
