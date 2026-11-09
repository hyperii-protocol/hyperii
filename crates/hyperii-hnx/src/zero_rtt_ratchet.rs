#![forbid(unsafe_code)]
//! # Stage 103: Dynamic 0-RTT Anti-Replay Session Resumption & Forward-Secure Ephemeral Strike Ratchet
//!
//! Canonical realization of Chapter 5, 9, 26, Table 11.4; `CONF-085`, `ADR-005`, `ADR-303`, `ADR-309`, `ADR-344`, `ADR-365`.
//!
//! Provides ultra-low latency connection resumption by allowing clients to submit 0-RTT early data
//! cryptographically bound to an ephemeral session ticket, protected against replay attacks via
//! an in-memory strike register, and immediately transitioned to forward-secure symmetric ratchets.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::collections::HashSet;
use std::time::Instant;

pub const ZERO_RTT_RESUMPTION_MAGIC: [u8; 4] = [0x48, 0x5A, 0x52, 0x54]; // "HZRT"
pub const ZERO_RTT_RESUMPTION_WIRE_LEN: usize = 208;
pub const MAX_ZERO_RTT_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_ZERO_RTT_RATCHET: &[u8] = b"HYPERII-V3-ZERO-RTT-RATCHET-V1";

pub const FLAG_TICKET_ISSUED: u8 = 0x01;
pub const FLAG_REPLAY_FILTER_CHECKED: u8 = 0x02;
pub const FLAG_EARLY_DATA_BOUND: u8 = 0x04;
pub const FLAG_RATCHET_LATCHED: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZeroRttError {
    InvalidMagic([u8; 4]),
    InvalidWireLength { expected: usize, actual: usize },
    InvalidVersion(u8),
    InvalidFlags(u8),
    InvalidEpochProgression { previous: u32, attempted: u32 },
    ReplayDetected { ticket_hash: [u8; 32], bucket: u32 },
    EmptyEarlyData,
    EarlyDataTooLarge { size: usize, limit: usize },
    TicketExpired { lifetime_secs: u64 },
    LatencySloExceeded { observed_ns: u64, limit_ns: u64 },
    MacVerificationFailed,
}

impl std::fmt::Display for ZeroRttError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid Zero-RTT resumption magic: {m:?}"),
            Self::InvalidWireLength { expected, actual } => write!(
                f,
                "Invalid wire length: expected {expected} bytes, got {actual}"
            ),
            Self::InvalidVersion(v) => write!(f, "Unsupported version: {v}"),
            Self::InvalidFlags(flags) => write!(f, "Invalid Stage 103 flags: 0x{flags:02X}"),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => write!(
                f,
                "Resumption epoch regression or stall: previous {previous}, attempted {attempted}"
            ),
            Self::ReplayDetected {
                ticket_hash,
                bucket,
            } => write!(
                f,
                "Replay attack detected for ticket {ticket_hash:02x?} in strike bucket {bucket}"
            ),
            Self::EmptyEarlyData => write!(f, "0-RTT early data payload cannot be empty"),
            Self::EarlyDataTooLarge { size, limit } => {
                write!(f, "Early data size {size} exceeds maximum limit {limit}")
            }
            Self::TicketExpired { lifetime_secs } => {
                write!(
                    f,
                    "Session resumption ticket expired (lifetime: {lifetime_secs}s)"
                )
            }
            Self::LatencySloExceeded {
                observed_ns,
                limit_ns,
            } => write!(
                f,
                "Zero-RTT latency SLO breached: {observed_ns} ns > {limit_ns} ns"
            ),
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "Keyed BLAKE3 MAC verification failed under {DOMAIN_ZERO_RTT_RATCHET:?}"
                )
            }
        }
    }
}

impl std::error::Error for ZeroRttError {}

/// Canonical 208-byte wire descriptor for Stage 103
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZeroRttResumptionDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub early_data_len: u16,
    pub resumption_epoch: u32,
    pub strike_register_bucket: u32,
    pub ticket_lifetime_secs: u64,
    pub execution_latency_ns: u64,
    pub client_hgei: HgeiV3,
    pub server_hgei: HgeiV3,
    pub session_ticket_hash: [u8; 32],
    pub early_data_digest: [u8; 32],
    pub ratchet_ephemeral_key: [u8; 16],
    pub mac: [u8; 32],
}

impl ZeroRttResumptionDescriptor {
    pub fn to_bytes(&self) -> [u8; ZERO_RTT_RESUMPTION_WIRE_LEN] {
        let mut out = [0u8; ZERO_RTT_RESUMPTION_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.early_data_len.to_be_bytes());
        out[8..12].copy_from_slice(&self.resumption_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.strike_register_bucket.to_be_bytes());
        out[16..24].copy_from_slice(&self.ticket_lifetime_secs.to_be_bytes());
        out[24..32].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[32..64].copy_from_slice(&self.client_hgei.0);
        out[64..96].copy_from_slice(&self.server_hgei.0);
        out[96..128].copy_from_slice(&self.session_ticket_hash);
        out[128..160].copy_from_slice(&self.early_data_digest);
        out[160..176].copy_from_slice(&self.ratchet_ephemeral_key);
        out[176..208].copy_from_slice(&self.mac);
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, ZeroRttError> {
        if raw.len() != ZERO_RTT_RESUMPTION_WIRE_LEN {
            return Err(ZeroRttError::InvalidWireLength {
                expected: ZERO_RTT_RESUMPTION_WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != ZERO_RTT_RESUMPTION_MAGIC {
            return Err(ZeroRttError::InvalidMagic(magic));
        }

        let version = raw[4];
        if version != 1 {
            return Err(ZeroRttError::InvalidVersion(version));
        }

        let stage_flags = raw[5];
        if stage_flags
            != (FLAG_TICKET_ISSUED
                | FLAG_REPLAY_FILTER_CHECKED
                | FLAG_EARLY_DATA_BOUND
                | FLAG_RATCHET_LATCHED)
        {
            return Err(ZeroRttError::InvalidFlags(stage_flags));
        }

        let early_data_len = u16::from_be_bytes([raw[6], raw[7]]);
        let resumption_epoch = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let strike_register_bucket = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let ticket_lifetime_secs = u64::from_be_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let execution_latency_ns = u64::from_be_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);

        let mut client_bytes = [0u8; 32];
        client_bytes.copy_from_slice(&raw[32..64]);
        let client_hgei = HgeiV3(client_bytes);

        let mut server_bytes = [0u8; 32];
        server_bytes.copy_from_slice(&raw[64..96]);
        let server_hgei = HgeiV3(server_bytes);

        let mut session_ticket_hash = [0u8; 32];
        session_ticket_hash.copy_from_slice(&raw[96..128]);

        let mut early_data_digest = [0u8; 32];
        early_data_digest.copy_from_slice(&raw[128..160]);

        let mut ratchet_ephemeral_key = [0u8; 16];
        ratchet_ephemeral_key.copy_from_slice(&raw[160..176]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[176..208]);

        // Verify MAC
        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_ZERO_RTT_RATCHET);
        mac_key.copy_from_slice(&domain_hash);
        let expected_mac = blake3_keyed_hash(&mac_key, &raw[0..176]);

        if mac != expected_mac {
            return Err(ZeroRttError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            early_data_len,
            resumption_epoch,
            strike_register_bucket,
            ticket_lifetime_secs,
            execution_latency_ns,
            client_hgei,
            server_hgei,
            session_ticket_hash,
            early_data_digest,
            ratchet_ephemeral_key,
            mac,
        })
    }
}

/// Stage 103 Engine: Dynamic 0-RTT Anti-Replay Session Resumption & Strike Ratchet
pub struct ZeroRttRatchetEngine {
    current_epoch: u32,
    strike_register: HashSet<[u8; 32]>,
}

impl Default for ZeroRttRatchetEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl ZeroRttRatchetEngine {
    pub fn new() -> Self {
        Self {
            current_epoch: 0,
            strike_register: HashSet::new(),
        }
    }

    /// Step 1: Issue or evaluate session resumption ticket against the strike register
    pub fn execute_step1_issue_session_ticket(
        &self,
        ticket_seed: &[u8],
        lifetime_secs: u64,
        strike_bucket: u32,
    ) -> Result<[u8; 32], ZeroRttError> {
        if lifetime_secs == 0 {
            return Err(ZeroRttError::TicketExpired { lifetime_secs });
        }

        let mut material = Vec::with_capacity(ticket_seed.len() + 12);
        material.extend_from_slice(ticket_seed);
        material.extend_from_slice(&lifetime_secs.to_be_bytes());
        material.extend_from_slice(&strike_bucket.to_be_bytes());

        let ticket_hash = blake3_hash(&material);

        if self.strike_register.contains(&ticket_hash) {
            return Err(ZeroRttError::ReplayDetected {
                ticket_hash,
                bucket: strike_bucket,
            });
        }

        Ok(ticket_hash)
    }

    /// Step 2: Bind 0-RTT early data payload and derive ratcheted ephemeral symmetric key
    pub fn execute_step2_bind_early_data(
        &self,
        ticket_hash: &[u8; 32],
        early_data: &[u8],
        client_nonce: &[u8; 16],
    ) -> Result<([u8; 32], [u8; 16]), ZeroRttError> {
        if early_data.is_empty() {
            return Err(ZeroRttError::EmptyEarlyData);
        }
        if early_data.len() > 65535 {
            return Err(ZeroRttError::EarlyDataTooLarge {
                size: early_data.len(),
                limit: 65535,
            });
        }

        let early_data_digest = blake3_hash(early_data);

        // Derive 16-byte ephemeral ratchet key token
        let mut kdf_input = [0u8; 80];
        kdf_input[0..32].copy_from_slice(ticket_hash);
        kdf_input[32..64].copy_from_slice(&early_data_digest);
        kdf_input[64..80].copy_from_slice(client_nonce);

        let ratchet_full = blake3_hash(&kdf_input);
        let mut ratchet_ephemeral_key = [0u8; 16];
        ratchet_ephemeral_key.copy_from_slice(&ratchet_full[0..16]);

        Ok((early_data_digest, ratchet_ephemeral_key))
    }

    /// Step 3: Activate forward-secure session ratchet, latch into strike register, and generate wire descriptor
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_activate_session_ratchet(
        &mut self,
        client_hgei: HgeiV3,
        server_hgei: HgeiV3,
        ticket_hash: [u8; 32],
        early_data_digest: [u8; 32],
        ratchet_ephemeral_key: [u8; 16],
        early_data_len: u16,
        resumption_epoch: u32,
        strike_bucket: u32,
        ticket_lifetime_secs: u64,
        start_time: Instant,
    ) -> Result<ZeroRttResumptionDescriptor, ZeroRttError> {
        if resumption_epoch <= self.current_epoch {
            return Err(ZeroRttError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: resumption_epoch,
            });
        }

        // Check again for replay and insert into strike register
        if self.strike_register.contains(&ticket_hash) {
            return Err(ZeroRttError::ReplayDetected {
                ticket_hash,
                bucket: strike_bucket,
            });
        }
        self.strike_register.insert(ticket_hash);
        self.current_epoch = resumption_epoch;

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_ZERO_RTT_LATENCY_NS {
            return Err(ZeroRttError::LatencySloExceeded {
                observed_ns: elapsed_ns,
                limit_ns: MAX_ZERO_RTT_LATENCY_NS,
            });
        }

        let stage_flags = FLAG_TICKET_ISSUED
            | FLAG_REPLAY_FILTER_CHECKED
            | FLAG_EARLY_DATA_BOUND
            | FLAG_RATCHET_LATCHED;

        // Build pre-MAC buffer
        let mut pre_mac = [0u8; 176];
        pre_mac[0..4].copy_from_slice(&ZERO_RTT_RESUMPTION_MAGIC);
        pre_mac[4] = 1; // version
        pre_mac[5] = stage_flags;
        pre_mac[6..8].copy_from_slice(&early_data_len.to_be_bytes());
        pre_mac[8..12].copy_from_slice(&resumption_epoch.to_be_bytes());
        pre_mac[12..16].copy_from_slice(&strike_bucket.to_be_bytes());
        pre_mac[16..24].copy_from_slice(&ticket_lifetime_secs.to_be_bytes());
        pre_mac[24..32].copy_from_slice(&elapsed_ns.to_be_bytes());
        pre_mac[32..64].copy_from_slice(&client_hgei.0);
        pre_mac[64..96].copy_from_slice(&server_hgei.0);
        pre_mac[96..128].copy_from_slice(&ticket_hash);
        pre_mac[128..160].copy_from_slice(&early_data_digest);
        pre_mac[160..176].copy_from_slice(&ratchet_ephemeral_key);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_ZERO_RTT_RATCHET);
        mac_key.copy_from_slice(&domain_hash);
        let mac = blake3_keyed_hash(&mac_key, &pre_mac);

        Ok(ZeroRttResumptionDescriptor {
            magic: ZERO_RTT_RESUMPTION_MAGIC,
            version: 1,
            stage_flags,
            early_data_len,
            resumption_epoch,
            strike_register_bucket: strike_bucket,
            ticket_lifetime_secs,
            execution_latency_ns: elapsed_ns,
            client_hgei,
            server_hgei,
            session_ticket_hash: ticket_hash,
            early_data_digest,
            ratchet_ephemeral_key,
            mac,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage103_wire_descriptor_roundtrip_and_mac() {
        let client_hgei = HgeiV3([0x11; 32]);
        let server_hgei = HgeiV3([0x22; 32]);
        let mut engine = ZeroRttRatchetEngine::new();
        let start = Instant::now();

        let ticket_hash = engine
            .execute_step1_issue_session_ticket(b"test_ticket_seed", 3600, 1)
            .expect("step 1 issue ticket");

        let (early_data_digest, ratchet_key) = engine
            .execute_step2_bind_early_data(&ticket_hash, b"early data payload", &[0x77; 16])
            .expect("step 2 bind early data");

        let desc = engine
            .execute_step3_activate_session_ratchet(
                client_hgei,
                server_hgei,
                ticket_hash,
                early_data_digest,
                ratchet_key,
                18,
                1,
                1,
                3600,
                start,
            )
            .expect("step 3 activate ratchet");

        let bytes = desc.to_bytes();
        assert_eq!(bytes.len(), ZERO_RTT_RESUMPTION_WIRE_LEN);

        let decoded = ZeroRttResumptionDescriptor::from_bytes(&bytes).expect("decode wire");
        assert_eq!(desc, decoded);
    }

    #[test]
    fn test_stage103_replay_attack_prevention() {
        let mut engine = ZeroRttRatchetEngine::new();
        let client_hgei = HgeiV3([0x11; 32]);
        let server_hgei = HgeiV3([0x22; 32]);

        let ticket_hash = engine
            .execute_step1_issue_session_ticket(b"replayed_ticket_seed", 3600, 1)
            .expect("issue ticket");

        let (early_data_digest, ratchet_key) = engine
            .execute_step2_bind_early_data(&ticket_hash, b"initial payload", &[0x77; 16])
            .expect("bind early data");

        let _ = engine
            .execute_step3_activate_session_ratchet(
                client_hgei,
                server_hgei,
                ticket_hash,
                early_data_digest,
                ratchet_key,
                15,
                1,
                1,
                3600,
                Instant::now(),
            )
            .expect("initial activation");

        // Attempting to issue or latch the same ticket must be rejected as ReplayDetected
        let step1_replay =
            engine.execute_step1_issue_session_ticket(b"replayed_ticket_seed", 3600, 1);
        assert!(matches!(
            step1_replay,
            Err(ZeroRttError::ReplayDetected { .. })
        ));

        let step3_replay = engine.execute_step3_activate_session_ratchet(
            client_hgei,
            server_hgei,
            ticket_hash,
            early_data_digest,
            ratchet_key,
            15,
            2,
            1,
            3600,
            Instant::now(),
        );
        assert!(matches!(
            step3_replay,
            Err(ZeroRttError::ReplayDetected { .. })
        ));
    }

    #[test]
    fn test_stage103_rejection_conditions() {
        let mut engine = ZeroRttRatchetEngine::new();
        let client_hgei = HgeiV3([0x11; 32]);
        let server_hgei = HgeiV3([0x22; 32]);

        // Zero lifetime
        assert!(matches!(
            engine.execute_step1_issue_session_ticket(b"seed", 0, 1),
            Err(ZeroRttError::TicketExpired { .. })
        ));

        // Empty early data
        let ticket_hash = [0x55; 32];
        assert!(matches!(
            engine.execute_step2_bind_early_data(&ticket_hash, b"", &[0x11; 16]),
            Err(ZeroRttError::EmptyEarlyData)
        ));

        // Monotonic epoch regression
        let _ = engine
            .execute_step3_activate_session_ratchet(
                client_hgei,
                server_hgei,
                [0x01; 32],
                [0x02; 32],
                [0x03; 16],
                10,
                5,
                1,
                3600,
                Instant::now(),
            )
            .expect("advance to epoch 5");

        let regression = engine.execute_step3_activate_session_ratchet(
            client_hgei,
            server_hgei,
            [0x04; 32],
            [0x05; 32],
            [0x06; 16],
            10,
            4,
            1,
            3600,
            Instant::now(),
        );
        assert!(matches!(
            regression,
            Err(ZeroRttError::InvalidEpochProgression { .. })
        ));
    }
}
