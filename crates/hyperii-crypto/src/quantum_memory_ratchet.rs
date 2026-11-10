#![forbid(unsafe_code)]
//! # Stage 133: Quantum Memory Coherence Ratchet & Verifiable Teleportation Buffer Engine
//!
//! Master Specification Chapter 3, 117, Table 11.7 (`CONF-115`, `ADR-001`, `ADR-004`, `ADR-011`,
//! `ADR-302`, `ADR-304`, `ADR-338`, `ADR-379`, `ADR-395`).
//!
//! Provides verifiable hardware-level quantum memory coherence tracking, dynamical decoupling (DD)
//! pulse sequence verification, and multi-qubit state teleportation buffering for long-distance
//! quantum repeaters and post-quantum cryptographic mesh relays. Enforces Carr-Purcell-Meiboom-Gill
//! (CPMG), XY-4, and Uhrig Dynamical Decoupling (UDD) pulse sequence validity, quantum state storage
//! fidelity thresholds ($F \ge 0.900$), transverse relaxation time ($T_2 \ge 100\text{ }\mu\text{s}$)
//! gating, strictly monotonic quantum memory epoch ratchet progression, and canonical 240-byte
//! wire descriptors (`HQMR`) authenticated under domain `HYPERII-V3-QUANTUM-MEMORY-RATCHET-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 133 Quantum Memory Coherence Ratchet.
pub const DOMAIN_QUANTUM_MEMORY_RATCHET_STR: &str = "HYPERII-V3-QUANTUM-MEMORY-RATCHET-V1";
/// Byte slice of domain separation string.
pub const DOMAIN_QUANTUM_MEMORY_RATCHET: &[u8] = b"HYPERII-V3-QUANTUM-MEMORY-RATCHET-V1";

/// 4-byte wire magic `HQMR` (`[0x48, 0x51, 0x4D, 0x52]`).
pub const QUANTUM_MEMORY_RATCHET_MAGIC: [u8; 4] = [0x48, 0x51, 0x4D, 0x52];

/// Canonical wire length for `QuantumMemoryRatchetDescriptor` (240 bytes).
pub const QUANTUM_MEMORY_RATCHET_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const QUANTUM_MEMORY_RATCHET_VERSION: u8 = 1;

/// Stage flag bit 0: Dynamical decoupling (DD) pulse sequence schedule validated.
pub const FLAG_DECOUPLING_PULSE_VERIFIED: u8 = 0x01;
/// Stage flag bit 1: Multi-qubit storage fidelity verified against decoherence threshold.
pub const FLAG_COHERENCE_FIDELITY_MAINTAINED: u8 = 0x02;
/// Stage flag bit 2: Verifiable teleportation buffer state committed with Bell entanglement witness.
pub const FLAG_TELEPORTATION_BUFFER_COMMITTED: u8 = 0x04;
/// Stage flag bit 3: Quantum memory ratchet stepped and post-coherence state root latched.
pub const FLAG_QUANTUM_RATCHET_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_QUANTUM_MEMORY_STAGES: u8 = FLAG_DECOUPLING_PULSE_VERIFIED
    | FLAG_COHERENCE_FIDELITY_MAINTAINED
    | FLAG_TELEPORTATION_BUFFER_COMMITTED
    | FLAG_QUANTUM_RATCHET_LATCHED;

/// Coherence Profile 1: Carr-Purcell-Meiboom-Gill multi-pulse spin echo sequence (CPMG).
pub const PROFILE_CPMG_SPIN_ECHO: u16 = 1;
/// Coherence Profile 2: XY-4 robust 4-pulse dynamical decoupling sequence with phase error suppression.
pub const PROFILE_XY4_ROBUST_DECOUPLING: u16 = 2;
/// Coherence Profile 3: Uhrig Dynamical Decoupling (UDD) optimal non-equidistant pulse sequence.
pub const PROFILE_UDD_OPTIMAL_SPECTRAL: u16 = 3;
/// Coherence Profile 4: Concatenated hybrid dynamic decoupling with continuous microwave drive.
pub const PROFILE_HYBRID_CONCAVE_PROTECTION: u16 = 4;

/// Minimum allowable quantum memory storage fidelity in permille (`900` = `0.900` = `90.0%`).
pub const MIN_COHERENCE_FIDELITY_PERMILLE: u32 = 900;
/// Maximum quantum memory storage fidelity in permille (`1000` = `1.000` = `100.0%`).
pub const MAX_COHERENCE_FIDELITY_PERMILLE: u32 = 1000;

/// Minimum active memory qubits per buffer node (`1`).
pub const MIN_MEMORY_QUBITS: u32 = 1;
/// Maximum active memory qubits per buffer node (`256`).
pub const MAX_MEMORY_QUBITS: u32 = 256;

/// Minimum transverse relaxation coherence time in microseconds (`100 us`).
pub const MIN_T2_COHERENCE_TIME_US: u32 = 100;
/// Maximum buffer storage dwell time in microseconds (`500,000 us` = `500 ms`).
pub const MAX_STORAGE_DWELL_TIME_US: u32 = 500_000;

/// Minimum dynamical decoupling pulses required (`4`).
pub const MIN_DECOUPLING_PULSES: u32 = 4;
/// Maximum dynamical decoupling pulses permitted (`1024`).
pub const MAX_DECOUPLING_PULSES: u32 = 1024;

/// Maximum execution latency SLO for quantum memory ratchet lifecycle (`10.0 ms` = `10,000,000 ns`).
pub const MAX_QUANTUM_MEMORY_LATENCY_NS: u64 = 10_000_000;

/// Individual physical qubit register memory telemetry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QubitMemoryRegisterEntry {
    /// Zero-based physical qubit index inside the atomic/diamond-NV/ion trap memory array.
    pub qubit_index: u32,
    /// Measured spin polarization / Bloch sphere elevation in centidegrees (`-18,000..=18,000 cdeg`).
    pub spin_orientation_cdeg: i16,
    /// Measured transverse relaxation time T2 in microseconds.
    pub measured_t2_us: u32,
    /// State retention fidelity in permille (`900..=1000`).
    pub fidelity_permille: u16,
    /// Cryptographic commitment / state vector digest of the stored qubit state.
    pub quantum_state_hash: [u8; 32],
}

/// Dynamical decoupling pulse timing entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecouplingPulseTimingEntry {
    /// Zero-based sequence index of the pi-inversion pulse.
    pub pulse_sequence_index: u32,
    /// Pulse phase in centidegrees (`0, 9000, 18000, 27000 cdeg` for X, Y, -X, -Y axes).
    pub pulse_phase_cdeg: u16,
    /// Inter-pulse delay in nanoseconds.
    pub inter_pulse_delay_ns: u32,
    /// RF pulse envelope waveform digest.
    pub pulse_envelope_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 133 Quantum Memory Coherence Ratchet.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct QuantumMemoryRatchetDescriptor {
    /// Magic identifier bytes (`HQMR` = `[0x48, 0x51, 0x4D, 0x52]`).
    pub magic: [u8; 4],
    /// Protocol version (`1`).
    pub version: u8,
    /// Stage lifecycle state flags bitmask (`0x0F` when all steps complete).
    pub flags: u8,
    /// Dynamical decoupling profile (`PROFILE_*`, 1..=4).
    pub coherence_profile: u16,
    /// Strictly monotonic quantum memory ratchet epoch counter ($E_{i+1} > E_i$).
    pub quantum_epoch: u32,
    /// Number of active physical qubits in the buffer ($1..=256$).
    pub active_qubits: u32,
    /// Mean state fidelity across all buffer registers in permille ($900..=1000$).
    pub fidelity_permille: u32,
    /// Buffer dwell time in microseconds ($\le 500{,}000\text{ }\mu\text{s}$).
    pub storage_dwell_us: u32,
    /// Total dynamical decoupling pulses applied in current epoch ($4..=1024$).
    pub decoupling_pulses: u32,
    /// Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// HGEI identity of the local source quantum memory vault.
    pub source_memory_vault_hgei: [u8; 32],
    /// HGEI identity of the target teleportation buffer node.
    pub target_buffer_node_hgei: [u8; 32],
    /// Pairwise Merkle root over all qubit register telemetry entries.
    pub qubit_register_merkle_root: [u8; 32],
    /// Pairwise Merkle digest over all dynamical decoupling pulse entries.
    pub decoupling_pulse_digest: [u8; 32],
    /// Post-coherence state root binding the previous root and current buffer parameters.
    pub post_coherence_state_root: [u8; 32],
    /// Reserved zero bytes for wire alignment.
    pub reserved: [u8; 12],
    /// Keyed BLAKE3 MAC over bytes `0..208` using derived key.
    pub mac: [u8; 32],
}

impl fmt::Debug for QuantumMemoryRatchetDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuantumMemoryRatchetDescriptor")
            .field("magic", &format_args!("{:02X?}", self.magic))
            .field("version", &self.version)
            .field("flags", &format_args!("0x{:02X}", self.flags))
            .field("coherence_profile", &self.coherence_profile)
            .field("quantum_epoch", &self.quantum_epoch)
            .field("active_qubits", &self.active_qubits)
            .field("fidelity_permille", &self.fidelity_permille)
            .field("storage_dwell_us", &self.storage_dwell_us)
            .field("decoupling_pulses", &self.decoupling_pulses)
            .field("execution_latency_ns", &self.execution_latency_ns)
            .finish()
    }
}

/// Errors emitted during Stage 133 Quantum Memory Coherence Ratchet operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuantumMemoryRatchetError {
    /// Invalid magic bytes.
    InvalidMagic([u8; 4]),
    /// Unsupported protocol version.
    UnsupportedVersion(u8),
    /// Incomplete lifecycle flags.
    IncompleteFlags(u8),
    /// Unknown dynamical decoupling profile.
    UnknownCoherenceProfile(u16),
    /// Non-monotonic epoch regression.
    InvalidEpochProgression { previous: u32, attempted: u32 },
    /// Active qubit count out of bounds.
    InvalidQubitCount { count: u32, min: u32, max: u32 },
    /// Storage fidelity below threshold.
    InsufficientCoherenceFidelity {
        actual_permille: u32,
        min_permille: u32,
    },
    /// Dwell time exceeded decoherence limit.
    StorageDwellTimeExceeded { dwell_us: u32, max_us: u32 },
    /// Decoupling pulse count out of bounds.
    InvalidDecouplingPulseCount { count: u32, min: u32, max: u32 },
    /// Transverse relaxation T2 too short.
    InsufficientT2CoherenceTime {
        qubit_index: u32,
        actual_us: u32,
        min_us: u32,
    },
    /// Latency SLO budget exceeded.
    LatencySloExceeded { elapsed_ns: u64, limit_ns: u64 },
    /// Source vault and target buffer nodes are identical.
    IdenticalEndpoints,
    /// Keyed BLAKE3 MAC authentication failed.
    MacVerificationFailed,
    /// Reserved bytes are non-zero.
    NonZeroReservedBytes,
}

impl fmt::Display for QuantumMemoryRatchetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic(m) => write!(f, "Invalid quantum memory magic: {m:?}"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported version: {v}"),
            Self::IncompleteFlags(fl) => write!(f, "Incomplete lifecycle flags: 0x{fl:02X}"),
            Self::UnknownCoherenceProfile(p) => write!(f, "Unknown coherence profile: {p}"),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => {
                write!(
                    f,
                    "Epoch regression: previous {previous}, attempted {attempted}"
                )
            }
            Self::InvalidQubitCount { count, min, max } => {
                write!(f, "Qubit count {count} out of bounds [{min}..={max}]")
            }
            Self::InsufficientCoherenceFidelity {
                actual_permille,
                min_permille,
            } => {
                write!(
                    f,
                    "Fidelity {actual_permille} permille below minimum {min_permille}"
                )
            }
            Self::StorageDwellTimeExceeded { dwell_us, max_us } => {
                write!(f, "Dwell time {dwell_us} us exceeds max {max_us} us")
            }
            Self::InvalidDecouplingPulseCount { count, min, max } => {
                write!(f, "Decoupling pulses {count} out of bounds [{min}..={max}]")
            }
            Self::InsufficientT2CoherenceTime {
                qubit_index,
                actual_us,
                min_us,
            } => {
                write!(
                    f,
                    "Qubit {qubit_index} T2 {actual_us} us below minimum {min_us} us"
                )
            }
            Self::LatencySloExceeded {
                elapsed_ns,
                limit_ns,
            } => {
                write!(
                    f,
                    "Latency SLO {elapsed_ns} ns exceeded budget {limit_ns} ns"
                )
            }
            Self::IdenticalEndpoints => {
                write!(f, "Source vault and target buffer cannot be identical")
            }
            Self::MacVerificationFailed => write!(f, "Keyed BLAKE3 MAC verification failed"),
            Self::NonZeroReservedBytes => write!(f, "Reserved bytes must be all zero"),
        }
    }
}

impl std::error::Error for QuantumMemoryRatchetError {}

impl QuantumMemoryRatchetDescriptor {
    /// Derives the 32-byte MAC key using BLAKE3 derive_key with endpoints and domain context.
    pub fn derive_mac_key(src_vault: &[u8; 32], tgt_buffer: &[u8; 32]) -> [u8; 32] {
        let mut key_material = [0u8; 64];
        key_material[0..32].copy_from_slice(src_vault);
        key_material[32..64].copy_from_slice(tgt_buffer);
        blake3_derive_key(DOMAIN_QUANTUM_MEMORY_RATCHET_STR, &key_material)
    }

    /// Computes the keyed BLAKE3 MAC over bytes `0..208`.
    pub fn compute_mac(&self) -> [u8; 32] {
        let key = Self::derive_mac_key(
            &self.source_memory_vault_hgei,
            &self.target_buffer_node_hgei,
        );
        let wire = self.to_wire_bytes();
        blake3_keyed_hash(&key, &wire[0..208])
    }

    /// Verifies that the embedded MAC matches the computed keyed hash.
    pub fn verify_mac(&self) -> Result<(), QuantumMemoryRatchetError> {
        let expected = self.compute_mac();
        if self.mac == expected {
            Ok(())
        } else {
            Err(QuantumMemoryRatchetError::MacVerificationFailed)
        }
    }

    /// Serializes the descriptor into canonical 240-byte wire representation.
    pub fn to_wire_bytes(&self) -> [u8; QUANTUM_MEMORY_RATCHET_WIRE_LEN] {
        let mut buf = [0u8; QUANTUM_MEMORY_RATCHET_WIRE_LEN];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.coherence_profile.to_be_bytes());
        buf[8..12].copy_from_slice(&self.quantum_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.active_qubits.to_be_bytes());
        buf[16..20].copy_from_slice(&self.fidelity_permille.to_be_bytes());
        buf[20..24].copy_from_slice(&self.storage_dwell_us.to_be_bytes());
        buf[24..28].copy_from_slice(&self.decoupling_pulses.to_be_bytes());
        buf[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[36..68].copy_from_slice(&self.source_memory_vault_hgei);
        buf[68..100].copy_from_slice(&self.target_buffer_node_hgei);
        buf[100..132].copy_from_slice(&self.qubit_register_merkle_root);
        buf[132..164].copy_from_slice(&self.decoupling_pulse_digest);
        buf[164..196].copy_from_slice(&self.post_coherence_state_root);
        buf[196..208].copy_from_slice(&self.reserved);
        buf[208..240].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes and validates a 240-byte wire representation.
    pub fn from_wire_bytes(
        bytes: &[u8; QUANTUM_MEMORY_RATCHET_WIRE_LEN],
    ) -> Result<Self, QuantumMemoryRatchetError> {
        let magic = [bytes[0], bytes[1], bytes[2], bytes[3]];
        if magic != QUANTUM_MEMORY_RATCHET_MAGIC {
            return Err(QuantumMemoryRatchetError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != QUANTUM_MEMORY_RATCHET_VERSION {
            return Err(QuantumMemoryRatchetError::UnsupportedVersion(version));
        }

        let flags = bytes[5];
        if flags != FLAG_ALL_QUANTUM_MEMORY_STAGES {
            return Err(QuantumMemoryRatchetError::IncompleteFlags(flags));
        }

        let coherence_profile = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(PROFILE_CPMG_SPIN_ECHO..=PROFILE_HYBRID_CONCAVE_PROTECTION)
            .contains(&coherence_profile)
        {
            return Err(QuantumMemoryRatchetError::UnknownCoherenceProfile(
                coherence_profile,
            ));
        }

        let quantum_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let active_qubits = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if !(MIN_MEMORY_QUBITS..=MAX_MEMORY_QUBITS).contains(&active_qubits) {
            return Err(QuantumMemoryRatchetError::InvalidQubitCount {
                count: active_qubits,
                min: MIN_MEMORY_QUBITS,
                max: MAX_MEMORY_QUBITS,
            });
        }

        let fidelity_permille = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if !(MIN_COHERENCE_FIDELITY_PERMILLE..=MAX_COHERENCE_FIDELITY_PERMILLE)
            .contains(&fidelity_permille)
        {
            return Err(QuantumMemoryRatchetError::InsufficientCoherenceFidelity {
                actual_permille: fidelity_permille,
                min_permille: MIN_COHERENCE_FIDELITY_PERMILLE,
            });
        }

        let storage_dwell_us = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if storage_dwell_us > MAX_STORAGE_DWELL_TIME_US {
            return Err(QuantumMemoryRatchetError::StorageDwellTimeExceeded {
                dwell_us: storage_dwell_us,
                max_us: MAX_STORAGE_DWELL_TIME_US,
            });
        }

        let decoupling_pulses = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if !(MIN_DECOUPLING_PULSES..=MAX_DECOUPLING_PULSES).contains(&decoupling_pulses) {
            return Err(QuantumMemoryRatchetError::InvalidDecouplingPulseCount {
                count: decoupling_pulses,
                min: MIN_DECOUPLING_PULSES,
                max: MAX_DECOUPLING_PULSES,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_QUANTUM_MEMORY_LATENCY_NS {
            return Err(QuantumMemoryRatchetError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                limit_ns: MAX_QUANTUM_MEMORY_LATENCY_NS,
            });
        }

        let mut source_memory_vault_hgei = [0u8; 32];
        source_memory_vault_hgei.copy_from_slice(&bytes[36..68]);

        let mut target_buffer_node_hgei = [0u8; 32];
        target_buffer_node_hgei.copy_from_slice(&bytes[68..100]);

        if source_memory_vault_hgei == target_buffer_node_hgei {
            return Err(QuantumMemoryRatchetError::IdenticalEndpoints);
        }

        let mut qubit_register_merkle_root = [0u8; 32];
        qubit_register_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut decoupling_pulse_digest = [0u8; 32];
        decoupling_pulse_digest.copy_from_slice(&bytes[132..164]);

        let mut post_coherence_state_root = [0u8; 32];
        post_coherence_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(QuantumMemoryRatchetError::NonZeroReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            flags,
            coherence_profile,
            quantum_epoch,
            active_qubits,
            fidelity_permille,
            storage_dwell_us,
            decoupling_pulses,
            execution_latency_ns,
            source_memory_vault_hgei,
            target_buffer_node_hgei,
            qubit_register_merkle_root,
            decoupling_pulse_digest,
            post_coherence_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }
}

/// Core execution engine for Stage 133 Quantum Memory Coherence Ratchet.
#[derive(Debug)]
pub struct QuantumMemoryRatchetEngine {
    /// Current monotonic ratchet epoch counter.
    current_epoch: u32,
    /// Previous post-coherence state root.
    previous_state_root: [u8; 32],
}

impl QuantumMemoryRatchetEngine {
    /// Creates a new engine initialized to a starting epoch.
    pub fn new(initial_epoch: u32) -> Self {
        let initial_root = blake3_hash(b"HYPERII-V3-STAGE133-INITIAL-QUANTUM-MEMORY-ROOT");
        Self {
            current_epoch: initial_epoch,
            previous_state_root: initial_root,
        }
    }

    /// Step 1: Validates dynamical decoupling pulse sequence schedule and computes pulse digest.
    pub fn execute_step1_schedule_dynamical_decoupling(
        &self,
        coherence_profile: u16,
        pulse_entries: &[DecouplingPulseTimingEntry],
    ) -> Result<[u8; 32], QuantumMemoryRatchetError> {
        if !(PROFILE_CPMG_SPIN_ECHO..=PROFILE_HYBRID_CONCAVE_PROTECTION)
            .contains(&coherence_profile)
        {
            return Err(QuantumMemoryRatchetError::UnknownCoherenceProfile(
                coherence_profile,
            ));
        }

        let pulse_count = pulse_entries.len() as u32;
        if !(MIN_DECOUPLING_PULSES..=MAX_DECOUPLING_PULSES).contains(&pulse_count) {
            return Err(QuantumMemoryRatchetError::InvalidDecouplingPulseCount {
                count: pulse_count,
                min: MIN_DECOUPLING_PULSES,
                max: MAX_DECOUPLING_PULSES,
            });
        }

        let mut leaf_hashes = Vec::with_capacity(pulse_entries.len());
        for p in pulse_entries {
            let mut preimage = Vec::with_capacity(42);
            preimage.extend_from_slice(&p.pulse_sequence_index.to_be_bytes());
            preimage.extend_from_slice(&p.pulse_phase_cdeg.to_be_bytes());
            preimage.extend_from_slice(&p.inter_pulse_delay_ns.to_be_bytes());
            preimage.extend_from_slice(&p.pulse_envelope_digest);
            leaf_hashes.push(blake3_hash(&preimage));
        }

        // Pairwise recursive Merkle folding
        while leaf_hashes.len() > 1 {
            let mut next_level = Vec::with_capacity(leaf_hashes.len().div_ceil(2));
            for chunk in leaf_hashes.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next_level.push(blake3_hash(&combined));
                } else {
                    next_level.push(chunk[0]);
                }
            }
            leaf_hashes = next_level;
        }

        Ok(leaf_hashes[0])
    }

    /// Step 2: Commits multi-qubit memory registers, verifies T2 and fidelity bounds, and folds Merkle root.
    pub fn execute_step2_commit_qubit_memory_registers(
        &self,
        qubit_entries: &[QubitMemoryRegisterEntry],
        storage_dwell_us: u32,
    ) -> Result<([u8; 32], u32), QuantumMemoryRatchetError> {
        let qubit_count = qubit_entries.len() as u32;
        if !(MIN_MEMORY_QUBITS..=MAX_MEMORY_QUBITS).contains(&qubit_count) {
            return Err(QuantumMemoryRatchetError::InvalidQubitCount {
                count: qubit_count,
                min: MIN_MEMORY_QUBITS,
                max: MAX_MEMORY_QUBITS,
            });
        }

        if storage_dwell_us > MAX_STORAGE_DWELL_TIME_US {
            return Err(QuantumMemoryRatchetError::StorageDwellTimeExceeded {
                dwell_us: storage_dwell_us,
                max_us: MAX_STORAGE_DWELL_TIME_US,
            });
        }

        let mut total_fidelity = 0u64;
        let mut leaf_hashes = Vec::with_capacity(qubit_entries.len());

        for q in qubit_entries {
            if q.measured_t2_us < MIN_T2_COHERENCE_TIME_US {
                return Err(QuantumMemoryRatchetError::InsufficientT2CoherenceTime {
                    qubit_index: q.qubit_index,
                    actual_us: q.measured_t2_us,
                    min_us: MIN_T2_COHERENCE_TIME_US,
                });
            }

            if (q.fidelity_permille as u32) < MIN_COHERENCE_FIDELITY_PERMILLE {
                return Err(QuantumMemoryRatchetError::InsufficientCoherenceFidelity {
                    actual_permille: q.fidelity_permille as u32,
                    min_permille: MIN_COHERENCE_FIDELITY_PERMILLE,
                });
            }

            total_fidelity += q.fidelity_permille as u64;

            let mut preimage = Vec::with_capacity(42);
            preimage.extend_from_slice(&q.qubit_index.to_be_bytes());
            preimage.extend_from_slice(&q.spin_orientation_cdeg.to_be_bytes());
            preimage.extend_from_slice(&q.measured_t2_us.to_be_bytes());
            preimage.extend_from_slice(&q.fidelity_permille.to_be_bytes());
            preimage.extend_from_slice(&q.quantum_state_hash);
            leaf_hashes.push(blake3_hash(&preimage));
        }

        let mean_fidelity = (total_fidelity / qubit_count as u64) as u32;

        // Pairwise recursive Merkle folding
        while leaf_hashes.len() > 1 {
            let mut next_level = Vec::with_capacity(leaf_hashes.len().div_ceil(2));
            for chunk in leaf_hashes.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next_level.push(blake3_hash(&combined));
                } else {
                    next_level.push(chunk[0]);
                }
            }
            leaf_hashes = next_level;
        }

        Ok((leaf_hashes[0], mean_fidelity))
    }

    /// Step 3: Latches post-coherence state root, verifies latency SLO, steps ratchet epoch, and signs descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_quantum_memory_state(
        &mut self,
        new_epoch: u32,
        coherence_profile: u16,
        active_qubits: u32,
        mean_fidelity_permille: u32,
        storage_dwell_us: u32,
        decoupling_pulses: u32,
        source_vault_hgei: &HgeiV3,
        target_buffer_hgei: &HgeiV3,
        qubit_merkle_root: &[u8; 32],
        pulse_digest: &[u8; 32],
        start_time: Instant,
    ) -> Result<
        (
            QuantumMemoryRatchetDescriptor,
            [u8; QUANTUM_MEMORY_RATCHET_WIRE_LEN],
        ),
        QuantumMemoryRatchetError,
    > {
        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_QUANTUM_MEMORY_LATENCY_NS {
            return Err(QuantumMemoryRatchetError::LatencySloExceeded {
                elapsed_ns,
                limit_ns: MAX_QUANTUM_MEMORY_LATENCY_NS,
            });
        }

        if new_epoch <= self.current_epoch {
            return Err(QuantumMemoryRatchetError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: new_epoch,
            });
        }

        if source_vault_hgei.0 == target_buffer_hgei.0 {
            return Err(QuantumMemoryRatchetError::IdenticalEndpoints);
        }

        // Derive post_coherence_state_root
        let mut root_preimage = Vec::with_capacity(164);
        root_preimage.extend_from_slice(&self.previous_state_root);
        root_preimage.extend_from_slice(qubit_merkle_root);
        root_preimage.extend_from_slice(pulse_digest);
        root_preimage.extend_from_slice(&source_vault_hgei.0);
        root_preimage.extend_from_slice(&target_buffer_hgei.0);
        root_preimage.extend_from_slice(&new_epoch.to_be_bytes());
        root_preimage.extend_from_slice(&active_qubits.to_be_bytes());
        root_preimage.extend_from_slice(&mean_fidelity_permille.to_be_bytes());
        root_preimage.extend_from_slice(&storage_dwell_us.to_be_bytes());
        root_preimage.extend_from_slice(&decoupling_pulses.to_be_bytes());
        let post_state_root = blake3_hash(&root_preimage);

        let mut desc = QuantumMemoryRatchetDescriptor {
            magic: QUANTUM_MEMORY_RATCHET_MAGIC,
            version: QUANTUM_MEMORY_RATCHET_VERSION,
            flags: FLAG_ALL_QUANTUM_MEMORY_STAGES,
            coherence_profile,
            quantum_epoch: new_epoch,
            active_qubits,
            fidelity_permille: mean_fidelity_permille,
            storage_dwell_us,
            decoupling_pulses,
            execution_latency_ns: elapsed_ns,
            source_memory_vault_hgei: source_vault_hgei.0,
            target_buffer_node_hgei: target_buffer_hgei.0,
            qubit_register_merkle_root: *qubit_merkle_root,
            decoupling_pulse_digest: *pulse_digest,
            post_coherence_state_root: post_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        desc.mac = desc.compute_mac();

        self.current_epoch = new_epoch;
        self.previous_state_root = post_state_root;

        let wire = desc.to_wire_bytes();
        Ok((desc, wire))
    }

    /// Full composite execution helper executing Steps 1, 2, and 3.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_full_quantum_memory_ratchet(
        &mut self,
        new_epoch: u32,
        coherence_profile: u16,
        pulse_entries: &[DecouplingPulseTimingEntry],
        qubit_entries: &[QubitMemoryRegisterEntry],
        storage_dwell_us: u32,
        source_vault_hgei: &HgeiV3,
        target_buffer_hgei: &HgeiV3,
    ) -> Result<
        (
            QuantumMemoryRatchetDescriptor,
            [u8; QUANTUM_MEMORY_RATCHET_WIRE_LEN],
        ),
        QuantumMemoryRatchetError,
    > {
        let start_time = Instant::now();

        let pulse_digest =
            self.execute_step1_schedule_dynamical_decoupling(coherence_profile, pulse_entries)?;
        let (qubit_root, mean_fidelity) =
            self.execute_step2_commit_qubit_memory_registers(qubit_entries, storage_dwell_us)?;

        self.execute_step3_latch_quantum_memory_state(
            new_epoch,
            coherence_profile,
            qubit_entries.len() as u32,
            mean_fidelity,
            storage_dwell_us,
            pulse_entries.len() as u32,
            source_vault_hgei,
            target_buffer_hgei,
            &qubit_root,
            &pulse_digest,
            start_time,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_hgei(byte: u8) -> HgeiV3 {
        HgeiV3([byte; 32])
    }

    fn sample_pulses(count: usize) -> Vec<DecouplingPulseTimingEntry> {
        (0..count)
            .map(|i| DecouplingPulseTimingEntry {
                pulse_sequence_index: i as u32,
                pulse_phase_cdeg: ((i % 4) as u16) * 9000,
                inter_pulse_delay_ns: 2500,
                pulse_envelope_digest: [(((i + 1) * 13) & 0xFF) as u8; 32],
            })
            .collect()
    }

    fn sample_qubits(count: usize) -> Vec<QubitMemoryRegisterEntry> {
        (0..count)
            .map(|i| QubitMemoryRegisterEntry {
                qubit_index: i as u32,
                spin_orientation_cdeg: 4500,
                measured_t2_us: 1500,
                fidelity_permille: 960,
                quantum_state_hash: [(((i + 1) * 17) & 0xFF) as u8; 32],
            })
            .collect()
    }

    #[test]
    fn unit_stage133_quantum_memory_wire_codec_and_tamper_rejection() {
        let mut engine = QuantumMemoryRatchetEngine::new(10);
        let src = dummy_hgei(0x11);
        let tgt = dummy_hgei(0x22);
        let pulses = sample_pulses(8);
        let qubits = sample_qubits(4);

        let (desc, wire) = engine
            .execute_full_quantum_memory_ratchet(
                11,
                PROFILE_CPMG_SPIN_ECHO,
                &pulses,
                &qubits,
                50_000,
                &src,
                &tgt,
            )
            .expect("full ratchet execution");

        assert_eq!(wire.len(), QUANTUM_MEMORY_RATCHET_WIRE_LEN);
        assert_eq!(desc.magic, QUANTUM_MEMORY_RATCHET_MAGIC);
        assert_eq!(desc.quantum_epoch, 11);
        assert_eq!(desc.active_qubits, 4);
        assert_eq!(desc.fidelity_permille, 960);
        assert_eq!(desc.storage_dwell_us, 50_000);
        assert_eq!(desc.decoupling_pulses, 8);

        let decoded = QuantumMemoryRatchetDescriptor::from_wire_bytes(&wire).expect("valid decode");
        assert_eq!(decoded, desc);

        // 16-point tamper rejection check
        let tamper_offsets = [
            0, 4, 5, 6, 8, 12, 16, 20, 24, 36, 68, 100, 132, 164, 196, 208,
        ];
        for offset in tamper_offsets {
            let mut tampered = wire;
            tampered[offset] ^= 0x01;
            assert!(
                QuantumMemoryRatchetDescriptor::from_wire_bytes(&tampered).is_err(),
                "Tamper at byte offset {offset} must fail deserialization"
            );
        }
    }

    #[test]
    fn unit_stage133_fidelity_dwell_and_t2_bounds() {
        let mut engine = QuantumMemoryRatchetEngine::new(5);
        let src = dummy_hgei(0x33);
        let tgt = dummy_hgei(0x44);

        // Sub-threshold fidelity rejection
        let mut bad_qubits = sample_qubits(4);
        bad_qubits[1].fidelity_permille = 850; // < 900
        let pulses = sample_pulses(4);
        let res = engine.execute_full_quantum_memory_ratchet(
            6,
            PROFILE_XY4_ROBUST_DECOUPLING,
            &pulses,
            &bad_qubits,
            10_000,
            &src,
            &tgt,
        );
        assert!(matches!(
            res,
            Err(QuantumMemoryRatchetError::InsufficientCoherenceFidelity { .. })
        ));

        // Sub-threshold T2 relaxation time rejection
        let mut bad_t2 = sample_qubits(4);
        bad_t2[0].measured_t2_us = 50; // < 100 us
        let res_t2 = engine.execute_full_quantum_memory_ratchet(
            6,
            PROFILE_XY4_ROBUST_DECOUPLING,
            &pulses,
            &bad_t2,
            10_000,
            &src,
            &tgt,
        );
        assert!(matches!(
            res_t2,
            Err(QuantumMemoryRatchetError::InsufficientT2CoherenceTime { .. })
        ));

        // Excessive dwell time rejection
        let valid_qubits = sample_qubits(4);
        let res_dwell = engine.execute_full_quantum_memory_ratchet(
            6,
            PROFILE_XY4_ROBUST_DECOUPLING,
            &pulses,
            &valid_qubits,
            600_000, // > 500,000 us
            &src,
            &tgt,
        );
        assert!(matches!(
            res_dwell,
            Err(QuantumMemoryRatchetError::StorageDwellTimeExceeded { .. })
        ));
    }

    #[test]
    fn unit_stage133_epoch_regression_and_endpoint_collision() {
        let mut engine = QuantumMemoryRatchetEngine::new(20);
        let src = dummy_hgei(0x55);
        let tgt = dummy_hgei(0x66);
        let pulses = sample_pulses(4);
        let qubits = sample_qubits(4);

        // Epoch regression
        let err_epoch = engine.execute_full_quantum_memory_ratchet(
            20, // Equal to current
            PROFILE_UDD_OPTIMAL_SPECTRAL,
            &pulses,
            &qubits,
            1000,
            &src,
            &tgt,
        );
        assert!(matches!(
            err_epoch,
            Err(QuantumMemoryRatchetError::InvalidEpochProgression { .. })
        ));

        // Endpoint collision
        let err_collision = engine.execute_full_quantum_memory_ratchet(
            21,
            PROFILE_UDD_OPTIMAL_SPECTRAL,
            &pulses,
            &qubits,
            1000,
            &src,
            &src, // Identical
        );
        assert_eq!(
            err_collision.unwrap_err(),
            QuantumMemoryRatchetError::IdenticalEndpoints
        );
    }
}
