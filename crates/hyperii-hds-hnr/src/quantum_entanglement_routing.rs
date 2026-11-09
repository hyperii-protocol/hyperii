#![forbid(unsafe_code)]
//! # Stage 126: Quantum Entanglement Swapping & Bell-State Teleportation Repeaters Mesh Engine
//!
//! Implements Chapter 7, 45, Table 7.5 (`CONF-108`, `ADR-004`, `ADR-008`, `ADR-011`, `ADR-301`,
//! `ADR-305`, `ADR-330`, `ADR-375`, `ADR-388`) of the HyperII v3.0 Master Specification:
//! - **Elementary EPR Bell-Pair Link Distribution & BBPSSW/DEJMPS Entanglement Purification**
//!   enforcing minimum Bell-state fidelity ($F \ge 850\text{ permille}$ [$85.0\%$]) and
//!   Clauser-Horne-Shimony-Holt (CHSH) Bell inequality violation ($2050 \le S_{\text{CHSH}} \le 2828\text{ milli}$,
//!   exceeding the classical local-hidden-variable limit $S \le 2.000$ up to Tsirelson's bound $2\sqrt{2}$).
//! - **Multi-Hop BDCZ Entanglement Swapping & Pauli Frame Classical Correction**
//!   enforcing quantum memory $T_2$ spin/cavity coherence retention windows ($\le 100{,}000\text{ }\mu\text{s}$).
//! - **Monotonic Entanglement Epoch Latching & Post-Teleportation State Root Anchoring**.
//! - **Canonical 240-Byte Wire Descriptor (`QuantumEntanglementDescriptor`, Magic `HQER`)**
//!   authenticated via keyed BLAKE3 MAC under domain `HYPERII-V3-QUANTUM-ENTANGLEMENT-V1`.

use hyperii_crypto::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 126 Quantum Entanglement Swapping & Teleportation Routing.
pub const DOMAIN_QUANTUM_ENTANGLEMENT: &[u8] = b"HYPERII-V3-QUANTUM-ENTANGLEMENT-V1";

/// 4-byte wire magic `HQER` (`[0x48, 0x51, 0x45, 0x52]`).
pub const QUANTUM_ENTANGLEMENT_MAGIC: [u8; 4] = [0x48, 0x51, 0x45, 0x52];

/// Canonical wire length for `QuantumEntanglementDescriptor` (240 bytes).
pub const QUANTUM_ENTANGLEMENT_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const QUANTUM_ENTANGLEMENT_VERSION: u8 = 1;

/// Stage flag bit 0: Elementary EPR Bell pairs purified & CHSH inequality verified.
pub const FLAG_EPR_LINKS_PURIFIED: u8 = 0x01;
/// Stage flag bit 1: Multi-hop Bell-state measurement (BSM) entanglement swapping executed.
pub const FLAG_BELL_SWAPPING_EXECUTED: u8 = 0x02;
/// Stage flag bit 2: Pauli frame classical correction & memory coherence verified.
pub const FLAG_PAULI_FRAME_VERIFIED: u8 = 0x04;
/// Stage flag bit 3: Post-teleportation quantum mesh state root latched.
pub const FLAG_ENTANGLEMENT_SETTLEMENT_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_QUANTUM_ENTANGLEMENT_STAGES: u8 = FLAG_EPR_LINKS_PURIFIED
    | FLAG_BELL_SWAPPING_EXECUTED
    | FLAG_PAULI_FRAME_VERIFIED
    | FLAG_ENTANGLEMENT_SETTLEMENT_LATCHED;

/// Repeater Architecture 1: 1st-Gen Heralded Entanglement + BBPSSW/DEJMPS Distillation.
pub const REPEATER_GENERATION_1G_HERALDED_PURIFICATION: u16 = 1;
/// Repeater Architecture 2: 2nd-Gen Quantum Error-Corrected (QEC) CSS Code Teleportation.
pub const REPEATER_GENERATION_2G_QEC_CSS_ENCODED: u16 = 2;
/// Repeater Architecture 3: 3rd-Gen All-Photonic Tree-Cluster State One-Way Repeater.
pub const REPEATER_GENERATION_3G_ONE_WAY_CLUSTER_STATE: u16 = 3;
/// Repeater Architecture 4: Hybrid Free-Space Satellite + Telecom Fiber NV-Center Memory Repeater.
pub const REPEATER_HYBRID_SATELLITE_FIBER_BELL_SWAP: u16 = 4;

/// Minimum purified EPR Bell-pair state fidelity in permille (`850` = `85.0%`).
pub const MIN_BELL_FIDELITY_PERMILLE: u16 = 850;

/// Maximum purified EPR Bell-pair state fidelity in permille (`1000` = `100.0%`).
pub const MAX_BELL_FIDELITY_PERMILLE: u16 = 1_000;

/// Minimum CHSH Bell inequality correlation ($S_{\text{CHSH}} \times 1000 \ge 2050 > 2000$ classical limit).
pub const MIN_CHSH_CORRELATION_MILLI: u16 = 2_050;

/// Maximum CHSH Bell inequality correlation (Tsirelson's quantum bound $2\sqrt{2} \times 1000 \approx 2828$).
pub const MAX_CHSH_CORRELATION_MILLI: u16 = 2_828;

/// Maximum quantum memory $T_2$ spin/cavity coherence retention window (`100,000 us` = `100.0 ms`).
pub const MAX_DECOHERENCE_WINDOW_US: u32 = 100_000;

/// Maximum execution latency SLO for quantum entanglement routing (`10.0 ms` = `10,000,000 ns`).
pub const MAX_QUANTUM_ENTANGLEMENT_LATENCY_NS: u64 = 10_000_000;

/// Elementary purified EPR Bell-pair link entry evaluated during Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementaryEprLinkEntry {
    /// Segment index along the quantum repeater path.
    pub segment_index: u16,
    /// Purified EPR Bell-state fidelity in permille (`850..=1000`).
    pub bell_fidelity_permille: u16,
    /// Observed CHSH Bell inequality violation parameter ($S \times 1000 \in 2050..=2828$).
    pub chsh_violation_milli: u16,
    /// BLAKE3 commitment over the heralded photon-detection coincidence timestamps.
    pub heralding_coincidence_digest: [u8; 32],
}

/// Intermediate quantum repeater Bell-state measurement (BSM) & Pauli frame receipt evaluated during Step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BellSwapRepeaterReceipt {
    /// Repeater hop index.
    pub hop_index: u16,
    /// Quantum repeater node HGEI v3 identity.
    pub repeater_node_hgei: HgeiV3,
    /// Bell-state measurement Pauli correction operator (`0 = I [Phi+]`, `1 = Z [Phi-]`, `2 = X [Psi+]`, `3 = XZ [Psi-]`).
    pub pauli_correction_frame: u8,
    /// Elapsed quantum memory $T_2$ storage dwell time in microseconds ($\le 100{,}000\text{ }\mu\text{s}$).
    pub memory_dwell_us: u32,
    /// BLAKE3 digest over the BSM outcome & classical feed-forward syndrome.
    pub bsm_syndrome_digest: [u8; 32],
}

/// Comprehensive error taxonomy for Stage 126 Quantum Entanglement Swapping & Teleportation Routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuantumEntanglementError {
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedRepeaterArchitecture(u16),
    IdenticalEndpoints,
    EmptyEprLinks,
    InsufficientBellFidelity {
        actual_permille: u16,
        min_required_permille: u16,
        max_allowed_permille: u16,
    },
    ChshInequalityViolationFailure {
        actual_milli: u16,
        min_quantum_milli: u16,
        tsirelson_max_milli: u16,
    },
    EmptySwapReceipts,
    InvalidPauliCorrectionFrame(u8),
    QuantumMemoryDecoherenceExceeded {
        actual_us: u32,
        max_coherence_us: u32,
    },
    InvalidEpochProgression {
        previous: u32,
        attempted: u32,
    },
    ZeroRepeaterHopCount,
    ZeroDistilledEprPairs,
    ZeroHashCommitment(&'static str),
    InvalidReservedBytes,
    MacVerificationFailed,
    LatencySloExceeded {
        elapsed_ns: u64,
        budget_ns: u64,
    },
}

impl fmt::Display for QuantumEntanglementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "invalid wire length: expected {expected}, got {actual}"
                )
            }
            Self::InvalidMagic(m) => write!(f, "invalid magic bytes: {m:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version: {v}"),
            Self::InvalidStageFlags(fl) => write!(f, "invalid stage flags: 0x{fl:02x}"),
            Self::UnsupportedRepeaterArchitecture(a) => {
                write!(f, "unsupported quantum repeater architecture: {a}")
            }
            Self::IdenticalEndpoints => {
                write!(f, "Alice and Bob quantum terminal HGEIs must be distinct")
            }
            Self::EmptyEprLinks => write!(f, "elementary EPR link list cannot be empty"),
            Self::InsufficientBellFidelity {
                actual_permille,
                min_required_permille,
                max_allowed_permille,
            } => write!(
                f,
                "Bell-state fidelity {actual_permille} permille outside [{min_required_permille}, {max_allowed_permille}]"
            ),
            Self::ChshInequalityViolationFailure {
                actual_milli,
                min_quantum_milli,
                tsirelson_max_milli,
            } => write!(
                f,
                "CHSH correlation {actual_milli} milli outside quantum violation range [{min_quantum_milli}, {tsirelson_max_milli}]"
            ),
            Self::EmptySwapReceipts => write!(f, "Bell-swap repeater receipts cannot be empty"),
            Self::InvalidPauliCorrectionFrame(p) => {
                write!(f, "invalid Pauli correction frame {p}: must be 0..=3")
            }
            Self::QuantumMemoryDecoherenceExceeded {
                actual_us,
                max_coherence_us,
            } => write!(
                f,
                "quantum memory dwell {actual_us} us exceeds T2 coherence limit {max_coherence_us} us"
            ),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => write!(
                f,
                "non-monotonic entanglement epoch: previous {previous}, attempted {attempted}"
            ),
            Self::ZeroRepeaterHopCount => write!(f, "repeater hop count must be non-zero"),
            Self::ZeroDistilledEprPairs => write!(f, "distilled EPR pair count must be non-zero"),
            Self::ZeroHashCommitment(field) => write!(f, "all-zero hash commitment in {field}"),
            Self::InvalidReservedBytes => write!(f, "reserved padding bytes must be all zeros"),
            Self::MacVerificationFailed => {
                write!(f, "keyed BLAKE3 MAC verification failed for HQER descriptor")
            }
            Self::LatencySloExceeded {
                elapsed_ns,
                budget_ns,
            } => write!(
                f,
                "quantum entanglement routing latency {elapsed_ns} ns exceeded budget {budget_ns} ns"
            ),
        }
    }
}

impl std::error::Error for QuantumEntanglementError {}

/// Canonical 240-byte wire descriptor for Stage 126 Quantum Entanglement Swapping (`HQER`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuantumEntanglementDescriptor {
    /// `[0..4]` `"HQER"` magic bytes.
    pub magic: [u8; 4],
    /// `[4]` Protocol version (`1`).
    pub version: u8,
    /// `[5]` Lifecycle completion bitmask (`0x0F`).
    pub stage_flags: u8,
    /// `[6..8]` Quantum repeater architecture (`1..=4`).
    pub repeater_architecture: u16,
    /// `[8..12]` Strictly monotonic entanglement epoch (`> 0`).
    pub entanglement_epoch: u32,
    /// `[12..16]` Number of intermediate quantum repeater hops (`> 0`).
    pub repeater_hop_count: u32,
    /// `[16..20]` Total distilled end-to-end EPR Bell pairs (`> 0`).
    pub distilled_epr_pairs: u32,
    /// `[20..22]` End-to-end purified Bell-state fidelity in permille (`850..=1000`).
    pub bell_state_fidelity_permille: u16,
    /// `[22..24]` Certified CHSH Bell inequality violation ($S \times 1000 \in 2050..=2828$).
    pub chsh_violation_milli: u16,
    /// `[24..28]` Cumulative quantum memory coherence dwell time in microseconds ($\le 100{,}000\text{ }\mu\text{s}$).
    pub memory_coherence_elapsed_us: u32,
    /// `[28..36]` Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// `[36..68]` Origin quantum terminal (Alice) HGEI v3 identity.
    pub alice_terminal_hgei: HgeiV3,
    /// `[68..100]` Destination quantum terminal (Bob) HGEI v3 identity.
    pub bob_terminal_hgei: HgeiV3,
    /// `[100..132]` Merkle root over elementary purified EPR Bell-pair links.
    pub epr_purification_merkle_root: [u8; 32],
    /// `[132..164]` Digest over multi-hop Bell-state swapping & Pauli correction frames.
    pub bell_swap_pauli_digest: [u8; 32],
    /// `[164..196]` Latched post-teleportation quantum mesh state root.
    pub post_teleportation_state_root: [u8; 32],
    /// `[196..208]` Zero-padded reserved bytes.
    pub reserved: [u8; 12],
    /// `[208..240]` Keyed BLAKE3 MAC over bytes `[0..208]`.
    pub mac: [u8; 32],
}

impl QuantumEntanglementDescriptor {
    /// Derive the 32-byte keyed BLAKE3 authentication key bound to Alice/Bob terminals and epoch.
    pub fn derive_mac_key(alice: &HgeiV3, bob: &HgeiV3, entanglement_epoch: u32) -> [u8; 32] {
        let mut context_material = [0u8; 68];
        context_material[0..32].copy_from_slice(&alice.0);
        context_material[32..64].copy_from_slice(&bob.0);
        context_material[64..68].copy_from_slice(&entanglement_epoch.to_be_bytes());
        let base_key = blake3_derive_key("HYPERII-V3-QUANTUM-ENTANGLEMENT-V1", &context_material);
        blake3_keyed_hash(&base_key, DOMAIN_QUANTUM_ENTANGLEMENT)
    }

    /// Serialize the descriptor into its canonical 240-byte big-endian wire representation.
    pub fn to_wire_bytes(&self) -> [u8; QUANTUM_ENTANGLEMENT_WIRE_LEN] {
        let mut out = [0u8; QUANTUM_ENTANGLEMENT_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.repeater_architecture.to_be_bytes());
        out[8..12].copy_from_slice(&self.entanglement_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.repeater_hop_count.to_be_bytes());
        out[16..20].copy_from_slice(&self.distilled_epr_pairs.to_be_bytes());
        out[20..22].copy_from_slice(&self.bell_state_fidelity_permille.to_be_bytes());
        out[22..24].copy_from_slice(&self.chsh_violation_milli.to_be_bytes());
        out[24..28].copy_from_slice(&self.memory_coherence_elapsed_us.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.alice_terminal_hgei.0);
        out[68..100].copy_from_slice(&self.bob_terminal_hgei.0);
        out[100..132].copy_from_slice(&self.epr_purification_merkle_root);
        out[132..164].copy_from_slice(&self.bell_swap_pauli_digest);
        out[164..196].copy_from_slice(&self.post_teleportation_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Verify the keyed BLAKE3 MAC and all quantum physics / cryptographic invariants.
    pub fn verify_mac(&self) -> Result<(), QuantumEntanglementError> {
        if self.magic != QUANTUM_ENTANGLEMENT_MAGIC {
            return Err(QuantumEntanglementError::InvalidMagic(self.magic));
        }
        if self.version != QUANTUM_ENTANGLEMENT_VERSION {
            return Err(QuantumEntanglementError::UnsupportedVersion(self.version));
        }
        if self.stage_flags != FLAG_ALL_QUANTUM_ENTANGLEMENT_STAGES {
            return Err(QuantumEntanglementError::InvalidStageFlags(
                self.stage_flags,
            ));
        }
        if !(1..=4).contains(&self.repeater_architecture) {
            return Err(QuantumEntanglementError::UnsupportedRepeaterArchitecture(
                self.repeater_architecture,
            ));
        }
        if self.entanglement_epoch == 0 {
            return Err(QuantumEntanglementError::InvalidEpochProgression {
                previous: 0,
                attempted: 0,
            });
        }
        if self.repeater_hop_count == 0 {
            return Err(QuantumEntanglementError::ZeroRepeaterHopCount);
        }
        if self.distilled_epr_pairs == 0 {
            return Err(QuantumEntanglementError::ZeroDistilledEprPairs);
        }
        if !(MIN_BELL_FIDELITY_PERMILLE..=MAX_BELL_FIDELITY_PERMILLE)
            .contains(&self.bell_state_fidelity_permille)
        {
            return Err(QuantumEntanglementError::InsufficientBellFidelity {
                actual_permille: self.bell_state_fidelity_permille,
                min_required_permille: MIN_BELL_FIDELITY_PERMILLE,
                max_allowed_permille: MAX_BELL_FIDELITY_PERMILLE,
            });
        }
        if !(MIN_CHSH_CORRELATION_MILLI..=MAX_CHSH_CORRELATION_MILLI)
            .contains(&self.chsh_violation_milli)
        {
            return Err(QuantumEntanglementError::ChshInequalityViolationFailure {
                actual_milli: self.chsh_violation_milli,
                min_quantum_milli: MIN_CHSH_CORRELATION_MILLI,
                tsirelson_max_milli: MAX_CHSH_CORRELATION_MILLI,
            });
        }
        if self.memory_coherence_elapsed_us > MAX_DECOHERENCE_WINDOW_US {
            return Err(QuantumEntanglementError::QuantumMemoryDecoherenceExceeded {
                actual_us: self.memory_coherence_elapsed_us,
                max_coherence_us: MAX_DECOHERENCE_WINDOW_US,
            });
        }
        if self.execution_latency_ns > MAX_QUANTUM_ENTANGLEMENT_LATENCY_NS {
            return Err(QuantumEntanglementError::LatencySloExceeded {
                elapsed_ns: self.execution_latency_ns,
                budget_ns: MAX_QUANTUM_ENTANGLEMENT_LATENCY_NS,
            });
        }
        if self.alice_terminal_hgei.0 == [0u8; 32] {
            return Err(QuantumEntanglementError::ZeroHashCommitment(
                "alice_terminal_hgei",
            ));
        }
        if self.bob_terminal_hgei.0 == [0u8; 32] {
            return Err(QuantumEntanglementError::ZeroHashCommitment(
                "bob_terminal_hgei",
            ));
        }
        if self.alice_terminal_hgei.0 == self.bob_terminal_hgei.0 {
            return Err(QuantumEntanglementError::IdenticalEndpoints);
        }
        if self.epr_purification_merkle_root == [0u8; 32] {
            return Err(QuantumEntanglementError::ZeroHashCommitment(
                "epr_purification_merkle_root",
            ));
        }
        if self.bell_swap_pauli_digest == [0u8; 32] {
            return Err(QuantumEntanglementError::ZeroHashCommitment(
                "bell_swap_pauli_digest",
            ));
        }
        if self.post_teleportation_state_root == [0u8; 32] {
            return Err(QuantumEntanglementError::ZeroHashCommitment(
                "post_teleportation_state_root",
            ));
        }
        if self.reserved != [0u8; 12] {
            return Err(QuantumEntanglementError::InvalidReservedBytes);
        }

        let wire = self.to_wire_bytes();
        let key = Self::derive_mac_key(
            &self.alice_terminal_hgei,
            &self.bob_terminal_hgei,
            self.entanglement_epoch,
        );
        let expected_mac = blake3_keyed_hash(&key, &wire[0..208]);
        let mut diff = 0u8;
        for (a, b) in self.mac.iter().zip(expected_mac.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(QuantumEntanglementError::MacVerificationFailed);
        }
        Ok(())
    }

    /// Deserialize and authenticate a 240-byte wire slice.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, QuantumEntanglementError> {
        if bytes.len() != QUANTUM_ENTANGLEMENT_WIRE_LEN {
            return Err(QuantumEntanglementError::InvalidWireLength {
                expected: QUANTUM_ENTANGLEMENT_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let stage_flags = bytes[5];
        let repeater_architecture = u16::from_be_bytes([bytes[6], bytes[7]]);
        let entanglement_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let repeater_hop_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let distilled_epr_pairs = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let bell_state_fidelity_permille = u16::from_be_bytes([bytes[20], bytes[21]]);
        let chsh_violation_milli = u16::from_be_bytes([bytes[22], bytes[23]]);
        let memory_coherence_elapsed_us =
            u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);

        let mut alice = [0u8; 32];
        alice.copy_from_slice(&bytes[36..68]);
        let mut bob = [0u8; 32];
        bob.copy_from_slice(&bytes[68..100]);

        let mut epr_purification_merkle_root = [0u8; 32];
        epr_purification_merkle_root.copy_from_slice(&bytes[100..132]);
        let mut bell_swap_pauli_digest = [0u8; 32];
        bell_swap_pauli_digest.copy_from_slice(&bytes[132..164]);
        let mut post_teleportation_state_root = [0u8; 32];
        post_teleportation_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            stage_flags,
            repeater_architecture,
            entanglement_epoch,
            repeater_hop_count,
            distilled_epr_pairs,
            bell_state_fidelity_permille,
            chsh_violation_milli,
            memory_coherence_elapsed_us,
            execution_latency_ns,
            alice_terminal_hgei: HgeiV3(alice),
            bob_terminal_hgei: HgeiV3(bob),
            epr_purification_merkle_root,
            bell_swap_pauli_digest,
            post_teleportation_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }
}

/// Stateful engine executing the 3-step Quantum Entanglement Swapping & Teleportation Routing lifecycle.
#[derive(Debug, Clone)]
pub struct QuantumEntanglementEngine {
    pub alice_terminal_hgei: HgeiV3,
    pub bob_terminal_hgei: HgeiV3,
    pub current_epoch: u32,
    pub current_state_root: [u8; 32],
}

impl QuantumEntanglementEngine {
    pub fn new(
        alice_terminal_hgei: HgeiV3,
        bob_terminal_hgei: HgeiV3,
        genesis_state_root: [u8; 32],
    ) -> Result<Self, QuantumEntanglementError> {
        if alice_terminal_hgei.0 == [0u8; 32] {
            return Err(QuantumEntanglementError::ZeroHashCommitment(
                "alice_terminal_hgei",
            ));
        }
        if bob_terminal_hgei.0 == [0u8; 32] {
            return Err(QuantumEntanglementError::ZeroHashCommitment(
                "bob_terminal_hgei",
            ));
        }
        if alice_terminal_hgei.0 == bob_terminal_hgei.0 {
            return Err(QuantumEntanglementError::IdenticalEndpoints);
        }
        if genesis_state_root == [0u8; 32] {
            return Err(QuantumEntanglementError::ZeroHashCommitment(
                "genesis_state_root",
            ));
        }
        Ok(Self {
            alice_terminal_hgei,
            bob_terminal_hgei,
            current_epoch: 0,
            current_state_root: genesis_state_root,
        })
    }

    /// Step 1: Validate repeater architecture, Bell-state fidelity, and CHSH inequality violation
    /// across elementary EPR links, then compute the EPR Purification Merkle Root.
    pub fn execute_step1_purify_elementary_epr_links(
        &self,
        repeater_architecture: u16,
        links: &[ElementaryEprLinkEntry],
    ) -> Result<[u8; 32], QuantumEntanglementError> {
        if !(1..=4).contains(&repeater_architecture) {
            return Err(QuantumEntanglementError::UnsupportedRepeaterArchitecture(
                repeater_architecture,
            ));
        }
        if links.is_empty() {
            return Err(QuantumEntanglementError::EmptyEprLinks);
        }

        let mut layer: Vec<[u8; 32]> = Vec::with_capacity(links.len());
        for lk in links {
            if !(MIN_BELL_FIDELITY_PERMILLE..=MAX_BELL_FIDELITY_PERMILLE)
                .contains(&lk.bell_fidelity_permille)
            {
                return Err(QuantumEntanglementError::InsufficientBellFidelity {
                    actual_permille: lk.bell_fidelity_permille,
                    min_required_permille: MIN_BELL_FIDELITY_PERMILLE,
                    max_allowed_permille: MAX_BELL_FIDELITY_PERMILLE,
                });
            }
            if !(MIN_CHSH_CORRELATION_MILLI..=MAX_CHSH_CORRELATION_MILLI)
                .contains(&lk.chsh_violation_milli)
            {
                return Err(QuantumEntanglementError::ChshInequalityViolationFailure {
                    actual_milli: lk.chsh_violation_milli,
                    min_quantum_milli: MIN_CHSH_CORRELATION_MILLI,
                    tsirelson_max_milli: MAX_CHSH_CORRELATION_MILLI,
                });
            }
            if lk.heralding_coincidence_digest == [0u8; 32] {
                return Err(QuantumEntanglementError::ZeroHashCommitment(
                    "heralding_coincidence_digest",
                ));
            }

            let mut preimage = [0u8; 40];
            preimage[0..2].copy_from_slice(&repeater_architecture.to_be_bytes());
            preimage[2..4].copy_from_slice(&lk.segment_index.to_be_bytes());
            preimage[4..6].copy_from_slice(&lk.bell_fidelity_permille.to_be_bytes());
            preimage[6..8].copy_from_slice(&lk.chsh_violation_milli.to_be_bytes());
            preimage[8..40].copy_from_slice(&lk.heralding_coincidence_digest);
            layer.push(blake3_hash(&preimage));
        }

        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            for pair in layer.chunks(2) {
                let mut node = [0u8; 64];
                node[0..32].copy_from_slice(&pair[0]);
                if pair.len() == 2 {
                    node[32..64].copy_from_slice(&pair[1]);
                } else {
                    node[32..64].copy_from_slice(&pair[0]);
                }
                next.push(blake3_hash(&node));
            }
            layer = next;
        }

        Ok(layer[0])
    }

    /// Step 2: Execute BDCZ entanglement swapping across intermediate quantum repeaters,
    /// enforce Pauli correction frame validity and $T_2$ coherence windows, and derive the Bell-Swap Pauli Digest.
    pub fn execute_step2_execute_bell_state_swapping(
        &self,
        receipts: &[BellSwapRepeaterReceipt],
    ) -> Result<[u8; 32], QuantumEntanglementError> {
        if receipts.is_empty() {
            return Err(QuantumEntanglementError::EmptySwapReceipts);
        }

        let mut preimage = Vec::with_capacity(
            DOMAIN_QUANTUM_ENTANGLEMENT.len() + receipts.len() * (2 + 32 + 1 + 4 + 32),
        );
        preimage.extend_from_slice(DOMAIN_QUANTUM_ENTANGLEMENT);

        for rc in receipts {
            if rc.repeater_node_hgei.0 == [0u8; 32] {
                return Err(QuantumEntanglementError::ZeroHashCommitment(
                    "repeater_node_hgei",
                ));
            }
            if rc.pauli_correction_frame > 3 {
                return Err(QuantumEntanglementError::InvalidPauliCorrectionFrame(
                    rc.pauli_correction_frame,
                ));
            }
            if rc.memory_dwell_us > MAX_DECOHERENCE_WINDOW_US {
                return Err(QuantumEntanglementError::QuantumMemoryDecoherenceExceeded {
                    actual_us: rc.memory_dwell_us,
                    max_coherence_us: MAX_DECOHERENCE_WINDOW_US,
                });
            }
            if rc.bsm_syndrome_digest == [0u8; 32] {
                return Err(QuantumEntanglementError::ZeroHashCommitment(
                    "bsm_syndrome_digest",
                ));
            }

            preimage.extend_from_slice(&rc.hop_index.to_be_bytes());
            preimage.extend_from_slice(&rc.repeater_node_hgei.0);
            preimage.push(rc.pauli_correction_frame);
            preimage.extend_from_slice(&rc.memory_dwell_us.to_be_bytes());
            preimage.extend_from_slice(&rc.bsm_syndrome_digest);
        }

        Ok(blake3_hash(&preimage))
    }

    /// Step 3: Advance monotonic entanglement epoch, anchor post-teleportation state root, and latch 240-byte descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_entanglement_route_state(
        &mut self,
        next_epoch: u32,
        repeater_architecture: u16,
        repeater_hop_count: u32,
        distilled_epr_pairs: u32,
        bell_state_fidelity_permille: u16,
        chsh_violation_milli: u16,
        memory_coherence_elapsed_us: u32,
        epr_purification_merkle_root: [u8; 32],
        bell_swap_pauli_digest: [u8; 32],
    ) -> Result<QuantumEntanglementDescriptor, QuantumEntanglementError> {
        let start = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(QuantumEntanglementError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if !(1..=4).contains(&repeater_architecture) {
            return Err(QuantumEntanglementError::UnsupportedRepeaterArchitecture(
                repeater_architecture,
            ));
        }
        if repeater_hop_count == 0 {
            return Err(QuantumEntanglementError::ZeroRepeaterHopCount);
        }
        if distilled_epr_pairs == 0 {
            return Err(QuantumEntanglementError::ZeroDistilledEprPairs);
        }
        if !(MIN_BELL_FIDELITY_PERMILLE..=MAX_BELL_FIDELITY_PERMILLE)
            .contains(&bell_state_fidelity_permille)
        {
            return Err(QuantumEntanglementError::InsufficientBellFidelity {
                actual_permille: bell_state_fidelity_permille,
                min_required_permille: MIN_BELL_FIDELITY_PERMILLE,
                max_allowed_permille: MAX_BELL_FIDELITY_PERMILLE,
            });
        }
        if !(MIN_CHSH_CORRELATION_MILLI..=MAX_CHSH_CORRELATION_MILLI)
            .contains(&chsh_violation_milli)
        {
            return Err(QuantumEntanglementError::ChshInequalityViolationFailure {
                actual_milli: chsh_violation_milli,
                min_quantum_milli: MIN_CHSH_CORRELATION_MILLI,
                tsirelson_max_milli: MAX_CHSH_CORRELATION_MILLI,
            });
        }
        if memory_coherence_elapsed_us > MAX_DECOHERENCE_WINDOW_US {
            return Err(QuantumEntanglementError::QuantumMemoryDecoherenceExceeded {
                actual_us: memory_coherence_elapsed_us,
                max_coherence_us: MAX_DECOHERENCE_WINDOW_US,
            });
        }
        if epr_purification_merkle_root == [0u8; 32] {
            return Err(QuantumEntanglementError::ZeroHashCommitment(
                "epr_purification_merkle_root",
            ));
        }
        if bell_swap_pauli_digest == [0u8; 32] {
            return Err(QuantumEntanglementError::ZeroHashCommitment(
                "bell_swap_pauli_digest",
            ));
        }

        let mut state_preimage = Vec::with_capacity(32 * 5 + 24);
        state_preimage.extend_from_slice(&self.current_state_root);
        state_preimage.extend_from_slice(&epr_purification_merkle_root);
        state_preimage.extend_from_slice(&bell_swap_pauli_digest);
        state_preimage.extend_from_slice(&self.alice_terminal_hgei.0);
        state_preimage.extend_from_slice(&self.bob_terminal_hgei.0);
        state_preimage.extend_from_slice(&next_epoch.to_be_bytes());
        state_preimage.extend_from_slice(&repeater_hop_count.to_be_bytes());
        state_preimage.extend_from_slice(&distilled_epr_pairs.to_be_bytes());
        state_preimage.extend_from_slice(&bell_state_fidelity_permille.to_be_bytes());
        state_preimage.extend_from_slice(&chsh_violation_milli.to_be_bytes());
        state_preimage.extend_from_slice(&memory_coherence_elapsed_us.to_be_bytes());
        let post_teleportation_state_root = blake3_hash(&state_preimage);

        let execution_latency_ns = (start.elapsed().as_nanos() as u64).max(1);
        if execution_latency_ns > MAX_QUANTUM_ENTANGLEMENT_LATENCY_NS {
            return Err(QuantumEntanglementError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                budget_ns: MAX_QUANTUM_ENTANGLEMENT_LATENCY_NS,
            });
        }

        let mut desc = QuantumEntanglementDescriptor {
            magic: QUANTUM_ENTANGLEMENT_MAGIC,
            version: QUANTUM_ENTANGLEMENT_VERSION,
            stage_flags: FLAG_ALL_QUANTUM_ENTANGLEMENT_STAGES,
            repeater_architecture,
            entanglement_epoch: next_epoch,
            repeater_hop_count,
            distilled_epr_pairs,
            bell_state_fidelity_permille,
            chsh_violation_milli,
            memory_coherence_elapsed_us,
            execution_latency_ns,
            alice_terminal_hgei: self.alice_terminal_hgei,
            bob_terminal_hgei: self.bob_terminal_hgei,
            epr_purification_merkle_root,
            bell_swap_pauli_digest,
            post_teleportation_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let wire = desc.to_wire_bytes();
        let key = QuantumEntanglementDescriptor::derive_mac_key(
            &self.alice_terminal_hgei,
            &self.bob_terminal_hgei,
            next_epoch,
        );
        desc.mac = blake3_keyed_hash(&key, &wire[0..208]);

        self.current_epoch = next_epoch;
        self.current_state_root = post_teleportation_state_root;
        Ok(desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_links() -> Vec<ElementaryEprLinkEntry> {
        vec![
            ElementaryEprLinkEntry {
                segment_index: 0,
                bell_fidelity_permille: 965,
                chsh_violation_milli: 2_680,
                heralding_coincidence_digest: [0x31u8; 32],
            },
            ElementaryEprLinkEntry {
                segment_index: 1,
                bell_fidelity_permille: 958,
                chsh_violation_milli: 2_640,
                heralding_coincidence_digest: [0x32u8; 32],
            },
        ]
    }

    fn sample_receipts() -> Vec<BellSwapRepeaterReceipt> {
        vec![
            BellSwapRepeaterReceipt {
                hop_index: 0,
                repeater_node_hgei: HgeiV3([0x41u8; 32]),
                pauli_correction_frame: 1,
                memory_dwell_us: 1_200,
                bsm_syndrome_digest: [0x61u8; 32],
            },
            BellSwapRepeaterReceipt {
                hop_index: 1,
                repeater_node_hgei: HgeiV3([0x42u8; 32]),
                pauli_correction_frame: 3,
                memory_dwell_us: 1_450,
                bsm_syndrome_digest: [0x62u8; 32],
            },
        ]
    }

    #[test]
    fn unit_stage126_quantum_entanglement_wire_roundtrip() {
        let mut engine = QuantumEntanglementEngine::new(
            HgeiV3([0x11u8; 32]),
            HgeiV3([0x22u8; 32]),
            [0x77u8; 32],
        )
        .expect("engine init");
        let links = sample_links();
        let epr_root = engine
            .execute_step1_purify_elementary_epr_links(
                REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
                &links,
            )
            .expect("step 1");
        let receipts = sample_receipts();
        let swap_digest = engine
            .execute_step2_execute_bell_state_swapping(&receipts)
            .expect("step 2");
        let desc = engine
            .execute_step3_latch_entanglement_route_state(
                1,
                REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
                4,
                512,
                960,
                2_650,
                2_650,
                epr_root,
                swap_digest,
            )
            .expect("step 3");

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), QUANTUM_ENTANGLEMENT_WIRE_LEN);
        assert_eq!(&wire[0..4], &QUANTUM_ENTANGLEMENT_MAGIC);

        let decoded = QuantumEntanglementDescriptor::from_wire_bytes(&wire).expect("decode");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn unit_stage126_fidelity_and_chsh_bounds_rejection() {
        let engine = QuantumEntanglementEngine::new(
            HgeiV3([0x11u8; 32]),
            HgeiV3([0x22u8; 32]),
            [0x77u8; 32],
        )
        .expect("engine init");

        let mut low_fidelity = sample_links();
        low_fidelity[0].bell_fidelity_permille = MIN_BELL_FIDELITY_PERMILLE - 1;
        assert!(matches!(
            engine.execute_step1_purify_elementary_epr_links(
                REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
                &low_fidelity
            ),
            Err(QuantumEntanglementError::InsufficientBellFidelity { .. })
        ));

        let mut classical_chsh = sample_links();
        classical_chsh[0].chsh_violation_milli = 1_990; // <= 2.000 classical limit
        assert!(matches!(
            engine.execute_step1_purify_elementary_epr_links(
                REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
                &classical_chsh
            ),
            Err(QuantumEntanglementError::ChshInequalityViolationFailure { .. })
        ));

        let mut super_quantum_chsh = sample_links();
        super_quantum_chsh[0].chsh_violation_milli = MAX_CHSH_CORRELATION_MILLI + 10;
        assert!(matches!(
            engine.execute_step1_purify_elementary_epr_links(
                REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
                &super_quantum_chsh
            ),
            Err(QuantumEntanglementError::ChshInequalityViolationFailure { .. })
        ));
    }

    #[test]
    fn unit_stage126_decoherence_and_epoch_regression_rejection() {
        let mut engine = QuantumEntanglementEngine::new(
            HgeiV3([0x11u8; 32]),
            HgeiV3([0x22u8; 32]),
            [0x77u8; 32],
        )
        .expect("engine init");
        let links = sample_links();
        let epr_root = engine
            .execute_step1_purify_elementary_epr_links(
                REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
                &links,
            )
            .expect("step 1");

        let mut decohered = sample_receipts();
        decohered[0].memory_dwell_us = MAX_DECOHERENCE_WINDOW_US + 1;
        assert!(matches!(
            engine.execute_step2_execute_bell_state_swapping(&decohered),
            Err(QuantumEntanglementError::QuantumMemoryDecoherenceExceeded { .. })
        ));

        let receipts = sample_receipts();
        let swap_digest = engine
            .execute_step2_execute_bell_state_swapping(&receipts)
            .expect("step 2");

        let _ = engine
            .execute_step3_latch_entanglement_route_state(
                2,
                REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
                4,
                512,
                960,
                2_650,
                2_650,
                epr_root,
                swap_digest,
            )
            .expect("epoch 2");

        assert!(matches!(
            engine.execute_step3_latch_entanglement_route_state(
                2,
                REPEATER_GENERATION_2G_QEC_CSS_ENCODED,
                4,
                512,
                960,
                2_650,
                2_650,
                epr_root,
                swap_digest,
            ),
            Err(QuantumEntanglementError::InvalidEpochProgression { .. })
        ));
    }
}
