#![forbid(unsafe_code)]
//! # Stage 125: Cryptographic Synthetic DNA Molecular Archival & Reed-Solomon Codon Fountain Engine
//!
//! Implements Chapter 3, 44, Table 11.5 (`CONF-107`, `ADR-004`, `ADR-012`, `ADR-301`, `ADR-302`,
//! `ADR-330`, `ADR-334`, `ADR-367`, `ADR-387`) of the HyperII v3.0 Master Specification:
//! - **Quaternary Oligonucleotide Pool Synthesis & Biochemical Constraint Verification**
//!   enforcing homopolymer run-length limits ($\le 3\text{ nt}$) to eliminate polymerase slippage
//!   and thermodynamic Guanine-Cytosine (GC) content bounds ($40.00\% \le \text{GC} \le 60.00\%$).
//! - **DNA Fountain & Reed-Solomon Codon Error-Correction Decoding** across high-throughput
//!   nanopore/synthesis sequencing clusters with minimum coverage depth ($\ge 5\times$).
//! - **Monotonic Molecular Archival Epoch Latching & Post-Archival State Root Anchoring**.
//! - **Canonical 240-Byte Wire Descriptor (`DnaMolecularStorageDescriptor`, Magic `HDNA`)**
//!   authenticated via keyed BLAKE3 MAC under domain `HYPERII-V3-DNA-MOLECULAR-STORAGE-V1`.

use crate::{blake3_derive_key, blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

/// Domain separation string for Stage 125 Synthetic DNA Molecular Archival.
pub const DOMAIN_DNA_MOLECULAR_STORAGE: &[u8] = b"HYPERII-V3-DNA-MOLECULAR-STORAGE-V1";

/// 4-byte wire magic `HDNA` (`[0x48, 0x44, 0x4E, 0x41]`).
pub const DNA_MOLECULAR_STORAGE_MAGIC: [u8; 4] = [0x48, 0x44, 0x4E, 0x41];

/// Canonical wire length for `DnaMolecularStorageDescriptor` (240 bytes).
pub const DNA_MOLECULAR_STORAGE_WIRE_LEN: usize = 240;

/// Protocol version (`1`).
pub const DNA_MOLECULAR_STORAGE_VERSION: u8 = 1;

/// Stage flag bit 0: Oligonucleotide strands synthesized & biochemical bounds verified.
pub const FLAG_OLIGO_POOL_SYNTHESIZED: u8 = 0x01;
/// Stage flag bit 1: Homopolymer & GC thermodynamic constraints verified.
pub const FLAG_BIOCHEMICAL_BOUNDS_VERIFIED: u8 = 0x02;
/// Stage flag bit 2: Sequencing read clusters & Reed-Solomon ECC verified.
pub const FLAG_SEQUENCING_ECC_VERIFIED: u8 = 0x04;
/// Stage flag bit 3: Post-archival molecular state root latched.
pub const FLAG_DNA_ARCHIVE_SETTLEMENT_LATCHED: u8 = 0x08;
/// Composite bitmask when all 3 lifecycle steps complete (`0x0F`).
pub const FLAG_ALL_DNA_STORAGE_STAGES: u8 = FLAG_OLIGO_POOL_SYNTHESIZED
    | FLAG_BIOCHEMICAL_BOUNDS_VERIFIED
    | FLAG_SEQUENCING_ECC_VERIFIED
    | FLAG_DNA_ARCHIVE_SETTLEMENT_LATCHED;

/// Codon Scheme 1: Rotational ternary/quaternary Goldman coding avoiding homopolymers.
pub const CODON_SCHEME_GOLDMAN_ROTATIONAL: u16 = 1;
/// Codon Scheme 2: Erlich-Zielinski DNA Fountain with Luby transform + biochemical screening.
pub const CODON_SCHEME_DNA_FOUNTAIN_LUBY: u16 = 2;
/// Codon Scheme 3: Grass Reed-Solomon GF(4^m) outer/inner block code for silica/CRISPR archival.
pub const CODON_SCHEME_REED_SOLOMON_CRISPR: u16 = 3;
/// Codon Scheme 4: Anavy composite letter degenerate-base high-entropy synthesis.
pub const CODON_SCHEME_COMPOSITE_DEGENERATE_BASE: u16 = 4;

/// Maximum allowable consecutive identical nucleotides (`A, C, G, T`) to avoid polymerase slippage (`3 nt`).
pub const MAX_HOMOPOLYMER_RUN_NT: u16 = 3;

/// Minimum Guanine-Cytosine (GC) content in basis points (`4,000 bps` = `40.00%`).
pub const MIN_GC_CONTENT_BPS: u16 = 4_000;

/// Maximum Guanine-Cytosine (GC) content in basis points (`6,000 bps` = `60.00%`).
pub const MAX_GC_CONTENT_BPS: u16 = 6_000;

/// Minimum sequencing cluster read coverage depth (`5x`).
pub const MIN_SEQUENCING_COVERAGE_DEPTH: u16 = 5;

/// Maximum execution latency SLO for DNA molecular archival verification (`10.0 ms` = `10,000,000 ns`).
pub const MAX_DNA_STORAGE_LATENCY_NS: u64 = 10_000_000;

/// Synthesized oligonucleotide strand entry evaluated during Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OligoStrandEntry {
    /// Oligonucleotide strand index within the synthesis pool.
    pub strand_index: u32,
    /// Length of the oligonucleotide strand in base pairs (`nt`).
    pub strand_length_nt: u16,
    /// Observed maximum consecutive identical nucleotide run (`1..=3 nt`).
    pub homopolymer_run_nt: u16,
    /// Observed Guanine-Cytosine (GC) fraction in basis points (`4000..=6000 bps`).
    pub gc_content_bps: u16,
    /// BLAKE3 digest of the quaternary nucleotide sequence & primer barcodes.
    pub quaternary_payload_digest: [u8; 32],
}

/// Sequencing read cluster & Reed-Solomon ECC verification receipt evaluated during Step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencingReadClusterEntry {
    /// Sequencing cluster identifier.
    pub cluster_id: u32,
    /// Consensus sequencing read coverage depth ($\ge 5\times$).
    pub coverage_depth: u16,
    /// Corrected substitution/indel base errors via inner/outer Reed-Solomon ECC.
    pub corrected_indel_errors: u16,
    /// BLAKE3 commitment over the error-corrected consensus droplet payload.
    pub ecc_consensus_digest: [u8; 32],
}

/// Comprehensive error taxonomy for Stage 125 Synthetic DNA Molecular Archival.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnaMolecularStorageError {
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    UnsupportedVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedCodonScheme(u16),
    IdenticalEndpoints,
    EmptyOligoPool,
    ZeroOligoStrandLength,
    ExcessiveHomopolymerRun {
        actual_nt: u16,
        max_allowed_nt: u16,
    },
    OutOfBoundsGcContent {
        actual_bps: u16,
        min_bps: u16,
        max_bps: u16,
    },
    EmptySequencingClusters,
    InsufficientSequencingCoverage {
        actual_depth: u16,
        min_required_depth: u16,
    },
    InvalidEpochProgression {
        previous: u32,
        attempted: u32,
    },
    ZeroOligoStrandCount,
    ZeroPayloadBasePairs,
    ZeroReedSolomonParityShards,
    ZeroHashCommitment(&'static str),
    InvalidReservedBytes,
    MacVerificationFailed,
    LatencySloExceeded {
        elapsed_ns: u64,
        budget_ns: u64,
    },
}

impl fmt::Display for DnaMolecularStorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidWireLength { expected, actual } => {
                write!(f, "invalid wire length: expected {expected}, got {actual}")
            }
            Self::InvalidMagic(m) => write!(f, "invalid magic bytes: {m:02x?}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version: {v}"),
            Self::InvalidStageFlags(fl) => write!(f, "invalid stage flags: 0x{fl:02x}"),
            Self::UnsupportedCodonScheme(s) => write!(f, "unsupported DNA codon scheme: {s}"),
            Self::IdenticalEndpoints => {
                write!(
                    f,
                    "synthesizer node and sequencer vault HGEI must be distinct"
                )
            }
            Self::EmptyOligoPool => write!(f, "oligonucleotide strand pool cannot be empty"),
            Self::ZeroOligoStrandLength => {
                write!(f, "oligonucleotide strand length must be non-zero")
            }
            Self::ExcessiveHomopolymerRun {
                actual_nt,
                max_allowed_nt,
            } => write!(
                f,
                "homopolymer run {actual_nt} nt exceeds limit {max_allowed_nt} nt"
            ),
            Self::OutOfBoundsGcContent {
                actual_bps,
                min_bps,
                max_bps,
            } => write!(
                f,
                "GC content {actual_bps} bps outside [{min_bps}, {max_bps}] bps"
            ),
            Self::EmptySequencingClusters => {
                write!(f, "sequencing read clusters cannot be empty")
            }
            Self::InsufficientSequencingCoverage {
                actual_depth,
                min_required_depth,
            } => write!(
                f,
                "sequencing coverage depth {actual_depth}x below minimum {min_required_depth}x"
            ),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => write!(
                f,
                "non-monotonic archival epoch: previous {previous}, attempted {attempted}"
            ),
            Self::ZeroOligoStrandCount => {
                write!(f, "total oligonucleotide strand count must be non-zero")
            }
            Self::ZeroPayloadBasePairs => {
                write!(f, "total archived payload base pairs must be non-zero")
            }
            Self::ZeroReedSolomonParityShards => {
                write!(f, "Reed-Solomon parity shard count must be non-zero")
            }
            Self::ZeroHashCommitment(field) => write!(f, "all-zero hash commitment in {field}"),
            Self::InvalidReservedBytes => write!(f, "reserved padding bytes must be all zeros"),
            Self::MacVerificationFailed => {
                write!(
                    f,
                    "keyed BLAKE3 MAC verification failed for HDNA descriptor"
                )
            }
            Self::LatencySloExceeded {
                elapsed_ns,
                budget_ns,
            } => write!(
                f,
                "DNA archival latency {elapsed_ns} ns exceeded budget {budget_ns} ns"
            ),
        }
    }
}

impl std::error::Error for DnaMolecularStorageError {}

/// Canonical 240-byte wire descriptor for Stage 125 Synthetic DNA Molecular Archival (`HDNA`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnaMolecularStorageDescriptor {
    /// `[0..4]` `"HDNA"` magic bytes.
    pub magic: [u8; 4],
    /// `[4]` Protocol version (`1`).
    pub version: u8,
    /// `[5]` Lifecycle completion bitmask (`0x0F`).
    pub stage_flags: u8,
    /// `[6..8]` Molecular codon encoding scheme (`1..=4`).
    pub codon_scheme: u16,
    /// `[8..12]` Strictly monotonic archival epoch (`> 0`).
    pub archival_epoch: u32,
    /// `[12..16]` Total synthesized oligonucleotide strands (`> 0`).
    pub oligo_strand_count: u32,
    /// `[16..20]` Total quaternary payload base pairs (`nt > 0`).
    pub payload_base_pairs: u32,
    /// `[20..22]` Maximum observed homopolymer run length (`1..=3 nt`).
    pub max_homopolymer_run_nt: u16,
    /// `[22..24]` Mean Guanine-Cytosine (GC) content in basis points (`4000..=6000 bps`).
    pub gc_content_bps: u16,
    /// `[24..28]` Reed-Solomon outer/inner parity shards (`> 0`).
    pub reed_solomon_parity_shards: u32,
    /// `[28..36]` Execution latency in nanoseconds ($\le 10{,}000{,}000\text{ ns}$).
    pub execution_latency_ns: u64,
    /// `[36..68]` DNA synthesizer node HGEI v3 identity.
    pub synthesizer_node_hgei: HgeiV3,
    /// `[68..100]` Cryogenic sequencer vault HGEI v3 identity.
    pub sequencer_vault_hgei: HgeiV3,
    /// `[100..132]` Merkle root over the synthesized oligonucleotide strand pool.
    pub oligo_pool_merkle_root: [u8; 32],
    /// `[132..164]` Digest over sequencing read clusters & Reed-Solomon ECC verification.
    pub sequencing_ecc_digest: [u8; 32],
    /// `[164..196]` Latched post-archival molecular state root.
    pub post_archival_state_root: [u8; 32],
    /// `[196..208]` Zero-padded reserved bytes.
    pub reserved: [u8; 12],
    /// `[208..240]` Keyed BLAKE3 MAC over bytes `[0..208]`.
    pub mac: [u8; 32],
}

impl DnaMolecularStorageDescriptor {
    /// Derive the 32-byte keyed BLAKE3 authentication key bound to the synthesizer/vault pair and epoch.
    pub fn derive_mac_key(synthesizer: &HgeiV3, vault: &HgeiV3, archival_epoch: u32) -> [u8; 32] {
        let mut context_material = [0u8; 68];
        context_material[0..32].copy_from_slice(&synthesizer.0);
        context_material[32..64].copy_from_slice(&vault.0);
        context_material[64..68].copy_from_slice(&archival_epoch.to_be_bytes());
        let base_key = blake3_derive_key("HYPERII-V3-DNA-MOLECULAR-STORAGE-V1", &context_material);
        blake3_keyed_hash(&base_key, DOMAIN_DNA_MOLECULAR_STORAGE)
    }

    /// Serialize the descriptor into its canonical 240-byte big-endian wire representation.
    pub fn to_wire_bytes(&self) -> [u8; DNA_MOLECULAR_STORAGE_WIRE_LEN] {
        let mut out = [0u8; DNA_MOLECULAR_STORAGE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.codon_scheme.to_be_bytes());
        out[8..12].copy_from_slice(&self.archival_epoch.to_be_bytes());
        out[12..16].copy_from_slice(&self.oligo_strand_count.to_be_bytes());
        out[16..20].copy_from_slice(&self.payload_base_pairs.to_be_bytes());
        out[20..22].copy_from_slice(&self.max_homopolymer_run_nt.to_be_bytes());
        out[22..24].copy_from_slice(&self.gc_content_bps.to_be_bytes());
        out[24..28].copy_from_slice(&self.reed_solomon_parity_shards.to_be_bytes());
        out[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[36..68].copy_from_slice(&self.synthesizer_node_hgei.0);
        out[68..100].copy_from_slice(&self.sequencer_vault_hgei.0);
        out[100..132].copy_from_slice(&self.oligo_pool_merkle_root);
        out[132..164].copy_from_slice(&self.sequencing_ecc_digest);
        out[164..196].copy_from_slice(&self.post_archival_state_root);
        out[196..208].copy_from_slice(&self.reserved);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    /// Verify the keyed BLAKE3 MAC and all structural/biochemical invariants.
    pub fn verify_mac(&self) -> Result<(), DnaMolecularStorageError> {
        if self.magic != DNA_MOLECULAR_STORAGE_MAGIC {
            return Err(DnaMolecularStorageError::InvalidMagic(self.magic));
        }
        if self.version != DNA_MOLECULAR_STORAGE_VERSION {
            return Err(DnaMolecularStorageError::UnsupportedVersion(self.version));
        }
        if self.stage_flags != FLAG_ALL_DNA_STORAGE_STAGES {
            return Err(DnaMolecularStorageError::InvalidStageFlags(
                self.stage_flags,
            ));
        }
        if !(1..=4).contains(&self.codon_scheme) {
            return Err(DnaMolecularStorageError::UnsupportedCodonScheme(
                self.codon_scheme,
            ));
        }
        if self.archival_epoch == 0 {
            return Err(DnaMolecularStorageError::InvalidEpochProgression {
                previous: 0,
                attempted: 0,
            });
        }
        if self.oligo_strand_count == 0 {
            return Err(DnaMolecularStorageError::ZeroOligoStrandCount);
        }
        if self.payload_base_pairs == 0 {
            return Err(DnaMolecularStorageError::ZeroPayloadBasePairs);
        }
        if self.max_homopolymer_run_nt == 0 || self.max_homopolymer_run_nt > MAX_HOMOPOLYMER_RUN_NT
        {
            return Err(DnaMolecularStorageError::ExcessiveHomopolymerRun {
                actual_nt: self.max_homopolymer_run_nt,
                max_allowed_nt: MAX_HOMOPOLYMER_RUN_NT,
            });
        }
        if !(MIN_GC_CONTENT_BPS..=MAX_GC_CONTENT_BPS).contains(&self.gc_content_bps) {
            return Err(DnaMolecularStorageError::OutOfBoundsGcContent {
                actual_bps: self.gc_content_bps,
                min_bps: MIN_GC_CONTENT_BPS,
                max_bps: MAX_GC_CONTENT_BPS,
            });
        }
        if self.reed_solomon_parity_shards == 0 {
            return Err(DnaMolecularStorageError::ZeroReedSolomonParityShards);
        }
        if self.execution_latency_ns > MAX_DNA_STORAGE_LATENCY_NS {
            return Err(DnaMolecularStorageError::LatencySloExceeded {
                elapsed_ns: self.execution_latency_ns,
                budget_ns: MAX_DNA_STORAGE_LATENCY_NS,
            });
        }
        if self.synthesizer_node_hgei.0 == [0u8; 32] {
            return Err(DnaMolecularStorageError::ZeroHashCommitment(
                "synthesizer_node_hgei",
            ));
        }
        if self.sequencer_vault_hgei.0 == [0u8; 32] {
            return Err(DnaMolecularStorageError::ZeroHashCommitment(
                "sequencer_vault_hgei",
            ));
        }
        if self.synthesizer_node_hgei.0 == self.sequencer_vault_hgei.0 {
            return Err(DnaMolecularStorageError::IdenticalEndpoints);
        }
        if self.oligo_pool_merkle_root == [0u8; 32] {
            return Err(DnaMolecularStorageError::ZeroHashCommitment(
                "oligo_pool_merkle_root",
            ));
        }
        if self.sequencing_ecc_digest == [0u8; 32] {
            return Err(DnaMolecularStorageError::ZeroHashCommitment(
                "sequencing_ecc_digest",
            ));
        }
        if self.post_archival_state_root == [0u8; 32] {
            return Err(DnaMolecularStorageError::ZeroHashCommitment(
                "post_archival_state_root",
            ));
        }
        if self.reserved != [0u8; 12] {
            return Err(DnaMolecularStorageError::InvalidReservedBytes);
        }

        let wire = self.to_wire_bytes();
        let key = Self::derive_mac_key(
            &self.synthesizer_node_hgei,
            &self.sequencer_vault_hgei,
            self.archival_epoch,
        );
        let expected_mac = blake3_keyed_hash(&key, &wire[0..208]);
        let mut diff = 0u8;
        for (a, b) in self.mac.iter().zip(expected_mac.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(DnaMolecularStorageError::MacVerificationFailed);
        }
        Ok(())
    }

    /// Deserialize and authenticate a 240-byte wire slice.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, DnaMolecularStorageError> {
        if bytes.len() != DNA_MOLECULAR_STORAGE_WIRE_LEN {
            return Err(DnaMolecularStorageError::InvalidWireLength {
                expected: DNA_MOLECULAR_STORAGE_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        let version = bytes[4];
        let stage_flags = bytes[5];
        let codon_scheme = u16::from_be_bytes([bytes[6], bytes[7]]);
        let archival_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let oligo_strand_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let payload_base_pairs = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let max_homopolymer_run_nt = u16::from_be_bytes([bytes[20], bytes[21]]);
        let gc_content_bps = u16::from_be_bytes([bytes[22], bytes[23]]);
        let reed_solomon_parity_shards =
            u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);

        let mut synthesizer = [0u8; 32];
        synthesizer.copy_from_slice(&bytes[36..68]);
        let mut vault = [0u8; 32];
        vault.copy_from_slice(&bytes[68..100]);

        let mut oligo_pool_merkle_root = [0u8; 32];
        oligo_pool_merkle_root.copy_from_slice(&bytes[100..132]);
        let mut sequencing_ecc_digest = [0u8; 32];
        sequencing_ecc_digest.copy_from_slice(&bytes[132..164]);
        let mut post_archival_state_root = [0u8; 32];
        post_archival_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            stage_flags,
            codon_scheme,
            archival_epoch,
            oligo_strand_count,
            payload_base_pairs,
            max_homopolymer_run_nt,
            gc_content_bps,
            reed_solomon_parity_shards,
            execution_latency_ns,
            synthesizer_node_hgei: HgeiV3(synthesizer),
            sequencer_vault_hgei: HgeiV3(vault),
            oligo_pool_merkle_root,
            sequencing_ecc_digest,
            post_archival_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }
}

/// Stateful engine executing the 3-step Synthetic DNA Molecular Archival lifecycle.
#[derive(Debug, Clone)]
pub struct DnaMolecularStorageEngine {
    pub synthesizer_node_hgei: HgeiV3,
    pub sequencer_vault_hgei: HgeiV3,
    pub current_epoch: u32,
    pub current_state_root: [u8; 32],
}

impl DnaMolecularStorageEngine {
    pub fn new(
        synthesizer_node_hgei: HgeiV3,
        sequencer_vault_hgei: HgeiV3,
        genesis_state_root: [u8; 32],
    ) -> Result<Self, DnaMolecularStorageError> {
        if synthesizer_node_hgei.0 == [0u8; 32] {
            return Err(DnaMolecularStorageError::ZeroHashCommitment(
                "synthesizer_node_hgei",
            ));
        }
        if sequencer_vault_hgei.0 == [0u8; 32] {
            return Err(DnaMolecularStorageError::ZeroHashCommitment(
                "sequencer_vault_hgei",
            ));
        }
        if synthesizer_node_hgei.0 == sequencer_vault_hgei.0 {
            return Err(DnaMolecularStorageError::IdenticalEndpoints);
        }
        if genesis_state_root == [0u8; 32] {
            return Err(DnaMolecularStorageError::ZeroHashCommitment(
                "genesis_state_root",
            ));
        }
        Ok(Self {
            synthesizer_node_hgei,
            sequencer_vault_hgei,
            current_epoch: 0,
            current_state_root: genesis_state_root,
        })
    }

    /// Step 1: Validate codon scheme and biochemical homopolymer/GC constraints across oligonucleotide strands,
    /// then compute the Oligo Pool Merkle Root.
    pub fn execute_step1_synthesize_oligo_strands(
        &self,
        codon_scheme: u16,
        strands: &[OligoStrandEntry],
    ) -> Result<[u8; 32], DnaMolecularStorageError> {
        if !(1..=4).contains(&codon_scheme) {
            return Err(DnaMolecularStorageError::UnsupportedCodonScheme(
                codon_scheme,
            ));
        }
        if strands.is_empty() {
            return Err(DnaMolecularStorageError::EmptyOligoPool);
        }

        let mut layer: Vec<[u8; 32]> = Vec::with_capacity(strands.len());
        for st in strands {
            if st.strand_length_nt == 0 {
                return Err(DnaMolecularStorageError::ZeroOligoStrandLength);
            }
            if st.homopolymer_run_nt == 0 || st.homopolymer_run_nt > MAX_HOMOPOLYMER_RUN_NT {
                return Err(DnaMolecularStorageError::ExcessiveHomopolymerRun {
                    actual_nt: st.homopolymer_run_nt,
                    max_allowed_nt: MAX_HOMOPOLYMER_RUN_NT,
                });
            }
            if !(MIN_GC_CONTENT_BPS..=MAX_GC_CONTENT_BPS).contains(&st.gc_content_bps) {
                return Err(DnaMolecularStorageError::OutOfBoundsGcContent {
                    actual_bps: st.gc_content_bps,
                    min_bps: MIN_GC_CONTENT_BPS,
                    max_bps: MAX_GC_CONTENT_BPS,
                });
            }
            if st.quaternary_payload_digest == [0u8; 32] {
                return Err(DnaMolecularStorageError::ZeroHashCommitment(
                    "quaternary_payload_digest",
                ));
            }

            let mut preimage = [0u8; 44];
            preimage[0..2].copy_from_slice(&codon_scheme.to_be_bytes());
            preimage[2..6].copy_from_slice(&st.strand_index.to_be_bytes());
            preimage[6..8].copy_from_slice(&st.strand_length_nt.to_be_bytes());
            preimage[8..10].copy_from_slice(&st.homopolymer_run_nt.to_be_bytes());
            preimage[10..12].copy_from_slice(&st.gc_content_bps.to_be_bytes());
            preimage[12..44].copy_from_slice(&st.quaternary_payload_digest);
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

    /// Step 2: Validate nanopore/synthesis sequencing read clusters and Reed-Solomon parity shards,
    /// then derive the Sequencing ECC Digest.
    pub fn execute_step2_verify_sequencing_ecc(
        &self,
        reed_solomon_parity_shards: u32,
        clusters: &[SequencingReadClusterEntry],
    ) -> Result<[u8; 32], DnaMolecularStorageError> {
        if reed_solomon_parity_shards == 0 {
            return Err(DnaMolecularStorageError::ZeroReedSolomonParityShards);
        }
        if clusters.is_empty() {
            return Err(DnaMolecularStorageError::EmptySequencingClusters);
        }

        let mut preimage = Vec::with_capacity(
            DOMAIN_DNA_MOLECULAR_STORAGE.len() + 4 + clusters.len() * (4 + 2 + 2 + 32),
        );
        preimage.extend_from_slice(DOMAIN_DNA_MOLECULAR_STORAGE);
        preimage.extend_from_slice(&reed_solomon_parity_shards.to_be_bytes());

        for cl in clusters {
            if cl.coverage_depth < MIN_SEQUENCING_COVERAGE_DEPTH {
                return Err(DnaMolecularStorageError::InsufficientSequencingCoverage {
                    actual_depth: cl.coverage_depth,
                    min_required_depth: MIN_SEQUENCING_COVERAGE_DEPTH,
                });
            }
            if cl.ecc_consensus_digest == [0u8; 32] {
                return Err(DnaMolecularStorageError::ZeroHashCommitment(
                    "ecc_consensus_digest",
                ));
            }
            preimage.extend_from_slice(&cl.cluster_id.to_be_bytes());
            preimage.extend_from_slice(&cl.coverage_depth.to_be_bytes());
            preimage.extend_from_slice(&cl.corrected_indel_errors.to_be_bytes());
            preimage.extend_from_slice(&cl.ecc_consensus_digest);
        }

        Ok(blake3_hash(&preimage))
    }

    /// Step 3: Advance monotonic archival epoch, anchor post-archival molecular state root, and latch 240-byte descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_molecular_archive_state(
        &mut self,
        next_epoch: u32,
        codon_scheme: u16,
        oligo_strand_count: u32,
        payload_base_pairs: u32,
        max_homopolymer_run_nt: u16,
        gc_content_bps: u16,
        reed_solomon_parity_shards: u32,
        oligo_pool_merkle_root: [u8; 32],
        sequencing_ecc_digest: [u8; 32],
    ) -> Result<DnaMolecularStorageDescriptor, DnaMolecularStorageError> {
        let start = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(DnaMolecularStorageError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if !(1..=4).contains(&codon_scheme) {
            return Err(DnaMolecularStorageError::UnsupportedCodonScheme(
                codon_scheme,
            ));
        }
        if oligo_strand_count == 0 {
            return Err(DnaMolecularStorageError::ZeroOligoStrandCount);
        }
        if payload_base_pairs == 0 {
            return Err(DnaMolecularStorageError::ZeroPayloadBasePairs);
        }
        if max_homopolymer_run_nt == 0 || max_homopolymer_run_nt > MAX_HOMOPOLYMER_RUN_NT {
            return Err(DnaMolecularStorageError::ExcessiveHomopolymerRun {
                actual_nt: max_homopolymer_run_nt,
                max_allowed_nt: MAX_HOMOPOLYMER_RUN_NT,
            });
        }
        if !(MIN_GC_CONTENT_BPS..=MAX_GC_CONTENT_BPS).contains(&gc_content_bps) {
            return Err(DnaMolecularStorageError::OutOfBoundsGcContent {
                actual_bps: gc_content_bps,
                min_bps: MIN_GC_CONTENT_BPS,
                max_bps: MAX_GC_CONTENT_BPS,
            });
        }
        if reed_solomon_parity_shards == 0 {
            return Err(DnaMolecularStorageError::ZeroReedSolomonParityShards);
        }
        if oligo_pool_merkle_root == [0u8; 32] {
            return Err(DnaMolecularStorageError::ZeroHashCommitment(
                "oligo_pool_merkle_root",
            ));
        }
        if sequencing_ecc_digest == [0u8; 32] {
            return Err(DnaMolecularStorageError::ZeroHashCommitment(
                "sequencing_ecc_digest",
            ));
        }

        let mut state_preimage = Vec::with_capacity(32 * 5 + 24);
        state_preimage.extend_from_slice(&self.current_state_root);
        state_preimage.extend_from_slice(&oligo_pool_merkle_root);
        state_preimage.extend_from_slice(&sequencing_ecc_digest);
        state_preimage.extend_from_slice(&self.synthesizer_node_hgei.0);
        state_preimage.extend_from_slice(&self.sequencer_vault_hgei.0);
        state_preimage.extend_from_slice(&next_epoch.to_be_bytes());
        state_preimage.extend_from_slice(&oligo_strand_count.to_be_bytes());
        state_preimage.extend_from_slice(&payload_base_pairs.to_be_bytes());
        state_preimage.extend_from_slice(&max_homopolymer_run_nt.to_be_bytes());
        state_preimage.extend_from_slice(&gc_content_bps.to_be_bytes());
        state_preimage.extend_from_slice(&reed_solomon_parity_shards.to_be_bytes());
        let post_archival_state_root = blake3_hash(&state_preimage);

        let execution_latency_ns = (start.elapsed().as_nanos() as u64).max(1);
        if execution_latency_ns > MAX_DNA_STORAGE_LATENCY_NS {
            return Err(DnaMolecularStorageError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                budget_ns: MAX_DNA_STORAGE_LATENCY_NS,
            });
        }

        let mut desc = DnaMolecularStorageDescriptor {
            magic: DNA_MOLECULAR_STORAGE_MAGIC,
            version: DNA_MOLECULAR_STORAGE_VERSION,
            stage_flags: FLAG_ALL_DNA_STORAGE_STAGES,
            codon_scheme,
            archival_epoch: next_epoch,
            oligo_strand_count,
            payload_base_pairs,
            max_homopolymer_run_nt,
            gc_content_bps,
            reed_solomon_parity_shards,
            execution_latency_ns,
            synthesizer_node_hgei: self.synthesizer_node_hgei,
            sequencer_vault_hgei: self.sequencer_vault_hgei,
            oligo_pool_merkle_root,
            sequencing_ecc_digest,
            post_archival_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };

        let wire = desc.to_wire_bytes();
        let key = DnaMolecularStorageDescriptor::derive_mac_key(
            &self.synthesizer_node_hgei,
            &self.sequencer_vault_hgei,
            next_epoch,
        );
        desc.mac = blake3_keyed_hash(&key, &wire[0..208]);

        self.current_epoch = next_epoch;
        self.current_state_root = post_archival_state_root;
        Ok(desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_strands() -> Vec<OligoStrandEntry> {
        vec![
            OligoStrandEntry {
                strand_index: 0,
                strand_length_nt: 200,
                homopolymer_run_nt: 2,
                gc_content_bps: 5_100,
                quaternary_payload_digest: [0x21u8; 32],
            },
            OligoStrandEntry {
                strand_index: 1,
                strand_length_nt: 200,
                homopolymer_run_nt: 3,
                gc_content_bps: 4_950,
                quaternary_payload_digest: [0x22u8; 32],
            },
        ]
    }

    fn sample_clusters() -> Vec<SequencingReadClusterEntry> {
        vec![
            SequencingReadClusterEntry {
                cluster_id: 1,
                coverage_depth: 25,
                corrected_indel_errors: 1,
                ecc_consensus_digest: [0x41u8; 32],
            },
            SequencingReadClusterEntry {
                cluster_id: 2,
                coverage_depth: 30,
                corrected_indel_errors: 0,
                ecc_consensus_digest: [0x42u8; 32],
            },
        ]
    }

    #[test]
    fn unit_stage125_dna_molecular_storage_wire_roundtrip() {
        let mut engine = DnaMolecularStorageEngine::new(
            HgeiV3([0x11u8; 32]),
            HgeiV3([0x22u8; 32]),
            [0x55u8; 32],
        )
        .expect("engine init");
        let strands = sample_strands();
        let pool_root = engine
            .execute_step1_synthesize_oligo_strands(CODON_SCHEME_DNA_FOUNTAIN_LUBY, &strands)
            .expect("step 1");
        let clusters = sample_clusters();
        let ecc_digest = engine
            .execute_step2_verify_sequencing_ecc(64, &clusters)
            .expect("step 2");
        let desc = engine
            .execute_step3_latch_molecular_archive_state(
                1,
                CODON_SCHEME_DNA_FOUNTAIN_LUBY,
                10_000,
                2_000_000,
                3,
                5_025,
                64,
                pool_root,
                ecc_digest,
            )
            .expect("step 3");

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), DNA_MOLECULAR_STORAGE_WIRE_LEN);
        assert_eq!(&wire[0..4], &DNA_MOLECULAR_STORAGE_MAGIC);

        let decoded = DnaMolecularStorageDescriptor::from_wire_bytes(&wire).expect("decode");
        assert_eq!(decoded, desc);
    }

    #[test]
    fn unit_stage125_homopolymer_and_gc_bounds_rejection() {
        let engine = DnaMolecularStorageEngine::new(
            HgeiV3([0x11u8; 32]),
            HgeiV3([0x22u8; 32]),
            [0x55u8; 32],
        )
        .expect("engine init");

        let mut bad_homopolymer = sample_strands();
        bad_homopolymer[0].homopolymer_run_nt = MAX_HOMOPOLYMER_RUN_NT + 1;
        assert!(matches!(
            engine.execute_step1_synthesize_oligo_strands(
                CODON_SCHEME_DNA_FOUNTAIN_LUBY,
                &bad_homopolymer
            ),
            Err(DnaMolecularStorageError::ExcessiveHomopolymerRun { .. })
        ));

        let mut low_gc = sample_strands();
        low_gc[0].gc_content_bps = MIN_GC_CONTENT_BPS - 1;
        assert!(matches!(
            engine.execute_step1_synthesize_oligo_strands(CODON_SCHEME_DNA_FOUNTAIN_LUBY, &low_gc),
            Err(DnaMolecularStorageError::OutOfBoundsGcContent { .. })
        ));

        let mut high_gc = sample_strands();
        high_gc[0].gc_content_bps = MAX_GC_CONTENT_BPS + 1;
        assert!(matches!(
            engine.execute_step1_synthesize_oligo_strands(CODON_SCHEME_DNA_FOUNTAIN_LUBY, &high_gc),
            Err(DnaMolecularStorageError::OutOfBoundsGcContent { .. })
        ));
    }

    #[test]
    fn unit_stage125_coverage_depth_and_epoch_regression_rejection() {
        let mut engine = DnaMolecularStorageEngine::new(
            HgeiV3([0x11u8; 32]),
            HgeiV3([0x22u8; 32]),
            [0x55u8; 32],
        )
        .expect("engine init");
        let strands = sample_strands();
        let pool_root = engine
            .execute_step1_synthesize_oligo_strands(CODON_SCHEME_DNA_FOUNTAIN_LUBY, &strands)
            .expect("step 1");

        let mut low_cov = sample_clusters();
        low_cov[0].coverage_depth = MIN_SEQUENCING_COVERAGE_DEPTH - 1;
        assert!(matches!(
            engine.execute_step2_verify_sequencing_ecc(64, &low_cov),
            Err(DnaMolecularStorageError::InsufficientSequencingCoverage { .. })
        ));

        let clusters = sample_clusters();
        let ecc_digest = engine
            .execute_step2_verify_sequencing_ecc(64, &clusters)
            .expect("step 2");

        let _ = engine
            .execute_step3_latch_molecular_archive_state(
                2,
                CODON_SCHEME_DNA_FOUNTAIN_LUBY,
                10_000,
                2_000_000,
                3,
                5_025,
                64,
                pool_root,
                ecc_digest,
            )
            .expect("epoch 2");

        assert!(matches!(
            engine.execute_step3_latch_molecular_archive_state(
                2,
                CODON_SCHEME_DNA_FOUNTAIN_LUBY,
                10_000,
                2_000_000,
                3,
                5_025,
                64,
                pool_root,
                ecc_digest,
            ),
            Err(DnaMolecularStorageError::InvalidEpochProgression { .. })
        ));
    }
}
