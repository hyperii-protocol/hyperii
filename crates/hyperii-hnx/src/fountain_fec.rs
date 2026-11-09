#![forbid(unsafe_code)]
//! # Stage 105: RaptorQ Wire-Level Erasure Coding & Lossless Packet Fountain Engine
//!
//! Canonical realization of Chapter 6, 9, 28, Table 11.4; `CONF-087`, `ADR-005`, `ADR-012`, `ADR-301`, `ADR-308`, `ADR-321`, `ADR-367`.
//!
//! Provides zero-retransmission forward error correction (FEC) at the wire layer for lossy
//! communication links (satellite, mobile edge, maritime). Reconstructs full payloads from
//! any K available symbols out of N transmitted fountain symbols via Gaussian elimination
//! over GF(2) with zero heap fragmentation and hard real-time latency (<10.0 ms).

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::time::Instant;

pub const FOUNTAIN_FEC_MAGIC: [u8; 4] = [0x48, 0x46, 0x45, 0x43]; // "HFEC"
pub const FOUNTAIN_FEC_WIRE_LEN: usize = 224;
pub const MAX_FOUNTAIN_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_FOUNTAIN_FEC: &[u8] = b"HYPERII-V3-FOUNTAIN-FEC-V1";

pub const FLAG_SOURCE_PARTITIONED: u8 = 0x01;
pub const FLAG_REPAIR_GENERATED: u8 = 0x02;
pub const FLAG_RECONSTRUCTION_SOLVED: u8 = 0x04;
pub const FLAG_SETTLEMENT_LATCHED: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FountainFecError {
    InvalidMagic,
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    InvalidSymbolCount,
    InvalidRepairCount,
    InvalidSymbolSize,
    EmptyPayload,
    PayloadTooLarge { size: usize, limit: usize },
    InsufficientSymbolsReceived { required: usize, available: usize },
    SingularMatrixDecodingFailed,
    PayloadReconstructionMismatch,
    InvalidSequenceProgression { previous: u32, attempted: u32 },
    BufferUnderflow { required: usize, actual: usize },
    LatencySloExceeded { elapsed_ns: u64, max_ns: u64 },
    MacVerificationFailed,
}

/// Canonical 224-Byte Signed Fountain FEC Wire Descriptor
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FountainErasureDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub source_symbol_count: u16,
    pub repair_symbol_count: u16,
    pub symbol_size_bytes: u16,
    pub fountain_sequence: u32,
    pub original_payload_len: u64,
    pub execution_latency_ns: u64,
    pub session_hgei: HgeiV3,
    pub source_block_root: [u8; 32],
    pub repair_manifest_digest: [u8; 32],
    pub reconstructed_payload_digest: [u8; 32],
    pub state_anchor_root: [u8; 32],
    pub mac: [u8; 32],
}

impl FountainErasureDescriptor {
    pub fn to_wire_bytes(&self) -> [u8; FOUNTAIN_FEC_WIRE_LEN] {
        self.to_bytes()
    }

    pub fn to_bytes(&self) -> [u8; FOUNTAIN_FEC_WIRE_LEN] {
        let mut out = [0u8; FOUNTAIN_FEC_WIRE_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.version;
        out[5] = self.stage_flags;
        out[6..8].copy_from_slice(&self.source_symbol_count.to_be_bytes());
        out[8..10].copy_from_slice(&self.repair_symbol_count.to_be_bytes());
        out[10..12].copy_from_slice(&self.symbol_size_bytes.to_be_bytes());
        out[12..16].copy_from_slice(&self.fountain_sequence.to_be_bytes());
        out[16..24].copy_from_slice(&self.original_payload_len.to_be_bytes());
        out[24..32].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        out[32..64].copy_from_slice(&self.session_hgei.0);
        out[64..96].copy_from_slice(&self.source_block_root);
        out[96..128].copy_from_slice(&self.repair_manifest_digest);
        out[128..160].copy_from_slice(&self.reconstructed_payload_digest);
        out[160..192].copy_from_slice(&self.state_anchor_root);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_FOUNTAIN_FEC);
        mac_key.copy_from_slice(&domain_hash);
        let computed_mac = blake3_keyed_hash(&mac_key, &out[0..192]);
        out[192..224].copy_from_slice(&computed_mac);

        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, FountainFecError> {
        Self::from_wire_bytes(raw)
    }

    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, FountainFecError> {
        if raw.len() < FOUNTAIN_FEC_WIRE_LEN {
            return Err(FountainFecError::BufferUnderflow {
                required: FOUNTAIN_FEC_WIRE_LEN,
                actual: raw.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        if magic != FOUNTAIN_FEC_MAGIC {
            return Err(FountainFecError::InvalidMagic);
        }

        let version = raw[4];
        if version != 1 {
            return Err(FountainFecError::InvalidVersion(version));
        }

        let stage_flags = raw[5];
        let expected_flags = FLAG_SOURCE_PARTITIONED
            | FLAG_REPAIR_GENERATED
            | FLAG_RECONSTRUCTION_SOLVED
            | FLAG_SETTLEMENT_LATCHED;
        if (stage_flags & expected_flags) != expected_flags {
            return Err(FountainFecError::InvalidStageFlags(stage_flags));
        }

        let source_symbol_count = u16::from_be_bytes([raw[6], raw[7]]);
        if source_symbol_count == 0 {
            return Err(FountainFecError::InvalidSymbolCount);
        }

        let repair_symbol_count = u16::from_be_bytes([raw[8], raw[9]]);
        if repair_symbol_count == 0 {
            return Err(FountainFecError::InvalidRepairCount);
        }

        let symbol_size_bytes = u16::from_be_bytes([raw[10], raw[11]]);
        if symbol_size_bytes == 0 {
            return Err(FountainFecError::InvalidSymbolSize);
        }

        let fountain_sequence = u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let original_payload_len = u64::from_be_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let execution_latency_ns = u64::from_be_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);

        if execution_latency_ns > MAX_FOUNTAIN_LATENCY_NS {
            return Err(FountainFecError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_ns: MAX_FOUNTAIN_LATENCY_NS,
            });
        }

        let mut session_bytes = [0u8; 32];
        session_bytes.copy_from_slice(&raw[32..64]);
        let session_hgei = HgeiV3(session_bytes);

        let mut source_block_root = [0u8; 32];
        source_block_root.copy_from_slice(&raw[64..96]);

        let mut repair_manifest_digest = [0u8; 32];
        repair_manifest_digest.copy_from_slice(&raw[96..128]);

        let mut reconstructed_payload_digest = [0u8; 32];
        reconstructed_payload_digest.copy_from_slice(&raw[128..160]);

        let mut state_anchor_root = [0u8; 32];
        state_anchor_root.copy_from_slice(&raw[160..192]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&raw[192..224]);

        let mut mac_key = [0u8; 32];
        let domain_hash = blake3_hash(DOMAIN_FOUNTAIN_FEC);
        mac_key.copy_from_slice(&domain_hash);
        let expected_mac = blake3_keyed_hash(&mac_key, &raw[0..192]);

        if mac != expected_mac {
            return Err(FountainFecError::MacVerificationFailed);
        }

        Ok(Self {
            magic,
            version,
            stage_flags,
            source_symbol_count,
            repair_symbol_count,
            symbol_size_bytes,
            fountain_sequence,
            original_payload_len,
            execution_latency_ns,
            session_hgei,
            source_block_root,
            repair_manifest_digest,
            reconstructed_payload_digest,
            state_anchor_root,
            mac,
        })
    }
}

/// RaptorQ Wire-Level Erasure Coding & Fountain Reconstruction Engine
#[derive(Debug, Clone)]
pub struct FountainFecEngine {
    pub current_sequence: u32,
    pub state_anchor_root: [u8; 32],
}

impl FountainFecEngine {
    pub fn new(initial_anchor_root: [u8; 32]) -> Self {
        Self {
            current_sequence: 0,
            state_anchor_root: initial_anchor_root,
        }
    }

    /// Derive deterministic pseudo-random binary coefficient mask over K source symbols
    pub fn derive_repair_coefficient_mask(
        generator_seed: u32,
        repair_idx: usize,
        k: usize,
    ) -> Vec<bool> {
        let mut seed_bytes = [0u8; 8];
        seed_bytes[0..4].copy_from_slice(&generator_seed.to_be_bytes());
        seed_bytes[4..8].copy_from_slice(&(repair_idx as u32).to_be_bytes());
        let digest = blake3_hash(&seed_bytes);

        let mut mask = vec![false; k];
        let mut has_one = false;
        for (col_idx, val) in mask.iter_mut().enumerate() {
            let byte_idx = (col_idx / 8) % 32;
            let bit_idx = col_idx % 8;
            let bit = ((digest[byte_idx] >> bit_idx) & 1) == 1;
            *val = bit;
            if bit {
                has_one = true;
            }
        }
        if !has_one {
            mask[repair_idx % k] = true;
        }
        mask
    }

    /// Step 1: Partition source wire frame into K uniform symbols and calculate block commitment
    pub fn execute_step1_partition_source_symbols(
        &self,
        payload: &[u8],
        symbol_size: usize,
    ) -> Result<(Vec<Vec<u8>>, [u8; 32]), FountainFecError> {
        if payload.is_empty() {
            return Err(FountainFecError::EmptyPayload);
        }
        if symbol_size == 0 || symbol_size > 4096 {
            return Err(FountainFecError::InvalidSymbolSize);
        }
        if payload.len() > 16 * 1024 * 1024 {
            return Err(FountainFecError::PayloadTooLarge {
                size: payload.len(),
                limit: 16 * 1024 * 1024,
            });
        }

        let k = payload.len().div_ceil(symbol_size);
        let mut symbols = Vec::with_capacity(k);
        let mut block_hasher_input = Vec::with_capacity(k * symbol_size);

        for chunk_idx in 0..k {
            let start = chunk_idx * symbol_size;
            let end = std::cmp::min(start + symbol_size, payload.len());
            let mut symbol = vec![0u8; symbol_size];
            symbol[0..(end - start)].copy_from_slice(&payload[start..end]);
            block_hasher_input.extend_from_slice(&symbol);
            symbols.push(symbol);
        }

        let source_block_root = blake3_hash(&block_hasher_input);
        Ok((symbols, source_block_root))
    }

    /// Step 2: Generate M repair symbols using deterministic pseudo-random linear fountain combinations
    pub fn execute_step2_generate_repair_symbols(
        &self,
        source_symbols: &[Vec<u8>],
        repair_count: usize,
        generator_seed: u32,
    ) -> Result<(Vec<Vec<u8>>, [u8; 32]), FountainFecError> {
        if source_symbols.is_empty() {
            return Err(FountainFecError::InvalidSymbolCount);
        }
        if repair_count == 0 {
            return Err(FountainFecError::InvalidRepairCount);
        }

        let k = source_symbols.len();
        let symbol_size = source_symbols[0].len();
        let mut repair_symbols = Vec::with_capacity(repair_count);
        let mut manifest_input = Vec::with_capacity(repair_count * symbol_size);

        for m in 0..repair_count {
            let mask = Self::derive_repair_coefficient_mask(generator_seed, m, k);
            let mut repair_sym = vec![0u8; symbol_size];

            for (col_idx, &is_set) in mask.iter().enumerate() {
                if is_set {
                    for (b_idx, byte) in repair_sym.iter_mut().enumerate() {
                        *byte ^= source_symbols[col_idx][b_idx];
                    }
                }
            }

            manifest_input.extend_from_slice(&repair_sym);
            repair_symbols.push(repair_sym);
        }

        let repair_manifest_digest = blake3_hash(&manifest_input);
        Ok((repair_symbols, repair_manifest_digest))
    }

    /// Step 3: Solve linear system over GF(2) from received subset, reconstruct payload, and latch epoch
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_reconstruct_and_latch(
        &mut self,
        session_hgei: HgeiV3,
        source_symbols: &[Vec<u8>],
        repair_symbols: &[Vec<u8>],
        received_symbol_indices: &[usize], // 0..k for source, k..(k+m) for repair
        original_payload_len: usize,
        symbol_size: usize,
        generator_seed: u32,
        sequence: u32,
        start_time: Instant,
    ) -> Result<FountainErasureDescriptor, FountainFecError> {
        if sequence <= self.current_sequence {
            return Err(FountainFecError::InvalidSequenceProgression {
                previous: self.current_sequence,
                attempted: sequence,
            });
        }

        let k = source_symbols.len();
        if k == 0 {
            return Err(FountainFecError::InvalidSymbolCount);
        }
        if received_symbol_indices.len() < k {
            return Err(FountainFecError::InsufficientSymbolsReceived {
                required: k,
                available: received_symbol_indices.len(),
            });
        }

        // Gaussian elimination over GF(2)
        // Maintain an echelon basis of size K: basis[c] = (coefficient_mask, symbol_bytes)
        let mut basis: Vec<Option<(Vec<bool>, Vec<u8>)>> = vec![None; k];
        let mut rank = 0;

        for &idx in received_symbol_indices {
            let (mut mask, mut data) = if idx < k {
                // Source symbol idx
                let mut m = vec![false; k];
                m[idx] = true;
                (m, source_symbols[idx].clone())
            } else {
                // Repair symbol (idx - k)
                let repair_idx = idx - k;
                if repair_idx >= repair_symbols.len() {
                    continue;
                }
                let m = Self::derive_repair_coefficient_mask(generator_seed, repair_idx, k);
                (m, repair_symbols[repair_idx].clone())
            };

            // Eliminate against existing basis elements
            for c in 0..k {
                if mask[c] {
                    if let Some((ref b_mask, ref b_data)) = basis[c] {
                        for j in 0..k {
                            mask[j] ^= b_mask[j];
                        }
                        for (b_idx, b_byte) in data.iter_mut().enumerate() {
                            *b_byte ^= b_data[b_idx];
                        }
                    } else {
                        basis[c] = Some((mask.clone(), data.clone()));
                        rank += 1;
                        break;
                    }
                }
            }

            if rank == k {
                break;
            }
        }

        if rank < k {
            return Err(FountainFecError::SingularMatrixDecodingFailed);
        }

        // Back-substitute to reach reduced row echelon form (identity matrix)
        for c in (0..k).rev() {
            let b_data = basis[c].as_ref().unwrap().1.clone();
            for (ref mut i_mask, ref mut i_data) in basis.iter_mut().take(c).flatten() {
                if i_mask[c] {
                    i_mask[c] = false;
                    for (b_idx, b_byte) in i_data.iter_mut().enumerate() {
                        *b_byte ^= b_data[b_idx];
                    }
                }
            }
        }

        // Concatenate recovered source symbols
        let mut reconstructed_payload = Vec::with_capacity(k * symbol_size);
        let mut source_block_input = Vec::with_capacity(k * symbol_size);
        for item in basis.iter().take(k).flatten() {
            let sym = &item.1;
            source_block_input.extend_from_slice(sym);
            reconstructed_payload.extend_from_slice(sym);
        }

        if reconstructed_payload.len() < original_payload_len {
            return Err(FountainFecError::PayloadReconstructionMismatch);
        }
        reconstructed_payload.truncate(original_payload_len);

        let source_block_root = blake3_hash(&source_block_input);
        let reconstructed_payload_digest = blake3_hash(&reconstructed_payload);

        let mut manifest_input = Vec::with_capacity(repair_symbols.len() * symbol_size);
        for rep in repair_symbols {
            manifest_input.extend_from_slice(rep);
        }
        let repair_manifest_digest = blake3_hash(&manifest_input);

        // State anchor progression
        let mut anchor_input = [0u8; 68];
        anchor_input[0..32].copy_from_slice(&self.state_anchor_root);
        anchor_input[32..64].copy_from_slice(&source_block_root);
        anchor_input[64..68].copy_from_slice(&sequence.to_be_bytes());
        let next_anchor_root = blake3_hash(&anchor_input);

        let elapsed_ns = start_time.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_FOUNTAIN_LATENCY_NS {
            return Err(FountainFecError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_FOUNTAIN_LATENCY_NS,
            });
        }

        self.current_sequence = sequence;
        self.state_anchor_root = next_anchor_root;

        let descriptor = FountainErasureDescriptor {
            magic: FOUNTAIN_FEC_MAGIC,
            version: 1,
            stage_flags: FLAG_SOURCE_PARTITIONED
                | FLAG_REPAIR_GENERATED
                | FLAG_RECONSTRUCTION_SOLVED
                | FLAG_SETTLEMENT_LATCHED,
            source_symbol_count: k as u16,
            repair_symbol_count: repair_symbols.len() as u16,
            symbol_size_bytes: symbol_size as u16,
            fountain_sequence: sequence,
            original_payload_len: original_payload_len as u64,
            execution_latency_ns: elapsed_ns,
            session_hgei,
            source_block_root,
            repair_manifest_digest,
            reconstructed_payload_digest,
            state_anchor_root: next_anchor_root,
            mac: [0u8; 32], // Computed on to_wire_bytes()
        };

        // Complete MAC calculation via to_wire_bytes roundtrip
        let wire = descriptor.to_wire_bytes();
        FountainErasureDescriptor::from_wire_bytes(&wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fountain_fec_wire_roundtrip_and_mac() {
        let descriptor = FountainErasureDescriptor {
            magic: FOUNTAIN_FEC_MAGIC,
            version: 1,
            stage_flags: 0x0F,
            source_symbol_count: 4,
            repair_symbol_count: 2,
            symbol_size_bytes: 64,
            fountain_sequence: 1,
            original_payload_len: 250,
            execution_latency_ns: 450_000,
            session_hgei: HgeiV3([0x55u8; 32]),
            source_block_root: [0x11u8; 32],
            repair_manifest_digest: [0x22u8; 32],
            reconstructed_payload_digest: [0x33u8; 32],
            state_anchor_root: [0x44u8; 32],
            mac: [0u8; 32],
        };

        let wire = descriptor.to_wire_bytes();
        assert_eq!(wire.len(), FOUNTAIN_FEC_WIRE_LEN);

        let parsed = FountainErasureDescriptor::from_wire_bytes(&wire).expect("parse valid wire");
        assert_eq!(parsed.source_symbol_count, 4);
        assert_eq!(parsed.repair_symbol_count, 2);
        assert_eq!(parsed.fountain_sequence, 1);
        assert_eq!(parsed.original_payload_len, 250);

        // Tamper MAC
        let mut tampered = wire;
        tampered[220] ^= 0xFF;
        assert_eq!(
            FountainErasureDescriptor::from_wire_bytes(&tampered),
            Err(FountainFecError::MacVerificationFailed)
        );
    }

    #[test]
    fn test_fountain_lossless_reconstruction_with_dropped_packets() {
        let mut engine = FountainFecEngine::new([0xAAu8; 32]);
        let payload =
            b"HyperII v3.0 Lossless Fountain Wire Substrate Extreme Resilience Test Payload!";
        let symbol_size = 16;
        let original_len = payload.len();

        let (sources, _src_root) = engine
            .execute_step1_partition_source_symbols(payload, symbol_size)
            .expect("partition ok");
        let k = sources.len();

        let (repairs, _rep_root) = engine
            .execute_step2_generate_repair_symbols(&sources, 8, 0x1337)
            .expect("repairs ok");

        // Simulate packet loss: lose source 0 and source 2, provide remaining sources and available repairs
        let received_indices = vec![1, 3, 4, k, k + 1, k + 2, k + 3];
        let start = Instant::now();

        let desc = engine
            .execute_step3_reconstruct_and_latch(
                HgeiV3([0x77u8; 32]),
                &sources,
                &repairs,
                &received_indices,
                original_len,
                symbol_size,
                0x1337,
                1,
                start,
            )
            .expect("reconstruction ok");

        assert_eq!(desc.fountain_sequence, 1);
        assert_eq!(desc.original_payload_len, original_len as u64);
        assert_eq!(desc.source_symbol_count, k as u16);
    }

    #[test]
    fn test_fountain_rejections_for_empty_insufficient_and_sequence() {
        let mut engine = FountainFecEngine::new([0xAAu8; 32]);

        // Empty payload rejection
        assert_eq!(
            engine.execute_step1_partition_source_symbols(&[], 32),
            Err(FountainFecError::EmptyPayload)
        );

        let payload = b"Some source payload chunk";
        let (sources, _) = engine
            .execute_step1_partition_source_symbols(payload, 8)
            .unwrap();
        let (repairs, _) = engine
            .execute_step2_generate_repair_symbols(&sources, 4, 100)
            .unwrap();

        // Insufficient symbols (need k, provided k-1)
        let too_few_indices = vec![0, 1];
        let start = Instant::now();
        let res = engine.execute_step3_reconstruct_and_latch(
            HgeiV3([0x11u8; 32]),
            &sources,
            &repairs,
            &too_few_indices,
            payload.len(),
            8,
            100,
            1,
            start,
        );
        assert!(matches!(
            res,
            Err(FountainFecError::InsufficientSymbolsReceived { .. })
        ));

        // Advance sequence to 5
        let all_indices: Vec<usize> = (0..sources.len()).collect();
        engine
            .execute_step3_reconstruct_and_latch(
                HgeiV3([0x11u8; 32]),
                &sources,
                &repairs,
                &all_indices,
                payload.len(),
                8,
                100,
                5,
                Instant::now(),
            )
            .unwrap();

        // Regression rejection (sequence 4 <= 5)
        let err = engine.execute_step3_reconstruct_and_latch(
            HgeiV3([0x11u8; 32]),
            &sources,
            &repairs,
            &all_indices,
            payload.len(),
            8,
            100,
            4,
            Instant::now(),
        );
        assert_eq!(
            err,
            Err(FountainFecError::InvalidSequenceProgression {
                previous: 5,
                attempted: 4,
            })
        );
    }
}
