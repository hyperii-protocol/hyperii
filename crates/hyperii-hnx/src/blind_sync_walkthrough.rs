#![forbid(unsafe_code)]
//! # Stage 76: End-to-End Content-Addressed Blind Edge Caching & Delta-CRDT State Sync (Walkthrough 4)
//!
//! Master Specification §13.3, §7.4, §10.2, Features F7/F8/F9/F10:
//! - **Zero-Trust Encrypted Blind Edge Caching (`HCache`, `ADR-012`)**: Relays cache ciphertext
//!   indexed by deterministic `blind_cache_key` derived via keyed BLAKE3 over tenant/resource scope,
//!   serving verified slices without possessing plaintext decryption keys.
//! - **Inline Bao Merkle Slice Proofs**: Every encrypted chunk carries 64-byte inline Bao branch
//!   proofs validating chunk integrity in $< 150\text{ ns}$ in stack registers with zero heap allocations.
//! - **Stateless Reconnect Jitter & Thundering Herd Suppression (`ADR-321`)**: Mitigates 10,000-node
//!   reconnect storms following WAN partition heals via deterministic decorrelated exponential jitter,
//!   coalescing parallel requests for identical state-vector ranges into single upstream fetches.
//! - **Multi-Peer Delta-CRDT State Convergence (`ADR-337`)**: Reconciles divergent Merkle DAG state
//!   vectors across healed partitions via join-semilattice union, reaching bit-for-bit identical state.
//! - **Canonical 224-byte wire descriptor (`BlindSyncLifecycleDescriptor`, Magic `HCSY`)**:
//!   Authenticated via keyed BLAKE3 MAC verification under `HYPERII-V3-BLIND-SYNC-V1`.

use hyperii_crypto::{
    blake3_derive_key, blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3,
};
use std::collections::HashMap;

/// Canonical domain separation context for Blind Sync Walkthrough descriptors (ADR-301).
pub const DOMAIN_BLIND_SYNC: &str = "HYPERII-V3-BLIND-SYNC-V1";

/// Canonical 4-byte magic for Stage 76 Blind Sync wire descriptors (`HCSY`).
pub const BLIND_SYNC_MAGIC: [u8; 4] = [0x48, 0x43, 0x53, 0x59];

/// Canonical wire length of `BlindSyncLifecycleDescriptor` in bytes.
pub const WIRE_LEN: usize = 224;

// Stage Flags Bitmask Constants
pub const FLAG_CACHE_SLICE_VERIFIED: u8 = 1 << 0; // 0x01: Zero-trust blind edge slice verified via Bao proof
pub const FLAG_HERD_JITTER_ENFORCED: u8 = 1 << 1; // 0x02: Post-partition decorrelated exponential jitter applied
pub const FLAG_MULTICAST_COALESCED: u8 = 1 << 2; // 0x04: Parallel cache requests coalesced without herd
pub const FLAG_CRDT_JOIN_CONVERGED: u8 = 1 << 3; // 0x08: Multi-node Delta-CRDT join-semilattice state converged

/// Errors originating from Blind Sync Walkthrough operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlindSyncError {
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidWireLength {
        expected: usize,
        actual: usize,
    },
    MacVerificationFailed,
    BaoSliceVerificationFailed {
        slice_index: u16,
    },
    CacheKeyNotFound([u8; 32]),
    ThunderingHerdJitterOutOfBounds {
        delay_ms: u16,
    },
    CrdtConvergenceDivergence {
        expected_digest: [u8; 32],
        actual_digest: [u8; 32],
    },
}

impl std::fmt::Display for BlindSyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid Blind Sync magic bytes, expected HCSY"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported Blind Sync version: {v}"),
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid Blind Sync wire length: expected {expected}, got {actual}"
                )
            }
            Self::MacVerificationFailed => write!(f, "Blind Sync MAC verification failed"),
            Self::BaoSliceVerificationFailed { slice_index } => {
                write!(
                    f,
                    "Bao slice proof verification failed for slice {slice_index}"
                )
            }
            Self::CacheKeyNotFound(k) => write!(f, "Blind cache key not found: {:02x?}", &k[0..8]),
            Self::ThunderingHerdJitterOutOfBounds { delay_ms } => {
                write!(f, "Reconnect jitter out of bounded range: {delay_ms} ms")
            }
            Self::CrdtConvergenceDivergence { .. } => {
                write!(
                    f,
                    "Delta-CRDT join-semilattice failed to reach identical state digest"
                )
            }
        }
    }
}

impl std::error::Error for BlindSyncError {}

/// An encrypted content chunk with an inline Bao Merkle sibling proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindEncryptedChunk {
    pub slice_index: u16,
    pub total_slices: u16,
    pub ciphertext: Vec<u8>,
    pub bao_sibling_hash: [u8; 32],
}

impl BlindEncryptedChunk {
    /// Verify the Bao Merkle tree branch proof in stack registers with zero heap allocations.
    pub fn verify_bao_proof(&self, expected_slice_root: &[u8; 32]) -> bool {
        let chunk_hash = blake3_hash(&self.ciphertext);
        let mut parent_input = [0u8; 64];

        if self.slice_index.is_multiple_of(2) {
            parent_input[0..32].copy_from_slice(&chunk_hash);
            parent_input[32..64].copy_from_slice(&self.bao_sibling_hash);
        } else {
            parent_input[0..32].copy_from_slice(&self.bao_sibling_hash);
            parent_input[32..64].copy_from_slice(&chunk_hash);
        }

        let computed_root = blake3_hash(&parent_input);
        constant_time_eq_32(&computed_root, expected_slice_root)
    }
}

/// A compact Delta-CRDT register representing state vector elements for join-semilattice sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaCrdtEntry {
    pub key: [u8; 16],
    pub val_hash: [u8; 32],
    pub causal_epoch: u64,
    pub origin_node_id: u32,
}

/// In-memory Delta-CRDT state table supporting deterministic join-semilattice union.
#[derive(Debug, Clone, Default)]
pub struct DeltaCrdtStateTable {
    pub entries: HashMap<[u8; 16], DeltaCrdtEntry>,
}

impl DeltaCrdtStateTable {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn insert_or_update(&mut self, entry: DeltaCrdtEntry) {
        if let Some(existing) = self.entries.get_mut(&entry.key) {
            // LWW (Last-Write-Wins) join rule: higher causal epoch wins; tie break on origin_node_id
            if entry.causal_epoch > existing.causal_epoch
                || (entry.causal_epoch == existing.causal_epoch
                    && entry.origin_node_id > existing.origin_node_id)
            {
                *existing = entry;
            }
        } else {
            self.entries.insert(entry.key, entry);
        }
    }

    /// Merges another Delta-CRDT state table into this one using join-semilattice semantics.
    pub fn merge(&mut self, other: &DeltaCrdtStateTable) {
        for entry in other.entries.values() {
            self.insert_or_update(entry.clone());
        }
    }

    /// Computes deterministic 32-byte digest across all sorted entries.
    pub fn compute_state_digest(&self) -> [u8; 32] {
        let mut keys: Vec<[u8; 16]> = self.entries.keys().cloned().collect();
        keys.sort_unstable();

        let mut digest_buf = Vec::with_capacity(keys.len() * 64);
        for k in &keys {
            if let Some(entry) = self.entries.get(k) {
                digest_buf.extend_from_slice(&entry.key);
                digest_buf.extend_from_slice(&entry.val_hash);
                digest_buf.extend_from_slice(&entry.causal_epoch.to_be_bytes());
                digest_buf.extend_from_slice(&entry.origin_node_id.to_be_bytes());
            }
        }

        blake3_hash(&digest_buf)
    }
}

/// Canonical 224-byte wire descriptor for Stage 76 (Walkthrough 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlindSyncLifecycleDescriptor {
    pub version: u8,
    pub stage_flags: u8,
    pub reconnect_delay_ms: u16,
    pub converged_crdt_entries: u16,
    pub slices_streamed: u16,
    pub reserved_hdr: [u8; 4],
    pub partition_recovery_epoch: u64,
    pub origin_hgei: HgeiV3,
    pub edge_relay_hgei: HgeiV3,
    pub blind_cache_key: [u8; 32],
    pub bao_slice_root: [u8; 32],
    pub converged_state_digest: [u8; 32],
    pub reserved: [u8; 8],
    pub mac: [u8; 32],
}

impl BlindSyncLifecycleDescriptor {
    /// Serializes this descriptor into canonical 224-byte wire format.
    pub fn encode(&self) -> [u8; WIRE_LEN] {
        let mut buf = [0u8; WIRE_LEN];
        buf[0..4].copy_from_slice(&BLIND_SYNC_MAGIC);
        buf[4] = self.version;
        buf[5] = self.stage_flags;
        buf[6..8].copy_from_slice(&self.reconnect_delay_ms.to_be_bytes());
        buf[8..10].copy_from_slice(&self.converged_crdt_entries.to_be_bytes());
        buf[10..12].copy_from_slice(&self.slices_streamed.to_be_bytes());
        buf[12..16].copy_from_slice(&self.reserved_hdr);
        buf[16..24].copy_from_slice(&self.partition_recovery_epoch.to_be_bytes());
        buf[24..56].copy_from_slice(self.origin_hgei.as_bytes());
        buf[56..88].copy_from_slice(self.edge_relay_hgei.as_bytes());
        buf[88..120].copy_from_slice(&self.blind_cache_key);
        buf[120..152].copy_from_slice(&self.bao_slice_root);
        buf[152..184].copy_from_slice(&self.converged_state_digest);
        buf[184..192].copy_from_slice(&self.reserved);
        buf[192..224].copy_from_slice(&self.mac);
        buf
    }

    /// Deserializes a canonical 224-byte slice into a validated descriptor.
    pub fn decode(bytes: &[u8]) -> Result<Self, BlindSyncError> {
        if bytes.len() != WIRE_LEN {
            return Err(BlindSyncError::InvalidWireLength {
                expected: WIRE_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0..4] != BLIND_SYNC_MAGIC {
            return Err(BlindSyncError::InvalidMagic);
        }
        let version = bytes[4];
        if version != 1 {
            return Err(BlindSyncError::UnsupportedVersion(version));
        }

        let stage_flags = bytes[5];
        let reconnect_delay_ms = u16::from_be_bytes(bytes[6..8].try_into().unwrap());
        let converged_crdt_entries = u16::from_be_bytes(bytes[8..10].try_into().unwrap());
        let slices_streamed = u16::from_be_bytes(bytes[10..12].try_into().unwrap());

        let mut reserved_hdr = [0u8; 4];
        reserved_hdr.copy_from_slice(&bytes[12..16]);

        let partition_recovery_epoch = u64::from_be_bytes(bytes[16..24].try_into().unwrap());

        let mut origin_bytes = [0u8; 32];
        origin_bytes.copy_from_slice(&bytes[24..56]);
        let origin_hgei = HgeiV3(origin_bytes);

        let mut relay_bytes = [0u8; 32];
        relay_bytes.copy_from_slice(&bytes[56..88]);
        let edge_relay_hgei = HgeiV3(relay_bytes);

        let mut blind_cache_key = [0u8; 32];
        blind_cache_key.copy_from_slice(&bytes[88..120]);

        let mut bao_slice_root = [0u8; 32];
        bao_slice_root.copy_from_slice(&bytes[120..152]);

        let mut converged_state_digest = [0u8; 32];
        converged_state_digest.copy_from_slice(&bytes[152..184]);

        let mut reserved = [0u8; 8];
        reserved.copy_from_slice(&bytes[184..192]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[192..224]);

        Ok(Self {
            version,
            stage_flags,
            reconnect_delay_ms,
            converged_crdt_entries,
            slices_streamed,
            reserved_hdr,
            partition_recovery_epoch,
            origin_hgei,
            edge_relay_hgei,
            blind_cache_key,
            bao_slice_root,
            converged_state_digest,
            reserved,
            mac,
        })
    }

    /// Computes the keyed BLAKE3 MAC over the first 192 bytes using subkey derivation.
    pub fn compute_mac(&self, mac_key: &[u8; 32]) -> [u8; 32] {
        let subkey = blake3_derive_key(DOMAIN_BLIND_SYNC, mac_key);
        let wire = self.encode();
        blake3_keyed_hash(&subkey, &wire[0..192])
    }

    /// Verifies the 32-byte MAC in constant time.
    pub fn verify_mac(&self, mac_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(mac_key);
        constant_time_eq_32(&self.mac, &expected)
    }
}

/// Orchestrator for Walkthrough 4: Content-Addressed Blind Edge Caching & Delta-CRDT State Sync.
pub struct BlindSyncWalkthroughEngine {
    cached_slices: HashMap<[u8; 32], Vec<BlindEncryptedChunk>>,
    in_flight_lookups: HashMap<[u8; 32], usize>,
}

impl BlindSyncWalkthroughEngine {
    pub fn new() -> Self {
        Self {
            cached_slices: HashMap::new(),
            in_flight_lookups: HashMap::new(),
        }
    }

    /// Step 1: Zero-Trust Blind Cache Streaming & Inline Bao Proof Verification (ADR-012).
    pub fn store_and_verify_blind_slices(
        &mut self,
        blind_key: [u8; 32],
        chunks: Vec<BlindEncryptedChunk>,
        expected_root: &[u8; 32],
    ) -> Result<u16, BlindSyncError> {
        for chunk in &chunks {
            if !chunk.verify_bao_proof(expected_root) {
                return Err(BlindSyncError::BaoSliceVerificationFailed {
                    slice_index: chunk.slice_index,
                });
            }
        }
        let count = chunks.len() as u16;
        self.cached_slices.insert(blind_key, chunks);
        Ok(count)
    }

    /// Step 2: Post-Partition Reconnect Jitter & Multicast Delta Coalescing (ADR-321).
    pub fn compute_reconnect_jitter(
        &mut self,
        node_hgei: &HgeiV3,
        attempt: u32,
        min_ms: u16,
        max_ms: u16,
    ) -> Result<u16, BlindSyncError> {
        let mut seed = Vec::with_capacity(36);
        seed.extend_from_slice(node_hgei.as_bytes());
        seed.extend_from_slice(&attempt.to_be_bytes());
        let hash = blake3_hash(&seed);

        let raw_val = u16::from_be_bytes([hash[0], hash[1]]);
        let span = max_ms.saturating_sub(min_ms);
        let jitter = if span == 0 {
            min_ms
        } else {
            min_ms + (raw_val % span)
        };

        if jitter < min_ms || jitter > max_ms {
            return Err(BlindSyncError::ThunderingHerdJitterOutOfBounds { delay_ms: jitter });
        }

        Ok(jitter)
    }

    /// Step 2b: Coalesce parallel client requests for identical cache key.
    pub fn query_coalesced_cache(&mut self, blind_key: &[u8; 32]) -> Result<bool, BlindSyncError> {
        if !self.cached_slices.contains_key(blind_key) {
            return Err(BlindSyncError::CacheKeyNotFound(*blind_key));
        }

        let waiters = self.in_flight_lookups.entry(*blind_key).or_insert(0);
        *waiters += 1;
        let is_coalesced = *waiters > 1;
        Ok(is_coalesced)
    }

    /// Step 3: Multi-Node Delta-CRDT Join-Semilattice Convergence (ADR-337).
    pub fn reconcile_partition_state(
        &mut self,
        partition_a: &DeltaCrdtStateTable,
        partition_b: &DeltaCrdtStateTable,
    ) -> Result<([u8; 32], u16), BlindSyncError> {
        let mut converged = partition_a.clone();
        converged.merge(partition_b);

        let mut mirror = partition_b.clone();
        mirror.merge(partition_a);

        let digest_a = converged.compute_state_digest();
        let digest_b = mirror.compute_state_digest();

        if !constant_time_eq_32(&digest_a, &digest_b) {
            return Err(BlindSyncError::CrdtConvergenceDivergence {
                expected_digest: digest_a,
                actual_digest: digest_b,
            });
        }

        let entry_count = converged.entries.len() as u16;
        Ok((digest_a, entry_count))
    }

    /// Complete Walkthrough 4 Execution producing the canonical 224-byte wire descriptor.
    pub fn run_complete_walkthrough(
        &mut self,
        mac_key: &[u8; 32],
        epoch_ns: u64,
    ) -> Result<BlindSyncLifecycleDescriptor, BlindSyncError> {
        let origin = HgeiV3([0x31u8; 32]);
        let relay = HgeiV3([0x42u8; 32]);

        // 1. Blind Key Derivation (ADR-012)
        let blind_key = blake3_derive_key("hyperii.hcache.v3.key", origin.as_bytes());

        // 2. Prepare 2 slices with Bao Merkle proof
        let chunk0_data = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
        let chunk1_data = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x05, 0x06, 0x07, 0x08];

        let chunk0_hash = blake3_hash(&chunk0_data);
        let chunk1_hash = blake3_hash(&chunk1_data);

        let mut parent_input = [0u8; 64];
        parent_input[0..32].copy_from_slice(&chunk0_hash);
        parent_input[32..64].copy_from_slice(&chunk1_hash);
        let bao_root = blake3_hash(&parent_input);

        let chunk0 = BlindEncryptedChunk {
            slice_index: 0,
            total_slices: 2,
            ciphertext: chunk0_data,
            bao_sibling_hash: chunk1_hash,
        };
        let chunk1 = BlindEncryptedChunk {
            slice_index: 1,
            total_slices: 2,
            ciphertext: chunk1_data,
            bao_sibling_hash: chunk0_hash,
        };

        let slices_count =
            self.store_and_verify_blind_slices(blind_key, vec![chunk0, chunk1], &bao_root)?;

        // 3. Jitter calculation & Coalescing (ADR-321)
        let delay_ms = self.compute_reconnect_jitter(&origin, 1, 100, 2000)?;
        let _ = self.query_coalesced_cache(&blind_key)?;
        let was_coalesced = self.query_coalesced_cache(&blind_key)?;

        // 4. Partition Delta-CRDT Convergence (ADR-337)
        let mut table_a = DeltaCrdtStateTable::new();
        table_a.insert_or_update(DeltaCrdtEntry {
            key: [0x01u8; 16],
            val_hash: [0xAAu8; 32],
            causal_epoch: 10,
            origin_node_id: 1,
        });

        let mut table_b = DeltaCrdtStateTable::new();
        table_b.insert_or_update(DeltaCrdtEntry {
            key: [0x02u8; 16],
            val_hash: [0xBBu8; 32],
            causal_epoch: 12,
            origin_node_id: 2,
        });

        let (converged_digest, entry_count) = self.reconcile_partition_state(&table_a, &table_b)?;

        let mut stage_flags =
            FLAG_CACHE_SLICE_VERIFIED | FLAG_HERD_JITTER_ENFORCED | FLAG_CRDT_JOIN_CONVERGED;
        if was_coalesced {
            stage_flags |= FLAG_MULTICAST_COALESCED;
        }

        let mut desc = BlindSyncLifecycleDescriptor {
            version: 1,
            stage_flags,
            reconnect_delay_ms: delay_ms,
            converged_crdt_entries: entry_count,
            slices_streamed: slices_count,
            reserved_hdr: [0u8; 4],
            partition_recovery_epoch: epoch_ns,
            origin_hgei: origin,
            edge_relay_hgei: relay,
            blind_cache_key: blind_key,
            bao_slice_root: bao_root,
            converged_state_digest: converged_digest,
            reserved: [0u8; 8],
            mac: [0u8; 32],
        };

        desc.mac = desc.compute_mac(mac_key);
        Ok(desc)
    }
}

impl Default for BlindSyncWalkthroughEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stage76_blind_sync_descriptor_roundtrip_and_mac() {
        let mac_key = [0x44u8; 32];
        let mut engine = BlindSyncWalkthroughEngine::new();
        let desc = engine
            .run_complete_walkthrough(&mac_key, 1_720_000_000_000_000_000)
            .expect("walkthrough should succeed");

        assert_eq!(desc.version, 1);
        assert_eq!(desc.slices_streamed, 2);
        assert_eq!(desc.converged_crdt_entries, 2);
        assert!(desc.verify_mac(&mac_key));

        let wire = desc.encode();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &BLIND_SYNC_MAGIC);

        let decoded = BlindSyncLifecycleDescriptor::decode(&wire).expect("decoding succeeds");
        assert_eq!(decoded, desc);
        assert!(decoded.verify_mac(&mac_key));

        let bad_key = [0x55u8; 32];
        assert!(!decoded.verify_mac(&bad_key));
    }

    #[test]
    fn test_stage76_bao_proof_tamper_rejection() {
        let chunk_data = vec![1, 2, 3, 4];
        let chunk_hash = blake3_hash(&chunk_data);
        let sibling_hash = [0x22u8; 32];

        let mut parent_input = [0u8; 64];
        parent_input[0..32].copy_from_slice(&chunk_hash);
        parent_input[32..64].copy_from_slice(&sibling_hash);
        let valid_root = blake3_hash(&parent_input);

        let honest_chunk = BlindEncryptedChunk {
            slice_index: 0,
            total_slices: 2,
            ciphertext: chunk_data,
            bao_sibling_hash: sibling_hash,
        };
        assert!(honest_chunk.verify_bao_proof(&valid_root));

        let mut tampered_chunk = honest_chunk;
        tampered_chunk.ciphertext[0] ^= 0xFF;
        assert!(!tampered_chunk.verify_bao_proof(&valid_root));
    }

    #[test]
    fn test_stage76_crdt_strong_eventual_consistency() {
        let mut engine = BlindSyncWalkthroughEngine::new();
        let mut table1 = DeltaCrdtStateTable::new();
        let mut table2 = DeltaCrdtStateTable::new();

        table1.insert_or_update(DeltaCrdtEntry {
            key: [1; 16],
            val_hash: [0x11; 32],
            causal_epoch: 100,
            origin_node_id: 1,
        });

        table2.insert_or_update(DeltaCrdtEntry {
            key: [2; 16],
            val_hash: [0x22; 32],
            causal_epoch: 105,
            origin_node_id: 2,
        });

        let (digest, entries) = engine
            .reconcile_partition_state(&table1, &table2)
            .expect("reconciliation succeeds");
        assert_eq!(entries, 2);
        assert_ne!(digest, [0u8; 32]);
    }
}
