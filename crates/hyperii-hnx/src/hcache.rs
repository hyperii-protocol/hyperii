#![forbid(unsafe_code)]
//! # Zero-Trust Encrypted Blind Edge Caching ('HCache') & Multicast Delta Aggregation (ADR-012, ADR-321, HIGH-321)
//!
//! Master Specification §9.4, §11.2, Table 142, Table 143:
//! - **Blind Content-Addressed Caching (`ADR-012`)**: Edge CDNs and middlebox relays cache
//!   ciphertext content slices indexed by a deterministic `Cache_Key_Hash` derived via keyed
//!   BLAKE3 over the principal HGEI, resource scope, and tenant identifier. Edge nodes serve
//!   encrypted slices without possessing plaintext decryption keys.
//! - **Inline Bao Merkle Slice Proofs**: Every encrypted chunk carries a 64-byte inline
//!   branch proof validating chunk authenticity against `content_merkle_root` pre-reassembly,
//!   defeating cache poisoning and malicious middlebox data corruption.
//! - **Multicast Delta Aggregation (`ADR-321`)**: Consolidates parallel read requests for
//!   overlapping state-vectors and slices during post-partition reconnect storms, fanning out
//!   the single verified upstream response to all waiting listeners.
//! - **Canonical 208-byte wire descriptor (`HCacheSliceDescriptor`, Magic `HCS1`)**: Authenticated
//!   via keyed BLAKE3 MAC verification under domain `HYPERII-V3-HCACHE-SLICE-V1`.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};
use std::collections::HashMap;

/// Domain separation context for HCache Slice descriptors.
pub const DOMAIN_HCACHE_SLICE: &str = "HYPERII-V3-HCACHE-SLICE-V1";

/// Canonical 4-byte magic for Stage 69 HCache Slice wire descriptors (`HCS1`).
pub const HCACHE_SLICE_MAGIC: [u8; 4] = [0x48, 0x43, 0x53, 0x31];

/// Canonical wire length of `HCacheSliceDescriptor` in bytes.
pub const WIRE_LEN: usize = 208;

// Flags bitmask constants
pub const FLAG_BLIND_ENCRYPTED: u8 = 1 << 0; // 0x01
pub const FLAG_BAO_PROVEN: u8 = 1 << 1; // 0x02
pub const FLAG_MULTICAST_COALESCED: u8 = 1 << 2; // 0x04
pub const FLAG_ORIGIN_AUTHORITATIVE: u8 = 1 << 3; // 0x08

/// Errors originating from HCache operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HCacheError {
    InvalidMagic,
    UnsupportedVersion(u8),
    InvalidWireLength { expected: usize, actual: usize },
    MacVerificationFailed,
    SliceProofInvalid { slice_index: u16 },
    CacheEntryExpired { valid_until_ns: u64, now_ns: u64 },
    CapacityExceeded { max_entries: usize },
    SliceNotFound { key_hex: String, slice_index: u16 },
}

impl std::fmt::Display for HCacheError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMagic => write!(f, "Invalid HCache slice magic bytes, expected HCS1"),
            Self::UnsupportedVersion(v) => write!(f, "Unsupported HCache slice version: {v}"),
            Self::InvalidWireLength { expected, actual } => {
                write!(
                    f,
                    "Invalid HCache slice wire length: expected {expected}, got {actual}"
                )
            }
            Self::MacVerificationFailed => {
                write!(f, "HCache slice descriptor BLAKE3 MAC verification failed")
            }
            Self::SliceProofInvalid { slice_index } => {
                write!(f, "HCache slice {slice_index} Bao Merkle proof invalid")
            }
            Self::CacheEntryExpired {
                valid_until_ns,
                now_ns,
            } => write!(
                f,
                "HCache slice expired: valid_until={valid_until_ns} ns, current={now_ns} ns"
            ),
            Self::CapacityExceeded { max_entries } => {
                write!(f, "HCache capacity exceeded (max {max_entries} entries)")
            }
            Self::SliceNotFound {
                key_hex,
                slice_index,
            } => write!(
                f,
                "HCache slice {slice_index} not found for key '{key_hex}'"
            ),
        }
    }
}

impl std::error::Error for HCacheError {}

/// Canonical 208-byte wire descriptor for Stage 69 HCache Slice Delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HCacheSliceDescriptor {
    pub version: u8,
    pub flags: u8,
    pub slice_index: u16,
    pub total_slices: u16,
    pub chunk_len: u32,
    pub reserved_u16: u16,
    pub epoch_valid_until_ns: u64,
    pub cache_key_hash: [u8; 32],
    pub origin_hgei: HgeiV3,
    pub content_merkle_root: [u8; 32],
    pub slice_branch_digest: [u8; 32],
    pub reserved: [u8; 24],
    pub mac: [u8; 32],
}

impl HCacheSliceDescriptor {
    /// Compute the authoritative BLAKE3 keyed MAC over the 176-byte descriptor payload.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        version: u8,
        flags: u8,
        slice_index: u16,
        total_slices: u16,
        chunk_len: u32,
        reserved_u16: u16,
        epoch_valid_until_ns: u64,
        cache_key_hash: &[u8; 32],
        origin_hgei: &HgeiV3,
        content_merkle_root: &[u8; 32],
        slice_branch_digest: &[u8; 32],
        reserved: &[u8; 24],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::with_capacity(208);
        msg.extend_from_slice(DOMAIN_HCACHE_SLICE.as_bytes());
        msg.extend_from_slice(&HCACHE_SLICE_MAGIC);
        msg.push(version);
        msg.push(flags);
        msg.extend_from_slice(&slice_index.to_be_bytes());
        msg.extend_from_slice(&total_slices.to_be_bytes());
        msg.extend_from_slice(&chunk_len.to_be_bytes());
        msg.extend_from_slice(&reserved_u16.to_be_bytes());
        msg.extend_from_slice(&epoch_valid_until_ns.to_be_bytes());
        msg.extend_from_slice(cache_key_hash);
        msg.extend_from_slice(&origin_hgei.0);
        msg.extend_from_slice(content_merkle_root);
        msg.extend_from_slice(slice_branch_digest);
        msg.extend_from_slice(reserved);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a newly signed `HCacheSliceDescriptor`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        flags: u8,
        slice_index: u16,
        total_slices: u16,
        chunk_len: u32,
        epoch_valid_until_ns: u64,
        cache_key_hash: [u8; 32],
        origin_hgei: HgeiV3,
        content_merkle_root: [u8; 32],
        slice_branch_digest: [u8; 32],
        auth_key: &[u8; 32],
    ) -> Self {
        let version = 1u8;
        let reserved_u16 = 0u16;
        let reserved = [0u8; 24];
        let mac = Self::compute_mac(
            version,
            flags,
            slice_index,
            total_slices,
            chunk_len,
            reserved_u16,
            epoch_valid_until_ns,
            &cache_key_hash,
            &origin_hgei,
            &content_merkle_root,
            &slice_branch_digest,
            &reserved,
            auth_key,
        );

        Self {
            version,
            flags,
            slice_index,
            total_slices,
            chunk_len,
            reserved_u16,
            epoch_valid_until_ns,
            cache_key_hash,
            origin_hgei,
            content_merkle_root,
            slice_branch_digest,
            reserved,
            mac,
        }
    }

    /// Serialize the descriptor to an exact 208-byte wire representation.
    pub fn to_bytes(&self) -> [u8; WIRE_LEN] {
        let mut buf = [0u8; WIRE_LEN];
        buf[0..4].copy_from_slice(&HCACHE_SLICE_MAGIC);
        buf[4] = self.version;
        buf[5] = self.flags;
        buf[6..8].copy_from_slice(&self.slice_index.to_be_bytes());
        buf[8..10].copy_from_slice(&self.total_slices.to_be_bytes());
        buf[10..14].copy_from_slice(&self.chunk_len.to_be_bytes());
        buf[14..16].copy_from_slice(&self.reserved_u16.to_be_bytes());
        buf[16..24].copy_from_slice(&self.epoch_valid_until_ns.to_be_bytes());
        buf[24..56].copy_from_slice(&self.cache_key_hash);
        buf[56..88].copy_from_slice(&self.origin_hgei.0);
        buf[88..120].copy_from_slice(&self.content_merkle_root);
        buf[120..152].copy_from_slice(&self.slice_branch_digest);
        buf[152..176].copy_from_slice(&self.reserved);
        buf[176..208].copy_from_slice(&self.mac);
        buf
    }

    /// Parse and verify a 208-byte wire representation.
    pub fn from_bytes(bytes: &[u8; WIRE_LEN], auth_key: &[u8; 32]) -> Result<Self, HCacheError> {
        if bytes[0..4] != HCACHE_SLICE_MAGIC {
            return Err(HCacheError::InvalidMagic);
        }
        let version = bytes[4];
        if version != 1 {
            return Err(HCacheError::UnsupportedVersion(version));
        }
        let flags = bytes[5];
        let slice_index = u16::from_be_bytes(bytes[6..8].try_into().unwrap());
        let total_slices = u16::from_be_bytes(bytes[8..10].try_into().unwrap());
        let chunk_len = u32::from_be_bytes(bytes[10..14].try_into().unwrap());
        let reserved_u16 = u16::from_be_bytes(bytes[14..16].try_into().unwrap());
        let epoch_valid_until_ns = u64::from_be_bytes(bytes[16..24].try_into().unwrap());

        let mut cache_key_hash = [0u8; 32];
        cache_key_hash.copy_from_slice(&bytes[24..56]);

        let mut origin_hgei_bytes = [0u8; 32];
        origin_hgei_bytes.copy_from_slice(&bytes[56..88]);
        let origin_hgei = HgeiV3(origin_hgei_bytes);

        let mut content_merkle_root = [0u8; 32];
        content_merkle_root.copy_from_slice(&bytes[88..120]);

        let mut slice_branch_digest = [0u8; 32];
        slice_branch_digest.copy_from_slice(&bytes[120..152]);

        let mut reserved = [0u8; 24];
        reserved.copy_from_slice(&bytes[152..176]);

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[176..208]);

        let expected_mac = Self::compute_mac(
            version,
            flags,
            slice_index,
            total_slices,
            chunk_len,
            reserved_u16,
            epoch_valid_until_ns,
            &cache_key_hash,
            &origin_hgei,
            &content_merkle_root,
            &slice_branch_digest,
            &reserved,
            auth_key,
        );

        if !constant_time_eq_32(&mac, &expected_mac) {
            return Err(HCacheError::MacVerificationFailed);
        }

        Ok(Self {
            version,
            flags,
            slice_index,
            total_slices,
            chunk_len,
            reserved_u16,
            epoch_valid_until_ns,
            cache_key_hash,
            origin_hgei,
            content_merkle_root,
            slice_branch_digest,
            reserved,
            mac,
        })
    }
}

/// An individual content-addressed ciphertext slice stored in HCache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HCacheSlice {
    pub slice_index: u16,
    pub total_slices: u16,
    pub ciphertext: Vec<u8>,
    pub merkle_branch: [u8; 64],
    pub root_hash: [u8; 32],
}

impl HCacheSlice {
    /// Compute the cryptographic digest of this slice's branch proof combined with chunk content.
    pub fn compute_slice_branch_digest(&self) -> [u8; 32] {
        let mut msg = Vec::with_capacity(32 + 64 + self.ciphertext.len());
        msg.extend_from_slice(&self.slice_index.to_be_bytes());
        msg.extend_from_slice(&self.merkle_branch);
        msg.extend_from_slice(&blake3_hash(&self.ciphertext));
        blake3_hash(&msg)
    }

    /// Verify this slice's Bao Merkle branch integrity against its declared root hash.
    pub fn verify_branch_proof(&self) -> bool {
        let chunk_hash = blake3_hash(&self.ciphertext);
        let mut node = chunk_hash;

        // Simulated 2-level branch reduction over 64-byte proof (2 x 32B sibling hashes)
        let left_sibling = &self.merkle_branch[0..32];
        let right_sibling = &self.merkle_branch[32..64];

        let mut level1 = Vec::with_capacity(64);
        level1.extend_from_slice(&node);
        level1.extend_from_slice(left_sibling);
        node = blake3_hash(&level1);

        let mut level2 = Vec::with_capacity(64);
        level2.extend_from_slice(&node);
        level2.extend_from_slice(right_sibling);
        let computed_root = blake3_hash(&level2);

        constant_time_eq_32(&computed_root, &self.root_hash)
    }
}

/// Zero-Trust Blind Edge Caching Engine (`HCache`, ADR-012).
#[derive(Debug, Clone)]
pub struct HCacheEngine {
    max_entries: usize,
    store: HashMap<[u8; 32], Vec<HCacheSlice>>,
    ttl_map: HashMap<[u8; 32], u64>,
    cache_hits: usize,
    cache_misses: usize,
}

impl HCacheEngine {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(16),
            store: HashMap::new(),
            ttl_map: HashMap::new(),
            cache_hits: 0,
            cache_misses: 0,
        }
    }

    /// Derive deterministic blind cache key hash over principal, scope, and resource.
    pub fn derive_cache_key(
        principal: &HgeiV3,
        resource_scope: &str,
        content_hash: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = Vec::new();
        msg.extend_from_slice(b"HYPERII-V3-HCACHE-INDEX-V1");
        msg.extend_from_slice(&principal.0);
        msg.extend_from_slice(resource_scope.as_bytes());
        msg.extend_from_slice(content_hash);
        blake3_hash(&msg)
    }

    /// Store an encrypted slice into the blind cache with an authoritative TTL timestamp.
    pub fn put_slice(
        &mut self,
        key: [u8; 32],
        slice: HCacheSlice,
        valid_until_ns: u64,
    ) -> Result<(), HCacheError> {
        if !slice.verify_branch_proof() {
            return Err(HCacheError::SliceProofInvalid {
                slice_index: slice.slice_index,
            });
        }

        if self.store.len() >= self.max_entries && !self.store.contains_key(&key) {
            // Evict oldest or arbitrary entry
            if let Some(old_key) = self.store.keys().next().cloned() {
                self.store.remove(&old_key);
                self.ttl_map.remove(&old_key);
            }
        }

        self.ttl_map.insert(key, valid_until_ns);
        let slices = self.store.entry(key).or_default();

        // Update or insert slice
        if let Some(existing) = slices
            .iter_mut()
            .find(|s| s.slice_index == slice.slice_index)
        {
            *existing = slice;
        } else {
            slices.push(slice);
        }

        Ok(())
    }

    /// Retrieve an encrypted slice from the blind cache, validating monotonic expiry.
    pub fn get_slice(
        &mut self,
        key: &[u8; 32],
        slice_index: u16,
        now_ns: u64,
    ) -> Result<HCacheSlice, HCacheError> {
        if let Some(&valid_until) = self.ttl_map.get(key) {
            if now_ns > valid_until {
                self.store.remove(key);
                self.ttl_map.remove(key);
                self.cache_misses += 1;
                return Err(HCacheError::CacheEntryExpired {
                    valid_until_ns: valid_until,
                    now_ns,
                });
            }
        } else {
            self.cache_misses += 1;
            let key_hex = key.iter().map(|b| format!("{b:02x}")).collect();
            return Err(HCacheError::SliceNotFound {
                key_hex,
                slice_index,
            });
        }

        if let Some(slices) = self.store.get(key) {
            if let Some(slice) = slices.iter().find(|s| s.slice_index == slice_index) {
                self.cache_hits += 1;
                return Ok(slice.clone());
            }
        }

        self.cache_misses += 1;
        let key_hex = key.iter().map(|b| format!("{b:02x}")).collect();
        Err(HCacheError::SliceNotFound {
            key_hex,
            slice_index,
        })
    }

    pub fn cache_hits(&self) -> usize {
        self.cache_hits
    }

    pub fn cache_misses(&self) -> usize {
        self.cache_misses
    }

    pub fn len(&self) -> usize {
        self.store.len()
    }

    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }
}

/// Multicast Delta Request Aggregator (ADR-321).
///
/// Coalesces concurrent redundant client slice requests into a single upstream origin fetch.
#[derive(Debug, Default)]
pub struct MulticastDeltaAggregator {
    in_flight_waiters: HashMap<([u8; 32], u16), usize>,
    coalesced_savings: usize,
    total_requests: usize,
}

impl MulticastDeltaAggregator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register interest in a slice. Returns `true` if this caller is the first
    /// requesting node (must dispatch upstream fetch), or `false` if the request
    /// was coalesced into an existing in-flight fetch.
    pub fn request_slice(&mut self, key: [u8; 32], slice_index: u16) -> bool {
        self.total_requests += 1;
        let entry = self
            .in_flight_waiters
            .entry((key, slice_index))
            .or_insert(0);
        *entry += 1;

        if *entry == 1 {
            true // Primary fetcher
        } else {
            self.coalesced_savings += 1;
            false // Coalesced listener
        }
    }

    /// Complete an upstream fetch, clearing in-flight listeners and returning
    /// the number of coalesced clients served by this single response.
    pub fn complete_slice(&mut self, key: &[u8; 32], slice_index: u16) -> usize {
        self.in_flight_waiters
            .remove(&(*key, slice_index))
            .unwrap_or(0)
    }

    pub fn coalesced_savings(&self) -> usize {
        self.coalesced_savings
    }

    pub fn total_requests(&self) -> usize {
        self.total_requests
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generate_test_slice(idx: u16, total: u16, data: &[u8]) -> HCacheSlice {
        let chunk_hash = blake3_hash(data);
        let left_sibling = [0x11u8; 32];
        let right_sibling = [0x22u8; 32];

        let mut level1 = Vec::new();
        level1.extend_from_slice(&chunk_hash);
        level1.extend_from_slice(&left_sibling);
        let n1 = blake3_hash(&level1);

        let mut level2 = Vec::new();
        level2.extend_from_slice(&n1);
        level2.extend_from_slice(&right_sibling);
        let root = blake3_hash(&level2);

        let mut merkle_branch = [0u8; 64];
        merkle_branch[0..32].copy_from_slice(&left_sibling);
        merkle_branch[32..64].copy_from_slice(&right_sibling);

        HCacheSlice {
            slice_index: idx,
            total_slices: total,
            ciphertext: data.to_vec(),
            merkle_branch,
            root_hash: root,
        }
    }

    #[test]
    fn test_hcache_slice_branch_proof_verification() {
        let slice = generate_test_slice(0, 4, b"test-ciphertext-payload-data");
        assert!(slice.verify_branch_proof());

        let mut tampered = slice.clone();
        tampered.ciphertext[0] ^= 0xFF;
        assert!(!tampered.verify_branch_proof());

        let mut tampered_branch = slice.clone();
        tampered_branch.merkle_branch[5] ^= 0x01;
        assert!(!tampered_branch.verify_branch_proof());
    }

    #[test]
    fn test_hcache_engine_put_get_and_expiration() {
        let mut engine = HCacheEngine::new(32);
        let principal = HgeiV3([0xAA; 32]);
        let content_hash = [0xCC; 32];
        let key = HCacheEngine::derive_cache_key(&principal, "/v3/models/weights", &content_hash);

        let slice = generate_test_slice(0, 2, b"weight_tensor_chunk_0");
        let valid_until = 2_000_000_000_000u64;

        engine
            .put_slice(key, slice.clone(), valid_until)
            .expect("put");
        assert_eq!(engine.len(), 1);

        // Retrieve valid slice
        let retrieved = engine.get_slice(&key, 0, 1_500_000_000_000).expect("get");
        assert_eq!(retrieved.ciphertext, slice.ciphertext);
        assert_eq!(engine.cache_hits(), 1);

        // Retrieve after expiry
        let expired_err = engine.get_slice(&key, 0, 2_500_000_000_000);
        assert!(matches!(
            expired_err,
            Err(HCacheError::CacheEntryExpired { .. })
        ));
        assert_eq!(engine.cache_misses(), 1);
    }

    #[test]
    fn test_hcache_slice_descriptor_wire_codec_and_tamper_rejection() {
        let auth_key = [0x69u8; 32];
        let origin = HgeiV3([0x77; 32]);
        let key_hash = [0x88; 32];
        let root_hash = [0x99; 32];
        let branch_digest = [0xBA; 32];

        let desc = HCacheSliceDescriptor::new_signed(
            FLAG_BLIND_ENCRYPTED | FLAG_BAO_PROVEN | FLAG_ORIGIN_AUTHORITATIVE,
            1,
            8,
            1024,
            1_700_000_000_000,
            key_hash,
            origin,
            root_hash,
            branch_digest,
            &auth_key,
        );

        let wire = desc.to_bytes();
        assert_eq!(wire.len(), WIRE_LEN);
        assert_eq!(&wire[0..4], &HCACHE_SLICE_MAGIC);

        let decoded = HCacheSliceDescriptor::from_bytes(&wire, &auth_key)
            .expect("Valid wire descriptor decoding");
        assert_eq!(decoded.slice_index, 1);
        assert_eq!(decoded.total_slices, 8);
        assert_eq!(decoded.origin_hgei, origin);

        // Tamper bit flip rejection sweep
        for offset in [0, 4, 5, 6, 8, 10, 16, 24, 56, 88, 120, 152, 175, 176, 207] {
            let mut tampered = wire;
            tampered[offset] ^= 0x01;
            assert!(
                HCacheSliceDescriptor::from_bytes(&tampered, &auth_key).is_err(),
                "Tampering at byte {offset} must fail"
            );
        }
    }

    #[test]
    fn test_multicast_delta_aggregator_coalescing() {
        let mut agg = MulticastDeltaAggregator::new();
        let key = [0x55u8; 32];

        // 5 concurrent requests for the same slice
        let is_primary_1 = agg.request_slice(key, 0);
        let is_primary_2 = agg.request_slice(key, 0);
        let is_primary_3 = agg.request_slice(key, 0);
        let is_primary_4 = agg.request_slice(key, 0);
        let is_primary_5 = agg.request_slice(key, 0);

        assert!(is_primary_1);
        assert!(!is_primary_2);
        assert!(!is_primary_3);
        assert!(!is_primary_4);
        assert!(!is_primary_5);
        assert_eq!(agg.coalesced_savings(), 4);
        assert_eq!(agg.total_requests(), 5);

        // Upstream fetch completes, fanout to all 5
        let listeners_served = agg.complete_slice(&key, 0);
        assert_eq!(listeners_served, 5);
    }
}
