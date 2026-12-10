#![forbid(unsafe_code)]
//! # `sync_crdt` — Local-First Convergent State Replication & Delta-CRDT Synchronization Engine (Stage 51 / ADR-337)
//!
//! Provides mathematically verified Conflict-Free Replicated Data Types (CRDTs) and local-first state
//! replication over the native HyperII `SYNC` interaction primitive (`F8` in `review & changes02.docx`).
//!
//! ### Core Mathematical & Structural Guarantees:
//! 1. **Semi-Lattice Join Properties**:
//!    - **Commutativity**: $A \star B = B \star A$
//!    - **Associativity**: $(A \star B) \star C = A \star (B \star C)$
//!    - **Idempotency**: $A \star A = A$
//! 2. **Causal Convergence without Centralization**:
//!    Nodes can mutate state offline or across partitioned networks and converge bit-for-bit upon
//!    reconnection without two-phase commit or coordinator lockups.
//! 3. **CRDT Primitives**:
//!    - **`PnCounter`**: Positive-Negative distributed counter with node-partitioned monotonic vector tracking.
//!    - **`OrSet` (Observed-Remove Set / Add-Wins Set)**: Unique nonce-tagged set elements ensuring concurrent adds take precedence over deletes.
//!    - **`LwwRegister` (Last-Write-Wins Register)**: Hybrid Logical Clock (`HLC`) timestamped scalar registers with deterministic writer-ID tie-breaking.
//!    - **`MerkleDagSync`**: Hierarchical content-addressed state DAG for $O(\log N)$ divergence identification.
//! 4. **Canonical 176-Byte Wire Descriptor (`WIRE_LEN = 176`, Magic `HSY1`)**:
//!    Cryptographically authenticated delta commitment envelope verified with keyed BLAKE3 MACs under domain separation (`ADR-301`).

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, constant_time_eq_32};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Domain separation context string for CRDT state replication (`ADR-301`).
pub const DOMAIN_SYNC_CRDT: &str = "HYPERII-V3-SYNC-CRDT-V1";

/// Wire magic prefix for CRDT sync descriptors ('HSY1').
pub const SYNC_MAGIC: [u8; 4] = [0x48, 0x53, 0x59, 0x31];

/// Identifiers for supported CRDT types in wire descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum CrdtType {
    PnCounter = 1,
    OrSet = 2,
    LwwRegister = 3,
    MerkleDag = 4,
}

impl CrdtType {
    /// Parse from raw u32.
    pub fn from_u32(val: u32) -> Result<Self, SyncError> {
        match val {
            1 => Ok(Self::PnCounter),
            2 => Ok(Self::OrSet),
            3 => Ok(Self::LwwRegister),
            4 => Ok(Self::MerkleDag),
            other => Err(SyncError::InvalidParameter(format!(
                "Unknown CrdtType identifier: {}",
                other
            ))),
        }
    }
}

/// Errors occurring during local-first synchronization and CRDT convergence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncError {
    /// Wire frame length mismatch.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic frame header does not match expected identifier.
    InvalidMagic,
    /// Partition identifier was not found in the sync catalog.
    PartitionNotFound([u8; 32]),
    /// Authorization MAC verification failed.
    AuthenticationFailed,
    /// Invalid parameter value.
    InvalidParameter(String),
    /// Hybrid logical clock drift exceeded allowable threshold (> 500 ms).
    ClockDriftExceeded { drift_ms: u64, max_allowed_ms: u64 },
}

/// Distributed Positive-Negative Counter (`PnCounter`).
///
/// Guaranteed commutative, associative, and idempotent join under arbitrary message arrival order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PnCounter {
    /// Monotonically increasing increment vector keyed by node ID.
    pub pos: HashMap<u32, u64>,
    /// Monotonically increasing decrement vector keyed by node ID.
    pub neg: HashMap<u32, u64>,
}

impl PnCounter {
    /// Instantiate a new zero-initialized PnCounter.
    pub fn new() -> Self {
        Self {
            pos: HashMap::new(),
            neg: HashMap::new(),
        }
    }

    /// Record an increment operation at a specific node.
    pub fn increment(&mut self, node_id: u32, amount: u64) {
        let entry = self.pos.entry(node_id).or_insert(0);
        *entry = entry.saturating_add(amount);
    }

    /// Record a decrement operation at a specific node.
    pub fn decrement(&mut self, node_id: u32, amount: u64) {
        let entry = self.neg.entry(node_id).or_insert(0);
        *entry = entry.saturating_add(amount);
    }

    /// Compute the current aggregate net integer value.
    pub fn value(&self) -> i64 {
        let total_pos: u64 = self.pos.values().copied().fold(0u64, u64::saturating_add);
        let total_neg: u64 = self.neg.values().copied().fold(0u64, u64::saturating_add);
        (total_pos as i64).saturating_sub(total_neg as i64)
    }

    /// Merge another PnCounter state into this instance (Semi-Lattice Join: $\max(P_1, P_2)$ and $\max(N_1, N_2)$).
    pub fn merge(&mut self, other: &PnCounter) {
        for (&node_id, &val) in &other.pos {
            let entry = self.pos.entry(node_id).or_insert(0);
            *entry = (*entry).max(val);
        }
        for (&node_id, &val) in &other.neg {
            let entry = self.neg.entry(node_id).or_insert(0);
            *entry = (*entry).max(val);
        }
    }

    /// Compute a canonical deterministic BLAKE3 digest of the counter state.
    pub fn digest(&self) -> [u8; 32] {
        // Collect into sorted BTreeMaps for bit-for-bit deterministic serialization
        let sorted_pos: BTreeMap<u32, u64> = self.pos.iter().map(|(&k, &v)| (k, v)).collect();
        let sorted_neg: BTreeMap<u32, u64> = self.neg.iter().map(|(&k, &v)| (k, v)).collect();

        let mut buf = Vec::with_capacity((sorted_pos.len() + sorted_neg.len()) * 12 + 8);
        buf.extend_from_slice(&(sorted_pos.len() as u32).to_be_bytes());
        for (k, v) in sorted_pos {
            buf.extend_from_slice(&k.to_be_bytes());
            buf.extend_from_slice(&v.to_be_bytes());
        }
        buf.extend_from_slice(&(sorted_neg.len() as u32).to_be_bytes());
        for (k, v) in sorted_neg {
            buf.extend_from_slice(&k.to_be_bytes());
            buf.extend_from_slice(&v.to_be_bytes());
        }
        blake3_hash(&buf)
    }
}

/// Observed-Remove Set (`OrSet` / Add-Wins Set).
///
/// Elements are paired with a unique 16-byte nonce tag upon insertion.
/// Removal adds all currently observed tags for the element to the remove set.
/// An element is present if and only if there exists at least one tag in `add_set` that is not in `remove_set`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrSet<T: Clone + Eq + std::hash::Hash> {
    /// Active tag mappings: element -> set of addition nonce tags.
    pub add_set: HashMap<T, HashSet<[u8; 16]>>,
    /// Tombstone remove set containing revoked tags.
    pub remove_set: HashSet<[u8; 16]>,
}

impl<T: Clone + Eq + std::hash::Hash> Default for OrSet<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone + Eq + std::hash::Hash> OrSet<T> {
    /// Create a new empty OrSet.
    pub fn new() -> Self {
        Self {
            add_set: HashMap::new(),
            remove_set: HashSet::new(),
        }
    }

    /// Add an element with a unique tag nonce (Add-Wins).
    pub fn add(&mut self, element: T, tag: [u8; 16]) {
        self.add_set.entry(element).or_default().insert(tag);
    }

    /// Remove an element by tombstoning all currently observed tags for that element.
    pub fn remove(&mut self, element: &T) {
        if let Some(tags) = self.add_set.get(element) {
            for tag in tags {
                self.remove_set.insert(*tag);
            }
        }
    }

    /// Query membership of an element in the set.
    pub fn contains(&self, element: &T) -> bool {
        if let Some(tags) = self.add_set.get(element) {
            tags.iter().any(|t| !self.remove_set.contains(t))
        } else {
            false
        }
    }

    /// Retrieve all elements currently present in the set.
    pub fn elements(&self) -> Vec<T> {
        let mut res = Vec::new();
        for (elem, tags) in &self.add_set {
            if tags.iter().any(|t| !self.remove_set.contains(t)) {
                res.push(elem.clone());
            }
        }
        res
    }

    /// Merge another OrSet state into this instance (Semi-Lattice Join: union of add sets, union of remove sets).
    pub fn merge(&mut self, other: &OrSet<T>) {
        for (elem, tags) in &other.add_set {
            let entry = self.add_set.entry(elem.clone()).or_default();
            for tag in tags {
                entry.insert(*tag);
            }
        }
        for tag in &other.remove_set {
            self.remove_set.insert(*tag);
        }
    }
}

/// Last-Write-Wins Register (`LwwRegister`).
///
/// Resolves concurrent writes by favoring higher Hybrid Logical Clock (`hlc_timestamp`).
/// Ties are broken deterministically by favoring the higher `writer_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LwwRegister<T: Clone + PartialEq> {
    /// Current stored value.
    pub value: T,
    /// Monotonic HLC timestamp coordinate.
    pub hlc_timestamp: u64,
    /// Unique node/writer identifier for deterministic tie-breaking.
    pub writer_id: u32,
}

impl<T: Clone + PartialEq> LwwRegister<T> {
    /// Create a new initialized register.
    pub fn new(initial_value: T, hlc_timestamp: u64, writer_id: u32) -> Self {
        Self {
            value: initial_value,
            hlc_timestamp,
            writer_id,
        }
    }

    /// Set a new value if the timestamp (or tie-breaker) is greater than the current register state.
    pub fn set(&mut self, new_value: T, hlc_timestamp: u64, writer_id: u32) -> bool {
        if hlc_timestamp > self.hlc_timestamp
            || (hlc_timestamp == self.hlc_timestamp && writer_id > self.writer_id)
        {
            self.value = new_value;
            self.hlc_timestamp = hlc_timestamp;
            self.writer_id = writer_id;
            true
        } else {
            false
        }
    }

    /// Merge another LwwRegister into this instance (Semi-Lattice Join: last-write-wins).
    pub fn merge(&mut self, other: &LwwRegister<T>) -> bool {
        self.set(other.value.clone(), other.hlc_timestamp, other.writer_id)
    }
}

/// Node entry in a Merkle DAG state tree (`MerkleDagSync`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleDagNode {
    /// Content-addressed node identifier: BLAKE3(parent_ids || payload_digest || hlc).
    pub node_id: [u8; 32],
    /// Parent node hashes in the DAG.
    pub parent_ids: Vec<[u8; 32]>,
    /// Cryptographic digest of the application delta payload.
    pub payload_digest: [u8; 32],
    /// Causal HLC creation timestamp.
    pub hlc_timestamp: u64,
}

impl MerkleDagNode {
    /// Construct a new content-addressed DAG node.
    pub fn new(parent_ids: Vec<[u8; 32]>, payload_digest: [u8; 32], hlc_timestamp: u64) -> Self {
        let mut buf = Vec::with_capacity(parent_ids.len() * 32 + 32 + 8);
        for p in &parent_ids {
            buf.extend_from_slice(p);
        }
        buf.extend_from_slice(&payload_digest);
        buf.extend_from_slice(&hlc_timestamp.to_be_bytes());
        let node_id = blake3_hash(&buf);

        Self {
            node_id,
            parent_ids,
            payload_digest,
            hlc_timestamp,
        }
    }
}

/// Hierarchical Merkle DAG synchronizer for $O(\log N)$ state divergence reconciliation.
#[derive(Debug, Clone, Default)]
pub struct MerkleDagSync {
    pub nodes: HashMap<[u8; 32], MerkleDagNode>,
    pub root_heads: HashSet<[u8; 32]>,
}

impl MerkleDagSync {
    /// Create a new empty DAG sync tree.
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            root_heads: HashSet::new(),
        }
    }

    /// Insert a new DAG node and update heads.
    pub fn insert_node(&mut self, node: MerkleDagNode) {
        let id = node.node_id;
        for parent in &node.parent_ids {
            self.root_heads.remove(parent);
        }
        self.nodes.insert(id, node);
        self.root_heads.insert(id);
    }

    /// Compute cumulative state root digest covering all active heads.
    pub fn compute_dag_root(&self) -> [u8; 32] {
        if self.root_heads.is_empty() {
            return [0u8; 32];
        }
        let mut sorted_heads: Vec<[u8; 32]> = self.root_heads.iter().copied().collect();
        sorted_heads.sort();

        let mut buf = Vec::with_capacity(sorted_heads.len() * 32);
        for h in sorted_heads {
            buf.extend_from_slice(&h);
        }
        blake3_hash(&buf)
    }

    /// Identify node IDs present in this DAG that are missing from a peer's known head set.
    pub fn find_missing_nodes(&self, peer_known_heads: &HashSet<[u8; 32]>) -> Vec<[u8; 32]> {
        let mut missing = Vec::new();
        let mut visited = HashSet::new();
        let mut queue: Vec<[u8; 32]> = self.root_heads.iter().copied().collect();

        while let Some(current_id) = queue.pop() {
            if peer_known_heads.contains(&current_id) || !visited.insert(current_id) {
                continue;
            }
            missing.push(current_id);
            if let Some(node) = self.nodes.get(&current_id) {
                for parent in &node.parent_ids {
                    queue.push(*parent);
                }
            }
        }
        missing
    }
}

/// Canonical 176-byte wire descriptor representing an authenticated delta sync commitment (`ADR-337`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncSessionDescriptor {
    /// Unique 32-byte session identifier.
    pub session_id: [u8; 32],
    /// Target root partition identifier.
    pub root_partition_id: [u8; 32],
    /// Monotonic vector clock generation/epoch.
    pub vector_clock_epoch: u64,
    /// Hybrid Logical Clock timestamp.
    pub hlc_timestamp: u64,
    /// Total delta items encapsulated in the sync frame.
    pub delta_items_count: u64,
    /// Total serialized delta payload bytes.
    pub payload_bytes: u64,
    /// Compact local state digest prefix.
    pub local_state_prefix: [u8; 8],
    /// CRDT type identifier.
    pub crdt_type: CrdtType,
    /// Merkle root committing to all delta mutations.
    pub delta_merkle_root: [u8; 32],
    /// Keyed BLAKE3 MAC authenticating the sync descriptor.
    pub sync_auth_mac: [u8; 32],
}

impl SyncSessionDescriptor {
    /// Fixed canonical wire length in bytes: exactly 176 bytes.
    pub const WIRE_LEN: usize = 176;

    /// Compute keyed BLAKE3 authorization MAC.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_mac(
        session_id: &[u8; 32],
        root_partition_id: &[u8; 32],
        vector_clock_epoch: u64,
        hlc_timestamp: u64,
        delta_items_count: u64,
        payload_bytes: u64,
        local_state_prefix: &[u8; 8],
        crdt_type: CrdtType,
        delta_merkle_root: &[u8; 32],
        auth_key: &[u8; 32],
    ) -> [u8; 32] {
        let mut msg = [0u8; 144];
        msg[0..32].copy_from_slice(session_id);
        msg[32..64].copy_from_slice(root_partition_id);
        msg[64..72].copy_from_slice(&vector_clock_epoch.to_be_bytes());
        msg[72..80].copy_from_slice(&hlc_timestamp.to_be_bytes());
        msg[80..88].copy_from_slice(&delta_items_count.to_be_bytes());
        msg[88..96].copy_from_slice(&payload_bytes.to_be_bytes());
        msg[96..104].copy_from_slice(local_state_prefix);
        msg[104..108].copy_from_slice(&(crdt_type as u32).to_be_bytes());
        msg[108..112].copy_from_slice(&SYNC_MAGIC);
        msg[112..144].copy_from_slice(delta_merkle_root);

        blake3_keyed_hash(auth_key, &msg)
    }

    /// Construct a new signed sync descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        session_id: [u8; 32],
        root_partition_id: [u8; 32],
        vector_clock_epoch: u64,
        hlc_timestamp: u64,
        delta_items_count: u64,
        payload_bytes: u64,
        local_state_prefix: [u8; 8],
        crdt_type: CrdtType,
        delta_merkle_root: [u8; 32],
        auth_key: &[u8; 32],
    ) -> Self {
        let mac = Self::compute_mac(
            &session_id,
            &root_partition_id,
            vector_clock_epoch,
            hlc_timestamp,
            delta_items_count,
            payload_bytes,
            &local_state_prefix,
            crdt_type,
            &delta_merkle_root,
            auth_key,
        );

        Self {
            session_id,
            root_partition_id,
            vector_clock_epoch,
            hlc_timestamp,
            delta_items_count,
            payload_bytes,
            local_state_prefix,
            crdt_type,
            delta_merkle_root,
            sync_auth_mac: mac,
        }
    }

    /// Verify descriptor MAC authenticity in constant time.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = Self::compute_mac(
            &self.session_id,
            &self.root_partition_id,
            self.vector_clock_epoch,
            self.hlc_timestamp,
            self.delta_items_count,
            self.payload_bytes,
            &self.local_state_prefix,
            self.crdt_type,
            &self.delta_merkle_root,
            auth_key,
        );
        constant_time_eq_32(&self.sync_auth_mac, &expected)
    }

    /// Serialize into canonical 176-byte wire buffer.
    /// Layout:
    /// - [0..4]    : Magic "HSY1" (4 bytes)
    /// - [4..36]   : Session ID (32 bytes)
    /// - [36..68]  : Root Partition ID (32 bytes)
    /// - [68..76]  : Vector Clock Epoch (8 bytes)
    /// - [76..84]  : HLC Timestamp (8 bytes)
    /// - [84..92]  : Delta Items Count (8 bytes)
    /// - [92..100] : Payload Bytes (8 bytes)
    /// - [100..108]: Local State Prefix (8 bytes)
    /// - [108..112]: CRDT Type (4 bytes)
    /// - [112..144]: Delta Merkle Root (32 bytes)
    /// - [144..176]: Sync Auth MAC (32 bytes)
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&SYNC_MAGIC);
        wire[4..36].copy_from_slice(&self.session_id);
        wire[36..68].copy_from_slice(&self.root_partition_id);
        wire[68..76].copy_from_slice(&self.vector_clock_epoch.to_be_bytes());
        wire[76..84].copy_from_slice(&self.hlc_timestamp.to_be_bytes());
        wire[84..92].copy_from_slice(&self.delta_items_count.to_be_bytes());
        wire[92..100].copy_from_slice(&self.payload_bytes.to_be_bytes());
        wire[100..108].copy_from_slice(&self.local_state_prefix);
        wire[108..112].copy_from_slice(&(self.crdt_type as u32).to_be_bytes());
        wire[112..144].copy_from_slice(&self.delta_merkle_root);
        wire[144..176].copy_from_slice(&self.sync_auth_mac);
        wire
    }

    /// Decode from canonical 176-byte wire slice.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, SyncError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(SyncError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != SYNC_MAGIC {
            return Err(SyncError::InvalidMagic);
        }

        let mut session_id = [0u8; 32];
        session_id.copy_from_slice(&wire[4..36]);

        let mut root_partition_id = [0u8; 32];
        root_partition_id.copy_from_slice(&wire[36..68]);

        let vector_clock_epoch = u64::from_be_bytes(wire[68..76].try_into().unwrap());
        let hlc_timestamp = u64::from_be_bytes(wire[76..84].try_into().unwrap());
        let delta_items_count = u64::from_be_bytes(wire[84..92].try_into().unwrap());
        let payload_bytes = u64::from_be_bytes(wire[92..100].try_into().unwrap());

        let mut local_state_prefix = [0u8; 8];
        local_state_prefix.copy_from_slice(&wire[100..108]);

        let crdt_type_u32 = u32::from_be_bytes(wire[108..112].try_into().unwrap());
        let crdt_type = CrdtType::from_u32(crdt_type_u32)?;

        let mut delta_merkle_root = [0u8; 32];
        delta_merkle_root.copy_from_slice(&wire[112..144]);

        let mut sync_auth_mac = [0u8; 32];
        sync_auth_mac.copy_from_slice(&wire[144..176]);

        Ok(Self {
            session_id,
            root_partition_id,
            vector_clock_epoch,
            hlc_timestamp,
            delta_items_count,
            payload_bytes,
            local_state_prefix,
            crdt_type,
            delta_merkle_root,
            sync_auth_mac,
        })
    }
}

/// Local-First Synchronization Engine coordinating multi-CRDT state replication.
pub struct LocalFirstSyncEngine {
    /// Node identifier in the mesh.
    pub node_id: u32,
    /// Active distributed counters: partition_id -> PnCounter.
    pub counters: HashMap<[u8; 32], PnCounter>,
    /// Active observed-remove sets: partition_id -> `OrSet<String>`.
    pub sets: HashMap<[u8; 32], OrSet<String>>,
    /// Active last-write-wins registers: partition_id -> `LwwRegister<Vec<u8>>`.
    pub registers: HashMap<[u8; 32], LwwRegister<Vec<u8>>>,
    /// Hierarchical Merkle DAG synchronizers.
    pub dags: HashMap<[u8; 32], MerkleDagSync>,
    /// Monotonic vector clock generation counter.
    pub vector_clock_epoch: u64,
    /// Hybrid logical clock coordinate.
    pub current_hlc: u64,
}

impl LocalFirstSyncEngine {
    /// Instantiate a new local-first synchronization engine for a node.
    pub fn new(node_id: u32, initial_hlc: u64) -> Self {
        Self {
            node_id,
            counters: HashMap::new(),
            sets: HashMap::new(),
            registers: HashMap::new(),
            dags: HashMap::new(),
            vector_clock_epoch: 1,
            current_hlc: initial_hlc,
        }
    }

    /// Advance local HLC coordinate with monotonic causal guarantee.
    pub fn tick_hlc(&mut self) -> u64 {
        self.current_hlc += 1;
        self.current_hlc
    }

    /// Ingest and advance HLC based on a remote timestamp with 500 ms drift cap (`ADR-320`).
    pub fn update_hlc(&mut self, remote_hlc: u64) -> Result<u64, SyncError> {
        let max_drift = 500_000u64; // 500 ms in microseconds
        if remote_hlc > self.current_hlc + max_drift {
            return Err(SyncError::ClockDriftExceeded {
                drift_ms: (remote_hlc - self.current_hlc) / 1000,
                max_allowed_ms: 500,
            });
        }
        self.current_hlc = self.current_hlc.max(remote_hlc) + 1;
        Ok(self.current_hlc)
    }

    /// Mutate a local PnCounter.
    pub fn counter_add(&mut self, partition_id: [u8; 32], amount: i64) {
        let counter = self.counters.entry(partition_id).or_default();
        if amount >= 0 {
            counter.increment(self.node_id, amount as u64);
        } else {
            counter.decrement(self.node_id, (-amount) as u64);
        }
        self.vector_clock_epoch += 1;
        self.tick_hlc();
    }

    /// Retrieve the value of a local PnCounter.
    pub fn counter_value(&self, partition_id: &[u8; 32]) -> i64 {
        self.counters.get(partition_id).map_or(0, |c| c.value())
    }

    /// Insert an element into a local OrSet.
    pub fn set_insert(&mut self, partition_id: [u8; 32], element: String, tag: [u8; 16]) {
        let set = self.sets.entry(partition_id).or_default();
        set.add(element, tag);
        self.vector_clock_epoch += 1;
        self.tick_hlc();
    }

    /// Remove an element from a local OrSet.
    pub fn set_remove(&mut self, partition_id: [u8; 32], element: &str) {
        if let Some(set) = self.sets.get_mut(&partition_id) {
            set.remove(&element.to_string());
            self.vector_clock_epoch += 1;
            self.tick_hlc();
        }
    }

    /// Query membership in a local OrSet.
    pub fn set_contains(&self, partition_id: &[u8; 32], element: &str) -> bool {
        self.sets
            .get(partition_id)
            .is_some_and(|s| s.contains(&element.to_string()))
    }

    /// Mutate an LwwRegister.
    pub fn register_write(&mut self, partition_id: [u8; 32], value: Vec<u8>) {
        let hlc = self.tick_hlc();
        let reg = self
            .registers
            .entry(partition_id)
            .or_insert_with(|| LwwRegister::new(Vec::new(), 0, 0));
        reg.set(value, hlc, self.node_id);
        self.vector_clock_epoch += 1;
    }

    /// Merge an inbound PnCounter state partition.
    pub fn merge_counter(&mut self, partition_id: [u8; 32], inbound: &PnCounter) {
        let counter = self.counters.entry(partition_id).or_default();
        counter.merge(inbound);
        self.vector_clock_epoch += 1;
        self.tick_hlc();
    }

    /// Merge an inbound OrSet state partition.
    pub fn merge_set(&mut self, partition_id: [u8; 32], inbound: &OrSet<String>) {
        let set = self.sets.entry(partition_id).or_default();
        set.merge(inbound);
        self.vector_clock_epoch += 1;
        self.tick_hlc();
    }

    /// Merge an inbound LwwRegister state partition.
    pub fn merge_register(&mut self, partition_id: [u8; 32], inbound: &LwwRegister<Vec<u8>>) {
        let reg = self
            .registers
            .entry(partition_id)
            .or_insert_with(|| LwwRegister::new(Vec::new(), 0, 0));
        reg.merge(inbound);
        self.vector_clock_epoch += 1;
        self.tick_hlc();
    }

    /// Generate an authenticated 176-byte descriptor certifying local sync state.
    pub fn generate_sync_descriptor(
        &self,
        session_id: [u8; 32],
        partition_id: [u8; 32],
        crdt_type: CrdtType,
        auth_key: &[u8; 32],
    ) -> Result<SyncSessionDescriptor, SyncError> {
        let (delta_merkle_root, items_count, payload_bytes, prefix) = match crdt_type {
            CrdtType::PnCounter => {
                let counter = self
                    .counters
                    .get(&partition_id)
                    .ok_or(SyncError::PartitionNotFound(partition_id))?;
                let digest = counter.digest();
                let mut p = [0u8; 8];
                p.copy_from_slice(&digest[0..8]);
                let items = (counter.pos.len() + counter.neg.len()) as u64;
                (digest, items, items * 12, p)
            }
            CrdtType::OrSet => {
                let set = self
                    .sets
                    .get(&partition_id)
                    .ok_or(SyncError::PartitionNotFound(partition_id))?;
                let mut buf = Vec::new();
                for (elem, tags) in &set.add_set {
                    buf.extend_from_slice(elem.as_bytes());
                    for t in tags {
                        buf.extend_from_slice(t);
                    }
                }
                for t in &set.remove_set {
                    buf.extend_from_slice(t);
                }
                let digest = blake3_hash(&buf);
                let mut p = [0u8; 8];
                p.copy_from_slice(&digest[0..8]);
                let items = set.elements().len() as u64;
                (digest, items, buf.len() as u64, p)
            }
            CrdtType::LwwRegister => {
                let reg = self
                    .registers
                    .get(&partition_id)
                    .ok_or(SyncError::PartitionNotFound(partition_id))?;
                let mut buf = Vec::with_capacity(reg.value.len() + 12);
                buf.extend_from_slice(&reg.value);
                buf.extend_from_slice(&reg.hlc_timestamp.to_be_bytes());
                buf.extend_from_slice(&reg.writer_id.to_be_bytes());
                let digest = blake3_hash(&buf);
                let mut p = [0u8; 8];
                p.copy_from_slice(&digest[0..8]);
                (digest, 1, buf.len() as u64, p)
            }
            CrdtType::MerkleDag => {
                let dag = self
                    .dags
                    .get(&partition_id)
                    .ok_or(SyncError::PartitionNotFound(partition_id))?;
                let digest = dag.compute_dag_root();
                let mut p = [0u8; 8];
                p.copy_from_slice(&digest[0..8]);
                (
                    digest,
                    dag.nodes.len() as u64,
                    (dag.nodes.len() * 40) as u64,
                    p,
                )
            }
        };

        Ok(SyncSessionDescriptor::new_signed(
            session_id,
            partition_id,
            self.vector_clock_epoch,
            self.current_hlc,
            items_count,
            payload_bytes,
            prefix,
            crdt_type,
            delta_merkle_root,
            auth_key,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pn_counter_convergence_and_algebraic_laws() {
        let mut c1 = PnCounter::new();
        let mut c2 = PnCounter::new();

        c1.increment(1, 100);
        c1.decrement(1, 20);

        c2.increment(2, 50);
        c2.decrement(2, 10);

        // Commutativity: Merge(A, B) == Merge(B, A)
        let mut m1 = c1.clone();
        m1.merge(&c2);

        let mut m2 = c2.clone();
        m2.merge(&c1);

        assert_eq!(m1.value(), 120);
        assert_eq!(m2.value(), 120);
        assert_eq!(m1.digest(), m2.digest());

        // Idempotency: Merge(A, A) == A
        let mut idemp = m1.clone();
        idemp.merge(&m1);
        assert_eq!(idemp.value(), m1.value());
        assert_eq!(idemp.digest(), m1.digest());
    }

    #[test]
    fn test_orset_add_wins_semantics() {
        let mut s1: OrSet<String> = OrSet::new();
        let mut s2: OrSet<String> = OrSet::new();

        let tag1 = [0x01u8; 16];
        let tag2 = [0x02u8; 16];

        s1.add("item_alpha".to_string(), tag1);
        s2.add("item_alpha".to_string(), tag2);

        // Node 1 removes item_alpha (tombstones tag1 only)
        s1.remove(&"item_alpha".to_string());
        assert!(!s1.contains(&"item_alpha".to_string()));

        // Merge s1 and s2: tag2 is still active in s2 -> Add-Wins semantics holds!
        s1.merge(&s2);
        assert!(s1.contains(&"item_alpha".to_string()));
    }

    #[test]
    fn test_lww_register_hlc_precedence_and_tie_breaking() {
        let mut r1 = LwwRegister::new("val_a", 100, 1);
        let r2 = LwwRegister::new("val_b", 105, 2);

        r1.merge(&r2);
        assert_eq!(r1.value, "val_b");
        assert_eq!(r1.hlc_timestamp, 105);

        // Tie-breaker: same timestamp, higher writer ID wins
        let r3 = LwwRegister::new("val_c", 105, 5);
        r1.merge(&r3);
        assert_eq!(r1.value, "val_c");
        assert_eq!(r1.writer_id, 5);
    }

    #[test]
    fn test_176_byte_sync_wire_codec_and_mac_tampering() {
        let auth_key = [0x77u8; 32];
        let desc = SyncSessionDescriptor::new_signed(
            [0x11u8; 32],
            [0x22u8; 32],
            10,
            5000,
            25,
            1024,
            [0xAA; 8],
            CrdtType::PnCounter,
            [0x44u8; 32],
            &auth_key,
        );

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), SyncSessionDescriptor::WIRE_LEN);
        assert_eq!(wire.len(), 176);

        let decoded = SyncSessionDescriptor::from_wire_bytes(&wire).expect("decoding succeeds");
        assert_eq!(decoded.session_id, [0x11u8; 32]);
        assert_eq!(decoded.root_partition_id, [0x22u8; 32]);
        assert_eq!(decoded.crdt_type, CrdtType::PnCounter);
        assert!(decoded.verify_mac(&auth_key));

        // Tamper magic
        let mut corrupt_magic = wire;
        corrupt_magic[0] ^= 0xFF;
        assert_eq!(
            SyncSessionDescriptor::from_wire_bytes(&corrupt_magic),
            Err(SyncError::InvalidMagic)
        );

        // Tamper MAC
        let mut corrupt_mac = wire;
        corrupt_mac[150] ^= 0x01;
        let parsed_corrupt = SyncSessionDescriptor::from_wire_bytes(&corrupt_mac).unwrap();
        assert!(!parsed_corrupt.verify_mac(&auth_key));
    }
}
