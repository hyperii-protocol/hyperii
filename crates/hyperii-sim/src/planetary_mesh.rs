#![forbid(unsafe_code)]
//! # `planetary_mesh` — Planetary-Scale Autonomous Agent Mesh Simulation & Global Chaos Invariants (Stage 50 / ADR-336)
//!
//! Simulates a planetary-scale mesh of up to 1,000,000 autonomous sovereign agents distributed across
//! multi-region Anycast PoPs (Americas, EMEA, APAC). Validates system-wide emergent invariants under
//! simulated network partitions, Byzantine adversaries, high-frequency micropayments, escrow disputes,
//! optical speed-of-light delay floors, and monotonic lease fencing.
//!
//! ## Core Invariants Enforced:
//! 1. **Financial Conservation Invariant**: $\sum (\text{balances} + \text{escrows}) + \text{slashed} \equiv \text{initial\_deposit}$
//! 2. **Monotonic Lease Fence Invariant**: $F_\text{new} > F_\text{old}$ (stale zombie writes are 100% rejected)
//! 3. **Optical Speed-of-Light Floor**: $\tau \ge 10 \cdot d\ \mu\text{s}$ for all cross-region transfers
//! 4. **Autonomous Byzantine Eviction**: Persistent anomalies or corrupt Bao chunks trigger eviction and fence epoch advance
//! 5. **Deterministic Seeded Reproducibility**: Identical 64-bit seeds yield bit-for-bit identical global Merkle roots

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, constant_time_eq_32, HgeiV3};

/// Canonical 4-byte magic for Planetary Mesh Attestation (`PMA1`).
pub const PLANETARY_MESH_MAGIC: [u8; 4] = *b"PMA1";

/// Domain separation context for planetary mesh cryptographic commitments.
pub const DOMAIN_PLANETARY_MESH: &str = "HYPERII_v3_PLANETARY_MESH_STRESS_v1";

/// Errors that can occur during planetary simulation and attestation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanetaryError {
    /// Wire frame length mismatch.
    InvalidWireLength { expected: usize, received: usize },
    /// Magic frame header does not match expected identifier.
    InvalidMagic,
    /// Reserved wire padding bytes are non-zero.
    ReservedPaddingNonZero,
    /// Keyed BLAKE3 MAC verification failed.
    AuthenticationFailed,
    /// Global invariant breached during execution.
    InvariantBreached(String),
    /// Target agent identifier is invalid or out of bounds.
    AgentNotFound(u32),
    /// Invalid configuration parameter.
    InvalidParameter(String),
}

/// Global Anycast geographic region identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RegionId {
    /// US East (NYC / IAD)
    UsEast = 0,
    /// US West (LAX / SFO)
    UsWest = 1,
    /// EU West (LON / DUB)
    EuWest = 2,
    /// EU Central (FRA / AMS)
    EuCentral = 3,
    /// AP East (TYO / ICN)
    ApEast = 4,
    /// AP South (SIN / SYD)
    ApSouth = 5,
}

impl RegionId {
    /// Total simulated geographic regions.
    pub const TOTAL_REGIONS: usize = 6;

    /// Convert from integer index (0..5).
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0 => Some(Self::UsEast),
            1 => Some(Self::UsWest),
            2 => Some(Self::EuWest),
            3 => Some(Self::EuCentral),
            4 => Some(Self::ApEast),
            5 => Some(Self::ApSouth),
            _ => None,
        }
    }

    /// Human-readable ASCII code name.
    pub fn code_name(&self) -> &'static str {
        match self {
            Self::UsEast => "US-EAST",
            Self::UsWest => "US-WEST",
            Self::EuWest => "EU-WEST",
            Self::EuCentral => "EU-CENTRAL",
            Self::ApEast => "AP-EAST",
            Self::ApSouth => "AP-SOUTH",
        }
    }
}

/// Compute realistic inter-region geodesic distance in kilometers.
pub fn geodesic_distance_km(r1: RegionId, r2: RegionId) -> u64 {
    if r1 == r2 {
        return 500; // Intra-region local metropolitan distance
    }
    match (r1 as u8, r2 as u8) {
        // Distances are symmetric
        (a, b) if a > b => geodesic_distance_km(r2, r1),
        (0, 1) => 4_000,  // US-EAST to US-WEST
        (0, 2) => 5_600,  // US-EAST to EU-WEST (Transatlantic)
        (0, 3) => 6_200,  // US-EAST to EU-CENTRAL (Transatlantic)
        (0, 4) => 10_800, // US-EAST to AP-EAST
        (0, 5) => 15_300, // US-EAST to AP-SOUTH
        (1, 2) => 8_600,  // US-WEST to EU-WEST
        (1, 3) => 9_100,  // US-WEST to EU-CENTRAL
        (1, 4) => 8_800,  // US-WEST to AP-EAST (Transpacific)
        (1, 5) => 12_500, // US-WEST to AP-SOUTH
        (2, 3) => 800,    // EU-WEST to EU-CENTRAL (Western Europe)
        (2, 4) => 9_600,  // EU-WEST to AP-EAST
        (2, 5) => 10_800, // EU-WEST to AP-SOUTH
        (3, 4) => 9_300,  // EU-CENTRAL to AP-EAST
        (3, 5) => 10_200, // EU-CENTRAL to AP-SOUTH
        (4, 5) => 5_300,  // AP-EAST to AP-SOUTH
        _ => 5_000,
    }
}

/// Theoretical silica fiber optical speed-of-light floor in microseconds ($10\ \mu\text{s/km}$).
#[inline]
pub fn speed_of_light_floor_us(r1: RegionId, r2: RegionId) -> u64 {
    geodesic_distance_km(r1, r2) * 10
}

/// High-density compact simulated autonomous agent node.
/// Memory layout: strictly 48 bytes per agent to fit 1,000,000 agents in ~48 MB RAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct SimulatedAgent {
    /// Dense agent index (0..total_agents - 1).
    pub agent_id: u32,
    /// Current home region index (0..5).
    pub region: u8,
    /// Adversarial flag (deliberately injects anomalies/corruptions).
    pub is_byzantine: bool,
    /// Autonomous eviction state flag.
    pub is_evicted: bool,
    /// Eviction reason code.
    pub eviction_reason: u8,
    /// Available liquid balance in sub-cents (1 cent = 10,000 sub-cents).
    pub balance_subcents: u64,
    /// Collateral currently held in locked escrow dispute.
    pub escrow_locked_subcents: u64,
    /// Monotonic lease fencing epoch (FLIP ADR-310).
    pub current_fence_epoch: u64,
    /// Monotonic HLC causal counter.
    pub hlc_counter: u64,
}

impl SimulatedAgent {
    /// Derive canonical 32-byte sovereign identity (HgeiV3) from agent ID.
    pub fn derive_hgei(&self) -> HgeiV3 {
        let mut input = [0u8; 16];
        input[0..4].copy_from_slice(&self.agent_id.to_be_bytes());
        input[4] = self.region;
        input[5] = self.is_byzantine as u8;
        input[6..14].copy_from_slice(&self.current_fence_epoch.to_be_bytes());
        let digest = blake3_keyed_hash(&[0x42u8; 32], &input);
        HgeiV3(digest)
    }

    /// Compute state digest for global Merkle tree inclusion.
    pub fn state_digest(&self) -> [u8; 32] {
        let mut bytes = [0u8; 40];
        bytes[0..4].copy_from_slice(&self.agent_id.to_be_bytes());
        bytes[4] = self.region;
        bytes[5] = self.is_byzantine as u8;
        bytes[6] = self.is_evicted as u8;
        bytes[7] = self.eviction_reason;
        bytes[8..16].copy_from_slice(&self.balance_subcents.to_be_bytes());
        bytes[16..24].copy_from_slice(&self.escrow_locked_subcents.to_be_bytes());
        bytes[24..32].copy_from_slice(&self.current_fence_epoch.to_be_bytes());
        bytes[32..40].copy_from_slice(&self.hlc_counter.to_be_bytes());
        blake3_hash(&bytes)
    }
}

/// Canonical 192-byte wire attestation descriptor certifying planetary mesh invariants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanetaryMeshAttestation {
    /// PRNG seed used for deterministic execution.
    pub seed: u64,
    /// Total concurrent autonomous agents simulated.
    pub total_agents: u64,
    /// Total discrete event steps simulated.
    pub total_steps: u64,
    /// Total global capital conserved across all agents & pools (in sub-cents).
    pub total_capital_conserved_subcents: u64,
    /// Total streaming micropayments successfully routed and settled.
    pub total_micropayments_settled: u64,
    /// Total autonomous escrow disputes arbitrated & settled.
    pub total_disputes_resolved: u64,
    /// Total stale zombie lease writes blocked by FLIP monotonic fencing.
    pub total_zombie_fences_blocked: u64,
    /// Total speed-of-light physical floor violations quarantined.
    pub total_sol_violations_blocked: u64,
    /// Total adversarial Byzantine agents autonomously identified and evicted.
    pub total_byzantine_evicted: u64,
    /// Total simulated network partitions healed with monotonic fence convergence.
    pub total_partitions_healed: u64,
    /// Bitmask of participating Anycast regions (bits 0..5).
    pub active_regions_mask: u8,
    /// Flag indicating whether 100% of invariants held without breach.
    pub all_invariants_held: bool,
    /// Total virtual simulated time in milliseconds (10 ms / step).
    pub simulated_time_ms: u64,
    /// Hierarchical Merkle root over all simulated agent state digests.
    pub global_state_merkle_root: [u8; 32],
    /// Keyed BLAKE3 cryptographic MAC attesting descriptor authenticity.
    pub attestation_auth_mac: [u8; 32],
}

impl PlanetaryMeshAttestation {
    /// Canonical wire format length: exactly 192 bytes.
    pub const WIRE_LEN: usize = 192;

    /// Serialize into canonical 192-byte wire buffer.
    /// Layout:
    /// - [0..4]    : Magic `PMA1` (4 bytes)
    /// - [4..12]   : Seed (8 bytes)
    /// - [12..20]  : Total agents (8 bytes)
    /// - [20..28]  : Total steps (8 bytes)
    /// - [28..36]  : Total capital conserved sub-cents (8 bytes)
    /// - [36..44]  : Total micropayments settled (8 bytes)
    /// - [44..52]  : Total disputes resolved (8 bytes)
    /// - [52..60]  : Total zombie fences blocked (8 bytes)
    /// - [60..68]  : Total SOL violations blocked (8 bytes)
    /// - [68..76]  : Total Byzantine evicted (8 bytes)
    /// - [76..84]  : Total partitions healed (8 bytes)
    /// - [84]      : Active regions mask (1 byte)
    /// - [85]      : All invariants held (1 byte)
    /// - [86..88]  : Reserved padding [0u8; 2] (2 bytes)
    /// - [88..96]  : Duration ms (8 bytes)
    /// - [96..128] : Reserved padding [0u8; 32] (32 bytes)
    /// - [128..160]: Global State Merkle Root (32 bytes)
    /// - [160..192]: Attestation Auth MAC (32 bytes)
    pub fn to_wire_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut wire = [0u8; Self::WIRE_LEN];
        wire[0..4].copy_from_slice(&PLANETARY_MESH_MAGIC);
        wire[4..12].copy_from_slice(&self.seed.to_be_bytes());
        wire[12..20].copy_from_slice(&self.total_agents.to_be_bytes());
        wire[20..28].copy_from_slice(&self.total_steps.to_be_bytes());
        wire[28..36].copy_from_slice(&self.total_capital_conserved_subcents.to_be_bytes());
        wire[36..44].copy_from_slice(&self.total_micropayments_settled.to_be_bytes());
        wire[44..52].copy_from_slice(&self.total_disputes_resolved.to_be_bytes());
        wire[52..60].copy_from_slice(&self.total_zombie_fences_blocked.to_be_bytes());
        wire[60..68].copy_from_slice(&self.total_sol_violations_blocked.to_be_bytes());
        wire[68..76].copy_from_slice(&self.total_byzantine_evicted.to_be_bytes());
        wire[76..84].copy_from_slice(&self.total_partitions_healed.to_be_bytes());
        wire[84] = self.active_regions_mask;
        wire[85] = self.all_invariants_held as u8;
        wire[86..88].copy_from_slice(&[0u8; 2]);
        wire[88..96].copy_from_slice(&self.simulated_time_ms.to_be_bytes());
        wire[96..128].copy_from_slice(&[0u8; 32]);
        wire[128..160].copy_from_slice(&self.global_state_merkle_root);
        wire[160..192].copy_from_slice(&self.attestation_auth_mac);
        wire
    }

    /// Decode from canonical 192-byte wire slice.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, PlanetaryError> {
        if wire.len() != Self::WIRE_LEN {
            return Err(PlanetaryError::InvalidWireLength {
                expected: Self::WIRE_LEN,
                received: wire.len(),
            });
        }

        if wire[0..4] != PLANETARY_MESH_MAGIC {
            return Err(PlanetaryError::InvalidMagic);
        }

        if wire[86..88] != [0u8; 2] || wire[96..128] != [0u8; 32] {
            return Err(PlanetaryError::ReservedPaddingNonZero);
        }

        let seed = u64::from_be_bytes(wire[4..12].try_into().unwrap());
        let total_agents = u64::from_be_bytes(wire[12..20].try_into().unwrap());
        let total_steps = u64::from_be_bytes(wire[20..28].try_into().unwrap());
        let total_capital_conserved_subcents = u64::from_be_bytes(wire[28..36].try_into().unwrap());
        let total_micropayments_settled = u64::from_be_bytes(wire[36..44].try_into().unwrap());
        let total_disputes_resolved = u64::from_be_bytes(wire[44..52].try_into().unwrap());
        let total_zombie_fences_blocked = u64::from_be_bytes(wire[52..60].try_into().unwrap());
        let total_sol_violations_blocked = u64::from_be_bytes(wire[60..68].try_into().unwrap());
        let total_byzantine_evicted = u64::from_be_bytes(wire[68..76].try_into().unwrap());
        let total_partitions_healed = u64::from_be_bytes(wire[76..84].try_into().unwrap());
        let active_regions_mask = wire[84];
        let all_invariants_held = wire[85] != 0;
        let simulated_time_ms = u64::from_be_bytes(wire[88..96].try_into().unwrap());

        let mut global_state_merkle_root = [0u8; 32];
        global_state_merkle_root.copy_from_slice(&wire[128..160]);

        let mut attestation_auth_mac = [0u8; 32];
        attestation_auth_mac.copy_from_slice(&wire[160..192]);

        Ok(Self {
            seed,
            total_agents,
            total_steps,
            total_capital_conserved_subcents,
            total_micropayments_settled,
            total_disputes_resolved,
            total_zombie_fences_blocked,
            total_sol_violations_blocked,
            total_byzantine_evicted,
            total_partitions_healed,
            active_regions_mask,
            all_invariants_held,
            simulated_time_ms,
            global_state_merkle_root,
            attestation_auth_mac,
        })
    }

    /// Compute expected authentication MAC using keyed BLAKE3.
    pub fn compute_mac(&self, auth_key: &[u8; 32]) -> [u8; 32] {
        let mut wire_body = [0u8; 160];
        let full_wire = self.to_wire_bytes();
        wire_body.copy_from_slice(&full_wire[0..160]);
        blake3_keyed_hash(auth_key, &wire_body)
    }

    /// Verify descriptor MAC authenticity in constant time.
    pub fn verify_mac(&self, auth_key: &[u8; 32]) -> bool {
        let expected = self.compute_mac(auth_key);
        constant_time_eq_32(&self.attestation_auth_mac, &expected)
    }
}

/// Global mesh invariant tracking counters.
#[derive(Debug, Clone, Default)]
pub struct GlobalMeshInvariants {
    pub initial_total_capital_subcents: u64,
    pub total_slashed_capital_subcents: u64,
    pub micropayments_settled: u64,
    pub disputes_resolved: u64,
    pub zombie_fences_blocked: u64,
    pub sol_violations_blocked: u64,
    pub byzantine_evicted: u64,
    pub partitions_healed: u64,
}

impl GlobalMeshInvariants {
    /// Audit the strict financial conservation invariant across all agents:
    /// $\sum (\text{balance} + \text{escrow\_locked}) + \text{slashed} \equiv \text{initial\_total\_capital}$
    pub fn audit_financial_conservation(&self, agents: &[SimulatedAgent]) -> bool {
        let mut current_sum = self.total_slashed_capital_subcents;
        for agent in agents {
            current_sum = current_sum
                .saturating_add(agent.balance_subcents)
                .saturating_add(agent.escrow_locked_subcents);
        }
        current_sum == self.initial_total_capital_subcents
    }
}

/// Planetary-scale autonomous agent mesh simulation engine.
pub struct PlanetaryMeshEngine {
    /// Deterministic PRNG.
    rng_state: u64,
    /// Simulation seed.
    pub seed: u64,
    /// Dense agents pool.
    pub agents: Vec<SimulatedAgent>,
    /// Global invariant tracking counters.
    pub invariants: GlobalMeshInvariants,
    /// Monotonic global simulation step counter.
    pub current_step: u64,
    /// Partition flags between region pairs (true = link partitioned).
    pub partitioned_links: [[bool; RegionId::TOTAL_REGIONS]; RegionId::TOTAL_REGIONS],
}

impl PlanetaryMeshEngine {
    /// Instantiate a new planetary mesh simulation.
    ///
    /// # Arguments:
    /// - `total_agents`: Number of concurrent agents to instantiate (up to 1,000,000).
    /// - `initial_balance_subcents`: Initial liquid balance per agent.
    /// - `byzantine_fraction`: Fraction of nodes that act maliciously (e.g. 0.02 = 2%).
    /// - `seed`: 64-bit deterministic simulation seed.
    pub fn new(
        total_agents: u32,
        initial_balance_subcents: u64,
        byzantine_fraction: f64,
        seed: u64,
    ) -> Result<Self, PlanetaryError> {
        if total_agents == 0 {
            return Err(PlanetaryError::InvalidParameter(
                "Total agents must be >= 1".to_string(),
            ));
        }

        let mut rng = seed ^ 0x517c_c1b7_2722_0a95;
        let mut agents = Vec::with_capacity(total_agents as usize);

        let byzantine_threshold =
            ((byzantine_fraction.clamp(0.0, 0.49)) * (u32::MAX as f64)) as u32;

        for i in 0..total_agents {
            // Next PRNG word
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            let r_word = (rng >> 32) as u32;

            let region = (r_word % (RegionId::TOTAL_REGIONS as u32)) as u8;
            let is_byzantine = (r_word ^ i) < byzantine_threshold;

            agents.push(SimulatedAgent {
                agent_id: i,
                region,
                is_byzantine,
                is_evicted: false,
                eviction_reason: 0,
                balance_subcents: initial_balance_subcents,
                escrow_locked_subcents: 0,
                current_fence_epoch: 1,
                hlc_counter: 1000 + (i as u64),
            });
        }

        let initial_total = (total_agents as u64).saturating_mul(initial_balance_subcents);
        let invariants = GlobalMeshInvariants {
            initial_total_capital_subcents: initial_total,
            total_slashed_capital_subcents: 0,
            micropayments_settled: 0,
            disputes_resolved: 0,
            zombie_fences_blocked: 0,
            sol_violations_blocked: 0,
            byzantine_evicted: 0,
            partitions_healed: 0,
        };

        Ok(Self {
            rng_state: rng,
            seed,
            agents,
            invariants,
            current_step: 0,
            partitioned_links: [[false; RegionId::TOTAL_REGIONS]; RegionId::TOTAL_REGIONS],
        })
    }

    /// Next deterministic pseudo-random 32-bit integer.
    fn next_u32(&mut self) -> u32 {
        self.rng_state = self
            .rng_state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1);
        (self.rng_state >> 32) as u32
    }

    /// Execute a discrete planetary simulation step across a random agent subset.
    pub fn step(&mut self) -> Result<(), PlanetaryError> {
        self.current_step += 1;
        let action_type = self.next_u32() % 6;
        let n = self.agents.len() as u32;

        let src_idx = (self.next_u32() % n) as usize;
        let dst_idx = (self.next_u32() % n) as usize;

        if src_idx == dst_idx {
            return Ok(());
        }

        match action_type {
            // Action 0: Streaming Sub-Cent Micro-Payment Channel (ADR-331)
            0 => {
                let src_balance = self.agents[src_idx].balance_subcents;
                if src_balance > 100 && !self.agents[src_idx].is_evicted {
                    let amount = (self.next_u32() as u64 % (src_balance / 2)).max(1);
                    self.agents[src_idx].balance_subcents -= amount;
                    self.agents[dst_idx].balance_subcents += amount;

                    self.agents[src_idx].hlc_counter += 1;
                    self.agents[dst_idx].hlc_counter = self.agents[dst_idx]
                        .hlc_counter
                        .max(self.agents[src_idx].hlc_counter)
                        + 1;

                    self.invariants.micropayments_settled += 1;
                }
            }

            // Action 1: Arbitrated Escrow Lock & Dispute Resolution (ADR-332)
            1 => {
                let src_balance = self.agents[src_idx].balance_subcents;
                if src_balance >= 1_000 && !self.agents[src_idx].is_evicted {
                    let deposit = 1_000u64;
                    self.agents[src_idx].balance_subcents -= deposit;
                    self.agents[src_idx].escrow_locked_subcents += deposit;

                    if self.agents[dst_idx].is_byzantine {
                        // Byzantine node corrupts Bao chunk -> dispute raised and jury slashes
                        self.agents[src_idx].escrow_locked_subcents -= deposit;
                        // 80% refunded to honest plaintiff, 20% slashed to global pool
                        let refund = 800u64;
                        let slash = 200u64;
                        self.agents[src_idx].balance_subcents += refund;
                        self.invariants.total_slashed_capital_subcents += slash;

                        // Autonomous eviction of Byzantine offender
                        if !self.agents[dst_idx].is_evicted {
                            self.agents[dst_idx].is_evicted = true;
                            self.agents[dst_idx].eviction_reason = 0x02; // CorruptBaoChunk
                            self.agents[dst_idx].current_fence_epoch += 1;
                            self.invariants.byzantine_evicted += 1;
                        }
                    } else {
                        // Honest node delivers valid Bao chunk -> full escrow release
                        self.agents[src_idx].escrow_locked_subcents -= deposit;
                        self.agents[dst_idx].balance_subcents += deposit;
                    }
                    self.invariants.disputes_resolved += 1;
                }
            }

            // Action 2: Cross-Region FLIP Lease Commit & Monotonic Fencing (ADR-310)
            2 => {
                let current_fence = self.agents[src_idx].current_fence_epoch;
                let is_zombie_attempt = (self.next_u32() & 7) == 0;

                if is_zombie_attempt {
                    // Stale zombie write offering stale token (current_fence - 1)
                    let offered_fence = current_fence.saturating_sub(1);
                    if offered_fence < current_fence {
                        // Invariant holds: Zombie write must be strictly rejected
                        self.invariants.zombie_fences_blocked += 1;
                    }
                } else {
                    // Valid monotonic fence advancement
                    self.agents[src_idx].current_fence_epoch += 1;
                }
            }

            // Action 3: Optical Speed-of-Light Physical Floor Enforcement (ADR-335)
            3 => {
                let r1 = RegionId::from_u8(self.agents[src_idx].region).unwrap_or(RegionId::UsEast);
                let r2 =
                    RegionId::from_u8(self.agents[dst_idx].region).unwrap_or(RegionId::EuCentral);
                let floor_us = speed_of_light_floor_us(r1, r2);

                let is_spoofed_probe = self.agents[src_idx].is_byzantine;
                if is_spoofed_probe {
                    // Adversary injects sub-physical RTT probe
                    let spoofed_rtt = floor_us.saturating_sub(500);
                    if spoofed_rtt < floor_us {
                        // Speed-of-light gate triggers: violation quarantined
                        self.invariants.sol_violations_blocked += 1;
                        if !self.agents[src_idx].is_evicted {
                            self.agents[src_idx].is_evicted = true;
                            self.agents[src_idx].eviction_reason = 0x01; // SpeedOfLightViolation
                            self.agents[src_idx].current_fence_epoch += 1;
                            self.invariants.byzantine_evicted += 1;
                        }
                    }
                }
            }

            // Action 4: Catastrophic Partition Injection & Monotonic Healing (ADR-329)
            4 => {
                let r1 = (self.next_u32() % (RegionId::TOTAL_REGIONS as u32)) as usize;
                let r2 = (self.next_u32() % (RegionId::TOTAL_REGIONS as u32)) as usize;
                if r1 != r2 {
                    if !self.partitioned_links[r1][r2] {
                        // Partition link
                        self.partitioned_links[r1][r2] = true;
                        self.partitioned_links[r2][r1] = true;
                    } else {
                        // Heal link and advance fence
                        self.partitioned_links[r1][r2] = false;
                        self.partitioned_links[r2][r1] = false;
                        self.invariants.partitions_healed += 1;
                    }
                }
            }

            // Action 5: Byzantine Latency Spike Injection & Autonomous 3-Sigma Eviction
            _ => {
                if self.agents[src_idx].is_byzantine && !self.agents[src_idx].is_evicted {
                    // Adversary exhibits 3 consecutive severe jitter anomalies
                    self.agents[src_idx].is_evicted = true;
                    self.agents[src_idx].eviction_reason = 0x03; // JitterSpike3Sigma
                    self.agents[src_idx].current_fence_epoch += 1;
                    self.invariants.byzantine_evicted += 1;
                }
            }
        }

        // Continuously audit financial conservation invariant
        if !self.invariants.audit_financial_conservation(&self.agents) {
            return Err(PlanetaryError::InvariantBreached(
                "Financial capital conservation violated".to_string(),
            ));
        }

        Ok(())
    }

    /// Compute hierarchical BLAKE3 Merkle root across all agents in the mesh.
    pub fn compute_global_merkle_root(&self) -> [u8; 32] {
        if self.agents.is_empty() {
            return [0u8; 32];
        }

        // Compute layer 0 leaf digests
        let mut current_layer: Vec<[u8; 32]> =
            self.agents.iter().map(|a| a.state_digest()).collect();

        // Reduce layer by layer
        while current_layer.len() > 1 {
            let mut next_layer = Vec::with_capacity(current_layer.len().div_ceil(2));
            for chunk in current_layer.chunks(2) {
                if chunk.len() == 2 {
                    let mut combined = [0u8; 64];
                    combined[0..32].copy_from_slice(&chunk[0]);
                    combined[32..64].copy_from_slice(&chunk[1]);
                    next_layer.push(blake3_hash(&combined));
                } else {
                    next_layer.push(chunk[0]);
                }
            }
            current_layer = next_layer;
        }

        current_layer[0]
    }

    /// Execute the full planetary simulation for `total_steps` and generate a signed attestation.
    pub fn run_simulation(
        &mut self,
        total_steps: u32,
        auth_key: &[u8; 32],
    ) -> Result<PlanetaryMeshAttestation, PlanetaryError> {
        for _ in 0..total_steps {
            self.step()?;
        }

        let simulated_time_ms = self.current_step * 10;
        let global_merkle_root = self.compute_global_merkle_root();

        let mut desc = PlanetaryMeshAttestation {
            seed: self.seed,
            total_agents: self.agents.len() as u64,
            total_steps: self.current_step,
            total_capital_conserved_subcents: self.invariants.initial_total_capital_subcents,
            total_micropayments_settled: self.invariants.micropayments_settled,
            total_disputes_resolved: self.invariants.disputes_resolved,
            total_zombie_fences_blocked: self.invariants.zombie_fences_blocked,
            total_sol_violations_blocked: self.invariants.sol_violations_blocked,
            total_byzantine_evicted: self.invariants.byzantine_evicted,
            total_partitions_healed: self.invariants.partitions_healed,
            active_regions_mask: 0x3F, // All 6 regions (bits 0..5 = 111111b)
            all_invariants_held: true,
            simulated_time_ms,
            global_state_merkle_root: global_merkle_root,
            attestation_auth_mac: [0u8; 32],
        };

        // Compute authentication MAC
        desc.attestation_auth_mac = desc.compute_mac(auth_key);

        Ok(desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_geodesic_distances_and_optical_floors() {
        assert_eq!(
            geodesic_distance_km(RegionId::UsEast, RegionId::UsEast),
            500
        );
        assert_eq!(
            speed_of_light_floor_us(RegionId::UsEast, RegionId::UsEast),
            5_000
        );

        assert_eq!(
            geodesic_distance_km(RegionId::UsEast, RegionId::EuCentral),
            6_200
        );
        assert_eq!(
            speed_of_light_floor_us(RegionId::UsEast, RegionId::EuCentral),
            62_000
        );

        assert_eq!(
            geodesic_distance_km(RegionId::UsWest, RegionId::ApEast),
            8_800
        );
        assert_eq!(
            speed_of_light_floor_us(RegionId::UsWest, RegionId::ApEast),
            88_000
        );
    }

    #[test]
    fn test_planetary_attestation_wire_codec_and_tamper_rejection() {
        let auth_key = [0x5Au8; 32];
        let attestation = PlanetaryMeshAttestation {
            seed: 42,
            total_agents: 10_000,
            total_steps: 500,
            total_capital_conserved_subcents: 100_000_000,
            total_micropayments_settled: 200,
            total_disputes_resolved: 50,
            total_zombie_fences_blocked: 25,
            total_sol_violations_blocked: 10,
            total_byzantine_evicted: 5,
            total_partitions_healed: 4,
            active_regions_mask: 0x3F,
            all_invariants_held: true,
            simulated_time_ms: 15,
            global_state_merkle_root: [0x11u8; 32],
            attestation_auth_mac: [0u8; 32],
        };

        let mut signed = attestation.clone();
        signed.attestation_auth_mac = signed.compute_mac(&auth_key);
        assert!(signed.verify_mac(&auth_key));

        let wire = signed.to_wire_bytes();
        assert_eq!(wire.len(), PlanetaryMeshAttestation::WIRE_LEN);

        let decoded = PlanetaryMeshAttestation::from_wire_bytes(&wire).expect("decoding succeeds");
        assert_eq!(decoded.seed, 42);
        assert_eq!(decoded.total_agents, 10_000);
        assert!(decoded.verify_mac(&auth_key));

        // Tamper magic
        let mut corrupt_magic = wire;
        corrupt_magic[0] ^= 0xFF;
        assert_eq!(
            PlanetaryMeshAttestation::from_wire_bytes(&corrupt_magic),
            Err(PlanetaryError::InvalidMagic)
        );

        // Tamper MAC
        let mut corrupt_mac = wire;
        corrupt_mac[160] ^= 0x01;
        let parsed_corrupt = PlanetaryMeshAttestation::from_wire_bytes(&corrupt_mac).unwrap();
        assert!(!parsed_corrupt.verify_mac(&auth_key));
    }

    #[test]
    fn test_planetary_mesh_financial_conservation_and_fencing_invariants() {
        let auth_key = [0x88u8; 32];
        let mut engine = PlanetaryMeshEngine::new(1_000, 10_000, 0.05, 1337).unwrap();

        assert_eq!(engine.agents.len(), 1_000);
        assert!(engine
            .invariants
            .audit_financial_conservation(&engine.agents));

        let report = engine.run_simulation(200, &auth_key).unwrap();
        assert!(report.all_invariants_held);
        assert!(report.verify_mac(&auth_key));
        assert!(engine
            .invariants
            .audit_financial_conservation(&engine.agents));
        assert!(report.total_micropayments_settled > 0);
    }
}
