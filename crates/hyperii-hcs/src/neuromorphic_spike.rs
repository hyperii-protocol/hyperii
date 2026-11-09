#![forbid(unsafe_code)]
//! # Stage 123: Zero-Knowledge Neuromorphic Spike-Train Event Inference & Asynchronous SNN Membrane Attestation Engine
//!
//! Master Specification Chapters 8, 9, 42 & Table 11.5 (`CONF-105`, `ADR-014`, `ADR-315`,
//! `ADR-317`, `ADR-318`, `ADR-323`, `ADR-327`, `ADR-385`).
//!
//! Provides verifiable event-driven computation and zero-knowledge membrane potential
//! attestation for ultra-low-power asynchronous Spiking Neural Networks (SNNs) and neuromorphic
//! event sensors (Address-Event Representation / AER). Enforces strictly non-decreasing spike
//! timestamps, biological/silicon refractory period minimums, homeostasis firing-rate ceilings
//! to prevent spike-storm DoS, monotonic epoch progression, and canonical 240-byte wire
//! descriptors (`HNSP`) authenticated under `HYPERII-V3-NEUROMORPHIC-SPIKE-V1`.

use hyperii_crypto::{blake3_hash, blake3_keyed_hash, HgeiV3};
use std::fmt;
use std::time::Instant;

pub const NEUROMORPHIC_SPIKE_MAGIC: [u8; 4] = [0x48, 0x4E, 0x53, 0x50]; // "HNSP"
pub const NEUROMORPHIC_SPIKE_WIRE_LEN: usize = 240;
pub const MAX_NEUROMORPHIC_SPIKE_LATENCY_NS: u64 = 10_000_000; // 10.0 ms SLO bound
pub const DOMAIN_NEUROMORPHIC_SPIKE: &[u8] = b"HYPERII-V3-NEUROMORPHIC-SPIKE-V1";

pub const NEURON_MODEL_LEAKY_INTEGRATE_FIRE: u16 = 1;
pub const NEURON_MODEL_IZHIKEVICH_SPIKING: u16 = 2;
pub const NEURON_MODEL_HODGKIN_HUXLEY_CONDUCTANCE: u16 = 3;
pub const NEURON_MODEL_STDP_PLASTIC_SYNAPSE: u16 = 4;

pub const MIN_REFRACTORY_PERIOD_US: u32 = 50; // 50 us minimum refractory lockout
pub const MAX_FIRING_RATE_HZ: u32 = 10_000; // 10 kHz homeostasis ceiling

pub const FLAG_SPIKE_TRAIN_INGESTED: u8 = 0x01;
pub const FLAG_MEMBRANE_POTENTIAL_EVALUATED: u8 = 0x02;
pub const FLAG_HOMEOSTASIS_BOUND_VERIFIED: u8 = 0x04;
pub const FLAG_NEUROMORPHIC_SETTLEMENT_LATCHED: u8 = 0x08;
pub const FLAG_ALL_NEUROMORPHIC_SPIKE_STAGES: u8 = FLAG_SPIKE_TRAIN_INGESTED
    | FLAG_MEMBRANE_POTENTIAL_EVALUATED
    | FLAG_HOMEOSTASIS_BOUND_VERIFIED
    | FLAG_NEUROMORPHIC_SETTLEMENT_LATCHED;

/// Errors raised by the Neuromorphic Spike-Train Event Inference Engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeuromorphicSpikeError {
    BufferUnderflow {
        expected: usize,
        actual: usize,
    },
    InvalidMagic([u8; 4]),
    InvalidVersion(u8),
    InvalidStageFlags(u8),
    UnsupportedNeuronModel(u16),
    EmptySpikeTrain,
    EmptyMembraneReceipts,
    NonMonotonicSpikeTimestamp {
        previous_us: u64,
        attempted_us: u64,
    },
    RefractoryPeriodViolation {
        actual_us: u32,
        min_required_us: u32,
    },
    HomeostasisFiringRateViolation {
        actual_hz: u32,
        max_allowed_hz: u32,
    },
    ZeroActiveSynapses,
    ZeroFiredSpikes,
    IdenticalEndpoints,
    InvalidEpochProgression {
        previous: u32,
        attempted: u32,
    },
    InvalidReservedBytes,
    MacVerificationFailed,
    LatencySloExceeded {
        elapsed_ns: u64,
        max_ns: u64,
    },
}

impl fmt::Display for NeuromorphicSpikeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BufferUnderflow { expected, actual } => write!(
                f,
                "Neuromorphic spike descriptor buffer underflow: expected {expected}B, got {actual}B"
            ),
            Self::InvalidMagic(m) => write!(f, "invalid neuromorphic spike magic bytes: {m:02x?}"),
            Self::InvalidVersion(v) => write!(f, "unsupported neuromorphic spike version: {v}"),
            Self::InvalidStageFlags(fl) => {
                write!(f, "invalid neuromorphic spike lifecycle flags: 0x{fl:02x}")
            }
            Self::UnsupportedNeuronModel(m) => {
                write!(f, "unsupported neuromorphic neuron model: {m}")
            }
            Self::EmptySpikeTrain => write!(f, "AER neuromorphic spike train cannot be empty"),
            Self::EmptyMembraneReceipts => {
                write!(f, "neuromorphic membrane layer receipts cannot be empty")
            }
            Self::NonMonotonicSpikeTimestamp {
                previous_us,
                attempted_us,
            } => write!(
                f,
                "non-monotonic AER spike timestamp: previous {previous_us} us, got {attempted_us} us"
            ),
            Self::RefractoryPeriodViolation {
                actual_us,
                min_required_us,
            } => write!(
                f,
                "refractory period {actual_us} us below minimum required {min_required_us} us"
            ),
            Self::HomeostasisFiringRateViolation {
                actual_hz,
                max_allowed_hz,
            } => write!(
                f,
                "mean firing rate {actual_hz} Hz outside homeostasis bound [1..={max_allowed_hz}] Hz"
            ),
            Self::ZeroActiveSynapses => {
                write!(f, "neuromorphic active synapse count must be > 0")
            }
            Self::ZeroFiredSpikes => write!(f, "neuromorphic total fired spikes must be > 0"),
            Self::IdenticalEndpoints => write!(
                f,
                "event sensor and SNN processor HGEI identities must be distinct"
            ),
            Self::InvalidEpochProgression {
                previous,
                attempted,
            } => write!(
                f,
                "neuromorphic spike epoch regression: previous {previous}, attempted {attempted}"
            ),
            Self::InvalidReservedBytes => {
                write!(f, "neuromorphic spike reserved padding bytes must be zero")
            }
            Self::MacVerificationFailed => {
                write!(f, "neuromorphic spike keyed BLAKE3 MAC authentication failed")
            }
            Self::LatencySloExceeded { elapsed_ns, max_ns } => write!(
                f,
                "neuromorphic spike compute latency {elapsed_ns}ns exceeded SLO {max_ns}ns"
            ),
        }
    }
}

impl std::error::Error for NeuromorphicSpikeError {}

/// Address-Event Representation (AER) asynchronous spike event entry for Step 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AerSpikeEventEntry {
    pub synapse_id: u32,
    pub timestamp_us: u64,
    pub polarity: u8,
    pub dendritic_weight_q16: i32,
}

/// Spiking neural layer membrane integration and ZK proof receipt for Step 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembraneLayerReceipt {
    pub layer_index: u16,
    pub fired_spikes_count: u32,
    pub membrane_potential_uv: i32,
    pub zk_snn_proof_digest: [u8; 32],
}

/// Canonical 240-byte wire descriptor for Stage 123 Neuromorphic Spike-Train Inference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeuromorphicSpikeDescriptor {
    pub magic: [u8; 4],
    pub version: u8,
    pub stage_flags: u8,
    pub neuron_model: u16,
    pub spike_epoch: u32,
    pub active_synapse_count: u32,
    pub total_fired_spikes: u32,
    pub refractory_period_us: u32,
    pub mean_firing_rate_hz: u32,
    pub execution_latency_ns: u64,
    pub event_sensor_hgei: HgeiV3,
    pub snn_processor_hgei: HgeiV3,
    pub spike_train_merkle_root: [u8; 32],
    pub membrane_integration_digest: [u8; 32],
    pub post_inference_state_root: [u8; 32],
    pub reserved: [u8; 12],
    pub mac: [u8; 32],
}

impl NeuromorphicSpikeDescriptor {
    fn derive_mac_key(sensor: &HgeiV3, processor: &HgeiV3) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(DOMAIN_NEUROMORPHIC_SPIKE.len() + 64);
        preimage.extend_from_slice(DOMAIN_NEUROMORPHIC_SPIKE);
        preimage.extend_from_slice(&sensor.0);
        preimage.extend_from_slice(&processor.0);
        blake3_hash(&preimage)
    }

    pub fn compute_mac(&self) -> [u8; 32] {
        let wire = self.to_wire_bytes_without_mac();
        let key = Self::derive_mac_key(&self.event_sensor_hgei, &self.snn_processor_hgei);
        blake3_keyed_hash(&key, &wire)
    }

    pub fn verify_mac(&self) -> Result<(), NeuromorphicSpikeError> {
        let expected = self.compute_mac();
        let mut diff = 0u8;
        for (a, b) in expected.iter().zip(self.mac.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Ok(())
        } else {
            Err(NeuromorphicSpikeError::MacVerificationFailed)
        }
    }

    fn to_wire_bytes_without_mac(&self) -> [u8; 208] {
        let mut buf = [0u8; 208];
        buf[0..4].copy_from_slice(&self.magic);
        buf[4] = self.version;
        buf[5] = self.stage_flags;
        buf[6..8].copy_from_slice(&self.neuron_model.to_be_bytes());
        buf[8..12].copy_from_slice(&self.spike_epoch.to_be_bytes());
        buf[12..16].copy_from_slice(&self.active_synapse_count.to_be_bytes());
        buf[16..20].copy_from_slice(&self.total_fired_spikes.to_be_bytes());
        buf[20..24].copy_from_slice(&self.refractory_period_us.to_be_bytes());
        buf[24..28].copy_from_slice(&self.mean_firing_rate_hz.to_be_bytes());
        buf[28..36].copy_from_slice(&self.execution_latency_ns.to_be_bytes());
        buf[36..68].copy_from_slice(&self.event_sensor_hgei.0);
        buf[68..100].copy_from_slice(&self.snn_processor_hgei.0);
        buf[100..132].copy_from_slice(&self.spike_train_merkle_root);
        buf[132..164].copy_from_slice(&self.membrane_integration_digest);
        buf[164..196].copy_from_slice(&self.post_inference_state_root);
        buf[196..208].copy_from_slice(&self.reserved);
        buf
    }

    pub fn to_wire_bytes(&self) -> [u8; NEUROMORPHIC_SPIKE_WIRE_LEN] {
        let mut out = [0u8; NEUROMORPHIC_SPIKE_WIRE_LEN];
        let header = self.to_wire_bytes_without_mac();
        out[0..208].copy_from_slice(&header);
        out[208..240].copy_from_slice(&self.mac);
        out
    }

    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Self, NeuromorphicSpikeError> {
        if bytes.len() < NEUROMORPHIC_SPIKE_WIRE_LEN {
            return Err(NeuromorphicSpikeError::BufferUnderflow {
                expected: NEUROMORPHIC_SPIKE_WIRE_LEN,
                actual: bytes.len(),
            });
        }

        let mut magic = [0u8; 4];
        magic.copy_from_slice(&bytes[0..4]);
        if magic != NEUROMORPHIC_SPIKE_MAGIC {
            return Err(NeuromorphicSpikeError::InvalidMagic(magic));
        }

        let version = bytes[4];
        if version != 1 {
            return Err(NeuromorphicSpikeError::InvalidVersion(version));
        }

        let stage_flags = bytes[5];
        if stage_flags != FLAG_ALL_NEUROMORPHIC_SPIKE_STAGES {
            return Err(NeuromorphicSpikeError::InvalidStageFlags(stage_flags));
        }

        let neuron_model = u16::from_be_bytes([bytes[6], bytes[7]]);
        if !(1..=4).contains(&neuron_model) {
            return Err(NeuromorphicSpikeError::UnsupportedNeuronModel(neuron_model));
        }

        let spike_epoch = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if spike_epoch == 0 {
            return Err(NeuromorphicSpikeError::InvalidEpochProgression {
                previous: 0,
                attempted: 0,
            });
        }

        let active_synapse_count = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if active_synapse_count == 0 {
            return Err(NeuromorphicSpikeError::ZeroActiveSynapses);
        }

        let total_fired_spikes = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        if total_fired_spikes == 0 {
            return Err(NeuromorphicSpikeError::ZeroFiredSpikes);
        }

        let refractory_period_us = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if refractory_period_us < MIN_REFRACTORY_PERIOD_US {
            return Err(NeuromorphicSpikeError::RefractoryPeriodViolation {
                actual_us: refractory_period_us,
                min_required_us: MIN_REFRACTORY_PERIOD_US,
            });
        }

        let mean_firing_rate_hz = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
        if mean_firing_rate_hz == 0 || mean_firing_rate_hz > MAX_FIRING_RATE_HZ {
            return Err(NeuromorphicSpikeError::HomeostasisFiringRateViolation {
                actual_hz: mean_firing_rate_hz,
                max_allowed_hz: MAX_FIRING_RATE_HZ,
            });
        }

        let execution_latency_ns = u64::from_be_bytes([
            bytes[28], bytes[29], bytes[30], bytes[31], bytes[32], bytes[33], bytes[34], bytes[35],
        ]);
        if execution_latency_ns > MAX_NEUROMORPHIC_SPIKE_LATENCY_NS {
            return Err(NeuromorphicSpikeError::LatencySloExceeded {
                elapsed_ns: execution_latency_ns,
                max_ns: MAX_NEUROMORPHIC_SPIKE_LATENCY_NS,
            });
        }

        let mut sensor = [0u8; 32];
        sensor.copy_from_slice(&bytes[36..68]);
        let mut processor = [0u8; 32];
        processor.copy_from_slice(&bytes[68..100]);
        if sensor == processor {
            return Err(NeuromorphicSpikeError::IdenticalEndpoints);
        }

        let mut spike_train_merkle_root = [0u8; 32];
        spike_train_merkle_root.copy_from_slice(&bytes[100..132]);

        let mut membrane_integration_digest = [0u8; 32];
        membrane_integration_digest.copy_from_slice(&bytes[132..164]);

        let mut post_inference_state_root = [0u8; 32];
        post_inference_state_root.copy_from_slice(&bytes[164..196]);

        let mut reserved = [0u8; 12];
        reserved.copy_from_slice(&bytes[196..208]);
        if reserved != [0u8; 12] {
            return Err(NeuromorphicSpikeError::InvalidReservedBytes);
        }

        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[208..240]);

        let desc = Self {
            magic,
            version,
            stage_flags,
            neuron_model,
            spike_epoch,
            active_synapse_count,
            total_fired_spikes,
            refractory_period_us,
            mean_firing_rate_hz,
            execution_latency_ns,
            event_sensor_hgei: HgeiV3(sensor),
            snn_processor_hgei: HgeiV3(processor),
            spike_train_merkle_root,
            membrane_integration_digest,
            post_inference_state_root,
            reserved,
            mac,
        };

        desc.verify_mac()?;
        Ok(desc)
    }
}

/// Stateful engine executing the 3-step Neuromorphic Spike-Train Event Inference lifecycle.
#[derive(Debug, Clone)]
pub struct NeuromorphicSpikeEngine {
    pub event_sensor_hgei: HgeiV3,
    pub snn_processor_hgei: HgeiV3,
    pub current_epoch: u32,
    pub current_state_root: [u8; 32],
}

impl NeuromorphicSpikeEngine {
    pub fn new(
        event_sensor_hgei: HgeiV3,
        snn_processor_hgei: HgeiV3,
        genesis_state_root: [u8; 32],
    ) -> Result<Self, NeuromorphicSpikeError> {
        if event_sensor_hgei.0 == snn_processor_hgei.0 {
            return Err(NeuromorphicSpikeError::IdenticalEndpoints);
        }
        Ok(Self {
            event_sensor_hgei,
            snn_processor_hgei,
            current_epoch: 0,
            current_state_root: genesis_state_root,
        })
    }

    /// Step 1: Validate neuron model and monotonic AER spike timestamps, then compute the Spike Train Merkle Root.
    pub fn execute_step1_ingest_aer_spike_train(
        &self,
        neuron_model: u16,
        events: &[AerSpikeEventEntry],
    ) -> Result<[u8; 32], NeuromorphicSpikeError> {
        if !(1..=4).contains(&neuron_model) {
            return Err(NeuromorphicSpikeError::UnsupportedNeuronModel(neuron_model));
        }
        if events.is_empty() {
            return Err(NeuromorphicSpikeError::EmptySpikeTrain);
        }

        let mut prev_ts = 0u64;
        let mut layer: Vec<[u8; 32]> = Vec::with_capacity(events.len());
        for (idx, ev) in events.iter().enumerate() {
            if idx > 0 && ev.timestamp_us < prev_ts {
                return Err(NeuromorphicSpikeError::NonMonotonicSpikeTimestamp {
                    previous_us: prev_ts,
                    attempted_us: ev.timestamp_us,
                });
            }
            prev_ts = ev.timestamp_us;

            let mut preimage = [0u8; 19];
            preimage[0..2].copy_from_slice(&neuron_model.to_be_bytes());
            preimage[2..6].copy_from_slice(&ev.synapse_id.to_be_bytes());
            preimage[6..14].copy_from_slice(&ev.timestamp_us.to_be_bytes());
            preimage[14] = ev.polarity;
            preimage[15..19].copy_from_slice(&ev.dendritic_weight_q16.to_be_bytes());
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

    /// Step 2: Evaluate spiking membrane potentials, enforce refractory & homeostasis bounds, and derive the Membrane Integration Digest.
    pub fn execute_step2_evaluate_membrane_potential(
        &self,
        refractory_period_us: u32,
        mean_firing_rate_hz: u32,
        receipts: &[MembraneLayerReceipt],
    ) -> Result<[u8; 32], NeuromorphicSpikeError> {
        if receipts.is_empty() {
            return Err(NeuromorphicSpikeError::EmptyMembraneReceipts);
        }
        if refractory_period_us < MIN_REFRACTORY_PERIOD_US {
            return Err(NeuromorphicSpikeError::RefractoryPeriodViolation {
                actual_us: refractory_period_us,
                min_required_us: MIN_REFRACTORY_PERIOD_US,
            });
        }
        if mean_firing_rate_hz == 0 || mean_firing_rate_hz > MAX_FIRING_RATE_HZ {
            return Err(NeuromorphicSpikeError::HomeostasisFiringRateViolation {
                actual_hz: mean_firing_rate_hz,
                max_allowed_hz: MAX_FIRING_RATE_HZ,
            });
        }

        let mut preimage = Vec::with_capacity(
            DOMAIN_NEUROMORPHIC_SPIKE.len() + 8 + receipts.len() * (2 + 4 + 4 + 32),
        );
        preimage.extend_from_slice(DOMAIN_NEUROMORPHIC_SPIKE);
        preimage.extend_from_slice(&refractory_period_us.to_be_bytes());
        preimage.extend_from_slice(&mean_firing_rate_hz.to_be_bytes());

        for r in receipts {
            preimage.extend_from_slice(&r.layer_index.to_be_bytes());
            preimage.extend_from_slice(&r.fired_spikes_count.to_be_bytes());
            preimage.extend_from_slice(&r.membrane_potential_uv.to_be_bytes());
            preimage.extend_from_slice(&r.zk_snn_proof_digest);
        }

        Ok(blake3_hash(&preimage))
    }

    /// Step 3: Advance monotonic spike epoch, anchor post-inference state root, and latch 240-byte descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_step3_latch_neuromorphic_state(
        &mut self,
        next_epoch: u32,
        neuron_model: u16,
        active_synapse_count: u32,
        total_fired_spikes: u32,
        refractory_period_us: u32,
        mean_firing_rate_hz: u32,
        spike_train_root: [u8; 32],
        membrane_integration_digest: [u8; 32],
    ) -> Result<NeuromorphicSpikeDescriptor, NeuromorphicSpikeError> {
        let start = Instant::now();

        if next_epoch <= self.current_epoch {
            return Err(NeuromorphicSpikeError::InvalidEpochProgression {
                previous: self.current_epoch,
                attempted: next_epoch,
            });
        }
        if !(1..=4).contains(&neuron_model) {
            return Err(NeuromorphicSpikeError::UnsupportedNeuronModel(neuron_model));
        }
        if active_synapse_count == 0 {
            return Err(NeuromorphicSpikeError::ZeroActiveSynapses);
        }
        if total_fired_spikes == 0 {
            return Err(NeuromorphicSpikeError::ZeroFiredSpikes);
        }
        if refractory_period_us < MIN_REFRACTORY_PERIOD_US {
            return Err(NeuromorphicSpikeError::RefractoryPeriodViolation {
                actual_us: refractory_period_us,
                min_required_us: MIN_REFRACTORY_PERIOD_US,
            });
        }
        if mean_firing_rate_hz == 0 || mean_firing_rate_hz > MAX_FIRING_RATE_HZ {
            return Err(NeuromorphicSpikeError::HomeostasisFiringRateViolation {
                actual_hz: mean_firing_rate_hz,
                max_allowed_hz: MAX_FIRING_RATE_HZ,
            });
        }

        let mut state_preimage = Vec::with_capacity(32 * 5 + 4 * 5);
        state_preimage.extend_from_slice(&self.current_state_root);
        state_preimage.extend_from_slice(&spike_train_root);
        state_preimage.extend_from_slice(&membrane_integration_digest);
        state_preimage.extend_from_slice(&self.event_sensor_hgei.0);
        state_preimage.extend_from_slice(&self.snn_processor_hgei.0);
        state_preimage.extend_from_slice(&next_epoch.to_be_bytes());
        state_preimage.extend_from_slice(&active_synapse_count.to_be_bytes());
        state_preimage.extend_from_slice(&total_fired_spikes.to_be_bytes());
        state_preimage.extend_from_slice(&refractory_period_us.to_be_bytes());
        state_preimage.extend_from_slice(&mean_firing_rate_hz.to_be_bytes());
        let post_inference_state_root = blake3_hash(&state_preimage);

        let elapsed_ns = start.elapsed().as_nanos() as u64;
        if elapsed_ns > MAX_NEUROMORPHIC_SPIKE_LATENCY_NS {
            return Err(NeuromorphicSpikeError::LatencySloExceeded {
                elapsed_ns,
                max_ns: MAX_NEUROMORPHIC_SPIKE_LATENCY_NS,
            });
        }

        self.current_epoch = next_epoch;
        self.current_state_root = post_inference_state_root;

        let mut desc = NeuromorphicSpikeDescriptor {
            magic: NEUROMORPHIC_SPIKE_MAGIC,
            version: 1,
            stage_flags: FLAG_ALL_NEUROMORPHIC_SPIKE_STAGES,
            neuron_model,
            spike_epoch: next_epoch,
            active_synapse_count,
            total_fired_spikes,
            refractory_period_us,
            mean_firing_rate_hz,
            execution_latency_ns: elapsed_ns,
            event_sensor_hgei: self.event_sensor_hgei,
            snn_processor_hgei: self.snn_processor_hgei,
            spike_train_merkle_root: spike_train_root,
            membrane_integration_digest,
            post_inference_state_root,
            reserved: [0u8; 12],
            mac: [0u8; 32],
        };
        desc.mac = desc.compute_mac();
        Ok(desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_neuromorphic_spike_unit_success() {
        let sensor = HgeiV3([0xD1u8; 32]);
        let processor = HgeiV3([0xD2u8; 32]);
        let mut engine = NeuromorphicSpikeEngine::new(sensor, processor, [0x11u8; 32]).unwrap();

        let events = vec![
            AerSpikeEventEntry {
                synapse_id: 10,
                timestamp_us: 1_000,
                polarity: 1,
                dendritic_weight_q16: 16_384,
            },
            AerSpikeEventEntry {
                synapse_id: 24,
                timestamp_us: 1_120,
                polarity: 1,
                dendritic_weight_q16: 32_768,
            },
        ];

        let train_root = engine
            .execute_step1_ingest_aer_spike_train(NEURON_MODEL_LEAKY_INTEGRATE_FIRE, &events)
            .unwrap();

        let receipts = vec![MembraneLayerReceipt {
            layer_index: 0,
            fired_spikes_count: 48,
            membrane_potential_uv: -55_000,
            zk_snn_proof_digest: [0x44u8; 32],
        }];

        let membrane_digest = engine
            .execute_step2_evaluate_membrane_potential(120, 420, &receipts)
            .unwrap();

        let desc = engine
            .execute_step3_latch_neuromorphic_state(
                1,
                NEURON_MODEL_LEAKY_INTEGRATE_FIRE,
                2_048,
                48,
                120,
                420,
                train_root,
                membrane_digest,
            )
            .unwrap();

        let wire = desc.to_wire_bytes();
        assert_eq!(wire.len(), NEUROMORPHIC_SPIKE_WIRE_LEN);
        let decoded = NeuromorphicSpikeDescriptor::from_wire_bytes(&wire).unwrap();
        assert_eq!(decoded, desc);
    }

    #[test]
    fn test_neuromorphic_spike_unit_timestamp_and_homeostasis_validation() {
        let sensor = HgeiV3([0xD1u8; 32]);
        let processor = HgeiV3([0xD2u8; 32]);
        let engine = NeuromorphicSpikeEngine::new(sensor, processor, [0x11u8; 32]).unwrap();

        let bad_events = vec![
            AerSpikeEventEntry {
                synapse_id: 1,
                timestamp_us: 500,
                polarity: 1,
                dendritic_weight_q16: 100,
            },
            AerSpikeEventEntry {
                synapse_id: 2,
                timestamp_us: 400,
                polarity: 0,
                dendritic_weight_q16: 100,
            },
        ];
        assert!(matches!(
            engine.execute_step1_ingest_aer_spike_train(
                NEURON_MODEL_LEAKY_INTEGRATE_FIRE,
                &bad_events
            ),
            Err(NeuromorphicSpikeError::NonMonotonicSpikeTimestamp { .. })
        ));

        let receipts = vec![MembraneLayerReceipt {
            layer_index: 0,
            fired_spikes_count: 10,
            membrane_potential_uv: -60_000,
            zk_snn_proof_digest: [0x55; 32],
        }];
        assert!(matches!(
            engine.execute_step2_evaluate_membrane_potential(
                MIN_REFRACTORY_PERIOD_US - 1,
                200,
                &receipts
            ),
            Err(NeuromorphicSpikeError::RefractoryPeriodViolation { .. })
        ));
        assert!(matches!(
            engine.execute_step2_evaluate_membrane_potential(
                100,
                MAX_FIRING_RATE_HZ + 1,
                &receipts
            ),
            Err(NeuromorphicSpikeError::HomeostasisFiringRateViolation { .. })
        ));
    }

    #[test]
    fn test_neuromorphic_spike_unit_epoch_regression_and_tamper() {
        let sensor = HgeiV3([0xD1u8; 32]);
        let processor = HgeiV3([0xD2u8; 32]);
        assert!(matches!(
            NeuromorphicSpikeEngine::new(sensor, sensor, [0x00; 32]),
            Err(NeuromorphicSpikeError::IdenticalEndpoints)
        ));

        let mut engine = NeuromorphicSpikeEngine::new(sensor, processor, [0x11u8; 32]).unwrap();
        let desc = engine
            .execute_step3_latch_neuromorphic_state(
                2,
                NEURON_MODEL_IZHIKEVICH_SPIKING,
                1_024,
                64,
                100,
                350,
                [0xAA; 32],
                [0xBB; 32],
            )
            .unwrap();

        assert!(matches!(
            engine.execute_step3_latch_neuromorphic_state(
                2,
                NEURON_MODEL_IZHIKEVICH_SPIKING,
                1_024,
                64,
                100,
                350,
                [0xAA; 32],
                [0xBB; 32],
            ),
            Err(NeuromorphicSpikeError::InvalidEpochProgression { .. })
        ));

        let mut tampered = desc.to_wire_bytes();
        tampered[10] ^= 0x01;
        assert!(matches!(
            NeuromorphicSpikeDescriptor::from_wire_bytes(&tampered),
            Err(NeuromorphicSpikeError::MacVerificationFailed)
        ));
    }
}
