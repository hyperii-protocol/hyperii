#![forbid(unsafe_code)]

use hyperii_crypto::HgeiV3;
use hyperii_hcs::neuromorphic_spike::{
    AerSpikeEventEntry, MembraneLayerReceipt, NeuromorphicSpikeDescriptor, NeuromorphicSpikeEngine,
    NeuromorphicSpikeError, MAX_FIRING_RATE_HZ, MAX_NEUROMORPHIC_SPIKE_LATENCY_NS,
    MIN_REFRACTORY_PERIOD_US, NEUROMORPHIC_SPIKE_MAGIC, NEUROMORPHIC_SPIKE_WIRE_LEN,
    NEURON_MODEL_HODGKIN_HUXLEY_CONDUCTANCE, NEURON_MODEL_IZHIKEVICH_SPIKING,
    NEURON_MODEL_LEAKY_INTEGRATE_FIRE, NEURON_MODEL_STDP_PLASTIC_SYNAPSE,
};

#[test]
fn integration_stage123_neuromorphic_spike_lifecycle() {
    let sensor = HgeiV3([0xD1u8; 32]);
    let processor = HgeiV3([0xD2u8; 32]);
    let mut engine =
        NeuromorphicSpikeEngine::new(sensor, processor, [0x44u8; 32]).expect("snn engine init");

    let events: Vec<AerSpikeEventEntry> = (0..6)
        .map(|i| AerSpikeEventEntry {
            synapse_id: 100 + i,
            timestamp_us: 10_000 + (i as u64) * 250,
            polarity: (i % 2) as u8,
            dendritic_weight_q16: 8_192 + (i as i32) * 1_024,
        })
        .collect();

    let train_root = engine
        .execute_step1_ingest_aer_spike_train(NEURON_MODEL_LEAKY_INTEGRATE_FIRE, &events)
        .expect("step 1 ingest aer spike train");

    let receipts: Vec<MembraneLayerReceipt> = (0..3)
        .map(|lvl| MembraneLayerReceipt {
            layer_index: lvl,
            fired_spikes_count: 32 + (lvl as u32) * 16,
            membrane_potential_uv: -52_000 + (lvl as i32) * 3_000,
            zk_snn_proof_digest: [(lvl as u8).wrapping_add(0x41); 32],
        })
        .collect();

    let membrane_digest = engine
        .execute_step2_evaluate_membrane_potential(120, 480, &receipts)
        .expect("step 2 evaluate membrane potential");

    let desc1 = engine
        .execute_step3_latch_neuromorphic_state(
            1,
            NEURON_MODEL_LEAKY_INTEGRATE_FIRE,
            4_096,
            144,
            120,
            480,
            train_root,
            membrane_digest,
        )
        .expect("step 3 latch epoch 1");

    let wire1 = desc1.to_wire_bytes();
    assert_eq!(wire1.len(), NEUROMORPHIC_SPIKE_WIRE_LEN);
    assert_eq!(&wire1[0..4], &NEUROMORPHIC_SPIKE_MAGIC);

    let decoded1 = NeuromorphicSpikeDescriptor::from_wire_bytes(&wire1).expect("decode epoch 1");
    assert_eq!(decoded1, desc1);
    assert_eq!(decoded1.spike_epoch, 1);
    assert_eq!(decoded1.active_synapse_count, 4_096);
    assert_eq!(decoded1.total_fired_spikes, 144);
    assert_eq!(decoded1.refractory_period_us, 120);
    assert_eq!(decoded1.mean_firing_rate_hz, 480);

    // Advance across all 4 neuron models
    let desc2 = engine
        .execute_step3_latch_neuromorphic_state(
            2,
            NEURON_MODEL_IZHIKEVICH_SPIKING,
            8_192,
            256,
            150,
            620,
            train_root,
            membrane_digest,
        )
        .expect("epoch 2 Izhikevich");
    assert_ne!(
        desc1.post_inference_state_root,
        desc2.post_inference_state_root
    );

    let desc3 = engine
        .execute_step3_latch_neuromorphic_state(
            3,
            NEURON_MODEL_HODGKIN_HUXLEY_CONDUCTANCE,
            16_384,
            512,
            200,
            840,
            train_root,
            membrane_digest,
        )
        .expect("epoch 3 Hodgkin-Huxley");
    assert_ne!(
        desc2.post_inference_state_root,
        desc3.post_inference_state_root
    );

    let desc4 = engine
        .execute_step3_latch_neuromorphic_state(
            4,
            NEURON_MODEL_STDP_PLASTIC_SYNAPSE,
            32_768,
            1_024,
            90,
            1_200,
            train_root,
            membrane_digest,
        )
        .expect("epoch 4 STDP");
    assert_ne!(
        desc3.post_inference_state_root,
        desc4.post_inference_state_root
    );
}

#[test]
fn integration_stage123_neuromorphic_spike_16_point_tamper_matrix() {
    let sensor = HgeiV3([0xE1u8; 32]);
    let processor = HgeiV3([0xE2u8; 32]);
    let mut engine = NeuromorphicSpikeEngine::new(sensor, processor, [0x66u8; 32]).unwrap();

    let events = vec![AerSpikeEventEntry {
        synapse_id: 7,
        timestamp_us: 2_000,
        polarity: 1,
        dendritic_weight_q16: 16_384,
    }];
    let train_root = engine
        .execute_step1_ingest_aer_spike_train(NEURON_MODEL_LEAKY_INTEGRATE_FIRE, &events)
        .unwrap();

    let receipts = vec![MembraneLayerReceipt {
        layer_index: 0,
        fired_spikes_count: 64,
        membrane_potential_uv: -50_000,
        zk_snn_proof_digest: [0x33; 32],
    }];
    let membrane_digest = engine
        .execute_step2_evaluate_membrane_potential(100, 500, &receipts)
        .unwrap();

    let desc = engine
        .execute_step3_latch_neuromorphic_state(
            1,
            NEURON_MODEL_LEAKY_INTEGRATE_FIRE,
            2_048,
            64,
            100,
            500,
            train_root,
            membrane_digest,
        )
        .unwrap();
    let baseline = desc.to_wire_bytes();

    // 1. Buffer underflow
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&baseline[..239]),
        Err(NeuromorphicSpikeError::BufferUnderflow { .. })
    ));

    // 2. Invalid magic
    let mut t = baseline;
    t[0] ^= 0xFF;
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::InvalidMagic(_))
    ));

    // 3. Invalid version
    let mut t = baseline;
    t[4] = 7;
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::InvalidVersion(7))
    ));

    // 4. Invalid stage flags
    let mut t = baseline;
    t[5] = 0x05;
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::InvalidStageFlags(0x05))
    ));

    // 5. Unsupported neuron model
    let mut t = baseline;
    t[6..8].copy_from_slice(&0u16.to_be_bytes());
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::UnsupportedNeuronModel(0))
    ));

    // 6. Zero spike epoch
    let mut t = baseline;
    t[8..12].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::InvalidEpochProgression { .. })
    ));

    // 7. Zero active synapse count
    let mut t = baseline;
    t[12..16].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::ZeroActiveSynapses)
    ));

    // 8. Zero total fired spikes
    let mut t = baseline;
    t[16..20].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::ZeroFiredSpikes)
    ));

    // 9. Refractory period below minimum
    let mut t = baseline;
    t[20..24].copy_from_slice(&(MIN_REFRACTORY_PERIOD_US - 1).to_be_bytes());
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::RefractoryPeriodViolation { .. })
    ));

    // 10. Homeostasis firing rate exceeded
    let mut t = baseline;
    t[24..28].copy_from_slice(&(MAX_FIRING_RATE_HZ + 1).to_be_bytes());
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::HomeostasisFiringRateViolation { .. })
    ));

    // 11. Latency SLO exceeded
    let mut t = baseline;
    t[28..36].copy_from_slice(&(MAX_NEUROMORPHIC_SPIKE_LATENCY_NS + 1).to_be_bytes());
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::LatencySloExceeded { .. })
    ));

    // 12. Identical endpoints
    let mut t = baseline;
    t[68..100].copy_from_slice(&baseline[36..68]);
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::IdenticalEndpoints)
    ));

    // 13. Tampered spike train Merkle root
    let mut t = baseline;
    t[108] ^= 0x80;
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::MacVerificationFailed)
    ));

    // 14. Tampered membrane integration digest
    let mut t = baseline;
    t[144] ^= 0x40;
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::MacVerificationFailed)
    ));

    // 15. Non-zero reserved padding
    let mut t = baseline;
    t[201] = 0x01;
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::InvalidReservedBytes)
    ));

    // 16. Corrupted MAC tag
    let mut t = baseline;
    t[239] ^= 0x01;
    assert!(matches!(
        NeuromorphicSpikeDescriptor::from_wire_bytes(&t),
        Err(NeuromorphicSpikeError::MacVerificationFailed)
    ));
}

#[test]
fn integration_stage123_neuromorphic_spike_latency_slo_and_regression_enforcement() {
    let sensor = HgeiV3([0xF1u8; 32]);
    let processor = HgeiV3([0xF2u8; 32]);
    let mut engine = NeuromorphicSpikeEngine::new(sensor, processor, [0x88u8; 32]).unwrap();

    assert!(matches!(
        engine.execute_step1_ingest_aer_spike_train(NEURON_MODEL_LEAKY_INTEGRATE_FIRE, &[]),
        Err(NeuromorphicSpikeError::EmptySpikeTrain)
    ));
    assert!(matches!(
        engine.execute_step2_evaluate_membrane_potential(100, 300, &[]),
        Err(NeuromorphicSpikeError::EmptyMembraneReceipts)
    ));

    let d1 = engine
        .execute_step3_latch_neuromorphic_state(
            5,
            NEURON_MODEL_LEAKY_INTEGRATE_FIRE,
            1_024,
            32,
            100,
            300,
            [0x11; 32],
            [0x22; 32],
        )
        .unwrap();
    assert!(d1.execution_latency_ns <= MAX_NEUROMORPHIC_SPIKE_LATENCY_NS);

    assert!(matches!(
        engine.execute_step3_latch_neuromorphic_state(
            4,
            NEURON_MODEL_LEAKY_INTEGRATE_FIRE,
            1_024,
            32,
            100,
            300,
            [0x11; 32],
            [0x22; 32],
        ),
        Err(NeuromorphicSpikeError::InvalidEpochProgression {
            previous: 5,
            attempted: 4
        })
    ));
}
