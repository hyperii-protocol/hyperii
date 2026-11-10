#![forbid(unsafe_code)]
//! Integration tests for Stage 137: Superconducting Josephson Junction Verifiable True Quantum Randomness & Entanglement Beacon Engine.

use hyperii_crypto::josephson_quantum_beacon::{
    EntanglementBeaconWitnessEntry, JosephsonQuantumBeaconDescriptor, JosephsonQuantumBeaconEngine,
    JosephsonQuantumBeaconError, JosephsonTunnelingSampleRecord, JOSEPHSON_QUANTUM_BEACON_MAGIC,
    JOSEPHSON_QUANTUM_BEACON_WIRE_LEN, MAX_JOSEPHSON_BEACON_LATENCY_NS,
    MIN_QUANTUM_ENTROPY_SAMPLES, PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION,
    PROFILE_SNS_PROXIMITY_MICROBRIDGE, PROFILE_SQUID_FLUX_ENTANGLEMENT_ARRAY,
    PROFILE_TOPOLOGICAL_MAJORANA_JOSEPHSON,
};
use hyperii_crypto::HgeiV3;

fn make_hgei(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

fn sample_tunneling_records(count: usize) -> Vec<JosephsonTunnelingSampleRecord> {
    (0..count)
        .map(|i| JosephsonTunnelingSampleRecord {
            sample_index: i as u32,
            tunneling_voltage_nv: 15_000 + ((i as i32 % 50) * 10),
            junction_phase_cdeg: ((i as i16) * 45) % 18_000,
            microwave_power_dbm: -50 + ((i as i16 % 10) * 2),
            junction_temp_mk: 20 + ((i as u32 % 5) * 5),
            sample_digest: [(((i + 1) * 31) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_beacon_witnesses(count: usize) -> Vec<EntanglementBeaconWitnessEntry> {
    (0..count)
        .map(|i| EntanglementBeaconWitnessEntry {
            witness_index: i as u32,
            flux_bias_flux_quantum_permille: 500 + ((i as u16 % 5) * 100),
            shapiro_step_order: (i as u16 % 4) + 1,
            phase_locking_jitter_fs: 25_000 + ((i as u32 % 10) * 1_000),
            witness_digest: [(((i + 1) * 47) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage137_josephson_quantum_beacon_lifecycle() {
    let mut engine = JosephsonQuantumBeaconEngine::new(0);
    let master = make_hgei(0x1A);
    let consumer = make_hgei(0x2B);

    let samples = sample_tunneling_records(MIN_QUANTUM_ENTROPY_SAMPLES as usize);
    let witnesses = sample_beacon_witnesses(4);

    // Epoch 1: SIS Aluminum Oxide Junction
    let (desc1, wire1) = engine
        .execute_full_josephson_quantum_beacon(
            PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION,
            &samples,
            &witnesses,
            10,    // 10 GHz
            1_200, // 1.2 µA
            980,   // 98.0% min-entropy
            1,
            &master.0,
            &consumer.0,
        )
        .expect("epoch 1");
    assert_eq!(desc1.beacon_epoch, 1);
    assert_eq!(desc1.beacon_profile, PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION);
    assert_eq!(desc1.entropy_samples, MIN_QUANTUM_ENTROPY_SAMPLES);
    assert_eq!(desc1.magic, JOSEPHSON_QUANTUM_BEACON_MAGIC);
    let decoded1 = JosephsonQuantumBeaconDescriptor::from_wire_bytes(&wire1).expect("decode 1");
    assert_eq!(decoded1, desc1);

    // Epoch 2: SNS Proximity Microbridge
    let (desc2, wire2) = engine
        .execute_full_josephson_quantum_beacon(
            PROFILE_SNS_PROXIMITY_MICROBRIDGE,
            &samples,
            &witnesses,
            40,
            5_000,
            975,
            2,
            &master.0,
            &consumer.0,
        )
        .expect("epoch 2");
    assert_eq!(desc2.beacon_epoch, 2);
    assert_eq!(desc2.beacon_profile, PROFILE_SNS_PROXIMITY_MICROBRIDGE);
    assert_ne!(
        desc1.latched_post_beacon_state_root,
        desc2.latched_post_beacon_state_root
    );
    let decoded2 = JosephsonQuantumBeaconDescriptor::from_wire_bytes(&wire2).expect("decode 2");
    assert_eq!(decoded2, desc2);

    // Epoch 3: SQUID Flux-Entanglement Array
    let (desc3, wire3) = engine
        .execute_full_josephson_quantum_beacon(
            PROFILE_SQUID_FLUX_ENTANGLEMENT_ARRAY,
            &samples,
            &witnesses,
            120,
            8_000,
            992,
            3,
            &master.0,
            &consumer.0,
        )
        .expect("epoch 3");
    assert_eq!(desc3.beacon_epoch, 3);
    assert_eq!(desc3.beacon_profile, PROFILE_SQUID_FLUX_ENTANGLEMENT_ARRAY);
    assert_ne!(
        desc2.latched_post_beacon_state_root,
        desc3.latched_post_beacon_state_root
    );
    let decoded3 = JosephsonQuantumBeaconDescriptor::from_wire_bytes(&wire3).expect("decode 3");
    assert_eq!(decoded3, desc3);

    // Epoch 4: Topological Majorana Josephson Junction
    let (desc4, wire4) = engine
        .execute_full_josephson_quantum_beacon(
            PROFILE_TOPOLOGICAL_MAJORANA_JOSEPHSON,
            &samples,
            &witnesses,
            240,
            15_000,
            999,
            4,
            &master.0,
            &consumer.0,
        )
        .expect("epoch 4");
    assert_eq!(desc4.beacon_epoch, 4);
    assert_eq!(desc4.beacon_profile, PROFILE_TOPOLOGICAL_MAJORANA_JOSEPHSON);
    assert_ne!(
        desc3.latched_post_beacon_state_root,
        desc4.latched_post_beacon_state_root
    );
    let decoded4 = JosephsonQuantumBeaconDescriptor::from_wire_bytes(&wire4).expect("decode 4");
    assert_eq!(decoded4, desc4);
}

#[test]
fn integration_stage137_josephson_quantum_beacon_tamper_matrix() {
    let mut engine = JosephsonQuantumBeaconEngine::new(10);
    let master = make_hgei(0x31);
    let consumer = make_hgei(0x32);
    let samples = sample_tunneling_records(64);
    let witnesses = sample_beacon_witnesses(2);

    let (desc, wire) = engine
        .execute_full_josephson_quantum_beacon(
            PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION,
            &samples,
            &witnesses,
            50,
            2_000,
            960,
            11,
            &master.0,
            &consumer.0,
        )
        .expect("setup descriptor");

    assert_eq!(wire.len(), JOSEPHSON_QUANTUM_BEACON_WIRE_LEN);
    assert!(desc.verify_mac().is_ok());

    // 16 critical wire offsets spanning header, telemetry, digests, endpoints, reserved, and MAC
    let critical_offsets = [0, 1, 4, 5, 6, 8, 12, 16, 20, 24, 36, 68, 100, 132, 164, 208];
    for &offset in &critical_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x55;
        let res = JosephsonQuantumBeaconDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must trigger rejection"
        );
    }
}

#[test]
fn integration_stage137_josephson_quantum_beacon_latency_and_regression() {
    let mut engine = JosephsonQuantumBeaconEngine::new(50);
    let master = make_hgei(0x41);
    let consumer = make_hgei(0x42);
    let samples = sample_tunneling_records(64);
    let witnesses = sample_beacon_witnesses(2);

    let (desc, _) = engine
        .execute_full_josephson_quantum_beacon(
            PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION,
            &samples,
            &witnesses,
            30,
            1_500,
            970,
            51,
            &master.0,
            &consumer.0,
        )
        .expect("execute beacon");

    // Latency SLO bounds
    assert!(desc.execution_latency_ns <= MAX_JOSEPHSON_BEACON_LATENCY_NS);

    // Stale/regressed epoch rejection
    let regressed_err = engine.execute_full_josephson_quantum_beacon(
        PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION,
        &samples,
        &witnesses,
        30,
        1_500,
        970,
        50, // <= current epoch (51)
        &master.0,
        &consumer.0,
    );
    assert!(matches!(
        regressed_err,
        Err(JosephsonQuantumBeaconError::NonMonotonicBeaconEpoch { .. })
    ));

    // Identical endpoints rejection
    let endpoint_err = engine.execute_full_josephson_quantum_beacon(
        PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION,
        &samples,
        &witnesses,
        30,
        1_500,
        970,
        52,
        &master.0,
        &master.0, // Identical
    );
    assert!(matches!(
        endpoint_err,
        Err(JosephsonQuantumBeaconError::IdenticalEndpoints)
    ));

    // Min-entropy threshold rejection
    let entropy_err = engine.execute_full_josephson_quantum_beacon(
        PROFILE_SIS_ALUMINUM_OXIDE_JUNCTION,
        &samples,
        &witnesses,
        30,
        1_500,
        920, // Below 950‰
        52,
        &master.0,
        &consumer.0,
    );
    assert!(matches!(
        entropy_err,
        Err(JosephsonQuantumBeaconError::MinEntropyThresholdViolated { .. })
    ));
}
