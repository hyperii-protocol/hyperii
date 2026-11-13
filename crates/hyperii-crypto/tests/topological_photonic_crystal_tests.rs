#![forbid(unsafe_code)]
//! Integration tests for Stage 165: Topological Photonic Crystal Waveguide Resonator & Valley-Hall Quantum State Router Engine.

use std::time::Instant;

use hyperii_crypto::{
    make_test_topological_node, TopologicalLatticeCalibrationEntry,
    TopologicalPhotonicCrystalDescriptor, TopologicalPhotonicCrystalEngine,
    TopologicalPhotonicCrystalError, ValleyHallRoutingTelemetryEntry, FLAG_ALL_TOPOLOGICAL_STAGES,
    MAX_TOPOLOGICAL_LATENCY_NS, MIN_BANDGAP_CENTER_GHZ, MIN_TOPOLOGICAL_LATTICE_ELEMENTS,
    PROFILE_GALLIUM_ARSENIDE_CHIRAL_QUANTUM_ROUTER,
    PROFILE_LITHIUM_NIOBATE_ELECTRO_OPTIC_TOPOLOGICAL_MESH,
    PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
    PROFILE_SUPERCONDUCTING_MICROWAVE_TOPOLOGICAL_CIRCUIT, TOPOLOGICAL_PHOTONIC_CRYSTAL_MAGIC,
    TOPOLOGICAL_PHOTONIC_CRYSTAL_WIRE_LEN,
};

fn sample_calibrations(count: usize) -> Vec<TopologicalLatticeCalibrationEntry> {
    (0..count)
        .map(|i| TopologicalLatticeCalibrationEntry {
            element_index: i as u32,
            bandgap_center_ghz: 190_000 + ((i as u32 % 20) * 200),
            valley_splitting_mhz: 2_000 + ((i as u32 % 15) * 50),
            backscattering_suppression_db: 40 + ((i as u32 % 20) * 2),
        })
        .collect()
}

fn sample_telemetry(count: usize) -> Vec<ValleyHallRoutingTelemetryEntry> {
    (0..count)
        .map(|i| ValleyHallRoutingTelemetryEntry {
            element_index: i as u32,
            propagation_loss_md_b_per_mm: 50 + ((i as u32 % 25) * 4),
            operating_temp_mk: 290_000 + ((i as u32 % 10) * 1_000),
            routing_fidelity_permille: 960 + ((i as u32 % 10) * 3),
        })
        .collect()
}

#[test]
fn integration_stage165_topological_photonic_crystal_lifecycle() {
    let source_node = make_test_topological_node(0x11);
    let target_node = make_test_topological_node(0x22);

    let seed_key = [0x5Du8; 32];
    let engine = TopologicalPhotonicCrystalEngine::new(&seed_key);

    let profiles = [
        PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
        PROFILE_GALLIUM_ARSENIDE_CHIRAL_QUANTUM_ROUTER,
        PROFILE_LITHIUM_NIOBATE_ELECTRO_OPTIC_TOPOLOGICAL_MESH,
        PROFILE_SUPERCONDUCTING_MICROWAVE_TOPOLOGICAL_CIRCUIT,
    ];

    let mut prev_root = [0x4Bu8; 32];
    let mut epoch = 0u32;

    for &profile in &profiles {
        epoch += 1;
        let cals = sample_calibrations(48);
        let (merkle, mean_bg, mean_split, mean_sup) = engine
            .execute_step1_calibrate_topological_lattice(profile, &cals)
            .expect("Step 1 must succeed");
        assert_ne!(merkle, [0u8; 32]);

        let telemetry = sample_telemetry(48);
        let (digest, mean_loss, mean_temp, mean_fid) = engine
            .execute_step2_measure_valley_hall_routing(&telemetry)
            .expect("Step 2 must succeed");
        assert_ne!(digest, [0u8; 32]);

        let start_time = Instant::now();
        let desc = engine
            .execute_step3_verify_topological_state_and_latch(
                epoch - 1,
                epoch,
                profile,
                source_node,
                target_node,
                48,
                mean_bg,
                mean_split,
                mean_sup,
                mean_loss,
                mean_temp,
                mean_fid,
                merkle,
                digest,
                prev_root,
                start_time,
            )
            .expect("Step 3 must succeed");

        assert_eq!(desc.magic, TOPOLOGICAL_PHOTONIC_CRYSTAL_MAGIC);
        assert_eq!(desc.profile_id, profile);
        assert_eq!(desc.epoch, epoch);
        assert_eq!(desc.flags, FLAG_ALL_TOPOLOGICAL_STAGES);
        assert!(desc.execution_latency_ns <= MAX_TOPOLOGICAL_LATENCY_NS);

        let wire_bytes = desc.to_bytes();
        assert_eq!(wire_bytes.len(), TOPOLOGICAL_PHOTONIC_CRYSTAL_WIRE_LEN);

        let parsed =
            TopologicalPhotonicCrystalDescriptor::from_bytes(&wire_bytes, engine.mac_key())
                .expect("Wire roundtrip must succeed");
        assert_eq!(desc, parsed);

        prev_root = desc.latched_post_state_root;
    }
}

#[test]
fn integration_stage165_topological_photonic_crystal_16_point_tamper_matrix() {
    let source_node = make_test_topological_node(0x33);
    let target_node = make_test_topological_node(0x44);

    let seed_key = [0x8Eu8; 32];
    let engine = TopologicalPhotonicCrystalEngine::new(&seed_key);

    let cals = sample_calibrations(32);
    let (merkle, bg, split, sup) = engine
        .execute_step1_calibrate_topological_lattice(
            PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
            &cals,
        )
        .unwrap();

    let telemetry = sample_telemetry(32);
    let (digest, loss, temp, fid) = engine
        .execute_step2_measure_valley_hall_routing(&telemetry)
        .unwrap();

    let desc = engine
        .execute_step3_verify_topological_state_and_latch(
            1,
            2,
            PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
            source_node,
            target_node,
            32,
            bg,
            split,
            sup,
            loss,
            temp,
            fid,
            merkle,
            digest,
            [0x66u8; 32],
            Instant::now(),
        )
        .unwrap();

    let canonical = desc.to_bytes();

    let tamper_offsets: [usize; 16] = [
        0,   // Magic [0..4]
        4,   // Version
        5,   // Flags
        6,   // Profile ID [6..8]
        8,   // Epoch [8..12]
        12,  // Lattice elements count [12..16]
        16,  // Bandgap center [16..20]
        20,  // Valley splitting [20..24]
        24,  // Backscattering suppression [24..28]
        28,  // Propagation loss [28..32]
        32,  // Operating temp [32..36]
        36,  // Routing fidelity [36..40]
        48,  // Tx master identity [48..80]
        80,  // Rx target identity [80..112]
        112, // Merkle root [112..144]
        176, // State root [176..208]
    ];

    for &offset in &tamper_offsets {
        let mut corrupted = canonical;
        corrupted[offset] ^= 0xAA;
        assert!(
            TopologicalPhotonicCrystalDescriptor::from_bytes(&corrupted, engine.mac_key()).is_err(),
            "Tamper offset {} must be caught and rejected",
            offset
        );
    }
}

#[test]
fn integration_stage165_topological_photonic_crystal_edge_cases_and_conformance() {
    let source_node = make_test_topological_node(0x55);
    let target_node = make_test_topological_node(0x66);

    let seed_key = [0x9Fu8; 32];
    let engine = TopologicalPhotonicCrystalEngine::new(&seed_key);

    // 1. Boundary check: Minimum and Maximum lattice elements
    let min_cals = sample_calibrations(MIN_TOPOLOGICAL_LATTICE_ELEMENTS as usize);
    let (min_merkle, _, _, _) = engine
        .execute_step1_calibrate_topological_lattice(
            PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
            &min_cals,
        )
        .expect("Min lattice elements must be valid");
    assert_ne!(min_merkle, [0u8; 32]);

    // 2. Reject unknown profile
    assert!(matches!(
        engine.execute_step1_calibrate_topological_lattice(999, &min_cals),
        Err(TopologicalPhotonicCrystalError::UnknownProfile(999))
    ));

    // 3. Reject below min bandgap center (< 100 GHz)
    let invalid_cals = vec![
        TopologicalLatticeCalibrationEntry {
            element_index: 0,
            bandgap_center_ghz: MIN_BANDGAP_CENTER_GHZ - 1,
            valley_splitting_mhz: 1000,
            backscattering_suppression_db: 50,
        };
        16
    ];
    assert!(matches!(
        engine.execute_step1_calibrate_topological_lattice(
            PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
            &invalid_cals
        ),
        Err(TopologicalPhotonicCrystalError::InvalidBandgapCenter { .. })
    ));

    // 4. Reject endpoint collision
    let telemetry = sample_telemetry(16);
    let (digest, loss, temp, fid) = engine
        .execute_step2_measure_valley_hall_routing(&telemetry)
        .unwrap();

    assert!(matches!(
        engine.execute_step3_verify_topological_state_and_latch(
            1,
            2,
            PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
            source_node,
            source_node, // Same node
            16,
            190_000,
            2000,
            50,
            loss,
            temp,
            fid,
            min_merkle,
            digest,
            [0x77u8; 32],
            Instant::now(),
        ),
        Err(TopologicalPhotonicCrystalError::EndpointCollision(_))
    ));

    // 5. Reject non-monotonic epoch
    assert!(matches!(
        engine.execute_step3_verify_topological_state_and_latch(
            10,
            9, // Non-monotonic
            PROFILE_SILICON_HONEYCOMB_VALLEY_HALL_CIRCUIT,
            source_node,
            target_node,
            16,
            190_000,
            2000,
            50,
            loss,
            temp,
            fid,
            min_merkle,
            digest,
            [0x77u8; 32],
            Instant::now(),
        ),
        Err(TopologicalPhotonicCrystalError::NonMonotonicEpoch { .. })
    ));
}
