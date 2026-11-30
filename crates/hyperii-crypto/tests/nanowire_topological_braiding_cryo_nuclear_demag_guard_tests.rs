#![forbid(unsafe_code)]

use hyperii_crypto::{
    blake3_hash, derive_merkle_root_snnd, make_test_snnd_node, SnndDescriptor, SnndError,
    SnndNuclearDemagEngine, SnndNuclearDemagNode, MAX_SNND_LATENCY_NS,
    PROFILE_CUNI5_ADIABATIC_RAMP, PROFILE_HEAT_SWITCH_SUPERCOND_OPEN,
    PROFILE_PRNI5_EDDY_BAFFLE_SLOTTED, SNND_DESCRIPTOR_BYTES,
};

fn build_engine() -> SnndNuclearDemagEngine {
    SnndNuclearDemagEngine::new(
        blake3_hash(b"SNND-INT-MAC-KEY-V1"),
        blake3_hash(b"SNND-INT-TX-HGEI-V1"),
        blake3_hash(b"SNND-INT-RX-HGEI-V1"),
    )
}

#[test]
fn integration_stage397_snnd_nuclear_demag_guard_lifecycle_success() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();

    let nodes_e1: Vec<SnndNuclearDemagNode> = (0..4).map(|i| make_test_snnd_node(i, 1)).collect();
    let (desc1, wire1) = engine
        .execute_and_latch(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &nodes_e1, 210_000)
        .expect("epoch 1 SNND latch must succeed");
    assert_eq!(wire1.len(), SNND_DESCRIPTOR_BYTES);
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.total_latched_operations(), 1);
    assert_eq!(
        SnndDescriptor::verify_bytes(&wire1, &engine.mac_key(), &genesis, Some(&nodes_e1))
            .expect("epoch 1 wire must verify"),
        desc1
    );

    let root_after_e1 = engine.last_state_root();
    let nodes_e2: Vec<SnndNuclearDemagNode> = (0..7).map(|i| make_test_snnd_node(i, 2)).collect();
    let (desc2, wire2) = engine
        .execute_and_latch(PROFILE_PRNI5_EDDY_BAFFLE_SLOTTED, 2, &nodes_e2, 330_000)
        .expect("epoch 2 SNND latch must succeed");
    assert_eq!(engine.last_epoch(), 2);
    assert_eq!(engine.total_latched_operations(), 2);
    assert_eq!(desc2.demag_merkle_root, derive_merkle_root_snnd(&nodes_e2));
    assert_ne!(desc2.latched_post_state_root, desc1.latched_post_state_root);
    assert_eq!(
        SnndDescriptor::verify_bytes(&wire2, &engine.mac_key(), &root_after_e1, Some(&nodes_e2))
            .expect("epoch 2 wire must verify against chained root"),
        desc2
    );

    let wrong_key = blake3_hash(b"SNND-WRONG-MAC-KEY");
    assert_eq!(
        SnndDescriptor::verify_bytes(&wire2, &wrong_key, &root_after_e1, Some(&nodes_e2)),
        Err(SnndError::InvalidMac)
    );
}

#[test]
fn integration_stage397_snnd_non_monotonic_epoch_and_bounds_rejection() {
    let mut engine = build_engine();
    let nodes_e5: Vec<SnndNuclearDemagNode> = (0..3).map(|i| make_test_snnd_node(i, 5)).collect();

    engine
        .execute_and_latch(PROFILE_HEAT_SWITCH_SUPERCOND_OPEN, 5, &nodes_e5, 195_000)
        .expect("initial epoch 5 latch must succeed");
    let snapshot_root = engine.last_state_root();

    assert_eq!(
        engine.execute_and_latch(PROFILE_HEAT_SWITCH_SUPERCOND_OPEN, 5, &nodes_e5, 195_000),
        Err(SnndError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 5,
        })
    );
    assert_eq!(
        engine.execute_and_latch(PROFILE_HEAT_SWITCH_SUPERCOND_OPEN, 4, &nodes_e5, 195_000),
        Err(SnndError::NonMonotonicEpoch {
            last_epoch: 5,
            provided_epoch: 4,
        })
    );
    assert!(matches!(
        engine.execute_and_latch(
            PROFILE_HEAT_SWITCH_SUPERCOND_OPEN,
            6,
            &nodes_e5,
            MAX_SNND_LATENCY_NS + 10,
        ),
        Err(SnndError::LatencySloExceeded { .. })
    ));

    let nodes_e6: Vec<SnndNuclearDemagNode> = (0..3).map(|i| make_test_snnd_node(i, 6)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_CUNI5_ADIABATIC_RAMP, 6, &nodes_e6)
        .expect("step1 valid");
    let mut forged_desc = engine
        .step2_synthesize_descriptor(&batch, 210_000)
        .expect("step2 valid");
    forged_desc.mean_adiabatic_ramp_fidelity_ppm ^= 0x04;
    assert_eq!(
        engine.step3_verify_and_latch(&forged_desc, &nodes_e6),
        Err(SnndError::InvalidTelemetryDigest)
    );

    assert_eq!(engine.last_epoch(), 5);
    assert_eq!(engine.last_state_root(), snapshot_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage397_snnd_exhaustive_240_byte_tamper_matrix() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnndNuclearDemagNode> = (0..5).map(|i| make_test_snnd_node(i, 1)).collect();
    let (_, wire) = engine
        .execute_and_latch(PROFILE_PRNI5_EDDY_BAFFLE_SLOTTED, 1, &nodes, 250_000)
        .expect("initial latch must succeed");

    for byte_idx in 0..SNND_DESCRIPTOR_BYTES {
        let mut tampered = wire;
        tampered[byte_idx] ^= 0x01;
        let res =
            SnndDescriptor::verify_bytes(&tampered, &engine.mac_key(), &genesis, Some(&nodes));
        assert!(
            res.is_err(),
            "byte offset {byte_idx} tampering must fail verification"
        );
    }
}

#[test]
fn integration_stage397_snnd_all_verify_error_variants_and_step3_regression() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnndNuclearDemagNode> = (0..4).map(|i| make_test_snnd_node(i, 1)).collect();
    let (desc, wire) = engine
        .execute_and_latch(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &nodes, 220_000)
        .expect("valid latch");

    assert!(matches!(
        SnndDescriptor::verify_bytes(&[0u8; 240], &engine.mac_key(), &genesis, Some(&nodes)),
        Err(SnndError::InvalidMagic([0, 0, 0, 0]))
    ));
    assert!(matches!(
        SnndDescriptor::verify_bytes(&[0xFFu8; 240], &engine.mac_key(), &genesis, Some(&nodes)),
        Err(SnndError::InvalidMagic([0xFF, 0xFF, 0xFF, 0xFF]))
    ));
    assert_eq!(
        SnndDescriptor::verify_bytes(&wire[..100], &engine.mac_key(), &genesis, None),
        Err(SnndError::InvalidLength {
            expected: SNND_DESCRIPTOR_BYTES,
            actual: 100
        })
    );

    let mut long_wire = wire.to_vec();
    long_wire.push(0xAA);
    assert_eq!(
        SnndDescriptor::verify_bytes(&long_wire, &engine.mac_key(), &genesis, None),
        Err(SnndError::InvalidLength {
            expected: SNND_DESCRIPTOR_BYTES,
            actual: 241
        })
    );

    let mut bad_ver = wire;
    bad_ver[4] = 9;
    assert_eq!(
        SnndDescriptor::verify_bytes(&bad_ver, &engine.mac_key(), &genesis, None),
        Err(SnndError::UnsupportedVersion(9))
    );

    let mut bad_flags = wire;
    bad_flags[5] = 0x01;
    assert_eq!(
        SnndDescriptor::verify_bytes(&bad_flags, &engine.mac_key(), &genesis, None),
        Err(SnndError::InvalidFlags(0x01))
    );

    let mut bad_prof = wire;
    bad_prof[6..8].copy_from_slice(&0x9999u16.to_le_bytes());
    assert_eq!(
        SnndDescriptor::verify_bytes(&bad_prof, &engine.mac_key(), &genesis, None),
        Err(SnndError::UnknownProfile(0x9999))
    );

    let mut zero_cnt = wire;
    zero_cnt[12..16].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        SnndDescriptor::verify_bytes(&zero_cnt, &engine.mac_key(), &genesis, None),
        Err(SnndError::EmptyDemagNodeSet)
    );

    let mut bad_lat = wire;
    bad_lat[40..48].copy_from_slice(&(MAX_SNND_LATENCY_NS + 1).to_le_bytes());
    assert_eq!(
        SnndDescriptor::verify_bytes(&bad_lat, &engine.mac_key(), &genesis, None),
        Err(SnndError::LatencySloExceeded {
            latency_ns: MAX_SNND_LATENCY_NS + 1,
            max_ns: MAX_SNND_LATENCY_NS
        })
    );

    assert_eq!(
        SnndDescriptor::verify_bytes(&wire, &engine.mac_key(), &genesis, Some(&nodes[..3])),
        Err(SnndError::InvalidMerkleRoot)
    );
    let wrong_root = blake3_hash(b"SNND-WRONG-PREV-ROOT");
    assert_eq!(
        SnndDescriptor::verify_bytes(&wire, &engine.mac_key(), &wrong_root, Some(&nodes)),
        Err(SnndError::InvalidPostStateRoot)
    );
    let mut bad_tel = wire;
    bad_tel[144] ^= 0xFF;
    assert_eq!(
        SnndDescriptor::verify_bytes(&bad_tel, &engine.mac_key(), &genesis, Some(&nodes)),
        Err(SnndError::InvalidTelemetryDigest)
    );

    let snap_root = engine.last_state_root();
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(SnndError::NonMonotonicEpoch {
            last_epoch: 1,
            provided_epoch: 1
        })
    );
    assert_eq!(engine.last_epoch(), 1);
    assert_eq!(engine.last_state_root(), snap_root);
    assert_eq!(engine.total_latched_operations(), 1);
}

#[test]
fn integration_stage397_snnd_mac_isolation_hgei_binding_and_zero_mutation_guard() {
    let mut engine = build_engine();
    let genesis = engine.last_state_root();
    let nodes: Vec<SnndNuclearDemagNode> = (0..4).map(|i| make_test_snnd_node(i, 1)).collect();
    let batch = engine
        .step1_validate_nodes(PROFILE_CUNI5_ADIABATIC_RAMP, 1, &nodes)
        .expect("step1 must succeed");
    let mut desc = engine
        .step2_synthesize_descriptor(&batch, 190_000)
        .expect("step2 must succeed");

    desc.tx_master_hgei[0] ^= 0x01;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(SnndError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);

    desc.tx_master_hgei[0] ^= 0x01;
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(SnndError::InvalidPostStateRoot)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    core::mem::swap(&mut desc.tx_master_hgei, &mut desc.rx_target_hgei);

    desc.keyed_blake3_mac[31] ^= 0x80;
    assert_eq!(
        engine.step3_verify_and_latch(&desc, &nodes),
        Err(SnndError::InvalidMac)
    );
    assert_eq!(engine.last_epoch(), 0);
    assert_eq!(engine.last_state_root(), genesis);
    assert_eq!(engine.total_latched_operations(), 0);
}
