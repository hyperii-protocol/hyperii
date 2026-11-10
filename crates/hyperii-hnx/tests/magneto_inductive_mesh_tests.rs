#![forbid(unsafe_code)]
//! Integration tests for Stage 136: Magneto-Inductive Subterranean & Extreme-Penetration Ad-Hoc Mesh Engine.

use hyperii_crypto::HgeiV3;
use hyperii_hnx::magneto_inductive_mesh::{
    CoilAntennaAlignmentEntry, ConductiveMediumPermeabilityEntry, MagnetoInductiveMeshDescriptor,
    MagnetoInductiveMeshEngine, MagnetoInductiveMeshError, MAGNETO_INDUCTIVE_MESH_MAGIC,
    MAGNETO_INDUCTIVE_MESH_WIRE_LEN, MAX_MAGNETO_INDUCTIVE_LATENCY_NS, MIN_COUPLING_PERMILLE,
    MIN_MAGNETO_LINK_MARGIN_CB, PROFILE_CONDUCTIVE_SEAWATER_PENETRATION,
    PROFILE_DEEP_SUBTERRANEAN_BOREHOLE, PROFILE_METALLIC_CONFINED_ENCLOSURE,
    PROFILE_QUASI_STATIC_NEAR_FIELD,
};

fn make_hgei(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

fn sample_coils(count: usize) -> Vec<CoilAntennaAlignmentEntry> {
    (0..count)
        .map(|i| CoilAntennaAlignmentEntry {
            coil_node_index: i as u32,
            dipole_moment_am2: 250 + ((i % 10) as u16 * 25),
            coil_turns_count: 600 + (i as u32 * 40),
            coil_radius_mm: 350,
            azimuth_alignment_cdeg: 2000,
            elevation_alignment_cdeg: -300,
            triaxial_alignment_digest: [(((i + 1) * 19) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_strata(count: usize) -> Vec<ConductiveMediumPermeabilityEntry> {
    (0..count)
        .map(|i| ConductiveMediumPermeabilityEntry {
            stratum_id: i as u32,
            electrical_conductivity_ms_per_m: 3500 + (i as u32 * 100),
            relative_permeability_permille: 1300 + (i as u32 * 50),
            skin_depth_mm: 7500 + (i as u32 * 200),
            stratum_digest: [(((i + 1) * 23) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage136_magneto_inductive_mesh_lifecycle() {
    let mut engine = MagnetoInductiveMeshEngine::new(0);
    let tx = make_hgei(0x11);
    let rx = make_hgei(0x22);

    let coils = sample_coils(16);
    let strata = sample_strata(4);

    // Epoch 1: Quasi-Static Near Field
    let (desc1, wire1) = engine
        .execute_full_magneto_inductive_mesh(
            1,
            PROFILE_QUASI_STATIC_NEAR_FIELD,
            &coils,
            &strata,
            25_000, // 25 kHz
            1_256,  // 1.256 mH/m (permeability baseline)
            1_400,  // +14.0 dB
            450,    // 45.0% coupling
            &tx.0,
            &rx.0,
        )
        .expect("epoch 1");
    assert_eq!(desc1.mesh_epoch, 1);
    assert_eq!(desc1.mesh_profile, PROFILE_QUASI_STATIC_NEAR_FIELD);
    assert_eq!(desc1.active_induction_nodes, 16);
    assert!(desc1.link_margin_cb >= MIN_MAGNETO_LINK_MARGIN_CB);
    assert!(desc1.coupling_permille >= MIN_COUPLING_PERMILLE);
    assert_eq!(desc1.magic, MAGNETO_INDUCTIVE_MESH_MAGIC);
    let decoded1 = MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire1).expect("decode 1");
    assert_eq!(decoded1, desc1);

    // Epoch 2: Conductive Seawater Penetration
    let (desc2, wire2) = engine
        .execute_full_magneto_inductive_mesh(
            2,
            PROFILE_CONDUCTIVE_SEAWATER_PENETRATION,
            &coils,
            &strata,
            120,   // 120 Hz ELF
            1_500, // Elevated conductive seabed permeability
            1_800, // +18.0 dB
            300,   // 30.0% coupling
            &tx.0,
            &rx.0,
        )
        .expect("epoch 2");
    assert_eq!(desc2.mesh_epoch, 2);
    assert_eq!(desc2.mesh_profile, PROFILE_CONDUCTIVE_SEAWATER_PENETRATION);
    assert_ne!(
        desc1.post_induction_mesh_state_root,
        desc2.post_induction_mesh_state_root
    );
    let decoded2 = MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire2).expect("decode 2");
    assert_eq!(decoded2, desc2);

    // Epoch 3: Deep Subterranean Borehole
    let (desc3, wire3) = engine
        .execute_full_magneto_inductive_mesh(
            3,
            PROFILE_DEEP_SUBTERRANEAN_BOREHOLE,
            &coils,
            &strata,
            4_000, // 4 kHz
            4_500, // High permeability iron ore stratum
            2_100, // +21.0 dB
            500,   // 50.0% coupling
            &tx.0,
            &rx.0,
        )
        .expect("epoch 3");
    assert_eq!(desc3.mesh_epoch, 3);
    assert_eq!(desc3.mesh_profile, PROFILE_DEEP_SUBTERRANEAN_BOREHOLE);
    assert_ne!(
        desc2.post_induction_mesh_state_root,
        desc3.post_induction_mesh_state_root
    );
    let decoded3 = MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire3).expect("decode 3");
    assert_eq!(decoded3, desc3);

    // Epoch 4: Metallic Confined Enclosure
    let (desc4, wire4) = engine
        .execute_full_magneto_inductive_mesh(
            4,
            PROFILE_METALLIC_CONFINED_ENCLOSURE,
            &coils,
            &strata,
            50_000, // 50 kHz
            2_000,
            2_500, // +25.0 dB
            600,   // 60.0% coupling
            &tx.0,
            &rx.0,
        )
        .expect("epoch 4");
    assert_eq!(desc4.mesh_epoch, 4);
    assert_eq!(desc4.mesh_profile, PROFILE_METALLIC_CONFINED_ENCLOSURE);
    let decoded4 = MagnetoInductiveMeshDescriptor::from_wire_bytes(&wire4).expect("decode 4");
    assert_eq!(decoded4, desc4);

    // Non-monotonic epoch rejection
    let stale_attempt = engine.execute_full_magneto_inductive_mesh(
        3,
        PROFILE_QUASI_STATIC_NEAR_FIELD,
        &coils,
        &strata,
        25_000,
        1_256,
        1_400,
        450,
        &tx.0,
        &rx.0,
    );
    assert!(matches!(
        stale_attempt,
        Err(MagnetoInductiveMeshError::NonMonotonicMeshEpoch { .. })
    ));
}

#[test]
fn integration_stage136_magneto_inductive_mesh_16_point_tamper_matrix() {
    let mut engine = MagnetoInductiveMeshEngine::new(40);
    let tx = make_hgei(0x33);
    let rx = make_hgei(0x44);

    let coils = sample_coils(8);
    let strata = sample_strata(2);

    let (_desc, wire) = engine
        .execute_full_magneto_inductive_mesh(
            41,
            PROFILE_QUASI_STATIC_NEAR_FIELD,
            &coils,
            &strata,
            10_000,
            1_256,
            1_200,
            350,
            &tx.0,
            &rx.0,
        )
        .expect("setup ok");

    assert_eq!(wire.len(), MAGNETO_INDUCTIVE_MESH_WIRE_LEN);

    // 16 critical tamper offsets across all wire segments
    let tamper_offsets = [
        0,   // Magic byte 0
        2,   // Magic byte 2
        4,   // Version byte
        5,   // Flags byte
        7,   // Profile byte
        10,  // Mesh Epoch byte
        14,  // Active Nodes byte
        18,  // Carrier Freq byte
        20,  // Coil Magnetic Moment byte
        23,  // Medium Permeability byte
        25,  // Link Margin byte
        27,  // Coupling Permille byte
        38,  // Tx Coil HGEI byte
        70,  // Rx Coil HGEI byte
        105, // Coil Alignment Merkle Root byte
        210, // MAC byte
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let result = MagnetoInductiveMeshDescriptor::from_wire_bytes(&tampered);
        assert!(
            result.is_err(),
            "Expected tamper at byte offset {offset} to be rejected"
        );
    }
}

#[test]
fn integration_stage136_magneto_inductive_mesh_latency_slo_and_regression_enforcement() {
    let mut engine = MagnetoInductiveMeshEngine::new(80);
    let tx = make_hgei(0x77);
    let rx = make_hgei(0x88);

    let coils = sample_coils(4);
    let strata = sample_strata(2);

    let (desc, wire) = engine
        .execute_full_magneto_inductive_mesh(
            81,
            PROFILE_QUASI_STATIC_NEAR_FIELD,
            &coils,
            &strata,
            8_000,
            1_500,
            1_500,
            400,
            &tx.0,
            &rx.0,
        )
        .expect("exec ok");

    assert!(
        desc.execution_latency_ns <= MAX_MAGNETO_INDUCTIVE_LATENCY_NS,
        "Execution latency {} ns must not exceed SLO {} ns",
        desc.execution_latency_ns,
        MAX_MAGNETO_INDUCTIVE_LATENCY_NS
    );

    // Verify identical endpoints rejection
    let identical_attempt = engine.execute_full_magneto_inductive_mesh(
        82,
        PROFILE_QUASI_STATIC_NEAR_FIELD,
        &coils,
        &strata,
        8_000,
        1_500,
        1_500,
        400,
        &tx.0,
        &tx.0,
    );
    assert!(matches!(
        identical_attempt,
        Err(MagnetoInductiveMeshError::IdenticalEndpoints)
    ));

    // Verify wire length constancy
    assert_eq!(wire.len(), 240);
}
