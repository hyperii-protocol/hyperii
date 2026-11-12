#![forbid(unsafe_code)]
//! Integration tests for Stage 140: Bismuth-Telluride Topological Insulator Surface-State Dissipationless Terabit Transport Engine.

use hyperii_crypto::HgeiV3;
use hyperii_hnx::topological_insulator_transport::{
    DissipationlessChannelEntry, HelicalDispersionSampleEntry,
    TopologicalInsulatorTransportDescriptor, TopologicalInsulatorTransportEngine,
    TopologicalInsulatorTransportError, MAX_TOPOLOGICAL_TRANSPORT_LATENCY_NS,
    PROFILE_ANTIMONY_TELLURIDE_SB2TE3, PROFILE_BISMUTH_SELENIDE_BI2SE3,
    PROFILE_BISMUTH_TELLURIDE_BI2TE3, PROFILE_MAGNETIC_HETEROSTRUCTURE_MBS,
    TOPOLOGICAL_INSULATOR_TRANSPORT_MAGIC, TOPOLOGICAL_INSULATOR_TRANSPORT_WIRE_LEN,
};

fn make_hgei(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

fn sample_dispersion_entries(count: usize) -> Vec<HelicalDispersionSampleEntry> {
    (0..count)
        .map(|i| HelicalDispersionSampleEntry {
            sample_index: i as u32,
            wavevector_k_inv_nm: 15 + ((i as u32 % 15) * 2),
            dirac_energy_mev: -120 + ((i as i32 % 25) * 10),
            spin_polarization_permille: 900 + ((i as u16 % 10) * 10),
            sample_digest: [(((i + 1) * 29) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_channel_entries(count: usize) -> Vec<DissipationlessChannelEntry> {
    (0..count)
        .map(|i| DissipationlessChannelEntry {
            channel_id: i as u16,
            quantized_conductance_permille: 996 + (i as u16 % 4),
            backscattering_suppression_cb: 4_200 + ((i as u16 % 8) * 100),
            topological_invariant_nu: 1,
            channel_digest: [(((i + 1) * 37) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage140_topological_insulator_transport_lifecycle() {
    let mut engine = TopologicalInsulatorTransportEngine::new(0);
    let source = make_hgei(0x5A);
    let target = make_hgei(0x6B);

    let samples = sample_dispersion_entries(16);
    let channels = sample_channel_entries(4);

    // Epoch 1: Bi2Te3 Dirac Cone
    let (desc1, wire1) = engine
        .execute_full_topological_insulator_transport(
            PROFILE_BISMUTH_TELLURIDE_BI2TE3,
            &samples,
            &channels,
            500,    // 500 km/s
            12_000, // 12,000 cm^2/(V*s)
            300,    // 300 meV
            997,    // 99.7% e^2/h
            1,
            &source.0,
            &target.0,
        )
        .expect("epoch 1 full lifecycle failed");

    assert_eq!(desc1.magic, TOPOLOGICAL_INSULATOR_TRANSPORT_MAGIC);
    assert_eq!(desc1.topological_epoch, 1);
    assert_eq!(desc1.topological_profile, PROFILE_BISMUTH_TELLURIDE_BI2TE3);
    assert_eq!(desc1.edge_channels, 4);
    assert_eq!(desc1.fermi_velocity_km_s, 500);
    assert_eq!(desc1.carrier_mobility_cm2_vs, 12_000);
    assert_eq!(desc1.bulk_bandgap_mev, 300);
    assert_eq!(desc1.conductance_permille, 997);
    assert_eq!(desc1.source_bus_node_hgei, source.0);
    assert_eq!(desc1.target_bus_node_hgei, target.0);
    assert!(desc1.execution_latency_ns <= MAX_TOPOLOGICAL_TRANSPORT_LATENCY_NS);
    assert_eq!(wire1.len(), TOPOLOGICAL_INSULATOR_TRANSPORT_WIRE_LEN);

    let decoded1 = TopologicalInsulatorTransportDescriptor::from_wire_bytes(&wire1)
        .expect("decoding epoch 1 failed");
    assert_eq!(desc1, decoded1);
    assert!(decoded1.verify_mac().is_ok());

    // Epoch 2: Bi2Se3 Wide-Bandgap Interconnect
    let (desc2, wire2) = engine
        .execute_full_topological_insulator_transport(
            PROFILE_BISMUTH_SELENIDE_BI2SE3,
            &samples,
            &channels,
            600,
            15_000,
            350,
            999,
            2,
            &source.0,
            &target.0,
        )
        .expect("epoch 2 full lifecycle failed");

    assert_eq!(desc2.topological_epoch, 2);
    assert_eq!(desc2.topological_profile, PROFILE_BISMUTH_SELENIDE_BI2SE3);
    assert_ne!(
        desc1.latched_post_topological_state_root,
        desc2.latched_post_topological_state_root
    );
    assert_eq!(wire2.len(), TOPOLOGICAL_INSULATOR_TRANSPORT_WIRE_LEN);

    let decoded2 = TopologicalInsulatorTransportDescriptor::from_wire_bytes(&wire2)
        .expect("decoding epoch 2 failed");
    assert_eq!(desc2, decoded2);
    assert!(decoded2.verify_mac().is_ok());

    // Epoch 3: Sb2Te3 p-Type Surface Channel
    let (desc3, wire3) = engine
        .execute_full_topological_insulator_transport(
            PROFILE_ANTIMONY_TELLURIDE_SB2TE3,
            &samples,
            &channels,
            450,
            11_000,
            280,
            995,
            3,
            &source.0,
            &target.0,
        )
        .expect("epoch 3 full lifecycle failed");
    assert_eq!(desc3.topological_epoch, 3);
    assert_eq!(desc3.topological_profile, PROFILE_ANTIMONY_TELLURIDE_SB2TE3);
    let decoded3 = TopologicalInsulatorTransportDescriptor::from_wire_bytes(&wire3)
        .expect("decoding epoch 3 failed");
    assert_eq!(desc3, decoded3);
    assert!(decoded3.verify_mac().is_ok());

    // Epoch 4: Magnetic Topological Heterostructure (Quantum Anomalous Hall chiral edge bus)
    let (desc4, wire4) = engine
        .execute_full_topological_insulator_transport(
            PROFILE_MAGNETIC_HETEROSTRUCTURE_MBS,
            &samples,
            &channels,
            420,
            18_000,
            200,
            1_000, // 100.0% e^2/h exact quantization
            4,
            &source.0,
            &target.0,
        )
        .expect("epoch 4 full lifecycle failed");
    assert_eq!(desc4.topological_epoch, 4);
    assert_eq!(
        desc4.topological_profile,
        PROFILE_MAGNETIC_HETEROSTRUCTURE_MBS
    );
    let decoded4 = TopologicalInsulatorTransportDescriptor::from_wire_bytes(&wire4)
        .expect("decoding epoch 4 failed");
    assert_eq!(desc4, decoded4);
    assert!(decoded4.verify_mac().is_ok());
}

#[test]
fn integration_stage140_topological_insulator_transport_tamper_matrix() {
    let mut engine = TopologicalInsulatorTransportEngine::new(0);
    let source = make_hgei(0x8A);
    let target = make_hgei(0x9B);

    let samples = sample_dispersion_entries(16);
    let channels = sample_channel_entries(4);

    let (_desc, wire) = engine
        .execute_full_topological_insulator_transport(
            PROFILE_BISMUTH_TELLURIDE_BI2TE3,
            &samples,
            &channels,
            550,
            14_000,
            300,
            998,
            1,
            &source.0,
            &target.0,
        )
        .expect("execution failed");

    // Comprehensive 16-point byte corruption verification
    let mutation_offsets = [
        0,   // Magic byte 0
        1,   // Magic byte 1
        4,   // Version
        5,   // Flags
        7,   // Profile low byte
        11,  // Epoch low byte
        15,  // Channels low byte
        19,  // Fermi velocity low byte
        23,  // Carrier mobility low byte
        25,  // Bandgap low byte
        27,  // Conductance low byte
        37,  // Source node byte
        69,  // Target node byte
        105, // Dispersion Merkle root byte
        135, // Conductance digest byte
        210, // MAC byte
    ];

    for &idx in &mutation_offsets {
        let mut tampered = wire;
        tampered[idx] ^= 0x6B;
        let res = TopologicalInsulatorTransportDescriptor::from_wire_bytes(&tampered);
        assert!(res.is_err(), "Tamper at wire offset {idx} was not rejected");
    }
}

#[test]
fn integration_stage140_topological_insulator_transport_latency_and_regression() {
    let mut engine = TopologicalInsulatorTransportEngine::new(10);
    let source = make_hgei(0x35);
    let target = make_hgei(0x46);

    let samples = sample_dispersion_entries(8);
    let channels = sample_channel_entries(4);

    // Initial valid epoch progression from 10 to 11
    let (desc, _) = engine
        .execute_full_topological_insulator_transport(
            PROFILE_BISMUTH_SELENIDE_BI2SE3,
            &samples,
            &channels,
            580,
            16_000,
            320,
            997,
            11,
            &source.0,
            &target.0,
        )
        .expect("advance to epoch 11 failed");
    assert!(desc.execution_latency_ns <= MAX_TOPOLOGICAL_TRANSPORT_LATENCY_NS);

    // Regression attempt: try epoch 11 again (stagnant)
    let err_stagnant = engine.execute_step3_latch_topological_state(11, &source.0, &target.0);
    assert!(matches!(
        err_stagnant,
        Err(
            TopologicalInsulatorTransportError::NonMonotonicTopologicalEpoch {
                current: 11,
                next: 11
            }
        )
    ));

    // Regression attempt: try epoch 9 (historical replay)
    let err_regression = engine.execute_step3_latch_topological_state(9, &source.0, &target.0);
    assert!(matches!(
        err_regression,
        Err(
            TopologicalInsulatorTransportError::NonMonotonicTopologicalEpoch {
                current: 11,
                next: 9
            }
        )
    ));

    // Endpoint collision check
    let err_collision = engine.execute_step3_latch_topological_state(12, &source.0, &source.0);
    assert!(matches!(
        err_collision,
        Err(TopologicalInsulatorTransportError::EndpointCollision(_))
    ));
}
