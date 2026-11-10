#![forbid(unsafe_code)]
//! Integration tests for Stage 133: Quantum Memory Coherence Ratchet & Verifiable Teleportation Buffer Engine.

use hyperii_crypto::quantum_memory_ratchet::{
    DecouplingPulseTimingEntry, QuantumMemoryRatchetDescriptor, QuantumMemoryRatchetEngine,
    QuantumMemoryRatchetError, QubitMemoryRegisterEntry, MAX_QUANTUM_MEMORY_LATENCY_NS,
    MIN_COHERENCE_FIDELITY_PERMILLE, PROFILE_CPMG_SPIN_ECHO, PROFILE_HYBRID_CONCAVE_PROTECTION,
    PROFILE_UDD_OPTIMAL_SPECTRAL, PROFILE_XY4_ROBUST_DECOUPLING,
};
use hyperii_crypto::HgeiV3;

fn make_hgei(seed: u8) -> HgeiV3 {
    HgeiV3([seed; 32])
}

fn sample_pulses(count: usize) -> Vec<DecouplingPulseTimingEntry> {
    (0..count)
        .map(|i| DecouplingPulseTimingEntry {
            pulse_sequence_index: i as u32,
            pulse_phase_cdeg: ((i % 4) as u16) * 9000,
            inter_pulse_delay_ns: 2000 + (i as u32 * 100),
            pulse_envelope_digest: [(((i + 1) * 23) & 0xFF) as u8; 32],
        })
        .collect()
}

fn sample_qubits(count: usize) -> Vec<QubitMemoryRegisterEntry> {
    (0..count)
        .map(|i| QubitMemoryRegisterEntry {
            qubit_index: i as u32,
            spin_orientation_cdeg: 3000,
            measured_t2_us: 1200 + (i as u32 * 50),
            fidelity_permille: 950 + ((i % 40) as u16),
            quantum_state_hash: [(((i + 1) * 31) & 0xFF) as u8; 32],
        })
        .collect()
}

#[test]
fn integration_stage133_quantum_memory_ratchet_lifecycle() {
    let mut engine = QuantumMemoryRatchetEngine::new(0);
    let src = make_hgei(0xAA);
    let tgt = make_hgei(0xBB);

    let pulses = sample_pulses(16);
    let qubits = sample_qubits(8);

    // Epoch 1: CPMG
    let (desc1, wire1) = engine
        .execute_full_quantum_memory_ratchet(
            1,
            PROFILE_CPMG_SPIN_ECHO,
            &pulses,
            &qubits,
            25_000,
            &src,
            &tgt,
        )
        .expect("epoch 1");
    assert_eq!(desc1.quantum_epoch, 1);
    assert_eq!(desc1.coherence_profile, PROFILE_CPMG_SPIN_ECHO);
    assert_eq!(desc1.active_qubits, 8);
    assert!(desc1.fidelity_permille >= MIN_COHERENCE_FIDELITY_PERMILLE);
    let decoded1 = QuantumMemoryRatchetDescriptor::from_wire_bytes(&wire1).expect("decode 1");
    assert_eq!(decoded1, desc1);

    // Epoch 2: XY-4
    let (desc2, wire2) = engine
        .execute_full_quantum_memory_ratchet(
            2,
            PROFILE_XY4_ROBUST_DECOUPLING,
            &pulses,
            &qubits,
            35_000,
            &src,
            &tgt,
        )
        .expect("epoch 2");
    assert_eq!(desc2.quantum_epoch, 2);
    assert_eq!(desc2.coherence_profile, PROFILE_XY4_ROBUST_DECOUPLING);
    assert_ne!(
        desc1.post_coherence_state_root,
        desc2.post_coherence_state_root
    );
    let decoded2 = QuantumMemoryRatchetDescriptor::from_wire_bytes(&wire2).expect("decode 2");
    assert_eq!(decoded2, desc2);

    // Epoch 3: UDD
    let (desc3, wire3) = engine
        .execute_full_quantum_memory_ratchet(
            3,
            PROFILE_UDD_OPTIMAL_SPECTRAL,
            &pulses,
            &qubits,
            45_000,
            &src,
            &tgt,
        )
        .expect("epoch 3");
    assert_eq!(desc3.quantum_epoch, 3);
    assert_eq!(desc3.coherence_profile, PROFILE_UDD_OPTIMAL_SPECTRAL);
    assert_ne!(
        desc2.post_coherence_state_root,
        desc3.post_coherence_state_root
    );
    let decoded3 = QuantumMemoryRatchetDescriptor::from_wire_bytes(&wire3).expect("decode 3");
    assert_eq!(decoded3, desc3);

    // Epoch 4: Hybrid Concave Protection
    let (desc4, wire4) = engine
        .execute_full_quantum_memory_ratchet(
            4,
            PROFILE_HYBRID_CONCAVE_PROTECTION,
            &pulses,
            &qubits,
            55_000,
            &src,
            &tgt,
        )
        .expect("epoch 4");
    assert_eq!(desc4.quantum_epoch, 4);
    assert_eq!(desc4.coherence_profile, PROFILE_HYBRID_CONCAVE_PROTECTION);
    assert_ne!(
        desc3.post_coherence_state_root,
        desc4.post_coherence_state_root
    );
    let decoded4 = QuantumMemoryRatchetDescriptor::from_wire_bytes(&wire4).expect("decode 4");
    assert_eq!(decoded4, desc4);
}

#[test]
fn integration_stage133_quantum_memory_ratchet_16_point_tamper_matrix() {
    let mut engine = QuantumMemoryRatchetEngine::new(10);
    let src = make_hgei(0x10);
    let tgt = make_hgei(0x20);

    let pulses = sample_pulses(8);
    let qubits = sample_qubits(4);

    let (_desc, wire) = engine
        .execute_full_quantum_memory_ratchet(
            11,
            PROFILE_CPMG_SPIN_ECHO,
            &pulses,
            &qubits,
            15_000,
            &src,
            &tgt,
        )
        .expect("generate valid descriptor");

    // Comprehensive 16-point tamper field offsets:
    // 0: magic
    // 4: version
    // 5: flags
    // 6: profile
    // 8: epoch
    // 12: active_qubits
    // 16: fidelity_permille
    // 20: storage_dwell_us
    // 24: decoupling_pulses
    // 36: source_vault
    // 68: target_buffer
    // 100: qubit_register_merkle_root
    // 132: decoupling_pulse_digest
    // 164: post_coherence_state_root
    // 196: reserved
    // 208: MAC signature
    let tamper_offsets = [
        0, 4, 5, 6, 8, 12, 16, 20, 24, 36, 68, 100, 132, 164, 196, 208,
    ];

    for &offset in &tamper_offsets {
        let mut tampered = wire;
        tampered[offset] ^= 0x5A;
        let res = QuantumMemoryRatchetDescriptor::from_wire_bytes(&tampered);
        assert!(
            res.is_err(),
            "Tamper at offset {offset} must fail wire deserialization and validation"
        );
    }
}

#[test]
fn integration_stage133_quantum_memory_ratchet_latency_slo_and_regression_enforcement() {
    let mut engine = QuantumMemoryRatchetEngine::new(50);
    let src = make_hgei(0x30);
    let tgt = make_hgei(0x40);

    let pulses = sample_pulses(4);
    let qubits = sample_qubits(2);

    // Initial valid latch to epoch 51
    let (desc51, _) = engine
        .execute_full_quantum_memory_ratchet(
            51,
            PROFILE_CPMG_SPIN_ECHO,
            &pulses,
            &qubits,
            20_000,
            &src,
            &tgt,
        )
        .expect("epoch 51");
    assert_eq!(desc51.quantum_epoch, 51);
    assert!(desc51.execution_latency_ns <= MAX_QUANTUM_MEMORY_LATENCY_NS);

    // Rejection 1: Epoch rollback to 50
    let err_regress = engine.execute_full_quantum_memory_ratchet(
        50,
        PROFILE_CPMG_SPIN_ECHO,
        &pulses,
        &qubits,
        20_000,
        &src,
        &tgt,
    );
    assert_eq!(
        err_regress.unwrap_err(),
        QuantumMemoryRatchetError::InvalidEpochProgression {
            previous: 51,
            attempted: 50,
        }
    );

    // Rejection 2: Stale epoch replay (attempting 51 again)
    let err_replay = engine.execute_full_quantum_memory_ratchet(
        51,
        PROFILE_CPMG_SPIN_ECHO,
        &pulses,
        &qubits,
        20_000,
        &src,
        &tgt,
    );
    assert_eq!(
        err_replay.unwrap_err(),
        QuantumMemoryRatchetError::InvalidEpochProgression {
            previous: 51,
            attempted: 51,
        }
    );

    // Rejection 3: Identical endpoints
    let err_ident = engine.execute_full_quantum_memory_ratchet(
        52,
        PROFILE_CPMG_SPIN_ECHO,
        &pulses,
        &qubits,
        20_000,
        &src,
        &src,
    );
    assert_eq!(
        err_ident.unwrap_err(),
        QuantumMemoryRatchetError::IdenticalEndpoints
    );

    // Rejection 4: Insufficient pulses
    let few_pulses = sample_pulses(2); // < 4
    let err_pulses = engine.execute_full_quantum_memory_ratchet(
        52,
        PROFILE_CPMG_SPIN_ECHO,
        &few_pulses,
        &qubits,
        20_000,
        &src,
        &tgt,
    );
    assert!(matches!(
        err_pulses.unwrap_err(),
        QuantumMemoryRatchetError::InvalidDecouplingPulseCount { .. }
    ));
}
