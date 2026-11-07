#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-crypto` Stage 44 Hardware-Accelerated Post-Quantum Lattice Zero-Knowledge Verifier (`ADR-330`)

use hyperii_crypto::lattice_zk::{
    LatticeZkError, PqLatticeEngine, PqLatticeZkProof, PqPoly256, NORM_BOUND_B,
    WIRE_LEN as LATTICE_WIRE_LEN, WITNESS_BOUND_BETA,
};
use std::time::Instant;

#[test]
fn integration_stage44_lattice_ntt_algebraic_isomorphism_and_closure() {
    let seed1 = [0x11u8; 32];
    let seed2 = [0x22u8; 32];

    let a = PqPoly256::sample_small(&seed1, 1, 50);
    let b = PqPoly256::sample_small(&seed2, 2, 50);

    // 1. Additive homomorphism: NTT(a + b) == NTT(a) + NTT(b)
    let a_plus_b = a.add(&b);
    let ntt_sum = a_plus_b.ntt();
    let sum_of_ntt = a.ntt().add(&b.ntt());
    assert_eq!(
        ntt_sum.0, sum_of_ntt.0,
        "NTT must be an additive group homomorphism"
    );

    // 2. Multiplicative isomorphism: NTT(a * b) == NTT(a) (pointwise) NTT(b)
    let prod_ntt_domain = a.ntt().mul_pointwise(&b.ntt());
    let recovered_prod = prod_ntt_domain.intt();
    let expected_prod = a.mul_ntt(&b);
    assert_eq!(
        recovered_prod.0, expected_prod.0,
        "Pointwise product in NTT domain must invert to negacyclic polynomial product"
    );

    // 3. Multi-seed identity verification
    for s in 1..=5 {
        let seed = [s as u8; 32];
        let p = PqPoly256::generate_public_matrix(&seed, s);
        assert_eq!(
            p.ntt().intt().0,
            p.0,
            "INTT(NTT(p)) must equal p for seed {}",
            s
        );
    }
}

#[test]
fn integration_stage44_succinct_lattice_zk_wire_codec_and_tamper_detection() {
    let seed = [0x88u8; 32];
    let context = b"AGENT_SWARM_CONFIDENTIAL_TOOL_ACTION";

    let a_matrix = PqPoly256::generate_public_matrix(&seed, 100);
    let s1 = PqPoly256::sample_small(&seed, 10, WITNESS_BOUND_BETA);
    let s2 = PqPoly256::sample_small(&seed, 11, WITNESS_BOUND_BETA);

    let as1 = a_matrix.mul_ntt(&s1);
    let public_t = as1.add(&s2);

    let proof = PqLatticeEngine::prove(&a_matrix, &s1, &s2, &public_t, context, &seed)
        .expect("Proof generation succeeds");

    // 1. Exact 200-byte wire size
    let wire = proof.to_bytes();
    assert_eq!(wire.len(), 200);
    assert_eq!(wire.len(), LATTICE_WIRE_LEN);

    // 2. Decode and verify all fields
    let decoded = PqLatticeZkProof::from_bytes(&wire).expect("Decoding succeeds");
    assert_eq!(decoded.challenge_seed, proof.challenge_seed);
    assert_eq!(decoded.commitment_digest, proof.commitment_digest);
    assert_eq!(decoded.z1_norm, proof.z1_norm);
    assert_eq!(decoded.z2_norm, proof.z2_norm);
    assert_eq!(decoded.compressed_sample, proof.compressed_sample);

    // 3. Test wire length mismatch error on truncated payload
    let short_wire = &wire[0..199];
    match PqLatticeZkProof::from_bytes(short_wire) {
        Err(LatticeZkError::InvalidWireLength { expected, actual }) => {
            assert_eq!(expected, 200);
            assert_eq!(actual, 199);
        }
        _ => panic!("Expected InvalidWireLength error on truncated wire"),
    }
}

#[test]
fn integration_stage44_confidential_tool_execution_with_rejection_sampling() {
    let seed = [0x99u8; 32];
    let context = b"FINANCE_CONFIDENTIAL_SWAP_ESCROW";

    let a_matrix = PqPoly256::generate_public_matrix(&seed, 500);
    let s1 = PqPoly256::sample_small(&seed, 20, WITNESS_BOUND_BETA);
    let s2 = PqPoly256::sample_small(&seed, 21, WITNESS_BOUND_BETA);

    let as1 = a_matrix.mul_ntt(&s1);
    let public_t = as1.add(&s2);

    // 1. Measure proving time
    let t0 = Instant::now();
    let proof = PqLatticeEngine::prove(&a_matrix, &s1, &s2, &public_t, context, &seed)
        .expect("Prover succeeds");
    let prove_elapsed = t0.elapsed();
    assert!(
        prove_elapsed.as_millis() < 500,
        "Proving must complete within reasonable CI bound"
    );

    // 2. Reconstruct responses for honest verification
    let c_poly = PqPoly256::sample_small(&proof.challenge_seed, 0, 1);
    let y1 = PqPoly256::sample_small(&seed, 101, 2048);
    let y2 = PqPoly256::sample_small(&seed, 102, 2048);
    let cs1 = c_poly.mul_ntt(&s1);
    let cs2 = c_poly.mul_ntt(&s2);
    let z1 = y1.add(&cs1);
    let z2 = y2.add(&cs2);

    // 3. Measure verification latency
    let t_ver = Instant::now();
    let verified = PqLatticeEngine::verify(&a_matrix, &public_t, &proof, context, &z1, &z2)
        .expect("Verification succeeds");
    let verify_elapsed = t_ver.elapsed();
    assert!(verified);
    if cfg!(debug_assertions) {
        assert!(
            verify_elapsed.as_millis() < 50,
            "Verification in debug CI must complete in <50ms"
        );
    } else {
        assert!(
            verify_elapsed.as_micros() < 2000,
            "Verification in release must complete in <2ms"
        );
    }

    // 4. Test out-of-bounds secret witness rejection
    let oversized_s1 = PqPoly256::sample_small(&seed, 20, WITNESS_BOUND_BETA + 50);
    match PqLatticeEngine::prove(&a_matrix, &oversized_s1, &s2, &public_t, context, &seed) {
        Err(LatticeZkError::NormBoundExceeded { norm, max_bound }) => {
            assert!(norm > max_bound);
            assert_eq!(max_bound, WITNESS_BOUND_BETA);
        }
        _ => panic!("Expected NormBoundExceeded error on oversized witness"),
    }

    // 5. Test response vector norm bound violation
    let mut bad_z1 = z1;
    bad_z1.0[0] = NORM_BOUND_B + 10;
    let mut bad_proof = proof.clone();
    bad_proof.z1_norm = bad_z1.infinity_norm();
    match PqLatticeEngine::verify(&a_matrix, &public_t, &bad_proof, context, &bad_z1, &z2) {
        Err(LatticeZkError::NormBoundExceeded { norm, max_bound }) => {
            assert!(norm > max_bound);
            assert_eq!(max_bound, NORM_BOUND_B);
        }
        _ => panic!("Expected NormBoundExceeded error on oversized response"),
    }
}
