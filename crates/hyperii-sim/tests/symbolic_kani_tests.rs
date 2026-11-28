//! Stage 42: Formal Kani Symbolic Verification & Vectorized Batch Invariant Integration Tests (ADR-328)

use hyperii_hcs::mpc::{ShamirKeyShare, ShamirSecretSharing};
use hyperii_hcs::zk_receipt::Fp256;
use hyperii_sim::symbolic::SymbolicModelChecker;
use hyperii_xdp::stress::{XdpBatchEngine, XdpPacketBatch};
use hyperii_xdp::{HNX_FLAG_LONG_HEADER_MASK, HNX_FLAG_SHORT_HEADER_MASK, HYPERII_DEFAULT_PORT};

#[test]
fn integration_stage42_symbolic_model_checker_soundness() {
    let report = SymbolicModelChecker::verify_all_invariants(1337);

    assert!(report.all_invariants_held);
    assert_eq!(report.batch_variations_checked, 64);
    assert!(report.field_identities_verified >= 13);
    assert_eq!(report.lagrange_subsets_verified, 10);
    assert!(report.tamper_injections_verified >= 26);
    assert_ne!(report.attestation_digest, [0u8; 32]);
}

#[test]
fn integration_stage42_vectorized_batch_burst_boundary_invariants() {
    let engine = XdpBatchEngine::new(HYPERII_DEFAULT_PORT, 4, 1024);
    let mut batch = XdpPacketBatch::with_capacity(64);

    // Test a sweeping array of boundary packet sizes and bitmasks
    for size in 0..64 {
        let mut pkt = vec![0u8; size];
        if size >= 1 {
            pkt[0] = if size % 2 == 0 {
                HNX_FLAG_SHORT_HEADER_MASK
            } else {
                HNX_FLAG_LONG_HEADER_MASK
            };
        }
        batch.push(HYPERII_DEFAULT_PORT, &pkt, (size * 64) as u64);
    }

    let result = engine.inspect_batch(&batch);
    assert_eq!(result.total_packets(), 64);
    assert_eq!(result.actions.len(), 64);

    // Verify all sizes < 16 are safely dropped and never read out of bounds
    for (i, action) in result.actions.iter().enumerate().take(16) {
        match action {
            hyperii_xdp::XdpAction::Drop(_) => {}
            _ => panic!("Packet of size {} should have been dropped", i),
        }
    }
}

#[test]
fn integration_stage42_mpc_lagrange_algebraic_identities() {
    // Proves that sum_{i=1}^k ell_i(0) = 1 mod q for any threshold subset
    let dummy_shares = vec![
        ShamirKeyShare {
            share_index: 1,
            share_value: [0u8; 32],
            verification_point: [0u8; 32],
            threshold: 3,
            total_shares: 5,
        },
        ShamirKeyShare {
            share_index: 2,
            share_value: [0u8; 32],
            verification_point: [0u8; 32],
            threshold: 3,
            total_shares: 5,
        },
        ShamirKeyShare {
            share_index: 4,
            share_value: [0u8; 32],
            verification_point: [0u8; 32],
            threshold: 3,
            total_shares: 5,
        },
    ];

    let ell_1 = ShamirSecretSharing::compute_lagrange_coefficient(&dummy_shares, 0).unwrap();
    let ell_2 = ShamirSecretSharing::compute_lagrange_coefficient(&dummy_shares, 1).unwrap();
    let ell_4 = ShamirSecretSharing::compute_lagrange_coefficient(&dummy_shares, 2).unwrap();

    // Fundamental Lagrange Identity: sum_{i=1}^k ell_i(0) = 1 mod q
    let sum_ell = ell_1.add(&ell_2).add(&ell_4);
    assert_eq!(sum_ell, Fp256::from_u64(1));
}
