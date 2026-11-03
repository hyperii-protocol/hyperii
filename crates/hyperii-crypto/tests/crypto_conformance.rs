#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-crypto` Conformance & Post-Quantum Security Invariants

use hyperii_crypto::{
    resolve_outbound_trace_id, xwing_hybrid_combiner, CascadingBloomFilter, DomainContext,
    HCapTokenV3, HgeiV3, KelStateCheckpoint, MaheChunkPacket, TreeKesEngine, VmGenIdRatchetGuard,
};

#[test]
fn integration_hgei_v3_and_kel_checkpoint_verification() {
    let hgei = HgeiV3::from_inception_bytes(b"hyperii-kel/3.0:genesis:tv1");
    assert_eq!(
        hgei.to_hex(),
        "eb21d5a6578977532181220eac7d18b1cd4adb4a1889401079f0532c5712c4d8"
    );
    let bech = hgei.to_bech32m();
    assert_eq!(
        bech,
        "hgei1avsatfjh39m4xgvpyg82clgck8x54k62rzy5qyre7pfjc4cjcnvqt6hcaf"
    );

    let witness_sk = [0x44u8; 32];
    let witness_pk = DomainContext::FrostWitnessCheckpoint.derive_public_key(&witness_sk);
    let mut cp = KelStateCheckpoint {
        hgei,
        kel_seq_no: 12,
        active_key_root: [0x11; 32],
        tree_kes_root: [0x22; 32],
        valid_until_epoch: 99,
        frost_sig: [0u8; 64],
    };
    cp.sign_frost_checkpoint(&witness_sk);
    assert_eq!(
        cp.canonical_body().len() + 64,
        KelStateCheckpoint::WIRE_SIZE
    );
    assert!(cp.verify_frost_checkpoint(&witness_pk));
}

#[test]
fn integration_xwing_and_hcap_ccbf_revocation() {
    let ss = xwing_hybrid_combiner(
        &[0x01; 32],
        &[0x02; 32],
        &[0x03; 1088],
        &[0x04; 32],
        &[0x05; 32],
        &[0x06; 32],
    );
    assert_ne!(ss, [0u8; 32]);

    let issuer = HgeiV3([0xAA; 32]);
    let holder = HgeiV3([0xBB; 32]);
    let sub_agent = HgeiV3([0xCC; 32]);
    let service = HgeiV3([0xDD; 32]);
    let root_token = HCapTokenV3 {
        token_id: [0x11; 16],
        issuer_hgei: issuer,
        audience_hgei: holder,
        target_service_hgei: service,
        allowed_ops: vec![1, 2, 3],
        max_cost_budget: 10_000,
        grant_expiry_utc_s: 20_000,
        heartbeat_window_s: 60,
        signature: [0x99; 64],
    };
    let mut ccbf = CascadingBloomFilter::new();
    assert!(root_token
        .verify_invocation(&holder, &service, 2, 5_000, 10_000, &ccbf)
        .is_ok());

    let child = root_token
        .attenuate(&[0x55; 32], [0x22; 16], sub_agent, vec![2], 5_000, 15_000)
        .unwrap();
    assert!(child
        .verify_invocation(&sub_agent, &service, 2, 3_000, 10_000, &ccbf)
        .is_ok());

    ccbf.insert_revoked(child.token_id);
    assert!(child
        .verify_invocation(&sub_agent, &service, 2, 3_000, 10_000, &ccbf)
        .is_err());
}

#[test]
fn integration_tree_kes_mahe_vm_genid_and_trace_forking() {
    let mut kes = TreeKesEngine::new(&[0x42; 32], 4);
    let branch_2 = kes.auth_branch(2);
    let _ = branch_2;
    kes.advance_epoch_and_erase_past(3);
    assert!(kes.is_epoch_erased(2));
    assert!(!kes.is_epoch_erased(3));

    let flight = vec![0xAB; 2500];
    let chunks = MaheChunkPacket::split_flight(7, &flight);
    assert_eq!(chunks.len(), 3);
    for c in &chunks {
        assert!(c.verify_chunk());
    }

    let mut guard = VmGenIdRatchetGuard::new(100, [0x77; 32]);
    assert!(!guard.check_or_reseed(100, &[0x88; 32]));
    assert!(guard.check_or_reseed(101, &[0x88; 32]));

    let forked = resolve_outbound_trace_id(
        &[0xCC; 32],
        &HgeiV3([0x11; 32]),
        &HgeiV3([0xDD; 32]),
        &[0xAA; 16],
        &[0xBB; 8],
    );
    assert_ne!(forked, [0xAA; 16]);
}
