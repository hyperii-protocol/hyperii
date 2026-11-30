#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-crypto` Conformance & Post-Quantum Security Invariants

use hyperii_crypto::{
    resolve_outbound_trace_id, xwing_hybrid_combiner, CascadingBloomFilter, DomainContext,
    HCapTokenV3, HgeiV3, KelIdentityStateV3, KelStateCheckpoint, MaheChunkPacket, TreeKesEngine,
    VmGenIdRatchetGuard, XWingKeyPair,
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
    assert_eq!(HgeiV3::from_bech32m(&bech).unwrap(), hgei);
    let mut bad_bech = bech.clone().into_bytes();
    bad_bech[12] = if bad_bech[12] == b'a' { b'p' } else { b'a' };
    assert!(HgeiV3::from_bech32m(&String::from_utf8(bad_bech).unwrap()).is_err());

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

    // ADR-304: Flip 1 bit in every field of the 152-byte KelStateCheckpoint and verify rejection
    let mut t_hgei = cp.clone();
    t_hgei.hgei.0[0] ^= 0x01;
    assert!(!t_hgei.verify_frost_checkpoint(&witness_pk));

    let mut t_seq = cp.clone();
    t_seq.kel_seq_no ^= 1;
    assert!(!t_seq.verify_frost_checkpoint(&witness_pk));

    let mut t_active = cp.clone();
    t_active.active_key_root[15] ^= 0x80;
    assert!(!t_active.verify_frost_checkpoint(&witness_pk));

    let mut t_tree = cp.clone();
    t_tree.tree_kes_root[31] ^= 0x01;
    assert!(!t_tree.verify_frost_checkpoint(&witness_pk));

    let mut t_epoch = cp.clone();
    t_epoch.valid_until_epoch ^= 1;
    assert!(!t_epoch.verify_frost_checkpoint(&witness_pk));

    let mut t_sig = cp.clone();
    t_sig.frost_sig[63] ^= 0x01;
    assert!(!t_sig.verify_frost_checkpoint(&witness_pk));

    // KEL Pre-Rotation Commitment & Key Rotation lifecycle
    let mut kel = KelIdentityStateV3::incept(&[0x10; 32], &[0x20; 32]);
    let rot_sig = kel
        .rotate_keys(&[0x10; 32], &[0x20; 32], &[0x30; 32])
        .unwrap();
    assert_eq!(rot_sig.len(), 64);
    assert_eq!(kel.kel_seq_no, 1);
    assert!(kel
        .rotate_keys(&[0x20; 32], &[0x99; 32], &[0x40; 32])
        .is_err());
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

    // Real X-Wing Hybrid KEM (Module-LWE + X25519) + Fujisaki-Okamoto implicit rejection
    let xwing = XWingKeyPair::generate(&[0x71; 32]);
    let (ct, ss_enc) = xwing.encapsulate(&[0x82; 32]);
    let ss_dec = xwing.decapsulate(&ct);
    assert_eq!(ss_enc, ss_dec);

    let mut bad_ct = ct.clone();
    bad_ct.lattice_u.0[0] = (bad_ct.lattice_u.0[0] + 1) % 8_380_417;
    assert_ne!(xwing.decapsulate(&bad_ct), ss_enc);

    let issuer_sk = [0x55u8; 32];
    let issuer = HgeiV3([0xAA; 32]);
    let holder = HgeiV3([0xBB; 32]);
    let sub_agent = HgeiV3([0xCC; 32]);
    let service = HgeiV3([0xDD; 32]);
    let mut root_token = HCapTokenV3 {
        token_id: [0x11; 16],
        issuer_hgei: issuer,
        audience_hgei: holder,
        target_service_hgei: service,
        allowed_ops: vec![1, 2, 3],
        max_cost_budget: 10_000,
        grant_expiry_utc_s: 20_000,
        heartbeat_window_s: 60,
        signature: [0u8; 64],
    };
    root_token.sign(&issuer_sk);
    let mut ccbf = CascadingBloomFilter::new();
    assert!(root_token
        .verify_invocation(&holder, &service, 2, 5_000, 10_000, &ccbf)
        .is_ok());

    // ADR-319 Negative tests: illegal privilege escalation in offline attenuation must fail
    assert!(root_token
        .attenuate(
            &[0x55; 32],
            [0x22; 16],
            sub_agent,
            vec![2, 99],
            5_000,
            15_000
        )
        .is_err());
    assert!(root_token
        .attenuate(&[0x55; 32], [0x22; 16], sub_agent, vec![2], 15_000, 15_000)
        .is_err());
    assert!(root_token
        .attenuate(&[0x55; 32], [0x22; 16], sub_agent, vec![2], 5_000, 25_000)
        .is_err());

    let child = root_token
        .attenuate(&[0x55; 32], [0x22; 16], sub_agent, vec![2], 5_000, 15_000)
        .unwrap();
    assert!(child
        .verify_invocation(&sub_agent, &service, 2, 3_000, 10_000, &ccbf)
        .is_ok());
    // Expired token rejected
    assert!(child
        .verify_invocation(&sub_agent, &service, 2, 3_000, 16_000, &ccbf)
        .is_err());

    // CCBF revocation without false-positive lockout on unrelated peer tokens
    let valid_peer_token_id = [0x77u8; 16];
    ccbf.insert_revoked(child.token_id);
    assert!(!ccbf.is_revoked(&valid_peer_token_id));
    assert!(child
        .verify_invocation(&sub_agent, &service, 2, 3_000, 10_000, &ccbf)
        .is_err());
}

#[test]
fn integration_tree_kes_mahe_vm_genid_and_trace_forking() {
    // ADR-302: Tree-KES forward secrecy from epoch 0 to epoch 5
    let mut kes = TreeKesEngine::new(&[0x42; 32], 4);
    let root = kes.tree_kes_root;
    let (pk2, sig2, branch2) = kes.sign_at_epoch(2, b"epoch-2-historical-msg").unwrap();
    assert!(TreeKesEngine::verify_leaf_against_root(
        &pk2, 2, &branch2, &root
    ));
    assert!(DomainContext::TransportKeyCert.verify_domain(&pk2, b"epoch-2-historical-msg", &sig2));

    kes.advance_epoch_and_erase_past(5);
    for past_epoch in 0..=4 {
        assert!(kes.is_epoch_erased(past_epoch));
        assert!(kes
            .sign_at_epoch(past_epoch, b"compromised-attempt")
            .is_err());
    }
    assert!(!kes.is_epoch_erased(5));
    // Historical signature from epoch 2 still verifies against root commitment!
    assert!(TreeKesEngine::verify_leaf_against_root(
        &pk2, 2, &branch2, &root
    ));
    assert!(DomainContext::TransportKeyCert.verify_domain(&pk2, b"epoch-2-historical-msg", &sig2));

    // ADR-301: Split 4 KiB post-quantum handshake flight into 4 chunks, corrupt chunk 2, retransmit chunk 2
    let flight = vec![0xAB; 4096];
    let mut chunks = MaheChunkPacket::split_flight(7, &flight);
    assert_eq!(chunks.len(), 4);
    let honest_chunk_2 = chunks[2].clone();
    chunks[2].chunk_payload[17] ^= 0x01; // 1-bit poison in chunk 2
    assert!(chunks[0].verify_chunk());
    assert!(chunks[1].verify_chunk());
    assert!(!chunks[2].verify_chunk()); // O(1) ingress drop of poisoned chunk 2 only
    assert!(chunks[3].verify_chunk());
    chunks[2] = honest_chunk_2; // Retransmit chunk 2 only
    assert!(chunks.iter().all(|c| c.verify_chunk()));

    // ADR-303: VM-GenID snapshot rollback produces disjoint traffic secrets across forked clones
    let base_guard = VmGenIdRatchetGuard::new(100, [0x77; 32]);
    let mut vm_a = VmGenIdRatchetGuard::new(100, base_guard.tx_traffic_secret);
    let mut vm_b = VmGenIdRatchetGuard::new(100, base_guard.tx_traffic_secret);
    assert!(!vm_a.check_or_reseed(100, &[0x88; 32]));
    assert!(vm_a.check_or_reseed(101, &[0x88; 32]));
    assert!(vm_b.check_or_reseed(102, &[0x99; 32]));
    assert_ne!(vm_a.tx_traffic_secret, vm_b.tx_traffic_secret);

    // ADR-322: Cross-domain trace forking vs same-domain trace preservation
    let domain_a = HgeiV3([0x11; 32]);
    let domain_b = HgeiV3([0xDD; 32]);
    let inbound_trace = [0xAA; 16];
    let same_domain_trace = resolve_outbound_trace_id(
        &[0xCC; 32],
        &domain_a,
        &domain_a,
        &inbound_trace,
        &[0xBB; 8],
    );
    assert_eq!(same_domain_trace, inbound_trace);
    let forked = resolve_outbound_trace_id(
        &[0xCC; 32],
        &domain_a,
        &domain_b,
        &inbound_trace,
        &[0xBB; 8],
    );
    assert_ne!(forked, inbound_trace);
}
