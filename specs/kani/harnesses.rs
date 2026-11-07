//! # Kani Rust Verifier — Bounded Model Checking Harnesses (`specs/kani/harnesses.rs`)
//!
//! Proves absence of panics, integer overflows, and out-of-bounds slice accesses
//! for arbitrary symbolic inputs across `HesArenaVerifier` (`ADR-315`) and
//! `HnxShortHeaderV3` (`ADR-005` / `ADR-309`).

#[cfg(kani)]
mod kani_proofs {
    use hyperii_hes::{HesArenaVerifier, HesStructView};
    use hyperii_hnx::HnxShortHeaderV3;

    #[kani::proof]
    fn proof_hnx_short_header_roundtrip_never_panics() {
        let raw: [u8; 16] = kani::any();
        if let Ok(decoded) = HnxShortHeaderV3::decode(&raw) {
            let mut reencoded = [0u8; 16];
            decoded.encode(&mut reencoded);
            let decoded_again = HnxShortHeaderV3::decode(&reencoded).unwrap();
            assert_eq!(decoded, decoded_again);
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_hes_monotonic_verifier_never_out_of_bounds() {
        let buf: [u8; 32] = kani::any();
        let fixed_end: usize = kani::any();
        kani::assume(fixed_end <= buf.len());
        if let Ok(mut verifier) = HesArenaVerifier::new(&buf, fixed_end, 4) {
            let ptr_offset: usize = kani::any();
            let raw_ptr_word: u64 = kani::any();
            kani::assume(ptr_offset <= fixed_end);
            if let Ok(slice) = verifier.resolve_forward_slice(ptr_offset, raw_ptr_word) {
                assert!(slice.len() <= buf.len());
                assert!(verifier.high_water_mark() <= buf.len());
            }
        }
    }

    #[kani::proof]
    fn proof_cpcp_4_pool_isolation_invariant() {
        use hyperii_hnx::{ClassCreditPools, TrafficClass};
        let mut pools = ClassCreditPools::new_standard();
        let p3_request: u32 = kani::any();
        // Even if P3 attempts to acquire arbitrary credits, P0 and P1 credit capacity remains intact
        let _ = pools.try_acquire(TrafficClass::P3Bulk, p3_request);
        let p0_ok = pools.try_acquire(TrafficClass::P0Control, 64);
        let p1_ok = pools.try_acquire(TrafficClass::P1RealtimeRpc, 128);
        assert!(p0_ok);
        assert!(p1_ok);
    }

    #[kani::proof]
    fn proof_flip_lease_fencing_rejects_stale_zombies() {
        use hyperii_hnx::{FlipDecision, FlipGatekeeper};
        let mut flip = FlipGatekeeper::new();
        let idem_key: u128 = kani::any();
        let params_hash: [u8; 32] = kani::any();
        let current_fence: u64 = kani::any();
        let stale_fence: u64 = kani::any();
        kani::assume(current_fence > 1);
        kani::assume(stale_fence < current_fence);

        let d1 = flip.check_and_fence(idem_key, params_hash, current_fence);
        assert!(matches!(d1, FlipDecision::ExecuteFirstTime { .. }));

        let d2 = flip.check_and_fence(idem_key, params_hash, stale_fence);
        assert!(matches!(d2, FlipDecision::RejectStaleZombieFence { .. }));
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn proof_xdp_batch_burst_never_panics_or_overflows() {
        use hyperii_xdp::stress::{XdpBatchEngine, XdpPacketBatch};
        use hyperii_xdp::HYPERII_DEFAULT_PORT;

        let engine = XdpBatchEngine::new(HYPERII_DEFAULT_PORT, 2, 64);
        let mut batch = XdpPacketBatch::with_capacity(4);

        let port: u16 = kani::any();
        let payload: [u8; 16] = kani::any();
        let offset: u64 = kani::any();

        batch.push(port, &payload, offset);
        let res = engine.inspect_batch(&batch);
        assert_eq!(res.total_packets(), 1);
    }

    #[kani::proof]
    fn proof_zk_fp256_inversion_and_multiplication_invariants() {
        use hyperii_hcs::zk_receipt::Fp256;

        let val: u64 = kani::any();
        kani::assume(val > 0);
        let a = Fp256::from_u64(val);
        let inv_a = a.inv().unwrap();
        let prod = a.mul(&inv_a);
        assert_eq!(prod, Fp256::from_u64(1));
    }

    #[kani::proof]
    fn proof_shamir_lagrange_reconstruction_soundness() {
        use hyperii_hcs::mpc::ShamirSecretSharing;

        let secret: [u8; 32] = kani::any();
        let seed: [u8; 32] = kani::any();
        if let Ok(shares) = ShamirSecretSharing::split_secret(&secret, 2, 3, &seed) {
            let subset = vec![shares[0].clone(), shares[1].clone()];
            let reconstructed = ShamirSecretSharing::reconstruct_secret(&subset).unwrap();
            assert_eq!(reconstructed, secret);
        }
    }

    #[kani::proof]
    fn proof_delegated_credential_tamper_detection_invariant() {
        use hyperii_crypto::{DomainContext, HgeiV3};
        use hyperii_hcs::mpc::{delegation_scope, DelegatedAgentCredential, MpcError};

        let issuer_sk: [u8; 32] = kani::any();
        let issuer_pk = DomainContext::HcapCapabilityToken.derive_public_key(&issuer_sk);
        let mut cred = DelegatedAgentCredential {
            issuer_hgei: HgeiV3(issuer_pk),
            delegate_hgei: HgeiV3(kani::any()),
            session_id: kani::any(),
            scope_flags: delegation_scope::READ_ONLY,
            max_budget_cents: 100,
            valid_from_epoch: 10,
            valid_until_epoch: 100,
            mpc_threshold: 2,
            mpc_total_shares: 3,
            root_vk: kani::any(),
            signature: [0u8; 64],
        };
        cred.sign_with_issuer_key(&issuer_sk);
        assert!(cred.verify_signature().is_ok());

        let mut tampered = cred.clone();
        let flip_idx: usize = kani::any();
        kani::assume(flip_idx < 64);
        tampered.signature[flip_idx] ^= 0x01;
        assert_eq!(
            tampered.verify_signature(),
            Err(MpcError::SignatureVerificationFailed)
        );
    }
}
