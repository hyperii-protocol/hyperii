#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hds-hnr` Stage 54 Policy-Aware, Path-Aware Routing & Sovereign Jurisdiction Residency Enforcement (`ADR-340`)

use hyperii_crypto::HgeiV3;
use hyperii_hds_hnr::path_policy::{
    compute_path_merkle_root, CarbonEfficiencyTier, JurisdictionClass, PathHopToken,
    PolicyAwareRouter, PolicyError, PolicyRoutingDescriptor, PATH_POLICY_MAGIC,
};

#[test]
fn integration_stage54_scion_papr_path_selection_and_merkle_verification() {
    let auth_key = [0x44u8; 32];
    let relay_secret = [0x77u8; 32];
    let mut router = PolicyAwareRouter::new(auth_key);

    let origin = HgeiV3([0x01; 32]);
    let egress = HgeiV3([0x09; 32]);

    // Path 1: 3 hops, Renewable100Pct, EU_GDPR compliant, total latency 300us
    let p1_hop1 = PathHopToken::new_signed(
        HgeiV3([0x11; 32]),
        1,
        2,
        JurisdictionClass::EU_GDPR,
        CarbonEfficiencyTier::Renewable100Pct,
        100,
        &relay_secret,
    );
    let p1_hop2 = PathHopToken::new_signed(
        HgeiV3([0x12; 32]),
        2,
        3,
        JurisdictionClass::EU_GDPR,
        CarbonEfficiencyTier::Renewable100Pct,
        100,
        &relay_secret,
    );
    let p1_hop3 = PathHopToken::new_signed(
        HgeiV3([0x13; 32]),
        3,
        4,
        JurisdictionClass::EU_GDPR,
        CarbonEfficiencyTier::Renewable100Pct,
        100,
        &relay_secret,
    );
    let p1_hops = vec![p1_hop1, p1_hop2, p1_hop3];
    let p1_merkle = compute_path_merkle_root(&p1_hops);
    let p1_desc = PolicyRoutingDescriptor::new_signed(
        [0xA1; 32],
        origin,
        egress,
        JurisdictionClass::EU_GDPR.0,
        1000,
        2000,
        500,
        p1_hops.len() as u32,
        0,
        p1_merkle,
        [0; 36],
        &auth_key,
    );
    router
        .register_path(p1_desc, p1_hops)
        .expect("register p1 succeeds");

    // Path 2: 2 hops, LowCarbon, EU_GDPR compliant, total latency 500us
    let p2_hop1 = PathHopToken::new_signed(
        HgeiV3([0x21; 32]),
        1,
        2,
        JurisdictionClass::EU_GDPR,
        CarbonEfficiencyTier::LowCarbon,
        250,
        &relay_secret,
    );
    let p2_hop2 = PathHopToken::new_signed(
        HgeiV3([0x22; 32]),
        2,
        3,
        JurisdictionClass::EU_GDPR,
        CarbonEfficiencyTier::LowCarbon,
        250,
        &relay_secret,
    );
    let p2_hops = vec![p2_hop1, p2_hop2];
    let p2_merkle = compute_path_merkle_root(&p2_hops);
    let p2_desc = PolicyRoutingDescriptor::new_signed(
        [0xA2; 32],
        origin,
        egress,
        JurisdictionClass::EU_GDPR.0,
        1000,
        2000,
        500,
        p2_hops.len() as u32,
        0,
        p2_merkle,
        [0; 36],
        &auth_key,
    );
    router
        .register_path(p2_desc, p2_hops)
        .expect("register p2 succeeds");

    // Path 3: 2 hops, Renewable100Pct, transits US_FEDRAMP (Violates EU_GDPR), total latency 150us
    let p3_hop1 = PathHopToken::new_signed(
        HgeiV3([0x31; 32]),
        1,
        2,
        JurisdictionClass::US_FEDRAMP,
        CarbonEfficiencyTier::Renewable100Pct,
        75,
        &relay_secret,
    );
    let p3_hop2 = PathHopToken::new_signed(
        HgeiV3([0x32; 32]),
        2,
        3,
        JurisdictionClass::EU_GDPR,
        CarbonEfficiencyTier::Renewable100Pct,
        75,
        &relay_secret,
    );
    let p3_hops = vec![p3_hop1, p3_hop2];
    let p3_merkle = compute_path_merkle_root(&p3_hops);
    let p3_desc = PolicyRoutingDescriptor::new_signed(
        [0xA3; 32],
        origin,
        egress,
        JurisdictionClass::US_FEDRAMP.0 | JurisdictionClass::EU_GDPR.0,
        1000,
        2000,
        500,
        p3_hops.len() as u32,
        0,
        p3_merkle,
        [0; 36],
        &auth_key,
    );
    router
        .register_path(p3_desc, p3_hops)
        .expect("register p3 succeeds");

    // 1. Query with strict EU_GDPR requirement and Renewable100Pct: must select Path 1 (Path 3 rejected due to US hop)
    let selected = router
        .select_optimal_path(
            &origin,
            &egress,
            JurisdictionClass::EU_GDPR.0,
            1000,
            CarbonEfficiencyTier::Renewable100Pct,
            100,
        )
        .expect("path selected");
    assert_eq!(selected.descriptor.path_id, [0xA1; 32]);

    // 2. Query with EU_GDPR requirement and LowCarbon allowed: selects Path 1 because 300us < 500us
    let selected_green = router
        .select_optimal_path(
            &origin,
            &egress,
            JurisdictionClass::EU_GDPR.0,
            1000,
            CarbonEfficiencyTier::LowCarbon,
            100,
        )
        .expect("path selected");
    assert_eq!(selected_green.descriptor.path_id, [0xA1; 32]);

    // 3. Query allowing both EU_GDPR and US_FEDRAMP: Path 3 has lowest latency (150us) so it gets chosen
    let selected_cross = router
        .select_optimal_path(
            &origin,
            &egress,
            JurisdictionClass::EU_GDPR.0 | JurisdictionClass::US_FEDRAMP.0,
            1000,
            CarbonEfficiencyTier::Renewable100Pct,
            100,
        )
        .expect("path selected");
    assert_eq!(selected_cross.descriptor.path_id, [0xA3; 32]);

    // 4. Query with tight latency budget: requires <= 200us with EU_GDPR only -> none can satisfy
    let err = router
        .select_optimal_path(
            &origin,
            &egress,
            JurisdictionClass::EU_GDPR.0,
            200,
            CarbonEfficiencyTier::Renewable100Pct,
            100,
        )
        .unwrap_err();
    assert_eq!(err, PolicyError::NoCompliantPathFound);
}

#[test]
fn integration_stage54_sovereign_jurisdiction_residency_boundary_audit() {
    let auth_key = [0x55u8; 32];
    let relay_secret = [0x88u8; 32];
    let mut router = PolicyAwareRouter::new(auth_key);

    let origin = HgeiV3([0x10; 32]);
    let egress = HgeiV3([0x20; 32]);

    // Construct path with an illegal transit hop: Hop 0 (EU), Hop 1 (APAC), Hop 2 (EU)
    let h0 = PathHopToken::new_signed(
        HgeiV3([0x31; 32]),
        1,
        2,
        JurisdictionClass::EU_GDPR,
        CarbonEfficiencyTier::Renewable100Pct,
        50,
        &relay_secret,
    );
    let h1 = PathHopToken::new_signed(
        HgeiV3([0x32; 32]),
        2,
        3,
        JurisdictionClass::APAC_STRICT,
        CarbonEfficiencyTier::Renewable100Pct,
        80,
        &relay_secret,
    );
    let h2 = PathHopToken::new_signed(
        HgeiV3([0x33; 32]),
        3,
        4,
        JurisdictionClass::EU_GDPR,
        CarbonEfficiencyTier::Renewable100Pct,
        50,
        &relay_secret,
    );
    let hops = vec![h0, h1, h2];
    let root = compute_path_merkle_root(&hops);
    let desc = PolicyRoutingDescriptor::new_signed(
        [0xB1; 32],
        origin,
        egress,
        JurisdictionClass::ALL_SOVEREIGN.0,
        1000,
        1000,
        500,
        hops.len() as u32,
        0,
        root,
        [0; 36],
        &auth_key,
    );
    router.register_path(desc, hops).unwrap();

    // 1. Audit strictly for EU_GDPR residency: Hop index 1 must trigger violation
    let audit_res = router.audit_path_jurisdiction(&[0xB1; 32], JurisdictionClass::EU_GDPR.0);
    assert_eq!(
        audit_res,
        Err(PolicyError::JurisdictionViolation {
            hop_index: 1,
            hop_jurisdiction: JurisdictionClass::APAC_STRICT.0,
            allowed_mask: JurisdictionClass::EU_GDPR.0,
        })
    );

    // 2. Audit permitting both EU and APAC: passes audit
    let audit_pass = router.audit_path_jurisdiction(
        &[0xB1; 32],
        JurisdictionClass::EU_GDPR.0 | JurisdictionClass::APAC_STRICT.0,
    );
    assert_eq!(audit_pass, Ok(true));
}

#[test]
fn integration_stage54_240b_wire_codec_and_tamper_rejection() {
    let auth_key = [0x66u8; 32];
    let relay_secret = [0x99u8; 32];

    let origin = HgeiV3([0x41; 32]);
    let egress = HgeiV3([0x42; 32]);

    let hop = PathHopToken::new_signed(
        HgeiV3([0x43; 32]),
        10,
        20,
        JurisdictionClass::CH_BANK_SECRECY,
        CarbonEfficiencyTier::Renewable100Pct,
        120,
        &relay_secret,
    );
    assert!(hop.verify_hop_mac(&relay_secret));

    // Hop token canonical 48-byte wire codec verification
    let hop_wire = hop.to_bytes();
    assert_eq!(hop_wire.len(), PathHopToken::WIRE_LEN);
    assert_eq!(hop_wire.len(), 48);
    let hop_recovered = PathHopToken::from_bytes(&hop_wire).expect("hop from_bytes succeeds");
    assert_eq!(hop_recovered.hop_hgei, hop.hop_hgei);
    assert_eq!(hop_recovered.ingress_if, 10);
    assert_eq!(hop_recovered.egress_if, 20);
    assert_eq!(
        hop_recovered.jurisdiction,
        JurisdictionClass::CH_BANK_SECRECY
    );
    assert_eq!(
        hop_recovered.carbon_tier,
        CarbonEfficiencyTier::Renewable100Pct
    );
    assert!(hop_recovered.verify_hop_mac(&relay_secret));

    let hops = vec![hop];
    let merkle_root = compute_path_merkle_root(&hops);

    let descriptor = PolicyRoutingDescriptor::new_signed(
        [0xC1; 32],
        origin,
        egress,
        JurisdictionClass::CH_BANK_SECRECY.0,
        5000,
        1234567,
        999,
        hops.len() as u32,
        0x01,
        merkle_root,
        [0xAA; 36],
        &auth_key,
    );

    // 1. Wire encoding length
    let wire = descriptor.to_wire_bytes();
    assert_eq!(wire.len(), PolicyRoutingDescriptor::WIRE_LEN);
    assert_eq!(wire.len(), 240);
    assert_eq!(&wire[0..4], &PATH_POLICY_MAGIC);

    // 2. Decode and verify
    let decoded = PolicyRoutingDescriptor::from_wire_bytes(&wire).expect("decoding succeeds");
    assert_eq!(decoded.path_id, [0xC1; 32]);
    assert_eq!(decoded.creation_hlc, 1234567);
    assert_eq!(decoded.expiration_epoch, 999);
    assert_eq!(decoded.hop_count, 1);
    assert_eq!(decoded.policy_flags, 0x01);
    assert!(decoded.verify_mac(&auth_key));

    // 3. Verify with wrong key fails
    assert!(!decoded.verify_mac(&[0x11u8; 32]));

    // 4. In-flight tampering detection
    // Tamper Allowed Jurisdiction mask
    let mut tampered_mask = wire;
    tampered_mask[100] ^= 0x01;
    let decoded_tampered_mask = PolicyRoutingDescriptor::from_wire_bytes(&tampered_mask).unwrap();
    assert!(!decoded_tampered_mask.verify_mac(&auth_key));

    // Tamper Latency budget
    let mut tampered_lat = wire;
    tampered_lat[110] ^= 0x02;
    let decoded_tampered_lat = PolicyRoutingDescriptor::from_wire_bytes(&tampered_lat).unwrap();
    assert!(!decoded_tampered_lat.verify_mac(&auth_key));

    // Tamper Merkle root
    let mut tampered_merkle = wire;
    tampered_merkle[145] ^= 0xFF;
    let decoded_tampered_merkle =
        PolicyRoutingDescriptor::from_wire_bytes(&tampered_merkle).unwrap();
    assert!(!decoded_tampered_merkle.verify_mac(&auth_key));

    // Tamper MAC
    let mut tampered_mac = wire;
    tampered_mac[239] ^= 0x01;
    let decoded_tampered_mac = PolicyRoutingDescriptor::from_wire_bytes(&tampered_mac).unwrap();
    assert!(!decoded_tampered_mac.verify_mac(&auth_key));

    // 5. Short buffer rejection
    assert_eq!(
        PolicyRoutingDescriptor::from_wire_bytes(&wire[0..230]),
        Err(PolicyError::InvalidWireLength {
            expected: 240,
            received: 230,
        })
    );
}
