#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-crypto` Stage 58 Cryptographic Agility Operations, Downgrade Defense & GREASE (`ADR-344`)

use hyperii_crypto::agility::{
    compute_prologue_digest, is_grease_suite, AgilityError, CipherSuiteId, CryptoAgilityDescriptor,
    CryptoAgilityEngine, SuiteLifecycle, AGILITY_MAGIC, GREASE_SUITES, WIRE_LEN,
};
use hyperii_crypto::HgeiV3;

#[test]
fn integration_stage58_cryptographic_agility_catalogue_and_grease_extensibility() {
    let engine = CryptoAgilityEngine::new();

    // 1. Verify complete Table 17 Cipher Suite catalogue
    let all_suites = [
        CipherSuiteId::DefaultNoiseXX,
        CipherSuiteId::HwAesNoiseXX,
        CipherSuiteId::ZeroRttNoiseIK,
        CipherSuiteId::ZeroRttHwAesNoiseIK,
        CipherSuiteId::Cnsa2RegulatedNoiseXX,
    ];

    for s in all_suites {
        let raw = s.as_u16();
        let parsed = CipherSuiteId::from_u16(raw).expect("supported suite parses");
        assert_eq!(parsed, s);
        assert!(
            s.is_post_quantum(),
            "All suites must be Post-Quantum capable"
        );
        assert_eq!(s.lifecycle(), SuiteLifecycle::Current);
        assert!(!s.canonical_name().is_empty());
        assert!(!s.aead_cipher().is_empty());
        assert!(!s.kem_group().is_empty());
    }

    // 2. Verify all 16 RFC 8701 GREASE suite markers
    assert_eq!(GREASE_SUITES.len(), 16);
    for &grease in &GREASE_SUITES {
        assert!(is_grease_suite(grease));
        // GREASE parsed as suite directly returns GreaseSelectedByServer error
        assert_eq!(
            CipherSuiteId::from_u16(grease),
            Err(AgilityError::GreaseSelectedByServer(grease))
        );
    }

    // Non-GREASE unsupported values return UnsupportedSuite
    assert_eq!(
        CipherSuiteId::from_u16(0x9999),
        Err(AgilityError::UnsupportedSuite(0x9999))
    );

    // 3. Client advertisement with GREASE injection
    let client_prefs = [CipherSuiteId::HwAesNoiseXX, CipherSuiteId::DefaultNoiseXX];
    let offered = engine.offer_suites(&client_prefs, Some(0x5A5A));
    assert_eq!(offered[0], 0x5A5A);
    assert_eq!(offered[1], CipherSuiteId::HwAesNoiseXX.as_u16());
    assert_eq!(offered[2], CipherSuiteId::DefaultNoiseXX.as_u16());

    // 4. Server negotiation silently ignores GREASE and honors intersection
    let server_supported = [
        CipherSuiteId::ZeroRttNoiseIK,
        CipherSuiteId::DefaultNoiseXX,
        CipherSuiteId::HwAesNoiseXX,
    ];
    let selected = engine
        .select_server_suite(&offered, &server_supported)
        .expect("server successfully negotiates mutual suite");
    // Server's highest supported preference matching client offer is DefaultNoiseXX
    assert_eq!(selected, CipherSuiteId::DefaultNoiseXX);

    // 5. Client validation succeeds for valid selection
    let validated = engine
        .validate_client_selection(selected.as_u16(), &offered)
        .expect("client validates server selection");
    assert_eq!(validated, CipherSuiteId::DefaultNoiseXX);

    // 6. Broken/adversarial server selecting GREASE is rejected
    let grease_err = engine
        .validate_client_selection(0x5A5A, &offered)
        .expect_err("must reject GREASE selection");
    assert_eq!(grease_err, AgilityError::GreaseSelectedByServer(0x5A5A));

    // 7. Broken/adversarial server selecting an unoffered suite is rejected
    let unoffered_err = engine
        .validate_client_selection(CipherSuiteId::Cnsa2RegulatedNoiseXX.as_u16(), &offered)
        .expect_err("must reject unoffered suite");
    assert_eq!(
        unoffered_err,
        AgilityError::ServerSelectedUnadvertisedSuite(
            CipherSuiteId::Cnsa2RegulatedNoiseXX.as_u16()
        )
    );

    // 8. Disjoint suites result in negotiation failure
    let disjoint_offered = vec![0x1A1A, 0x0005]; // GREASE + CNSA 2.0
    let micro_server_supported = [CipherSuiteId::DefaultNoiseXX]; // only Default
    let disjoint_err = engine
        .select_server_suite(&disjoint_offered, &micro_server_supported)
        .expect_err("disjoint sets must fail");
    assert_eq!(disjoint_err, AgilityError::NoCommonSuite);
}

#[test]
fn integration_stage58_anti_downgrade_prologue_transcript_binding() {
    let engine = CryptoAgilityEngine::new();
    let client_offered = [0x2A2A, 0x0002, 0x0001]; // GREASE + HwAes + Default
    let server_supported = [0x0001, 0x0002];
    let selected = CipherSuiteId::HwAesNoiseXX;
    let proto_v3 = 3u32;

    // Honest negotiation: Client and Server compute identical prologue digests
    let honest_client_digest =
        compute_prologue_digest(&client_offered, &server_supported, selected, proto_v3);
    let honest_server_digest =
        compute_prologue_digest(&client_offered, &server_supported, selected, proto_v3);
    assert!(
        engine
            .verify_prologue(&honest_client_digest, &honest_server_digest)
            .is_ok(),
        "Honest prologue digests must match identically"
    );

    // Attack Scenario 1: MITM strips HwAesNoiseXX (0x0002) from client offer
    let tampered_offered = [0x2A2A, 0x0001]; // MITM removed 0x0002
    let tampered_server_digest =
        compute_prologue_digest(&tampered_offered, &server_supported, selected, proto_v3);
    let downgrade_res = engine.verify_prologue(&honest_client_digest, &tampered_server_digest);
    assert_eq!(
        downgrade_res,
        Err(AgilityError::PrologueMismatch),
        "MITM cipher suite stripping must be caught by prologue mismatch"
    );

    // Attack Scenario 2: MITM alters protocol version (downgrade to v2)
    let v2_server_digest = compute_prologue_digest(&client_offered, &server_supported, selected, 2);
    assert_eq!(
        engine.verify_prologue(&honest_client_digest, &v2_server_digest),
        Err(AgilityError::PrologueMismatch),
        "Protocol version downgrade must be caught by prologue mismatch"
    );

    // Attack Scenario 3: MITM forces DefaultNoiseXX instead of HwAesNoiseXX
    let forced_suite_digest = compute_prologue_digest(
        &client_offered,
        &server_supported,
        CipherSuiteId::DefaultNoiseXX,
        proto_v3,
    );
    assert_eq!(
        engine.verify_prologue(&honest_client_digest, &forced_suite_digest),
        Err(AgilityError::PrologueMismatch),
        "Forced cipher suite replacement must be caught by prologue mismatch"
    );
}

#[test]
fn integration_stage58_agility_descriptor_wire_codec_and_tamper_matrix() {
    let client_hgei = HgeiV3::from_inception_bytes(b"hyperii:client:hgei:stage58:agility");
    let server_hgei = HgeiV3::from_inception_bytes(b"hyperii:server:hgei:stage58:agility");
    let shared_auth_key = [0x5Au8; 32];
    let session_id = [0xEEu8; 32];
    let prologue_digest = [0x77u8; 32];

    let desc = CryptoAgilityDescriptor::new(
        session_id,
        client_hgei,
        server_hgei,
        CipherSuiteId::Cnsa2RegulatedNoiseXX,
        0x6A6A,
        1_700_000_123_456,
        prologue_digest,
        &shared_auth_key,
    );

    // 1. Validate exact 176-byte binary wire layout
    let wire_bytes = desc.to_wire_bytes();
    assert_eq!(wire_bytes.len(), WIRE_LEN);
    assert_eq!(&wire_bytes[0..4], &AGILITY_MAGIC);

    // 2. Decode and verify all fields match exactly
    let decoded = CryptoAgilityDescriptor::from_wire_bytes(&wire_bytes, &shared_auth_key)
        .expect("wire descriptor decodes cleanly with honest auth key");
    assert_eq!(decoded.session_id, session_id);
    assert_eq!(decoded.client_hgei, client_hgei);
    assert_eq!(decoded.server_hgei, server_hgei);
    assert_eq!(decoded.selected_suite, CipherSuiteId::Cnsa2RegulatedNoiseXX);
    assert_eq!(decoded.grease_injected, 0x6A6A);
    assert_eq!(decoded.handshake_hlc, 1_700_000_123_456);
    assert_eq!(decoded.prologue_digest, prologue_digest);
    assert_eq!(decoded.auth_mac, desc.auth_mac);

    // 3. Rejection of corrupted frame lengths
    assert_eq!(
        CryptoAgilityDescriptor::from_wire_bytes(&wire_bytes[..175], &shared_auth_key),
        Err(AgilityError::InvalidWireLength {
            expected: 176,
            received: 175
        })
    );
    let mut oversized = wire_bytes.to_vec();
    oversized.push(0x00);
    assert_eq!(
        CryptoAgilityDescriptor::from_wire_bytes(&oversized, &shared_auth_key),
        Err(AgilityError::InvalidWireLength {
            expected: 176,
            received: 177
        })
    );

    // 4. Rejection of invalid magic prefix
    let mut bad_magic = wire_bytes;
    bad_magic[0] ^= 0x01;
    assert_eq!(
        CryptoAgilityDescriptor::from_wire_bytes(&bad_magic, &shared_auth_key),
        Err(AgilityError::InvalidMagic)
    );

    // 5. Rejection of wrong auth key
    let wrong_key = [0x99u8; 32];
    assert_eq!(
        CryptoAgilityDescriptor::from_wire_bytes(&wire_bytes, &wrong_key),
        Err(AgilityError::AuthenticationFailed)
    );

    // 6. Comprehensive Bit-Tampering Sweep: Every byte flipped across [4..176] must fail authentication
    for byte_idx in 4..WIRE_LEN {
        let mut tampered = wire_bytes;
        tampered[byte_idx] ^= 0x80;
        let res = CryptoAgilityDescriptor::from_wire_bytes(&tampered, &shared_auth_key);
        assert!(
            matches!(res, Err(AgilityError::AuthenticationFailed)),
            "Tampering at byte {} must trigger AuthenticationFailed, got: {:?}",
            byte_idx,
            res
        );
    }
}
