#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-crypto` Stage 39 Hardware Enclave & TPM 2.0 Attestation (`ADR-325`)

use hyperii_crypto::{
    EnclaveEnvironment, EnclaveError, EnclavePolicyVerifier, EnclaveSimulator,
    HardwareAttestedHgei, HgeiV3, Tpm2PcrBank,
};

#[test]
fn integration_stage39_tpm2_pcr_ladder_and_composite_attestation() {
    let mut pcr_bank = Tpm2PcrBank::new_zeroed();

    // Simulate secure platform boot measurements
    let bios_meas = [0x11u8; 32];
    let uefi_config = [0x22u8; 32];
    let kernel_meas = [0x33u8; 32];
    let secure_boot_certs = [0x44u8; 32];

    pcr_bank.extend(0, &bios_meas).unwrap();
    pcr_bank.extend(1, &uefi_config).unwrap();
    pcr_bank.extend(4, &kernel_meas).unwrap();
    pcr_bank.extend(7, &secure_boot_certs).unwrap();

    let pcr_mask = (1 << 0) | (1 << 1) | (1 << 4) | (1 << 7);
    let composite = pcr_bank.compute_composite_digest(pcr_mask);

    let agent = HgeiV3([0xAA; 32]);
    let challenge = [0xBB; 32];
    let ak_key = [0xCC; 32];
    let platform_id = [0xDD; 16];
    let mrenclave = [0xEE; 32];
    let timestamp_s = 2000;

    let quote = EnclaveSimulator::generate_quote(
        &agent,
        &challenge,
        EnclaveEnvironment::Tpm2,
        platform_id,
        mrenclave,
        composite,
        &ak_key,
        timestamp_s,
    );

    let verifier = EnclavePolicyVerifier::new(
        vec![EnclaveEnvironment::Tpm2],
        Some(mrenclave),
        Some(composite),
        600,
        ak_key,
    );

    // Honest verification
    assert!(verifier
        .verify_quote(&quote, &agent, &challenge, 2100)
        .is_ok());

    // Tampered PCR state (e.g. rootkit modifying kernel measurement)
    let mut rogue_bank = pcr_bank.clone();
    let rootkit_meas = [0x66u8; 32];
    rogue_bank.extend(4, &rootkit_meas).unwrap();
    let rogue_composite = rogue_bank.compute_composite_digest(pcr_mask);

    let mut rogue_quote = quote.clone();
    rogue_quote.pcr_composite_digest = rogue_composite;
    assert_eq!(
        verifier.verify_quote(&rogue_quote, &agent, &challenge, 2100),
        Err(EnclaveError::PcrCompositeMismatch)
    );
}

#[test]
fn integration_stage39_hardware_enclave_agent_inception() {
    let agent_hgei = HgeiV3([0x50; 32]);
    let session_nonce = [0x60; 32];
    let ak_key = [0x70; 32];
    let platform_id = [0x80; 16];
    let mrenclave = [0x90; 32];
    let pcr_comp = [0xA0; 32];
    let current_s = 10_000;

    let quote = EnclaveSimulator::generate_quote(
        &agent_hgei,
        &session_nonce,
        EnclaveEnvironment::AwsNitroEnclave,
        platform_id,
        mrenclave,
        pcr_comp,
        &ak_key,
        current_s,
    );

    let attested_agent = HardwareAttestedHgei::new(agent_hgei, quote);

    let verifier = EnclavePolicyVerifier::new(
        vec![
            EnclaveEnvironment::AwsNitroEnclave,
            EnclaveEnvironment::IntelSgx,
        ],
        Some(mrenclave),
        Some(pcr_comp),
        120,
        ak_key,
    );

    // Valid inception check
    assert!(attested_agent
        .verify(&verifier, &session_nonce, current_s + 10)
        .is_ok());

    // Replay attack with expired quote (age > 120s)
    let expired_res = attested_agent.verify(&verifier, &session_nonce, current_s + 200);
    assert!(matches!(
        expired_res,
        Err(EnclaveError::QuoteExpired { .. })
    ));

    // Impersonation attack: Rogue agent attempts to present another agent's quote
    let rogue_agent = HardwareAttestedHgei::new(HgeiV3([0x99; 32]), attested_agent.quote.clone());
    let spoof_res = rogue_agent.verify(&verifier, &session_nonce, current_s + 10);
    assert_eq!(spoof_res, Err(EnclaveError::AgentIdentityBindingMismatch));
}

#[test]
fn integration_stage39_multi_environment_enclave_policy() {
    let agent = HgeiV3([0x10; 32]);
    let nonce = [0x20; 32];
    let ak_key = [0x30; 32];
    let platform_id = [0x40; 16];
    let mrenclave = [0x50; 32];
    let pcr_comp = [0x60; 32];

    // Enterprise policy mandates strictly hardware enclaves (Intel SGX or AMD SEV-SNP)
    let enterprise_verifier = EnclavePolicyVerifier::new(
        vec![EnclaveEnvironment::IntelSgx, EnclaveEnvironment::AmdSevSnp],
        None,
        None,
        300,
        ak_key,
    );

    // 1. AMD SEV-SNP Quote accepted
    let sev_quote = EnclaveSimulator::generate_quote(
        &agent,
        &nonce,
        EnclaveEnvironment::AmdSevSnp,
        platform_id,
        mrenclave,
        pcr_comp,
        &ak_key,
        5000,
    );
    assert!(enterprise_verifier
        .verify_quote(&sev_quote, &agent, &nonce, 5050)
        .is_ok());

    // 2. Software simulator quote rejected by enterprise policy
    let sim_quote = EnclaveSimulator::generate_quote(
        &agent,
        &nonce,
        EnclaveEnvironment::SoftwareSimulator,
        platform_id,
        mrenclave,
        pcr_comp,
        &ak_key,
        5000,
    );
    let sim_res = enterprise_verifier.verify_quote(&sim_quote, &agent, &nonce, 5050);
    assert_eq!(
        sim_res,
        Err(EnclaveError::EnvironmentNotPermitted(
            EnclaveEnvironment::SoftwareSimulator
        ))
    );
}
