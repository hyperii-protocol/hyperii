#![forbid(unsafe_code)]
//! Integration Test Suite: `hyperii-hcs` Contract Compiler, BADP & AI Safety (`ADR-014`, `ADR-318`)

use hyperii_crypto::{DomainContext, HgeiV3};
use hyperii_hcs::{
    diff_hcs_contracts, generate_contract_code, lint_hcs_contract, parse_hcs_contract,
    validate_badp_pipeline, verify_ai_human_hitl_gate, CodegenTarget, PipeRef, PipelineSlot,
    Tainted,
};

#[test]
fn integration_compile_all_three_normative_contracts() {
    for path in &[
        "../../specs/contracts/commerce_and_agent.hcs",
        "../../specs/contracts/mesh_iot_telemetry.hcs",
        "../../specs/contracts/financial_settlement.hcs",
    ] {
        let src =
            std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
                .unwrap();
        let ast = parse_hcs_contract(&src).unwrap();
        let _warnings = lint_hcs_contract(&ast).unwrap();
        assert!(diff_hcs_contracts(&ast, &ast).unwrap().is_empty());

        for target in [
            CodegenTarget::Rust,
            CodegenTarget::TypeScript,
            CodegenTarget::Python,
            CodegenTarget::CSharp,
            CodegenTarget::C99,
        ] {
            let code = generate_contract_code(&ast, target);
            assert!(code.contains(&ast.contract_name) || code.contains("HYPERII_SCHEMA_ID_HEX"));
            assert!(!code.is_empty());
        }
    }
}

#[test]
fn integration_badp_and_hitl_gate() {
    let slots = vec![
        PipelineSlot {
            slot_id: 0,
            operation_id: 1,
            pipe_refs: vec![],
            estimated_output_bytes: 256,
            abort_on_upstream_error: true,
        },
        PipelineSlot {
            slot_id: 1,
            operation_id: 2,
            pipe_refs: vec![PipeRef {
                src_slot: 0,
                field_tag_path: vec![1],
            }],
            estimated_output_bytes: 512,
            abort_on_upstream_error: true,
        },
    ];
    assert!(validate_badp_pipeline(&slots).is_ok());

    let clean = Tainted::new_untrusted("ORD_991".to_string(), HgeiV3([0x11; 32]))
        .sanitize_with(|s| s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .unwrap()
        .into_trusted_sink()
        .unwrap();
    assert_eq!(clean, "ORD_991");

    let human_sk = [0x77u8; 32];
    let human_pk = DomainContext::HrsOpReceipt.derive_public_key(&human_sk);
    let msg_id = [0x88u8; 16];
    let op_id = 42u32;
    let mut payload = [0u8; 20];
    payload[0..16].copy_from_slice(&msg_id);
    payload[16..20].copy_from_slice(&op_id.to_le_bytes());
    let sig = DomainContext::HrsOpReceipt.sign_domain(&human_sk, &payload);
    assert!(verify_ai_human_hitl_gate(true, &human_pk, &msg_id, op_id, Some(&sig)).is_ok());
}
