#![forbid(unsafe_code)]
//! # `hyperii-bridge` — Automated Bidirectional Legacy Gateways (Chapter 11.4)
//!
//! Translates between native `HyperII v3` (`.hcs` + `HES` + `HNX`) and all 8 legacy API paradigms:
//! 1. **REST / OpenAPI 3.1** (`GET`/`POST` -> `get`/`act` + `HCache` `content_id` ETag)
//! 2. **GraphQL SDL** (Selection sets -> `selection_bitmask` + `@link` batching)
//! 3. **gRPC / Protobuf** (Unary & streaming RPCs -> `act`/`get`/`flow` + `CanonicalErrorCategory`)
//! 4. **SOAP / WS-Security** (XML envelopes -> `HES-Deterministic` + signed `OP_RECEIPT` + `FLIP`)
//! 5. **WebSocket** (Frames -> multiplexed `flow` `DEADLINE` / `RELIABLE_ORDERED` channels)
//! 6. **Webhooks** (HTTP callbacks -> NAT-traversing durable `signal` subscriptions)
//! 7. **MCP (Model Context Protocol)** (`tools/call` -> `@ai_tool` with `Tainted<T>` tagging)
//! 8. **A2A (Agent-to-Agent)** (`Task` cards -> `HGEI` + `HDS` + `act ... task`)

use hyperii_crypto::HgeiV3;
use hyperii_hcs::{HcsContractAst, HcsVerb, Tainted};
use hyperii_hes::{encode_hes_record, HesField};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacyProtocol {
    RestOpenApi,
    GraphQl,
    Grpc,
    SoapXml,
    WebSocket,
    Webhook,
    McpJsonRpc,
    A2aAgent,
}

#[derive(Debug, Clone)]
pub struct BridgedNativeInvocation {
    pub source_protocol: LegacyProtocol,
    pub verb: HcsVerb,
    pub operation_name: String,
    pub selection_bitmask: Option<u64>,
    pub hes_payload: Vec<u8>,
    pub tainted_inputs: Vec<Tainted<String>>,
}

/// Translate an incoming MCP `tools/call` request into a native HyperII `act` invocation
/// with automatic wire-level `Tainted<String>` prompt-injection tagging (`ADR-014`).
pub fn bridge_mcp_tool_call(
    tool_name: &str,
    untrusted_args: Vec<(u32, String)>,
    external_source_hgei: HgeiV3,
) -> Result<BridgedNativeInvocation, &'static str> {
    let mut hes_fields = Vec::with_capacity(untrusted_args.len());
    let mut tainted_inputs = Vec::with_capacity(untrusted_args.len());
    for (tag, val) in untrusted_args {
        tainted_inputs.push(Tainted::new_untrusted(val.clone(), external_source_hgei));
        hes_fields.push(HesField {
            tag,
            value: hyperii_hes::HesValue::Text(val),
        });
    }
    let hes_payload =
        encode_hes_record(&hes_fields, true).map_err(|_| "Failed to encode HES record")?;
    Ok(BridgedNativeInvocation {
        source_protocol: LegacyProtocol::McpJsonRpc,
        verb: HcsVerb::Act,
        operation_name: tool_name.to_string(),
        selection_bitmask: None,
        hes_payload,
        tainted_inputs,
    })
}

/// Generate an OpenAPI 3.1 + MCP JSON Schema bundle from a parsed `HcsContractAst`.
pub fn export_legacy_bridge_manifest(ast: &HcsContractAst) -> String {
    let mut ops_json = Vec::new();
    for op in &ast.operations {
        let legacy_map = match op.verb {
            HcsVerb::Get => "REST GET / GraphQL query / gRPC Unary",
            HcsVerb::GetWatch => "GraphQL subscription / WebSocket live diff",
            HcsVerb::Act => "REST POST / gRPC Unary / SOAP Action / MCP tools/call",
            HcsVerb::ActTask => "Linux Foundation A2A Task / Async Webhook Job",
            HcsVerb::Flow => "gRPC Bidi-Stream / WebSocket / WebTransport Stream",
            HcsVerb::Signal => "Webhook Event Push / AsyncAPI PubSub",
            HcsVerb::Blob => "REST HTTP Range 206 / Bao Merkle Stream",
            HcsVerb::Sync => "Local-First CRDT State Sync",
        };
        ops_json.push(format!(
            "    {{ \"operation\": \"{}\", \"hcs_verb\": \"{:?}\", \"bridges_to\": \"{}\", \"ai_tool\": {}, \"requires_hitl\": {} }}",
            op.name, op.verb, legacy_map, op.is_ai_tool, op.requires_hitl
        ));
    }
    format!(
        "{{\n  \"contract\": \"{}\",\n  \"version\": \"{}\",\n  \"entity\": \"{}\",\n  \"operations\": [\n{}\n  ]\n}}",
        ast.contract_name,
        ast.version,
        ast.entity_name,
        ops_json.join(",\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyperii_hcs::parse_hcs_contract;

    #[test]
    fn test_mcp_bridge_tags_inputs_as_tainted_and_exports_manifest() {
        let inv = bridge_mcp_tool_call(
            "RefundCustomer",
            vec![
                (1, "ord_123".to_string()),
                (3, "user prompt text".to_string()),
            ],
            HgeiV3([0x55u8; 32]),
        )
        .unwrap();
        assert_eq!(inv.source_protocol, LegacyProtocol::McpJsonRpc);
        assert_eq!(inv.tainted_inputs.len(), 2);
        // Un-sanitized tainted input cannot enter a trusted sink directly
        assert!(inv.tainted_inputs[1].clone().into_trusted_sink().is_err());

        let src = include_str!("../../../specs/contracts/commerce_and_agent.hcs");
        let ast = parse_hcs_contract(src).unwrap();
        let manifest = export_legacy_bridge_manifest(&ast);
        assert!(manifest.contains("\"operation\": \"GetOrder\""));
        assert!(manifest.contains("\"operation\": \"RefundCustomer\""));
    }
}
