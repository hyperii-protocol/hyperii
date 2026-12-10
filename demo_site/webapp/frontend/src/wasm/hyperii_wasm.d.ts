/* tslint:disable */
/* eslint-disable */

/**
 * Interactive browser/edge `HyperII v3.0` cryptographic session exported via `wasm-bindgen`.
 *
 * Performs real `X-Wing` (`ML-KEM-768` + `X25519`) handshakes with Ed25519 Proof-of-Possession,
 * `HCapTokenV3` offline monotonic attenuation, `HES-Aligned v3` binary frame encoding/decoding,
 * RFC 8439 `ChaCha20-Poly1305` AEAD sealing/opening with sliding replay-window protection,
 * 4-pool `CPCP` priority tagging (`P0`–`P3`), and `FLIP` idempotency / monotonic lease fencing.
 */
export class HyperIISession {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Release acknowledged in-flight `CPCP` credits for `traffic_class` (`0=P0..3=P3`).
     */
    ack_cpcp_credits(traffic_class: number, bytes: bigint): void;
    /**
     * Offline monotonic capability attenuation (`HCapTokenV3::attenuate`, `ADR-319`).
     *
     * Mints and signs a strictly narrower child `HCapTokenV3` inside browser WebAssembly using
     * this session holder's Ed25519 key—with zero server or IdP round-trips.
     */
    attenuate_hcap_offline(parent_wire_bytes: Uint8Array | number[], new_token_id: Uint8Array | number[], sub_agent_hgei_bech32m: string, subset_ops: Uint32Array | number[], narrower_budget: bigint, narrower_expiry_s: bigint): Uint8Array;
    /**
     * Server-side `X-Wing` handshake completion: strictly decapsulates the peer's 1,120-byte
     * `X-Wing` ciphertext (rejecting non-contributory X25519 keys) and installs disjoint
     * directional `s2c`/`c2s` traffic keys and IVs.
     */
    complete_handshake(peer_ciphertext: Uint8Array | number[]): void;
    /**
     * Compute the deterministic parameter-committed 16-byte `msg_id` for `@ai_tool` HITL gates.
     */
    static compute_hitl_msg_id(client_nonce_16b: Uint8Array | number[], op_id: number, target_post_id: number): Uint8Array;
    /**
     * Query remaining available `CPCP` credits (in bytes) for `traffic_class` (`0=P0..3=P3`).
     */
    cpcp_available_credits(traffic_class: number): bigint;
    /**
     * Decode and verify the `op_id: u64` field from an `HES-Aligned v3` binary frame.
     */
    static decode_hes_frame_op_id(frame: Uint8Array | number[]): bigint;
    /**
     * Decode and verify the payload of an `HES-Aligned v3` binary frame via `HesStructView`
     * and the monotonic `HesArenaVerifier` cursor (`ADR-315`, `ADR-316`).
     */
    static decode_hes_frame_payload(frame: Uint8Array | number[]): Uint8Array;
    /**
     * Derive the 32-byte `DomainContext::HrsOpReceipt` public key for a browser-isolated
     * human enclave signing key (`ADR-014`).
     */
    static derive_human_approver_pk(human_sk_32b: Uint8Array | number[]): Uint8Array;
    /**
     * Encode an `(op_id, payload)` pair into a canonical `HES-Aligned v3` zero-copy binary frame.
     *
     * Wire layout (8-byte aligned):
     * - `[0..8]`: `presence_mask = 0x07` (bits 0=mask, 1=`op_id`, 2=`payload_ptr`)
     * - `[8..16]`: `op_id: u64` (LE)
     * - `[16..24]`: `HES` forward relative slice pointer (`offset_from_ptr=8`, `len=payload.len()`)
     * - `[24..24+len]`: raw payload bytes, padded to an 8-byte boundary
     */
    static encode_hes_frame(op_id: bigint, payload: Uint8Array | number[]): Uint8Array;
    /**
     * Export this session's canonical 1,216-byte `X-Wing` (`ML-KEM-768` + `X25519`) public key.
     */
    handshake_public_key(): Uint8Array;
    /**
     * Export this session's 32-byte `DomainContext::HcapCapabilityToken` Ed25519 public key.
     */
    identity_hcap_pk(): Uint8Array;
    /**
     * Export this session's 32-byte `DomainContext::TransportKeyCert` Ed25519 public key.
     */
    identity_transport_pk(): Uint8Array;
    /**
     * Client-side `X-Wing` handshake initiation: encapsulates a fresh hybrid post-quantum shared
     * secret to the peer's 1,216-byte public key, installs disjoint directional `c2s`/`s2c`
     * traffic keys and IVs, and returns the 1,120-byte `X-Wing` ciphertext to transmit.
     */
    initiate_handshake(peer_encapsulation_key: Uint8Array | number[]): Uint8Array;
    /**
     * Returns `true` once the `X-Wing` hybrid handshake has established directional session keys.
     */
    is_handshake_complete(): boolean;
    /**
     * Return the `FLIP` idempotency key of the last successfully opened frame.
     */
    last_rx_flip_key(): bigint;
    /**
     * Return the `FLIP` decision status of the last successfully opened frame:
     * `0 = None`, `1 = ExecuteFirstTime`, `2 = CoalescedInFlight`, `3 = ReplayedCached`.
     */
    last_rx_flip_status(): number;
    /**
     * Return the `HES` operation ID of the last successfully opened frame.
     */
    last_rx_op_id(): bigint;
    /**
     * Return the CPCP traffic class (`0..=3`) of the last successfully opened frame.
     */
    last_rx_traffic_class(): number;
    /**
     * Return this session's canonical Bech32m `hgei1...` identity string.
     */
    local_hgei_bech32m(): string;
    /**
     * Create a new `HyperIISession` with a fresh OS/WebCrypto CSPRNG `X-Wing` hybrid keypair
     * and a self-certifying Ed25519 identity derived from `identity_seed`.
     */
    constructor(identity_seed: Uint8Array | number[], dcid: bigint);
    /**
     * Create a deterministic `HyperIISession` from a 32-byte `X-Wing` seed (for KATs & testing).
     */
    static new_deterministic(identity_seed: Uint8Array | number[], xwing_seed: Uint8Array | number[], dcid: bigint): HyperIISession;
    /**
     * Open and authenticate an `HNX v3` wire packet using RFC 8439 `ChaCha20-Poly1305`,
     * enforcing the 64-packet anti-replay window (`HnxPathState`), `FLIP` monotonic lease
     * fencing (`FlipGatekeeper`), and `HES-Aligned v3` monotonic cursor bounds (`HesArenaVerifier`).
     */
    open_frame(wire_packet: Uint8Array | number[]): Uint8Array;
    /**
     * Seal an `HES-Aligned v3` frame with `CPCP` priority tagging (`0=P0..3=P3`), `FLIP`
     * idempotency key + fencing token, and RFC 8439 `ChaCha20-Poly1305` AEAD encryption.
     *
     * Credits acquired from the `CPCP` pool remain held in-flight until acknowledged via
     * [`Self::ack_cpcp_credits`], enabling real per-class backpressure without starving `P0`/`P1`.
     */
    seal_frame(traffic_class: number, flip_idempotency_key: bigint, fencing_token: bigint, op_id: bigint, payload: Uint8Array | number[]): Uint8Array;
    /**
     * Return structured session metadata as a JavaScript object (browser / `wasm32` target).
     */
    session_info_js(): object;
    /**
     * Sign the fresh per-connection handshake Proof-of-Possession transcript after receiving
     * `SERVER_HELLO`, binding `BLAKE3(server_ek) || client_ct || dcid || hcap_pk` under
     * `DomainContext::TransportKeyCert` (`ADR-002`, `ADR-304`).
     */
    sign_handshake_pop(server_ek: Uint8Array | number[], client_ct: Uint8Array | number[]): Uint8Array;
    /**
     * Sign a parameter-committed `@ai_tool(approval = HUMAN_ENCLAVE_SIGNATURE)` invocation
     * locally in the Admin browser's WebAssembly enclave (`ADR-014`).
     *
     * Computes `msg_id = BLAKE3("hyperii.hitl.v3.commit" || nonce || op_id || target_post_id)[0..16]`
     * and signs `msg_id[0..16] || op_id.to_le_bytes()[16..20]` under `DomainContext::HrsOpReceipt`.
     */
    static sign_human_hitl_approval(human_sk_32b: Uint8Array | number[], client_nonce_16b: Uint8Array | number[], op_id: number, target_post_id: number): Uint8Array;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_hyperiisession_free: (a: number, b: number) => void;
    readonly hyperiisession_ack_cpcp_credits: (a: number, b: number, c: bigint) => [number, number];
    readonly hyperiisession_attenuate_hcap_offline: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: bigint, k: bigint) => [number, number, number, number];
    readonly hyperiisession_complete_handshake: (a: number, b: number, c: number) => [number, number];
    readonly hyperiisession_compute_hitl_msg_id: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly hyperiisession_cpcp_available_credits: (a: number, b: number) => [bigint, number, number];
    readonly hyperiisession_decode_hes_frame_op_id: (a: number, b: number) => [bigint, number, number];
    readonly hyperiisession_decode_hes_frame_payload: (a: number, b: number) => [number, number, number, number];
    readonly hyperiisession_derive_human_approver_pk: (a: number, b: number) => [number, number, number, number];
    readonly hyperiisession_encode_hes_frame: (a: bigint, b: number, c: number) => [number, number, number, number];
    readonly hyperiisession_handshake_public_key: (a: number) => [number, number];
    readonly hyperiisession_identity_hcap_pk: (a: number) => [number, number];
    readonly hyperiisession_identity_transport_pk: (a: number) => [number, number];
    readonly hyperiisession_initiate_handshake: (a: number, b: number, c: number) => [number, number, number, number];
    readonly hyperiisession_is_handshake_complete: (a: number) => number;
    readonly hyperiisession_last_rx_flip_key: (a: number) => bigint;
    readonly hyperiisession_last_rx_flip_status: (a: number) => number;
    readonly hyperiisession_last_rx_op_id: (a: number) => bigint;
    readonly hyperiisession_last_rx_traffic_class: (a: number) => number;
    readonly hyperiisession_local_hgei_bech32m: (a: number) => [number, number];
    readonly hyperiisession_new: (a: number, b: number, c: bigint) => number;
    readonly hyperiisession_new_deterministic: (a: number, b: number, c: number, d: number, e: bigint) => [number, number, number];
    readonly hyperiisession_open_frame: (a: number, b: number, c: number) => [number, number, number, number];
    readonly hyperiisession_seal_frame: (a: number, b: number, c: bigint, d: bigint, e: bigint, f: number, g: number) => [number, number, number, number];
    readonly hyperiisession_session_info_js: (a: number) => any;
    readonly hyperiisession_sign_handshake_pop: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly hyperiisession_sign_human_hitl_approval: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
