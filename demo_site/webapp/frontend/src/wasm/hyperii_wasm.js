/* @ts-self-types="./hyperii_wasm.d.ts" */

/**
 * Interactive browser/edge `HyperII v3.0` cryptographic session exported via `wasm-bindgen`.
 *
 * Performs real `X-Wing` (`ML-KEM-768` + `X25519`) handshakes with Ed25519 Proof-of-Possession,
 * `HCapTokenV3` offline monotonic attenuation, `HES-Aligned v3` binary frame encoding/decoding,
 * RFC 8439 `ChaCha20-Poly1305` AEAD sealing/opening with sliding replay-window protection,
 * 4-pool `CPCP` priority tagging (`P0`–`P3`), and `FLIP` idempotency / monotonic lease fencing.
 */
export class HyperIISession {
    static __wrap(ptr) {
        const obj = Object.create(HyperIISession.prototype);
        obj.__wbg_ptr = ptr;
        HyperIISessionFinalization.register(obj, obj.__wbg_ptr, obj);
        return obj;
    }
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        HyperIISessionFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_hyperiisession_free(ptr, 0);
    }
    /**
     * Release acknowledged in-flight `CPCP` credits for `traffic_class` (`0=P0..3=P3`).
     * @param {number} traffic_class
     * @param {bigint} bytes
     */
    ack_cpcp_credits(traffic_class, bytes) {
        const ret = wasm.hyperiisession_ack_cpcp_credits(this.__wbg_ptr, traffic_class, bytes);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * Offline monotonic capability attenuation (`HCapTokenV3::attenuate`, `ADR-319`).
     *
     * Mints and signs a strictly narrower child `HCapTokenV3` inside browser WebAssembly using
     * this session holder's Ed25519 key—with zero server or IdP round-trips.
     * @param {Uint8Array | number[]} parent_wire_bytes
     * @param {Uint8Array | number[]} new_token_id
     * @param {string} sub_agent_hgei_bech32m
     * @param {Uint32Array | number[]} subset_ops
     * @param {bigint} narrower_budget
     * @param {bigint} narrower_expiry_s
     * @returns {Uint8Array}
     */
    attenuate_hcap_offline(parent_wire_bytes, new_token_id, sub_agent_hgei_bech32m, subset_ops, narrower_budget, narrower_expiry_s) {
        const val5 = BigInt.asIntN(64, narrower_budget);
        const val6 = BigInt.asIntN(64, narrower_expiry_s);
        let ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3;
        try {
            ptr0 = passArray8ToWasm0(parent_wire_bytes, wasm.__wbindgen_malloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passArray8ToWasm0(new_token_id, wasm.__wbindgen_malloc);
            len1 = WASM_VECTOR_LEN;
            ptr2 = passStringToWasm0(sub_agent_hgei_bech32m, wasm.__wbindgen_malloc, wasm.__wbindgen_realloc);
            len2 = WASM_VECTOR_LEN;
            ptr3 = passArray32ToWasm0(subset_ops, wasm.__wbindgen_malloc);
            len3 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr3) { wasm.__wbindgen_free(ptr3, len3 * 4, 4); }
            if (ptr2) { wasm.__wbindgen_free(ptr2, len2 * 1, 1); }
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.hyperiisession_attenuate_hcap_offline(this.__wbg_ptr, ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, val5, val6);
        if (ret[3]) {
            throw takeFromExternrefTable0(ret[2]);
        }
        var v7 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v7;
    }
    /**
     * Server-side `X-Wing` handshake completion: strictly decapsulates the peer's 1,120-byte
     * `X-Wing` ciphertext (rejecting non-contributory X25519 keys) and installs disjoint
     * directional `s2c`/`c2s` traffic keys and IVs.
     * @param {Uint8Array | number[]} peer_ciphertext
     */
    complete_handshake(peer_ciphertext) {
        const ptr0 = passArray8ToWasm0(peer_ciphertext, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.hyperiisession_complete_handshake(this.__wbg_ptr, ptr0, len0);
        if (ret[1]) {
            throw takeFromExternrefTable0(ret[0]);
        }
    }
    /**
     * Compute the deterministic parameter-committed 16-byte `msg_id` for `@ai_tool` HITL gates.
     * @param {Uint8Array | number[]} client_nonce_16b
     * @param {number} op_id
     * @param {number} target_post_id
     * @returns {Uint8Array}
     */
    static compute_hitl_msg_id(client_nonce_16b, op_id, target_post_id) {
        const val2 = +op_id;
        const val3 = +target_post_id;
        const ptr0 = passArray8ToWasm0(client_nonce_16b, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.hyperiisession_compute_hitl_msg_id(ptr0, len0, val2, val3);
        if (ret[3]) {
            throw takeFromExternrefTable0(ret[2]);
        }
        var v4 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v4;
    }
    /**
     * Query remaining available `CPCP` credits (in bytes) for `traffic_class` (`0=P0..3=P3`).
     * @param {number} traffic_class
     * @returns {bigint}
     */
    cpcp_available_credits(traffic_class) {
        const ret = wasm.hyperiisession_cpcp_available_credits(this.__wbg_ptr, traffic_class);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return BigInt.asUintN(64, ret[0]);
    }
    /**
     * Decode and verify the `op_id: u64` field from an `HES-Aligned v3` binary frame.
     * @param {Uint8Array | number[]} frame
     * @returns {bigint}
     */
    static decode_hes_frame_op_id(frame) {
        const ptr0 = passArray8ToWasm0(frame, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.hyperiisession_decode_hes_frame_op_id(ptr0, len0);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return BigInt.asUintN(64, ret[0]);
    }
    /**
     * Decode and verify the payload of an `HES-Aligned v3` binary frame via `HesStructView`
     * and the monotonic `HesArenaVerifier` cursor (`ADR-315`, `ADR-316`).
     * @param {Uint8Array | number[]} frame
     * @returns {Uint8Array}
     */
    static decode_hes_frame_payload(frame) {
        const ptr0 = passArray8ToWasm0(frame, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.hyperiisession_decode_hes_frame_payload(ptr0, len0);
        if (ret[3]) {
            throw takeFromExternrefTable0(ret[2]);
        }
        var v2 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v2;
    }
    /**
     * Derive the 32-byte `DomainContext::HrsOpReceipt` public key for a browser-isolated
     * human enclave signing key (`ADR-014`).
     * @param {Uint8Array | number[]} human_sk_32b
     * @returns {Uint8Array}
     */
    static derive_human_approver_pk(human_sk_32b) {
        const ptr0 = passArray8ToWasm0(human_sk_32b, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.hyperiisession_derive_human_approver_pk(ptr0, len0);
        if (ret[3]) {
            throw takeFromExternrefTable0(ret[2]);
        }
        var v2 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v2;
    }
    /**
     * Encode an `(op_id, payload)` pair into a canonical `HES-Aligned v3` zero-copy binary frame.
     *
     * Wire layout (8-byte aligned):
     * - `[0..8]`: `presence_mask = 0x07` (bits 0=mask, 1=`op_id`, 2=`payload_ptr`)
     * - `[8..16]`: `op_id: u64` (LE)
     * - `[16..24]`: `HES` forward relative slice pointer (`offset_from_ptr=8`, `len=payload.len()`)
     * - `[24..24+len]`: raw payload bytes, padded to an 8-byte boundary
     * @param {bigint} op_id
     * @param {Uint8Array | number[]} payload
     * @returns {Uint8Array}
     */
    static encode_hes_frame(op_id, payload) {
        const val2 = BigInt.asIntN(64, op_id);
        const ptr0 = passArray8ToWasm0(payload, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.hyperiisession_encode_hes_frame(val2, ptr0, len0);
        if (ret[3]) {
            throw takeFromExternrefTable0(ret[2]);
        }
        var v3 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v3;
    }
    /**
     * Export this session's canonical 1,216-byte `X-Wing` (`ML-KEM-768` + `X25519`) public key.
     * @returns {Uint8Array}
     */
    handshake_public_key() {
        const ret = wasm.hyperiisession_handshake_public_key(this.__wbg_ptr);
        var v1 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v1;
    }
    /**
     * Export this session's 32-byte `DomainContext::HcapCapabilityToken` Ed25519 public key.
     * @returns {Uint8Array}
     */
    identity_hcap_pk() {
        const ret = wasm.hyperiisession_identity_hcap_pk(this.__wbg_ptr);
        var v1 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v1;
    }
    /**
     * Export this session's 32-byte `DomainContext::TransportKeyCert` Ed25519 public key.
     * @returns {Uint8Array}
     */
    identity_transport_pk() {
        const ret = wasm.hyperiisession_identity_transport_pk(this.__wbg_ptr);
        var v1 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v1;
    }
    /**
     * Client-side `X-Wing` handshake initiation: encapsulates a fresh hybrid post-quantum shared
     * secret to the peer's 1,216-byte public key, installs disjoint directional `c2s`/`s2c`
     * traffic keys and IVs, and returns the 1,120-byte `X-Wing` ciphertext to transmit.
     * @param {Uint8Array | number[]} peer_encapsulation_key
     * @returns {Uint8Array}
     */
    initiate_handshake(peer_encapsulation_key) {
        const ptr0 = passArray8ToWasm0(peer_encapsulation_key, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.hyperiisession_initiate_handshake(this.__wbg_ptr, ptr0, len0);
        if (ret[3]) {
            throw takeFromExternrefTable0(ret[2]);
        }
        var v2 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v2;
    }
    /**
     * Returns `true` once the `X-Wing` hybrid handshake has established directional session keys.
     * @returns {boolean}
     */
    is_handshake_complete() {
        const ret = wasm.hyperiisession_is_handshake_complete(this.__wbg_ptr);
        return ret !== 0;
    }
    /**
     * Return the `FLIP` idempotency key of the last successfully opened frame.
     * @returns {bigint}
     */
    last_rx_flip_key() {
        const ret = wasm.hyperiisession_last_rx_flip_key(this.__wbg_ptr);
        return BigInt.asUintN(64, ret);
    }
    /**
     * Return the `FLIP` decision status of the last successfully opened frame:
     * `0 = None`, `1 = ExecuteFirstTime`, `2 = CoalescedInFlight`, `3 = ReplayedCached`.
     * @returns {number}
     */
    last_rx_flip_status() {
        const ret = wasm.hyperiisession_last_rx_flip_status(this.__wbg_ptr);
        return ret;
    }
    /**
     * Return the `HES` operation ID of the last successfully opened frame.
     * @returns {bigint}
     */
    last_rx_op_id() {
        const ret = wasm.hyperiisession_last_rx_op_id(this.__wbg_ptr);
        return BigInt.asUintN(64, ret);
    }
    /**
     * Return the CPCP traffic class (`0..=3`) of the last successfully opened frame.
     * @returns {number}
     */
    last_rx_traffic_class() {
        const ret = wasm.hyperiisession_last_rx_traffic_class(this.__wbg_ptr);
        return ret;
    }
    /**
     * Return this session's canonical Bech32m `hgei1...` identity string.
     * @returns {string}
     */
    local_hgei_bech32m() {
        let deferred1_0;
        let deferred1_1;
        try {
            const ret = wasm.hyperiisession_local_hgei_bech32m(this.__wbg_ptr);
            deferred1_0 = ret[0];
            deferred1_1 = ret[1];
            return getStringFromWasm0(ret[0], ret[1]);
        } finally {
            wasm.__wbindgen_free(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * Create a new `HyperIISession` with a fresh OS/WebCrypto CSPRNG `X-Wing` hybrid keypair
     * and a self-certifying Ed25519 identity derived from `identity_seed`.
     * @param {Uint8Array | number[]} identity_seed
     * @param {bigint} dcid
     */
    constructor(identity_seed, dcid) {
        const val2 = BigInt.asIntN(64, dcid);
        const ptr0 = passArray8ToWasm0(identity_seed, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.hyperiisession_new(ptr0, len0, val2);
        this.__wbg_ptr = ret;
        HyperIISessionFinalization.register(this, this.__wbg_ptr, this);
        return this;
    }
    /**
     * Create a deterministic `HyperIISession` from a 32-byte `X-Wing` seed (for KATs & testing).
     * @param {Uint8Array | number[]} identity_seed
     * @param {Uint8Array | number[]} xwing_seed
     * @param {bigint} dcid
     * @returns {HyperIISession}
     */
    static new_deterministic(identity_seed, xwing_seed, dcid) {
        const val3 = BigInt.asIntN(64, dcid);
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passArray8ToWasm0(identity_seed, wasm.__wbindgen_malloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passArray8ToWasm0(xwing_seed, wasm.__wbindgen_malloc);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.hyperiisession_new_deterministic(ptr0, len0, ptr1, len1, val3);
        if (ret[2]) {
            throw takeFromExternrefTable0(ret[1]);
        }
        return HyperIISession.__wrap(ret[0]);
    }
    /**
     * Open and authenticate an `HNX v3` wire packet using RFC 8439 `ChaCha20-Poly1305`,
     * enforcing the 64-packet anti-replay window (`HnxPathState`), `FLIP` monotonic lease
     * fencing (`FlipGatekeeper`), and `HES-Aligned v3` monotonic cursor bounds (`HesArenaVerifier`).
     * @param {Uint8Array | number[]} wire_packet
     * @returns {Uint8Array}
     */
    open_frame(wire_packet) {
        const ptr0 = passArray8ToWasm0(wire_packet, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.hyperiisession_open_frame(this.__wbg_ptr, ptr0, len0);
        if (ret[3]) {
            throw takeFromExternrefTable0(ret[2]);
        }
        var v2 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v2;
    }
    /**
     * Seal an `HES-Aligned v3` frame with `CPCP` priority tagging (`0=P0..3=P3`), `FLIP`
     * idempotency key + fencing token, and RFC 8439 `ChaCha20-Poly1305` AEAD encryption.
     *
     * Credits acquired from the `CPCP` pool remain held in-flight until acknowledged via
     * [`Self::ack_cpcp_credits`], enabling real per-class backpressure without starving `P0`/`P1`.
     * @param {number} traffic_class
     * @param {bigint} flip_idempotency_key
     * @param {bigint} fencing_token
     * @param {bigint} op_id
     * @param {Uint8Array | number[]} payload
     * @returns {Uint8Array}
     */
    seal_frame(traffic_class, flip_idempotency_key, fencing_token, op_id, payload) {
        const val2 = +traffic_class;
        const val3 = BigInt.asIntN(64, flip_idempotency_key);
        const val4 = BigInt.asIntN(64, fencing_token);
        const val5 = BigInt.asIntN(64, op_id);
        const ptr0 = passArray8ToWasm0(payload, wasm.__wbindgen_malloc);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.hyperiisession_seal_frame(this.__wbg_ptr, val2, val3, val4, val5, ptr0, len0);
        if (ret[3]) {
            throw takeFromExternrefTable0(ret[2]);
        }
        var v6 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v6;
    }
    /**
     * Return structured session metadata as a JavaScript object (browser / `wasm32` target).
     * @returns {object}
     */
    session_info_js() {
        const ret = wasm.hyperiisession_session_info_js(this.__wbg_ptr);
        return ret;
    }
    /**
     * Sign the fresh per-connection handshake Proof-of-Possession transcript after receiving
     * `SERVER_HELLO`, binding `BLAKE3(server_ek) || client_ct || dcid || hcap_pk` under
     * `DomainContext::TransportKeyCert` (`ADR-002`, `ADR-304`).
     * @param {Uint8Array | number[]} server_ek
     * @param {Uint8Array | number[]} client_ct
     * @returns {Uint8Array}
     */
    sign_handshake_pop(server_ek, client_ct) {
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passArray8ToWasm0(server_ek, wasm.__wbindgen_malloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passArray8ToWasm0(client_ct, wasm.__wbindgen_malloc);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.hyperiisession_sign_handshake_pop(this.__wbg_ptr, ptr0, len0, ptr1, len1);
        if (ret[3]) {
            throw takeFromExternrefTable0(ret[2]);
        }
        var v3 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v3;
    }
    /**
     * Sign a parameter-committed `@ai_tool(approval = HUMAN_ENCLAVE_SIGNATURE)` invocation
     * locally in the Admin browser's WebAssembly enclave (`ADR-014`).
     *
     * Computes `msg_id = BLAKE3("hyperii.hitl.v3.commit" || nonce || op_id || target_post_id)[0..16]`
     * and signs `msg_id[0..16] || op_id.to_le_bytes()[16..20]` under `DomainContext::HrsOpReceipt`.
     * @param {Uint8Array | number[]} human_sk_32b
     * @param {Uint8Array | number[]} client_nonce_16b
     * @param {number} op_id
     * @param {number} target_post_id
     * @returns {Uint8Array}
     */
    static sign_human_hitl_approval(human_sk_32b, client_nonce_16b, op_id, target_post_id) {
        const val3 = +op_id;
        const val4 = +target_post_id;
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passArray8ToWasm0(human_sk_32b, wasm.__wbindgen_malloc);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passArray8ToWasm0(client_nonce_16b, wasm.__wbindgen_malloc);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_free(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_free(ptr0, len0 * 1, 1); }
            throw e;
        }
        const ret = wasm.hyperiisession_sign_human_hitl_approval(ptr0, len0, ptr1, len1, val3, val4);
        if (ret[3]) {
            throw takeFromExternrefTable0(ret[2]);
        }
        var v5 = getArrayU8FromWasm0(ret[0], ret[1]).slice();
        wasm.__wbindgen_free(ret[0], ret[1] * 1, 1);
        return v5;
    }
}
if (Symbol.dispose) HyperIISession.prototype[Symbol.dispose] = HyperIISession.prototype.free;
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg___wbindgen_throw_4c88d8bf264fd984: function(arg0, arg1) {
            throw new Error(getStringFromWasm0(arg0, arg1));
        },
        __wbg_getRandomValues_8b6f1f663e6f188d: function() { return handleError(function (arg0, arg1) {
            globalThis.crypto.getRandomValues(getArrayU8FromWasm0(arg0, arg1));
        }, arguments); },
        __wbg_new_cd4348290afae586: function() {
            const ret = new Object();
            return ret;
        },
        __wbg_set_2793479888329cb6: function() { return handleError(function (arg0, arg1, arg2) {
            const ret = Reflect.set(arg0, arg1, arg2);
            return ret;
        }, arguments); },
        __wbindgen_generic_0000000000000001: function(arg0) {
            // Cast intrinsic for `F64 -> Externref`.
            const ret = arg0;
            return ret;
        },
        __wbindgen_generic_0000000000000002: function(arg0, arg1) {
            // Cast intrinsic for `Ref(String) -> Externref`.
            const ret = getStringFromWasm0(arg0, arg1);
            return ret;
        },
        __wbindgen_init_externref_table: function() {
            const table = wasm.__wbindgen_externrefs;
            table.set(0, undefined);
            table.set(1024, undefined);
            table.set(1025, null);
            table.set(1026, true);
            table.set(1027, false);
        },
    };
    return {
        __proto__: null,
        "./hyperii_wasm_bg.js": import0,
    };
}

const HyperIISessionFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_hyperiisession_free(ptr, 1));

function addToExternrefTable0(obj) {
    const idx = wasm.__externref_table_alloc();
    wasm.__wbindgen_externrefs.set(idx, obj);
    return idx;
}

function getArrayU8FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
}

function getStringFromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return decodeText(getUint8ArrayMemory0().subarray(ptr, ptr + len));
}

let cachedUint32ArrayMemory0 = null;
function getUint32ArrayMemory0() {
    if (cachedUint32ArrayMemory0 === null || cachedUint32ArrayMemory0.byteLength === 0) {
        cachedUint32ArrayMemory0 = new Uint32Array(wasm.memory.buffer);
    }
    return cachedUint32ArrayMemory0;
}

let cachedUint8ArrayMemory0 = null;
function getUint8ArrayMemory0() {
    if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
        cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
    }
    return cachedUint8ArrayMemory0;
}

function handleError(f, args) {
    try {
        return f.apply(this, args);
    } catch (e) {
        const idx = addToExternrefTable0(e);
        wasm.__wbindgen_exn_store(idx);
    }
}

function passArray32ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 4, 4) >>> 0;
    getUint32ArrayMemory0().set(arg, ptr / 4);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

function passArray8ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 1, 1) >>> 0;
    getUint8ArrayMemory0().set(arg, ptr / 1);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

function passStringToWasm0(arg, malloc, realloc) {
    if (realloc === undefined) {
        const buf = cachedTextEncoder.encode(arg);
        const ptr = malloc(buf.length, 1) >>> 0;
        getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
        WASM_VECTOR_LEN = buf.length;
        return ptr;
    }

    let len = arg.length;
    let ptr = malloc(len, 1) >>> 0;

    const mem = getUint8ArrayMemory0();

    let offset = 0;

    for (; offset < len; offset++) {
        const code = arg.charCodeAt(offset);
        if (code > 0x7F) break;
        mem[ptr + offset] = code;
    }
    if (offset !== len) {
        if (offset !== 0) {
            arg = arg.slice(offset);
        }
        ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
        const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
        const ret = cachedTextEncoder.encodeInto(arg, view);

        offset += ret.written;
        ptr = realloc(ptr, len, offset, 1) >>> 0;
    }

    WASM_VECTOR_LEN = offset;
    return ptr;
}

function takeFromExternrefTable0(idx) {
    const value = wasm.__wbindgen_externrefs.get(idx);
    wasm.__externref_table_dealloc(idx);
    return value;
}

let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
cachedTextDecoder.decode();
const MAX_SAFARI_DECODE_BYTES = 2146435072;
let numBytesDecoded = 0;
function decodeText(bytes) {
    numBytesDecoded += bytes.length;
    if (numBytesDecoded >= MAX_SAFARI_DECODE_BYTES) {
        cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
        cachedTextDecoder.decode();
        numBytesDecoded = bytes.length;
    }
    return cachedTextDecoder.decode(bytes);
}

const cachedTextEncoder = new TextEncoder();

if (!('encodeInto' in cachedTextEncoder)) {
    cachedTextEncoder.encodeInto = function (arg, view) {
        const buf = cachedTextEncoder.encode(arg);
        view.set(buf);
        return {
            read: arg.length,
            written: buf.length
        };
    };
}

let WASM_VECTOR_LEN = 0;

let wasmModule, wasmInstance, wasm;
function __wbg_finalize_init(instance, module) {
    wasmInstance = instance;
    wasm = instance.exports;
    wasmModule = module;
    cachedUint32ArrayMemory0 = null;
    cachedUint8ArrayMemory0 = null;
    wasm.__wbindgen_start();
    return wasm;
}

async function __wbg_load(module, imports) {
    if (typeof Response === 'function' && module instanceof Response) {
        if (!module.ok) {
            throw new Error(`failed to fetch Wasm: ${module.status} ${module.statusText} fetching '${module.url}'`);
        }

        if (typeof WebAssembly.instantiateStreaming === 'function') {
            try {
                return await WebAssembly.instantiateStreaming(module, imports);
            } catch (e) {
                const validResponse = expectedResponseType(module.type);

                if (validResponse && module.headers.get('Content-Type') !== 'application/wasm') {
                    console.warn("`WebAssembly.instantiateStreaming` failed because your server does not serve Wasm with `application/wasm` MIME type. Falling back to `WebAssembly.instantiate` which is slower. Original error:\n", e);

                } else { throw e; }
            }
        }

        const bytes = await module.arrayBuffer();
        return await WebAssembly.instantiate(bytes, imports);
    } else {
        const instance = await WebAssembly.instantiate(module, imports);

        if (instance instanceof WebAssembly.Instance) {
            return { instance, module };
        } else {
            return instance;
        }
    }

    function expectedResponseType(type) {
        switch (type) {
            case 'basic': case 'cors': case 'default': return true;
        }
        return false;
    }
}

function initSync(module) {
    if (wasm !== undefined) return wasm;


    if (module !== undefined) {
        if (Object.getPrototypeOf(module) === Object.prototype) {
            ({module} = module)
        } else {
            console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
        }
    }

    const imports = __wbg_get_imports();
    if (!(module instanceof WebAssembly.Module)) {
        module = new WebAssembly.Module(module);
    }
    const instance = new WebAssembly.Instance(module, imports);
    return __wbg_finalize_init(instance, module);
}

let __wbg_init_promise;
async function __wbg_init(module_or_path) {
    if (wasm !== undefined) return wasm;
    if (__wbg_init_promise === undefined) {
        __wbg_init_promise = __wbg_init_once(module_or_path);
        __wbg_init_promise.catch(() => { __wbg_init_promise = undefined; });
    }
    return __wbg_init_promise;
}

async function __wbg_init_once(module_or_path) {

    if (module_or_path !== undefined) {
        if (Object.getPrototypeOf(module_or_path) === Object.prototype) {
            ({module_or_path} = module_or_path)
        } else {
            console.warn('using deprecated parameters for the initialization function; pass a single object instead')
        }
    }

    if (module_or_path === undefined) {
        module_or_path = new URL('hyperii_wasm_bg.wasm', import.meta.url);
    }
    const imports = __wbg_get_imports();

    if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
        module_or_path = fetch(module_or_path);
    }

    const { instance, module } = await __wbg_load(await module_or_path, imports);

    return __wbg_finalize_init(instance, module);
}

export { initSync, __wbg_init as default };
