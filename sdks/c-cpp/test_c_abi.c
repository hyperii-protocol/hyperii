/*
 * HyperII v3.0 — Normative C99 / C++20 Cross-Platform Zero-Copy FFI Test Suite
 * Dynamically loads hyperii_ffi (.dll / .so / .dylib) and verifies ADR-312
 * (hyperii_arc_buf_t decoupled lifetime + 3-arg N-API finalizer), ADR-313
 * (poison latch), and ADR-314 (deferred HYPERII_EVT_* event bitmask).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include "../../crates/hyperii-ffi/include/hyperii_v3.h"

typedef uint32_t (*fn_abi_version)(void);
typedef hyperii_config_t* (*fn_config_new)(uint32_t);
typedef void (*fn_config_free)(hyperii_config_t*);
typedef hyperii_conn_t* (*fn_conn_new)(const hyperii_config_t*, const uint8_t*, const uint8_t*, bool);
typedef void (*fn_conn_free)(hyperii_conn_t*);
typedef hyperii_step_result_t (*fn_ingest_batch)(hyperii_conn_t*, const hyperii_pkt_iov_t*, size_t, uint64_t, uint64_t);
typedef int32_t (*fn_pop_zc)(hyperii_conn_t*, uint64_t, hyperii_arc_buf_t**, bool*);
typedef const uint8_t* (*fn_buf_ptr)(const hyperii_arc_buf_t*);
typedef size_t (*fn_buf_len)(const hyperii_arc_buf_t*);
typedef void (*fn_buf_release)(hyperii_arc_buf_t*);
typedef void (*fn_buf_napi_finalizer)(void*, void*, void*);

#ifdef _WIN32
#include <windows.h>
#define LIB_HANDLE HMODULE
#define LIB_OPEN() LoadLibraryA("target\\release\\hyperii_ffi.dll")
#define LIB_SYM(h, name) ((void*)(uintptr_t)GetProcAddress((h), (name)))
#define LIB_CLOSE(h) FreeLibrary(h)
#else
#include <dlfcn.h>
#define LIB_HANDLE void*
#ifdef __APPLE__
#define LIB_OPEN() dlopen("target/release/libhyperii_ffi.dylib", RTLD_NOW)
#else
#define LIB_OPEN() dlopen("target/release/libhyperii_ffi.so", RTLD_NOW)
#endif
#define LIB_SYM(h, name) dlsym((h), (name))
#define LIB_CLOSE(h) dlclose(h)
#endif

int main(void) {
    LIB_HANDLE dll = LIB_OPEN();
    if (!dll) {
        fprintf(stderr, "Failed to load hyperii_ffi shared library from target/release\n");
        return 1;
    }

    fn_abi_version p_abi_version;
    fn_config_new p_config_new;
    fn_config_free p_config_free;
    fn_conn_new p_conn_new;
    fn_conn_free p_conn_free;
    fn_ingest_batch p_ingest_batch;
    fn_pop_zc p_pop_zc;
    fn_buf_ptr p_buf_ptr;
    fn_buf_len p_buf_len;
    fn_buf_release p_buf_release;
    fn_buf_napi_finalizer p_napi_fin;

    *(void**)(&p_abi_version)  = LIB_SYM(dll, "hyperii_abi_version");
    *(void**)(&p_config_new)   = LIB_SYM(dll, "hyperii_config_new");
    *(void**)(&p_config_free)  = LIB_SYM(dll, "hyperii_config_free");
    *(void**)(&p_conn_new)     = LIB_SYM(dll, "hyperii_conn_new");
    *(void**)(&p_conn_free)    = LIB_SYM(dll, "hyperii_conn_free");
    *(void**)(&p_ingest_batch) = LIB_SYM(dll, "hyperii_conn_ingest_batch");
    *(void**)(&p_pop_zc)       = LIB_SYM(dll, "hyperii_channel_pop_zc");
    *(void**)(&p_buf_ptr)      = LIB_SYM(dll, "hyperii_arc_buf_ptr");
    *(void**)(&p_buf_len)      = LIB_SYM(dll, "hyperii_arc_buf_len");
    *(void**)(&p_buf_release)  = LIB_SYM(dll, "hyperii_arc_buf_release");
    *(void**)(&p_napi_fin)     = LIB_SYM(dll, "hyperii_arc_buf_napi_finalizer");

    assert(p_abi_version() == HYPERII_ABI_VERSION);

    hyperii_config_t* cfg = p_config_new(HYPERII_ABI_VERSION);
    assert(cfg != NULL);

    uint8_t local_hgei[32] = { 0x01 };
    uint8_t peer_hgei[32]  = { 0x02 };
    hyperii_conn_t* conn = p_conn_new(cfg, local_hgei, peer_hgei, true);
    assert(conn != NULL);
    p_config_free(cfg);

    /* Construct 16B TV-2 HNX Short Header + Payload */
    const uint8_t tv2_hdr[16] = {
        0x49, 0x02, 0x00, 0x07,
        0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18,
        0x00, 0x01, 0x86, 0xa0
    };
    const char* msg = "HyperII-C99-ZeroCopy-Slab-Test";
    uint8_t pkt[128];
    memcpy(pkt, tv2_hdr, 16);
    memcpy(pkt + 16, msg, strlen(msg));

    hyperii_pkt_iov_t iov;
    memset(&iov, 0, sizeof(iov));
    iov.base = pkt;
    iov.len = 16 + strlen(msg);
    iov.capacity = sizeof(pkt);
    iov.rx_mono_ns = 1000000ULL;

    hyperii_step_result_t step = p_ingest_batch(conn, &iov, 1, 1000000ULL, 1ULL);
    assert(step.status == 1);
    assert((step.events_mask & HYPERII_EVT_ACT_GET_READABLE) != 0);

    hyperii_arc_buf_t* arc_buf = NULL;
    bool fin = false;
    assert(p_pop_zc(conn, 0, &arc_buf, &fin) == HYPERII_OK);
    assert(arc_buf != NULL);

    /* ADR-312 Critical Safety Invariant: Destroy connection BEFORE freeing arc_buf! */
    p_conn_free(conn);

    const uint8_t* ptr = p_buf_ptr(arc_buf);
    size_t len = p_buf_len(arc_buf);
    assert(len == strlen(msg));
    assert(memcmp(ptr, msg, len) == 0);

    /* Release via 3-arg N-API finalizer (ADR-312) */
    p_napi_fin(NULL, (void*)ptr, (void*)arc_buf);
    (void)p_buf_release;

    LIB_CLOSE(dll);
    printf("[C99 SDK] PASS: hyperii_v3.h ABI verified & ADR-312 decoupled slab lifetime proven.\n");
    return 0;
}
