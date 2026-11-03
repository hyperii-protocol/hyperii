#ifndef HYPERII_V3_H
#define HYPERII_V3_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define HYPERII_ABI_VERSION 3u

#ifdef __cplusplus
extern "C" {
#endif

typedef enum hyperii_status {
    HYPERII_OK                     =   0,
    HYPERII_ERR_DONE               =  -1, /* No more packets or frames ready               */
    HYPERII_ERR_BUFFER_TOO_SMALL   =  -2, /* Output buffer capacity insufficient           */
    HYPERII_ERR_CRYPTO_DROP        =  -3, /* Datagram AEAD failed (dropped, non-fatal!)    */
    HYPERII_ERR_HANDSHAKE_FATAL    =  -4, /* Handshake or KEL identity verification failed */
    HYPERII_ERR_CONGESTION         =  -5, /* Path congestion window full                   */
    HYPERII_ERR_POOL_EXHAUSTED     =  -6, /* Class-Partitioned Credit Pool (CPCP) full     */
    HYPERII_ERR_INVALID_FRAME      =  -7, /* Monotonic-forward bounds or BADP violation    */
    HYPERII_ERR_UNAUTHORIZED       =  -8, /* HCAP capability token invalid or CCBF-revoked */
    HYPERII_ERR_BUDGET_EXCEEDED    =  -9, /* Monotonic relative microsecond budget expired */
    HYPERII_ERR_EPOCH_DESYNC       = -10, /* VM-GenID change or snapshot rollback detected */
    HYPERII_ERR_ABI_MISMATCH       = -11, /* Host SDK and Rust Core ABI version mismatch   */
    HYPERII_ERR_STATE_POISONED     = -99  /* Connection latched after internal fault       */
} hyperii_status_t;

/* Deferred Post-Unlock Event Bitmask (Eliminates re-entrant callback deadlocks — ADR-314) */
#define HYPERII_EVT_NONE             0x00u
#define HYPERII_EVT_EGRESS_READY     0x01u /* Outgoing packets ready for egress_batch      */
#define HYPERII_EVT_CONTROL_READABLE 0x02u /* Urgent control / cancel / receipt ready      */
#define HYPERII_EVT_ACT_GET_READABLE 0x04u /* Interactive ACT/GET/WATCH message ready      */
#define HYPERII_EVT_FLOW_READABLE    0x08u /* Bulk FLOW / SIGNAL / BLOB / SYNC ready       */
#define HYPERII_EVT_WORK_OFFLOAD     0x10u /* Heavy PQ KEM / signature item queued         */
#define HYPERII_EVT_TIMER_UPDATED    0x20u /* Next timeout deadline changed                */
#define HYPERII_EVT_CONN_CLOSED      0x80u /* Session cleanly terminated                   */

typedef struct hyperii_config  hyperii_config_t;
typedef struct hyperii_conn    hyperii_conn_t;
typedef struct hyperii_arc_buf hyperii_arc_buf_t; /* Atomic Send+Sync refcounted slab buffer */

typedef struct hyperii_step_result {
    int32_t  status;               /* hyperii_status_t or count of processed packets */
    uint32_t events_mask;          /* Bitmask of HYPERII_EVT_* flags                 */
    uint64_t next_timeout_mono_ns; /* CLOCK_MONOTONIC deadline for next timer tick   */
} hyperii_step_result_t;

typedef struct hyperii_path_endpoint {
    uint32_t struct_size;          /* Must be sizeof(hyperii_path_endpoint_t)        */
    uint32_t path_id;              /* Distinct PathID -> separate Packet Number Space*/
    uint8_t  substrate_type;       /* 1=UDP, 2=MASQUE, 3=STREAM, 4=WEBTRANS, 8=BLE   */
    uint8_t  is_reliable_carrier;  /* 1 if carrier guarantees ordered delivery       */
    uint8_t  addr_len;
    uint8_t  ecn_codepoint;
    uint16_t port_or_psm;
    uint8_t  addr_bytes[32];
} hyperii_path_endpoint_t;

typedef struct hyperii_pkt_iov {
    uint8_t*                base;
    size_t                  len;
    size_t                  capacity;
    hyperii_path_endpoint_t local_ep;
    hyperii_path_endpoint_t remote_ep;
    uint64_t                rx_mono_ns; /* Monotonic hardware clock (immune to NTP)  */
} hyperii_pkt_iov_t;

uint32_t          hyperii_abi_version(void);
hyperii_config_t* hyperii_config_new(uint32_t abi_version);
void              hyperii_config_free(hyperii_config_t* cfg);

hyperii_conn_t* hyperii_conn_new(
    const hyperii_config_t* cfg,
    const uint8_t*          local_hgei_32b,
    const uint8_t*          peer_hgei_32b,
    bool                    is_server
);
void hyperii_conn_free(hyperii_conn_t* conn);

/* Vectorized Batch Ingress: Amortizes FFI boundary cost below 0.2 ns/packet */
hyperii_step_result_t hyperii_conn_ingest_batch(
    hyperii_conn_t*          conn,
    const hyperii_pkt_iov_t* rx_pkts,
    size_t                   rx_count,
    uint64_t                 now_mono_ns,
    uint64_t                 vm_gen_counter /* Hardware VM-GenID snapshot rollback guard */
);

/* Vectorized Batch Egress: Populates up to tx_cap packets from CPCP priority queues */
hyperii_step_result_t hyperii_conn_egress_batch(
    hyperii_conn_t*    conn,
    hyperii_pkt_iov_t* tx_pkts,
    size_t             tx_cap,
    size_t*            out_tx_count,
    uint64_t           now_mono_ns
);

hyperii_step_result_t hyperii_conn_on_timeout(hyperii_conn_t* conn, uint64_t now_mono_ns);

/* Safe Zero-Copy Payload Access via Atomic Slab Buffer (Independent of conn lifetime!) */
int32_t            hyperii_channel_pop_zc(hyperii_conn_t* conn, uint64_t channel_id, hyperii_arc_buf_t** out_buf, bool* out_fin);
const uint8_t*     hyperii_arc_buf_ptr(const hyperii_arc_buf_t* buf);
size_t             hyperii_arc_buf_len(const hyperii_arc_buf_t* buf);
hyperii_arc_buf_t* hyperii_arc_buf_clone(const hyperii_arc_buf_t* buf);
void               hyperii_arc_buf_release(hyperii_arc_buf_t* buf);
void               hyperii_arc_buf_napi_finalizer(void* napi_env, void* finalize_data, void* finalize_hint);

#ifdef __cplusplus
}
#endif
#endif /* HYPERII_V3_H */
