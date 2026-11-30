#![allow(clippy::not_unsafe_ptr_arg_deref)]
//! # `hyperii-ffi` — Normative C-ABI (`hyperii_v3.h`) & Lock-Free Atomic Slab Buffer
//!
//! Implements Chapter 10 & Appendix C.2 of the HyperII v3.0 Master Specification:
//! - **`LockFreeSlabPool` & `hyperii_arc_buf_t` (`ADR-312`):** Wait-free/lock-free Treiber-stack
//!   slab allocator decoupled from `hyperii_conn_t`'s lifetime (`Send + Sync`)
//! - **1-Argument `hyperii_arc_buf_release` & 3-Argument `hyperii_arc_buf_napi_finalizer` (`ADR-312`)**
//! - **`ConnTransactionState` Poison-Latch Guard (`ADR-313`):** Protects AEAD nonces across FFI calls
//! - **Callback-Free `hyperii_step_result_t` with Deferred `HYPERII_EVT_*` Bitmask (`ADR-314`)**

use core::cell::UnsafeCell;
use hyperii_crypto::{HgeiV3, VmGenIdRatchetGuard};
use hyperii_hnx::{ClassCreditPools, HnxShortHeaderV3, TrafficClass};
use std::collections::VecDeque;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

pub const HYPERII_ABI_VERSION: u32 = 3;

pub const HYPERII_OK: i32 = 0;
pub const HYPERII_ERR_DONE: i32 = -1;
pub const HYPERII_ERR_BUFFER_TOO_SMALL: i32 = -2;
pub const HYPERII_ERR_CRYPTO_DROP: i32 = -3;
pub const HYPERII_ERR_HANDSHAKE_FATAL: i32 = -4;
pub const HYPERII_ERR_CONGESTION: i32 = -5;
pub const HYPERII_ERR_POOL_EXHAUSTED: i32 = -6;
pub const HYPERII_ERR_INVALID_FRAME: i32 = -7;
pub const HYPERII_ERR_UNAUTHORIZED: i32 = -8;
pub const HYPERII_ERR_BUDGET_EXCEEDED: i32 = -9;
pub const HYPERII_ERR_EPOCH_DESYNC: i32 = -10;
pub const HYPERII_ERR_ABI_MISMATCH: i32 = -11;
pub const HYPERII_ERR_STATE_POISONED: i32 = -99;

pub const HYPERII_EVT_NONE: u32 = 0x00;
pub const HYPERII_EVT_EGRESS_READY: u32 = 0x01;
pub const HYPERII_EVT_CONTROL_READABLE: u32 = 0x02;
pub const HYPERII_EVT_ACT_GET_READABLE: u32 = 0x04;
pub const HYPERII_EVT_FLOW_READABLE: u32 = 0x08;
pub const HYPERII_EVT_WORK_OFFLOAD: u32 = 0x10;
pub const HYPERII_EVT_TIMER_UPDATED: u32 = 0x20;
pub const HYPERII_EVT_CONN_CLOSED: u32 = 0x80;

const SLAB_SLOT_CAPACITY: usize = 2048;
const NULL_SLOT: u32 = u32::MAX;

/// Lock-Free Global/Shared Slab Pool (`Send + Sync`, outlives any `hyperii_conn_t` — `ADR-312`).
pub struct LockFreeSlabPool {
    storage: Box<[UnsafeCell<[u8; SLAB_SLOT_CAPACITY]>]>,
    next_free: Box<[AtomicU32]>,
    /// Tagged Treiber stack head: upper 32 bits = ABA generation tag, lower 32 bits = slot index.
    free_head: AtomicU64,
}

unsafe impl Send for LockFreeSlabPool {}
unsafe impl Sync for LockFreeSlabPool {}

impl LockFreeSlabPool {
    pub fn with_capacity(num_slots: u32) -> Arc<Self> {
        let mut storage = Vec::with_capacity(num_slots as usize);
        let mut next_free = Vec::with_capacity(num_slots as usize);
        for i in 0..num_slots {
            storage.push(UnsafeCell::new([0u8; SLAB_SLOT_CAPACITY]));
            let next = if i + 1 < num_slots { i + 1 } else { NULL_SLOT };
            next_free.push(AtomicU32::new(next));
        }
        Arc::new(Self {
            storage: storage.into_boxed_slice(),
            next_free: next_free.into_boxed_slice(),
            free_head: AtomicU64::new(0),
        })
    }

    /// Lock-free CAS pop from Treiber stack.
    pub fn alloc_slot(self: &Arc<Self>, payload: &[u8]) -> Option<*mut hyperii_arc_buf_t> {
        if payload.len() > SLAB_SLOT_CAPACITY {
            return None;
        }
        loop {
            let head = self.free_head.load(Ordering::Acquire);
            let idx = (head & 0xFFFF_FFFF) as u32;
            if idx == NULL_SLOT {
                return None;
            }
            let tag = (head >> 32).wrapping_add(1);
            let next = self.next_free[idx as usize].load(Ordering::Relaxed);
            let new_head = (tag << 32) | (next as u64);
            if self
                .free_head
                .compare_exchange_weak(head, new_head, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let slot_ptr = self.storage[idx as usize].get() as *mut u8;
                unsafe {
                    core::ptr::copy_nonoverlapping(payload.as_ptr(), slot_ptr, payload.len());
                }
                let handle = Box::new(hyperii_arc_buf_t {
                    pool: Arc::clone(self),
                    data_ptr: slot_ptr as *const u8,
                    data_len: payload.len(),
                    slot_idx: idx,
                    ref_count: AtomicU32::new(1),
                });
                return Some(Box::into_raw(handle));
            }
        }
    }

    /// Lock-free CAS push returning slot to Treiber stack from ANY thread (V8/JVM/Python GC safe!).
    #[inline]
    fn return_slot(&self, idx: u32) {
        loop {
            let head = self.free_head.load(Ordering::Acquire);
            let cur_head_idx = (head & 0xFFFF_FFFF) as u32;
            let tag = (head >> 32).wrapping_add(1);
            self.next_free[idx as usize].store(cur_head_idx, Ordering::Relaxed);
            let new_head = (tag << 32) | (idx as u64);
            if self
                .free_head
                .compare_exchange_weak(head, new_head, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
    }
}

/// Normative `hyperii_arc_buf_t` C-ABI Opaque Handle (`Section 10.2`).
#[allow(non_camel_case_types)]
pub struct hyperii_arc_buf_t {
    pool: Arc<LockFreeSlabPool>,
    data_ptr: *const u8,
    data_len: usize,
    slot_idx: u32,
    ref_count: AtomicU32,
}

unsafe impl Send for hyperii_arc_buf_t {}
unsafe impl Sync for hyperii_arc_buf_t {}

#[no_mangle]
pub extern "C" fn hyperii_arc_buf_ptr(buf: *const hyperii_arc_buf_t) -> *const u8 {
    if buf.is_null() {
        return core::ptr::null();
    }
    unsafe { (*buf).data_ptr }
}

#[no_mangle]
pub extern "C" fn hyperii_arc_buf_len(buf: *const hyperii_arc_buf_t) -> usize {
    if buf.is_null() {
        return 0;
    }
    unsafe { (*buf).data_len }
}

#[no_mangle]
pub extern "C" fn hyperii_arc_buf_clone(buf: *const hyperii_arc_buf_t) -> *mut hyperii_arc_buf_t {
    if buf.is_null() {
        return core::ptr::null_mut();
    }
    let b = unsafe { &*buf };
    b.ref_count.fetch_add(1, Ordering::Relaxed);
    buf as *mut hyperii_arc_buf_t
}

/// ADR-312: 1-Argument Release for C, C++, Rust, Python PyO3, C#, and Java Project Panama.
#[no_mangle]
pub extern "C" fn hyperii_arc_buf_release(buf: *mut hyperii_arc_buf_t) {
    if buf.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let b = unsafe { &*buf };
        loop {
            let cur = b.ref_count.load(Ordering::Relaxed);
            if cur == 0 {
                return;
            }
            if b.ref_count
                .compare_exchange_weak(cur, cur - 1, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                if cur == 1 {
                    core::sync::atomic::fence(Ordering::Acquire);
                    let boxed = unsafe { Box::from_raw(buf) };
                    boxed.pool.return_slot(boxed.slot_idx);
                }
                break;
            }
        }
    }));
}

/// ADR-312: Exact 3-Argument Node-API (`napi_finalize`) Trampoline for V8 External ArrayBuffers.
#[no_mangle]
pub extern "C" fn hyperii_arc_buf_napi_finalizer(
    _napi_env: *mut core::ffi::c_void,
    _finalize_data: *mut core::ffi::c_void,
    finalize_hint: *mut core::ffi::c_void,
) {
    hyperii_arc_buf_release(finalize_hint as *mut hyperii_arc_buf_t);
}

// ============================================================================
// TRANSACTIONAL POISON-LATCH & SANS-IO CONNECTION ENGINE (ADR-313, ADR-314)
// ============================================================================

pub struct ConnTransactionState {
    pub in_transaction: AtomicBool,
    pub poisoned: AtomicBool,
}

impl ConnTransactionState {
    pub const fn new() -> Self {
        Self {
            in_transaction: AtomicBool::new(false),
            poisoned: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn enter(&self) -> Result<ConnTxGuard<'_>, i32> {
        if self.poisoned.load(Ordering::Acquire) {
            return Err(HYPERII_ERR_STATE_POISONED);
        }
        if self.in_transaction.swap(true, Ordering::AcqRel) {
            self.poisoned.store(true, Ordering::Release);
            return Err(HYPERII_ERR_STATE_POISONED);
        }
        Ok(ConnTxGuard {
            state: self,
            committed: false,
        })
    }
}

impl Default for ConnTransactionState {
    fn default() -> Self {
        Self::new()
    }
}

pub struct ConnTxGuard<'a> {
    state: &'a ConnTransactionState,
    committed: bool,
}

impl<'a> ConnTxGuard<'a> {
    #[inline]
    pub fn commit(mut self) {
        self.committed = true;
        self.state.in_transaction.store(false, Ordering::Release);
    }
}

impl<'a> Drop for ConnTxGuard<'a> {
    fn drop(&mut self) {
        if !self.committed {
            self.state.poisoned.store(true, Ordering::Release);
            self.state.in_transaction.store(false, Ordering::Release);
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub struct hyperii_step_result_t {
    pub status: i32,
    pub events_mask: u32,
    pub next_timeout_mono_ns: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[allow(non_camel_case_types)]
pub struct hyperii_path_endpoint_t {
    pub struct_size: u32,
    pub path_id: u32,
    pub substrate_type: u8,
    pub is_reliable_carrier: u8,
    pub addr_len: u8,
    pub ecn_codepoint: u8,
    pub port_or_psm: u16,
    pub addr_bytes: [u8; 32],
}

#[repr(C)]
#[allow(non_camel_case_types)]
pub struct hyperii_pkt_iov_t {
    pub base: *mut u8,
    pub len: usize,
    pub capacity: usize,
    pub local_ep: hyperii_path_endpoint_t,
    pub remote_ep: hyperii_path_endpoint_t,
    pub rx_mono_ns: u64,
}

#[allow(non_camel_case_types)]
pub struct hyperii_config_t {
    pub abi_version: u32,
    pub slab_pool: Arc<LockFreeSlabPool>,
}

#[allow(non_camel_case_types)]
pub struct hyperii_conn_t {
    pub local_hgei: HgeiV3,
    pub peer_hgei: HgeiV3,
    pub is_server: bool,
    pub tx_state: ConnTransactionState,
    pub vm_guard: VmGenIdRatchetGuard,
    pub cpcp: ClassCreditPools,
    pub slab_pool: Arc<LockFreeSlabPool>,
    pub inbound_zc_queue: VecDeque<*mut hyperii_arc_buf_t>,
    pub outbound_queue: VecDeque<Vec<u8>>,
    pub next_tx_pn: u32,
}

#[no_mangle]
pub extern "C" fn hyperii_abi_version() -> u32 {
    HYPERII_ABI_VERSION
}

#[no_mangle]
pub extern "C" fn hyperii_config_new(abi_version: u32) -> *mut hyperii_config_t {
    if abi_version != HYPERII_ABI_VERSION {
        return core::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        Box::into_raw(Box::new(hyperii_config_t {
            abi_version,
            slab_pool: LockFreeSlabPool::with_capacity(256),
        }))
    }))
    .unwrap_or(core::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn hyperii_config_free(cfg: *mut hyperii_config_t) {
    if !cfg.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
            drop(Box::from_raw(cfg));
        }));
    }
}

#[no_mangle]
pub extern "C" fn hyperii_conn_new(
    cfg: *const hyperii_config_t,
    local_hgei_32b: *const u8,
    peer_hgei_32b: *const u8,
    is_server: bool,
) -> *mut hyperii_conn_t {
    if cfg.is_null() || local_hgei_32b.is_null() || peer_hgei_32b.is_null() {
        return core::ptr::null_mut();
    }
    catch_unwind(AssertUnwindSafe(|| {
        let cfg_ref = unsafe { &*cfg };
        let mut loc = [0u8; 32];
        let mut peer = [0u8; 32];
        unsafe {
            core::ptr::copy_nonoverlapping(local_hgei_32b, loc.as_mut_ptr(), 32);
            core::ptr::copy_nonoverlapping(peer_hgei_32b, peer.as_mut_ptr(), 32);
        }
        Box::into_raw(Box::new(hyperii_conn_t {
            local_hgei: HgeiV3(loc),
            peer_hgei: HgeiV3(peer),
            is_server,
            tx_state: ConnTransactionState::new(),
            vm_guard: VmGenIdRatchetGuard::new(1, [0x33u8; 32]),
            cpcp: ClassCreditPools::new_standard(),
            slab_pool: Arc::clone(&cfg_ref.slab_pool),
            inbound_zc_queue: VecDeque::new(),
            outbound_queue: VecDeque::new(),
            next_tx_pn: 1,
        }))
    }))
    .unwrap_or(core::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn hyperii_conn_free(conn: *mut hyperii_conn_t) {
    if !conn.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let mut boxed = unsafe { Box::from_raw(conn) };
            while let Some(buf_ptr) = boxed.inbound_zc_queue.pop_front() {
                hyperii_arc_buf_release(buf_ptr);
            }
        }));
    }
}

#[no_mangle]
pub extern "C" fn hyperii_conn_ingest_batch(
    conn: *mut hyperii_conn_t,
    rx_pkts: *const hyperii_pkt_iov_t,
    rx_count: usize,
    now_mono_ns: u64,
    vm_gen_counter: u64,
) -> hyperii_step_result_t {
    if conn.is_null() || (rx_count > 0 && rx_pkts.is_null()) {
        return hyperii_step_result_t {
            status: HYPERII_ERR_INVALID_FRAME,
            events_mask: HYPERII_EVT_NONE,
            next_timeout_mono_ns: now_mono_ns.saturating_add(25_000_000),
        };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = unsafe { &mut *conn };
        let guard = match c.tx_state.enter() {
            Ok(g) => g,
            Err(code) => {
                return hyperii_step_result_t {
                    status: code,
                    events_mask: HYPERII_EVT_NONE,
                    next_timeout_mono_ns: 0,
                }
            }
        };

        // ADR-303: Hardware VM-GenID snapshot rollback check
        let mut events = HYPERII_EVT_NONE;
        if c.vm_guard.check_or_reseed(vm_gen_counter, &[0x7Fu8; 32]) {
            let mut ctrl_pkt = vec![0u8; 24];
            let hdr = HnxShortHeaderV3 {
                key_phase: false,
                spin_bit: false,
                pn_byte_len: 4,
                traffic_class: TrafficClass::P0Control,
                path_id: 0,
                key_epoch_lo: 1,
                dcid: 0x4859_5045_5249_4933,
                truncated_pn: c.next_tx_pn,
            };
            c.next_tx_pn = c.next_tx_pn.wrapping_add(1);
            let mut hdr_b = [0u8; 16];
            hdr.encode(&mut hdr_b);
            ctrl_pkt[..16].copy_from_slice(&hdr_b);
            ctrl_pkt[16..24].copy_from_slice(&vm_gen_counter.to_le_bytes());
            c.outbound_queue.push_back(ctrl_pkt);
            events |= HYPERII_EVT_EGRESS_READY;
        }

        let mut processed = 0i32;
        for i in 0..rx_count {
            let iov = unsafe { &*rx_pkts.add(i) };
            if iov.len < HnxShortHeaderV3::WIRE_SIZE || iov.base.is_null() {
                continue;
            }
            let slice = unsafe { core::slice::from_raw_parts(iov.base, iov.len) };
            let mut hdr_bytes = [0u8; 16];
            hdr_bytes.copy_from_slice(&slice[..16]);
            if let Ok(hdr) = HnxShortHeaderV3::decode(&hdr_bytes) {
                let payload = &slice[16..];
                if c.cpcp.try_acquire(hdr.traffic_class, payload.len() as u64) {
                    if let Some(arc_buf) = c.slab_pool.alloc_slot(payload) {
                        c.inbound_zc_queue.push_back(arc_buf);
                        events |= match hdr.traffic_class {
                            TrafficClass::P0Control => HYPERII_EVT_CONTROL_READABLE,
                            TrafficClass::P1RealtimeRpc | TrafficClass::P2Interactive => {
                                HYPERII_EVT_ACT_GET_READABLE
                            }
                            TrafficClass::P3Bulk => HYPERII_EVT_FLOW_READABLE,
                        };
                        processed += 1;
                    }
                }
            }
        }

        guard.commit();
        hyperii_step_result_t {
            status: processed,
            events_mask: events,
            next_timeout_mono_ns: now_mono_ns.saturating_add(25_000_000),
        }
    }))
    .unwrap_or_else(|_| {
        let c = unsafe { &*conn };
        c.tx_state.poisoned.store(true, Ordering::Release);
        hyperii_step_result_t {
            status: HYPERII_ERR_STATE_POISONED,
            events_mask: HYPERII_EVT_NONE,
            next_timeout_mono_ns: 0,
        }
    })
}

/// Vectorized Batch Egress: Populates up to `tx_cap` packets from priority queues (`hyperii_v3.h`).
#[no_mangle]
pub extern "C" fn hyperii_conn_egress_batch(
    conn: *mut hyperii_conn_t,
    tx_pkts: *mut hyperii_pkt_iov_t,
    tx_cap: usize,
    out_tx_count: *mut usize,
    now_mono_ns: u64,
) -> hyperii_step_result_t {
    if conn.is_null() || out_tx_count.is_null() || (tx_cap > 0 && tx_pkts.is_null()) {
        return hyperii_step_result_t {
            status: HYPERII_ERR_INVALID_FRAME,
            events_mask: HYPERII_EVT_NONE,
            next_timeout_mono_ns: now_mono_ns.saturating_add(25_000_000),
        };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = unsafe { &mut *conn };
        let guard = match c.tx_state.enter() {
            Ok(g) => g,
            Err(code) => {
                return hyperii_step_result_t {
                    status: code,
                    events_mask: HYPERII_EVT_NONE,
                    next_timeout_mono_ns: 0,
                }
            }
        };

        unsafe {
            *out_tx_count = 0;
        }
        if c.outbound_queue.is_empty() {
            guard.commit();
            return hyperii_step_result_t {
                status: HYPERII_ERR_DONE,
                events_mask: HYPERII_EVT_NONE,
                next_timeout_mono_ns: now_mono_ns.saturating_add(25_000_000),
            };
        }

        let mut written = 0usize;
        while written < tx_cap {
            let Some(front) = c.outbound_queue.front() else {
                break;
            };
            let iov = unsafe { &mut *tx_pkts.add(written) };
            if iov.base.is_null() || iov.capacity < front.len() {
                unsafe {
                    *out_tx_count = written;
                }
                guard.commit();
                return hyperii_step_result_t {
                    status: HYPERII_ERR_BUFFER_TOO_SMALL,
                    events_mask: HYPERII_EVT_EGRESS_READY,
                    next_timeout_mono_ns: now_mono_ns.saturating_add(25_000_000),
                };
            }
            let pkt = c.outbound_queue.pop_front().unwrap();
            unsafe {
                core::ptr::copy_nonoverlapping(pkt.as_ptr(), iov.base, pkt.len());
            }
            iov.len = pkt.len();
            written += 1;
        }

        unsafe {
            *out_tx_count = written;
        }
        let rem_events = if c.outbound_queue.is_empty() {
            HYPERII_EVT_NONE
        } else {
            HYPERII_EVT_EGRESS_READY
        };
        guard.commit();
        hyperii_step_result_t {
            status: written as i32,
            events_mask: rem_events,
            next_timeout_mono_ns: now_mono_ns.saturating_add(25_000_000),
        }
    }))
    .unwrap_or_else(|_| {
        let c = unsafe { &*conn };
        c.tx_state.poisoned.store(true, Ordering::Release);
        hyperii_step_result_t {
            status: HYPERII_ERR_STATE_POISONED,
            events_mask: HYPERII_EVT_NONE,
            next_timeout_mono_ns: 0,
        }
    })
}

/// Monotonic timeout tick handler (`hyperii_v3.h`).
#[no_mangle]
pub extern "C" fn hyperii_conn_on_timeout(
    conn: *mut hyperii_conn_t,
    now_mono_ns: u64,
) -> hyperii_step_result_t {
    if conn.is_null() {
        return hyperii_step_result_t {
            status: HYPERII_ERR_INVALID_FRAME,
            events_mask: HYPERII_EVT_NONE,
            next_timeout_mono_ns: now_mono_ns.saturating_add(25_000_000),
        };
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = unsafe { &mut *conn };
        let guard = match c.tx_state.enter() {
            Ok(g) => g,
            Err(code) => {
                return hyperii_step_result_t {
                    status: code,
                    events_mask: HYPERII_EVT_NONE,
                    next_timeout_mono_ns: 0,
                }
            }
        };

        let mut keepalive = vec![0u8; 20];
        let hdr = HnxShortHeaderV3 {
            key_phase: false,
            spin_bit: false,
            pn_byte_len: 4,
            traffic_class: TrafficClass::P0Control,
            path_id: 0,
            key_epoch_lo: 0,
            dcid: 0x4859_5045_5249_4933,
            truncated_pn: c.next_tx_pn,
        };
        c.next_tx_pn = c.next_tx_pn.wrapping_add(1);
        let mut hdr_b = [0u8; 16];
        hdr.encode(&mut hdr_b);
        keepalive[..16].copy_from_slice(&hdr_b);
        keepalive[16..20].copy_from_slice(b"PING");
        c.outbound_queue.push_back(keepalive);

        guard.commit();
        hyperii_step_result_t {
            status: HYPERII_OK,
            events_mask: HYPERII_EVT_TIMER_UPDATED | HYPERII_EVT_EGRESS_READY,
            next_timeout_mono_ns: now_mono_ns.saturating_add(25_000_000),
        }
    }))
    .unwrap_or_else(|_| {
        let c = unsafe { &*conn };
        c.tx_state.poisoned.store(true, Ordering::Release);
        hyperii_step_result_t {
            status: HYPERII_ERR_STATE_POISONED,
            events_mask: HYPERII_EVT_NONE,
            next_timeout_mono_ns: 0,
        }
    })
}

#[no_mangle]
pub extern "C" fn hyperii_channel_pop_zc(
    conn: *mut hyperii_conn_t,
    _channel_id: u64,
    out_buf: *mut *mut hyperii_arc_buf_t,
    out_fin: *mut bool,
) -> i32 {
    if conn.is_null() || out_buf.is_null() {
        return HYPERII_ERR_INVALID_FRAME;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let c = unsafe { &mut *conn };
        if c.tx_state.poisoned.load(Ordering::Acquire) {
            return HYPERII_ERR_STATE_POISONED;
        }
        match c.inbound_zc_queue.pop_front() {
            Some(buf_ptr) => {
                unsafe {
                    *out_buf = buf_ptr;
                    if !out_fin.is_null() {
                        *out_fin = false;
                    }
                }
                HYPERII_OK
            }
            None => HYPERII_ERR_DONE,
        }
    }))
    .unwrap_or(HYPERII_ERR_STATE_POISONED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_arc_buf_outlives_conn_and_3arg_napi_finalizer_adr312() {
        let cfg = hyperii_config_new(HYPERII_ABI_VERSION);
        assert!(!cfg.is_null());
        let local = [0x01u8; 32];
        let peer = [0x02u8; 32];
        let conn = hyperii_conn_new(cfg, local.as_ptr(), peer.as_ptr(), true);
        assert!(!conn.is_null());

        // Build a valid 16B HNX Short Header + 12B payload packet
        let hdr = HnxShortHeaderV3 {
            key_phase: false,
            spin_bit: false,
            pn_byte_len: 4,
            traffic_class: TrafficClass::P1RealtimeRpc,
            path_id: 1,
            key_epoch_lo: 0,
            dcid: 0x1122334455667788,
            truncated_pn: 1,
        };
        let mut pkt = vec![0u8; 28];
        let mut hdr_b = [0u8; 16];
        hdr.encode(&mut hdr_b);
        pkt[..16].copy_from_slice(&hdr_b);
        pkt[16..28].copy_from_slice(b"HelloHyperII");

        let ep = hyperii_path_endpoint_t {
            struct_size: core::mem::size_of::<hyperii_path_endpoint_t>() as u32,
            path_id: 1,
            substrate_type: 1,
            is_reliable_carrier: 0,
            addr_len: 4,
            ecn_codepoint: 0,
            port_or_psm: 4433,
            addr_bytes: [0u8; 32],
        };
        let iov = hyperii_pkt_iov_t {
            base: pkt.as_mut_ptr(),
            len: pkt.len(),
            capacity: pkt.len(),
            local_ep: ep,
            remote_ep: ep,
            rx_mono_ns: 1_000,
        };

        let step = hyperii_conn_ingest_batch(conn, &iov, 1, 1_000, 1);
        assert_eq!(step.status, 1);
        assert_ne!(step.events_mask & HYPERII_EVT_ACT_GET_READABLE, 0);

        let mut zc_buf: *mut hyperii_arc_buf_t = core::ptr::null_mut();
        let mut fin = false;
        assert_eq!(
            hyperii_channel_pop_zc(conn, 0, &mut zc_buf, &mut fin),
            HYPERII_OK
        );
        assert!(!zc_buf.is_null());

        // CRITICAL-312 Proof: Free `conn` and `cfg` BEFORE freeing `zc_buf`!
        hyperii_conn_free(conn);
        hyperii_config_free(cfg);

        // `zc_buf` is STILL 100% valid because `LockFreeSlabPool` is `Arc`-backed!
        let len = hyperii_arc_buf_len(zc_buf);
        let ptr = hyperii_arc_buf_ptr(zc_buf);
        let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
        assert_eq!(slice, b"HelloHyperII");

        // Now free via the exact 3-argument N-API finalizer trampoline
        hyperii_arc_buf_napi_finalizer(
            core::ptr::null_mut(),
            ptr as *mut core::ffi::c_void,
            zc_buf as *mut core::ffi::c_void,
        );
    }
}
