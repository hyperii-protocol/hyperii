#![forbid(unsafe_code)]
//! Per-connection HyperII v3.0 Post-Quantum Binary Tunnel session runtime.
//!
//! Lifecycle per WebSocket carrier upgrade on `/hyperii`:
//! 1. **SERVER_HELLO (`0x01`)**: Sends fresh `dcid`, server `HgeiV3`, and 1,216B `X-Wing` public key.
//! 2. **CLIENT_HELLO (`0x02`)**: Verifies fresh transcript-bound `TransportKeyCert` Ed25519 PoP
//!    (`verify_client_hello_pop`) and strictly decapsulates the 1,120B `X-Wing` ciphertext.
//! 3. **HANDSHAKE_OK (`0x03`)**: Seals encrypted P0 welcome frame with verified client `HgeiV3` & telemetry.
//! 4. **Full-Duplex Encrypted Multiplexing**:
//!    - Writer task drains `P0 > P1 > P2 > P3` via `tokio::select! { biased; ... }` (zero HoL blocking).
//!    - Reader task opens every `0x10` binary frame via `HyperIISession::open_frame` (ChaCha20-Poly1305
//!      AEAD + 64-packet anti-replay window + `FLIP` fencing + `HES-Aligned` monotonic cursor).
//!    - Rejects any plaintext `Message::Text` injection immediately (`aead_tag_fail++`).

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::IntoResponse;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use hyperii_hnx::HnxShortHeaderV3;
use hyperii_wasm::HyperIISession;
use serde_json::json;
use tokio::sync::{mpsc, watch, Mutex};
use tracing::{error, warn};

use crate::handlers::dispatch_rpc;
use crate::models::{LiveEvent, RpcEnvelope};
use crate::security::handshake_pop::verify_client_hello_pop;
use crate::state::AppState;
use crate::transport::opcodes::{OP_LIVE_EVENT, OP_TELEMETRY_UPDATE};
use crate::transport::{
    OutboundFrame, PriorityTx, TAG_CLIENT_HELLO, TAG_HANDSHAKE_OK, TAG_SEALED_FRAME,
    TAG_SERVER_HELLO,
};

/// Axum WebSocket upgrade handler mounting `/hyperii`.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_hyperii_socket(socket, state))
}

fn encode_server_hello(dcid: u64, hgei: &str, ek: &[u8]) -> Vec<u8> {
    let hgei_bytes = hgei.as_bytes();
    let mut out = Vec::with_capacity(1 + 8 + 2 + hgei_bytes.len() + ek.len());
    out.push(TAG_SERVER_HELLO);
    out.extend_from_slice(&dcid.to_le_bytes());
    out.extend_from_slice(&(hgei_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(hgei_bytes);
    out.extend_from_slice(ek);
    out
}

async fn handle_hyperii_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut ws_sink, mut ws_stream) = socket.split();

    let dcid = state.next_dcid.fetch_add(1, Ordering::Relaxed);
    let seed = format!("standarddispatch-hyperii-v3-server-session-{dcid}");
    let mut session = HyperIISession::new(seed.as_bytes(), dcid);
    let server_ek = session.handshake_public_key();
    let session_hgei = session.local_hgei_bech32m();

    // 1. Transmit SERVER_HELLO (fresh dcid + session HGEI + 1,216B X-Wing ML-KEM-768+X25519 public key)
    let hello = encode_server_hello(dcid, &session_hgei, &server_ek);
    if ws_sink.send(Message::Binary(hello)).await.is_err() {
        return;
    }

    // 2. Receive CLIENT_HELLO & verify fresh transcript-bound Ed25519 Proof-of-Possession
    let (client_ct, verified_client) = loop {
        match ws_stream.next().await {
            Some(Ok(Message::Binary(bytes))) if bytes.first() == Some(&TAG_CLIENT_HELLO) => {
                match verify_client_hello_pop(&bytes, &server_ek, dcid) {
                    Ok(pair) => break pair,
                    Err(reason) => {
                        warn!("HANDSHAKE_POP_REJECTED dcid={dcid} reason=\"{reason}\"");
                        state.telemetry.hcap_rejected.fetch_add(1, Ordering::Relaxed);
                        state.broadcast_telemetry();
                        return;
                    }
                }
            }
            Some(Ok(Message::Ping(p))) => {
                let _ = ws_sink.send(Message::Pong(p)).await;
            }
            Some(Ok(Message::Close(_))) | None => return,
            _ => continue,
        }
    };

    // 3. Complete real X-Wing (FIPS 203 ML-KEM-768 + X25519) decapsulation & install directional keys
    if let Err(err) = session.complete_handshake(&client_ct) {
        warn!("XWING_DECAPSULATION_FAILED dcid={dcid} err=\"{err}\"");
        state.telemetry.aead_tag_fail.fetch_add(1, Ordering::Relaxed);
        state.broadcast_telemetry();
        return;
    }

    let verified_client = Arc::new(verified_client);
    let active_now = state.telemetry.active_sessions.fetch_add(1, Ordering::Relaxed) + 1;
    let _ = state.events_tx.send(LiveEvent {
        event_type: "PRESENCE_UPDATED".to_string(),
        post: None,
        post_id: None,
        published: None,
        active_clients: Some(active_now),
        timestamp: Utc::now().to_rfc3339(),
    });

    let welcome_payload = serde_json::to_vec(&json!({
        "ok": true,
        "dcid": dcid,
        "serverHgei": state.server_hgei,
        "sessionHgei": session_hgei,
        "verifiedClientHgei": verified_client.session_hgei.to_bech32m(),
        "contractSchemaId": state.contract_schema_id_hex,
        "telemetry": state.snapshot()
    }))
    .unwrap_or_default();

    let welcome_sealed = match session.seal_frame(0, 0, 0, OP_TELEMETRY_UPDATE, &welcome_payload) {
        Ok(f) => f,
        Err(e) => {
            error!("Failed to seal HANDSHAKE_OK welcome frame: {e}");
            state.telemetry.active_sessions.fetch_sub(1, Ordering::Relaxed);
            return;
        }
    };
    let _ = session.ack_cpcp_credits(0, (16 + 24 + ((welcome_payload.len() + 7) & !7)) as u64);
    state.telemetry.total_frames_sealed.fetch_add(1, Ordering::Relaxed);

    let mut ok_msg = Vec::with_capacity(1 + welcome_sealed.len());
    ok_msg.push(TAG_HANDSHAKE_OK);
    ok_msg.extend_from_slice(&welcome_sealed);
    if ws_sink.send(Message::Binary(ok_msg)).await.is_err() {
        state.telemetry.active_sessions.fetch_sub(1, Ordering::Relaxed);
        return;
    }
    state.broadcast_telemetry();

    let session = Arc::new(Mutex::new(session));
    let verified_pns = Arc::new(Mutex::new(HashSet::<u32>::new()));

    // 4-Pool CPCP Strict-Priority Channels (P0 Control > P1 Realtime > P2 Interactive > P3 Bulk)
    let (p0_tx, mut p0_rx) = mpsc::channel::<OutboundFrame>(64);
    let (p1_tx, mut p1_rx) = mpsc::channel::<OutboundFrame>(128);
    let (p2_tx, mut p2_rx) = mpsc::channel::<OutboundFrame>(128);
    let (p3_tx, mut p3_rx) = mpsc::channel::<OutboundFrame>(4);

    let priority_tx = PriorityTx {
        p0: p0_tx,
        p1: p1_tx,
        p2: p2_tx,
        p3: p3_tx,
    };

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    // Writer Task: Biased priority scheduler guarantees P0/P1 preempt P3 50 MiB bulk streams
    let writer_session = Arc::clone(&session);
    let writer_state = Arc::clone(&state);
    let writer_handle = tokio::spawn(async move {
        loop {
            let next_frame = tokio::select! {
                biased;
                _ = shutdown_rx.changed() => None,
                Some(f) = p0_rx.recv() => Some(f),
                Some(f) = p1_rx.recv() => Some(f),
                Some(f) = p2_rx.recv() => Some(f),
                Some(f) = p3_rx.recv() => Some(f),
                else => None,
            };

            let Some(frame) = next_frame else {
                break;
            };

            let wire_packet = {
                let mut sess = writer_session.lock().await;
                let padded_hes = (24 + frame.payload.len() + 7) & !7;
                let credit_bytes = (16 + padded_hes) as u64;
                let res = sess.seal_frame(frame.traffic_class, 0, 0, frame.op_id, &frame.payload);
                if res.is_ok() {
                    let _ = sess.ack_cpcp_credits(frame.traffic_class, credit_bytes);
                }
                res
            };

            match wire_packet {
                Ok(sealed) => {
                    writer_state
                        .telemetry
                        .total_frames_sealed
                        .fetch_add(1, Ordering::Relaxed);
                    let mut out = Vec::with_capacity(1 + sealed.len());
                    out.push(TAG_SEALED_FRAME);
                    out.extend_from_slice(&sealed);
                    if ws_sink.send(Message::Binary(out)).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    warn!("Seal frame failed (class {}): {e}", frame.traffic_class);
                }
            }
        }
    });

    // Live Editorial Event Push Forwarder (P1)
    let mut events_rx = state.events_tx.subscribe();
    let ev_tx = priority_tx.clone();
    let mut ev_shutdown = shutdown_tx.subscribe();
    let events_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = ev_shutdown.changed() => break,
                res = events_rx.recv() => {
                    if let Ok(event) = res {
                        if let Ok(bytes) = serde_json::to_vec(&event) {
                            if !ev_tx.send(1, OP_LIVE_EVENT, bytes).await {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    // Live Telemetry Push Forwarder (P0)
    let mut tel_rx = state.telemetry_tx.subscribe();
    let tel_tx = priority_tx.clone();
    let mut tel_shutdown = shutdown_tx.subscribe();
    let telemetry_handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tel_shutdown.changed() => break,
                res = tel_rx.recv() => {
                    if let Ok(snap) = res {
                        if let Ok(bytes) = serde_json::to_vec(&snap) {
                            if !tel_tx.send(0, OP_TELEMETRY_UPDATE, bytes).await {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    // Reader Loop: Authenticate every inbound binary frame via AEAD + anti-replay + FLIP + HES
    while let Some(msg) = ws_stream.next().await {
        match msg {
            Ok(Message::Binary(bytes)) => {
                if bytes.first() != Some(&TAG_SEALED_FRAME) || bytes.len() < 33 {
                    state.telemetry.aead_tag_fail.fetch_add(1, Ordering::Relaxed);
                    state.broadcast_telemetry();
                    warn!("AEAD_TAG_FAIL reason=\"Invalid or truncated binary frame\"");
                    continue;
                }
                let packet = &bytes[1..];
                let maybe_pn = if packet.len() >= 16 {
                    let mut aad = [0u8; 16];
                    aad.copy_from_slice(&packet[0..16]);
                    HnxShortHeaderV3::decode(&aad).ok().map(|h| h.truncated_pn)
                } else {
                    None
                };

                let opened = {
                    let mut sess = session.lock().await;
                    match sess.open_frame(packet) {
                        Ok(payload) => Ok((
                            payload,
                            sess.last_rx_traffic_class(),
                            sess.last_rx_op_id(),
                            sess.last_rx_flip_key(),
                            sess.last_rx_flip_status(),
                        )),
                        Err(e) => Err(e),
                    }
                };

                match opened {
                    Ok((payload, tc, op_id, flip_key, flip_status)) => {
                        if let Some(pn) = maybe_pn {
                            verified_pns.lock().await.insert(pn);
                        }
                        state
                            .telemetry
                            .total_frames_opened
                            .fetch_add(1, Ordering::Relaxed);

                        let req_env: RpcEnvelope = match serde_json::from_slice(&payload) {
                            Ok(env) => env,
                            Err(e) => {
                                warn!("Malformed decrypted RPC envelope: {e}");
                                continue;
                            }
                        };

                        let task_state = Arc::clone(&state);
                        let task_tx = priority_tx.clone();
                        let task_client = Arc::clone(&verified_client);
                        tokio::spawn(async move {
                            dispatch_rpc(
                                task_state,
                                task_tx,
                                task_client,
                                tc,
                                op_id,
                                flip_key,
                                flip_status,
                                req_env,
                            )
                            .await;
                        });
                    }
                    Err(err_msg) => {
                        let is_replay = if let Some(pn) = maybe_pn {
                            verified_pns.lock().await.contains(&pn)
                        } else {
                            false
                        };
                        if is_replay || err_msg.contains("STALE") {
                            state.telemetry.replay_dropped.fetch_add(1, Ordering::Relaxed);
                            warn!("REPLAY_DROPPED dcid={dcid} reason=\"{err_msg}\"");
                        } else {
                            state.telemetry.aead_tag_fail.fetch_add(1, Ordering::Relaxed);
                            warn!("AEAD_TAG_FAIL dcid={dcid} reason=\"{err_msg}\"");
                        }
                        state.broadcast_telemetry();
                    }
                }
            }
            Ok(Message::Text(_)) => {
                // Reject raw plaintext JSON injection on the encrypted HyperII binary tunnel
                state.telemetry.aead_tag_fail.fetch_add(1, Ordering::Relaxed);
                state.broadcast_telemetry();
                warn!("AEAD_TAG_FAIL dcid={dcid} reason=\"Plaintext text frame rejected on binary tunnel\"");
            }
            Ok(Message::Close(_)) => break,
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {}
            Err(_) => break,
        }
    }

    let _ = shutdown_tx.send(true);
    events_handle.abort();
    telemetry_handle.abort();
    writer_handle.abort();

    let remaining = state
        .telemetry
        .active_sessions
        .fetch_sub(1, Ordering::Relaxed)
        .saturating_sub(1);
    let _ = state.events_tx.send(LiveEvent {
        event_type: "PRESENCE_UPDATED".to_string(),
        post: None,
        post_id: None,
        published: None,
        active_clients: Some(remaining),
        timestamp: Utc::now().to_rfc3339(),
    });
    state.broadcast_telemetry();
}
