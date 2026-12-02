/**
 * Real-Time Editorial Event Subscription — Multiplexed over Encrypted HyperII P1 Frames.
 *
 * Completely eliminates the legacy plaintext WebSocket client; all `POST_PUBLISHED`,
 * `POST_UPDATED`, `POST_DELETED`, and `PRESENCE_UPDATED` pushes arrive over the active
 * `X-Wing` + `ChaCha20-Poly1305` HyperII tunnel (`OP_LIVE_EVENT = 200`).
 */

import type { RealtimeMessage } from '../types/models';
import { hyperiiTunnel } from './hyperiiTunnel';

export function subscribeRealtime(handlers: {
  onStatusChange: (connected: boolean) => void;
  onMessage: (msg: RealtimeMessage) => void;
}): () => void {
  return hyperiiTunnel.subscribeLiveEvents(handlers);
}
