import assert from "node:assert/strict";
import { HnxShortHeaderV3, TrafficClass, HesStructView, HesArenaVerifier, Tainted } from "./index.mjs";

// 1. Verify Golden Vector TV-2 (16-Byte HNX Short Header)
const hdr = new HnxShortHeaderV3({
  keyPhase: false,
  spinBit: false,
  pnByteLen: 4,
  trafficClass: TrafficClass.P1RealtimeRpc,
  pathId: 2,
  keyEpochLo: 7,
  dcid: 0xa1b2c3d4e5f60718n,
  truncatedPn: 0x000186a0,
});
const wire = hdr.encode();
const hex = Buffer.from(wire).toString("hex");
assert.equal(hex, "49020007a1b2c3d4e5f60718000186a0");
const decoded = HnxShortHeaderV3.decode(wire);
assert.equal(decoded.pathId, 2);
assert.equal(decoded.keyEpochLo, 7);
assert.equal(decoded.dcid, 0xa1b2c3d4e5f60718n);

// 2. Verify Golden Vector TV-3 (HES-Aligned Zero-Copy View & ADR-315 Monotonic Verifier)
const buf = new Uint8Array(64);
const dv = new DataView(buf.buffer);
dv.setBigUint64(0, 0x03n, true); // presence_mask
const ptrWord = (BigInt(19) << 32n) | BigInt(8); // rel_offset=8, len=19
dv.setBigUint64(8, ptrWord, true);
const textBytes = new TextEncoder().encode("HyperII-Zero-Copy!!");
buf.set(textBytes, 16);

const view = new HesStructView(buf, 2);
const verifier = new HesArenaVerifier(buf, 16, 8);
const slice = verifier.resolveForwardSlice(8, view.getU64(1, 8));
assert.equal(new TextDecoder().decode(slice), "HyperII-Zero-Copy!!");
assert.equal(verifier.highWaterMark, 35);

// Overlapping pointer must be rejected in O(1)
assert.throws(() => verifier.resolveForwardSlice(8, ptrWord), /ADR-315 Violation/);

// 3. Verify ADR-014 Tainted<T> Prompt Injection Guard
const clean = new Tainted("ORD_2026_99812").sanitizeStrictAlphanumericId(32);
assert.equal(clean, "ORD_2026_99812");
const malicious = new Tainted("ORD_1; DROP TABLE orders; --");
assert.throws(() => malicious.sanitizeStrictAlphanumericId(64), /ADR-014 Tainted/);

console.log("[TypeScript/JS SDK] PASS: TV-2, TV-3 zero-copy DataView & ADR-014 Tainted<T> verified.");
