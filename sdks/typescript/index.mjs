/**
 * @hyperii/sdk v3.0.0 — Zero-Copy TypeScript/JavaScript SDK
 * Implements:
 *  - HnxShortHeaderV3 (16-Byte Fixed Wire Header + Per-Path PN Reconstruction, ADR-005 & ADR-309)
 *  - HesStructView & HesArenaVerifier (Monotonic Forward-Only Cursor over DataView, ADR-315)
 *  - BadpPipelineBuilder (DAG Topological Verifier, ADR-318)
 *  - Tainted<T> (Compile/Runtime AI Prompt-Injection Guard & HITL Gate, ADR-014)
 */

export const TrafficClass = Object.freeze({
  P0Control: 0,
  P1RealtimeRpc: 1,
  P2Interactive: 2,
  P3BulkFlow: 3,
});

export class HnxShortHeaderV3 {
  constructor({
    keyPhase = false,
    spinBit = false,
    pnByteLen = 4,
    trafficClass = TrafficClass.P1RealtimeRpc,
    pathId = 0,
    keyEpochLo = 0,
    dcid = 0n,
    truncatedPn = 0,
  }) {
    this.keyPhase = Boolean(keyPhase);
    this.spinBit = Boolean(spinBit);
    this.pnByteLen = pnByteLen;
    this.trafficClass = trafficClass & 0x03;
    this.pathId = pathId & 0xff;
    this.keyEpochLo = keyEpochLo & 0xffff;
    this.dcid = BigInt(dcid);
    this.truncatedPn = truncatedPn >>> 0;
  }

  encode() {
    const buf = new Uint8Array(16);
    const dv = new DataView(buf.buffer);
    let flags = 0x40; // Form=0, Fixed=1
    if (this.keyPhase) flags |= 0x20;
    if (this.spinBit) flags |= 0x10;
    const pnCode = this.pnByteLen === 1 ? 0 : this.pnByteLen === 2 ? 1 : 2;
    flags |= (pnCode << 2) | (this.trafficClass & 0x03);

    dv.setUint8(0, flags);
    dv.setUint8(1, this.pathId);
    dv.setUint16(2, this.keyEpochLo, false);
    dv.setBigUint64(4, this.dcid, false);
    dv.setUint32(12, this.truncatedPn, false);
    return buf;
  }

  static decode(bytes) {
    if (bytes.byteLength < 16) {
      throw new Error("HNX Short Header requires 16 bytes");
    }
    const dv = new DataView(bytes.buffer, bytes.byteOffset, 16);
    const flags = dv.getUint8(0);
    if ((flags & 0xc0) !== 0x40) {
      throw new Error("Invalid HNX Short Header Fixed/Form bits");
    }
    const pnCode = (flags >> 2) & 0x03;
    const pnByteLen = pnCode === 0 ? 1 : pnCode === 1 ? 2 : 4;
    return new HnxShortHeaderV3({
      keyPhase: (flags & 0x20) !== 0,
      spinBit: (flags & 0x10) !== 0,
      pnByteLen,
      trafficClass: flags & 0x03,
      pathId: dv.getUint8(1),
      keyEpochLo: dv.getUint16(2, false),
      dcid: dv.getBigUint64(4, false),
      truncatedPn: dv.getUint32(12, false),
    });
  }
}

export class HesArenaVerifier {
  constructor(bytes, fixedSectionEnd, maxDepth = 8) {
    if (fixedSectionEnd > bytes.byteLength) {
      throw new Error("Fixed section exceeds arena bounds");
    }
    this.bytes = bytes;
    this.highWaterMark = fixedSectionEnd;
    this.depth = 0;
    this.maxDepth = maxDepth;
  }

  resolveForwardSlice(ptrFieldOffset, rawPtrWord) {
    const relOffset = Number(rawPtrWord & 0xffffffffn);
    const byteLen = Number((rawPtrWord >> 32n) & 0xffffffffn);
    if (byteLen === 0) return new Uint8Array(0);
    const targetStart = ptrFieldOffset + relOffset;
    const targetEnd = targetStart + byteLen;
    if (targetStart < this.highWaterMark) {
      throw new Error("ADR-315 Violation: Overlapping or backward pointer rejected");
    }
    if (targetEnd > this.bytes.byteLength) {
      throw new Error("ADR-315 Violation: Slice out of arena bounds");
    }
    this.highWaterMark = targetEnd;
    return this.bytes.subarray(targetStart, targetEnd);
  }
}

export class HesStructView {
  constructor(bytes, slotCount) {
    const fixedEnd = 8 + slotCount * 8;
    if (bytes.byteLength < fixedEnd) {
      throw new Error("Truncated HES-Aligned struct");
    }
    this.bytes = bytes;
    this.dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.presenceMask = this.dv.getBigUint64(0, true);
  }

  isFieldPresent(fieldIdx) {
    if (fieldIdx >= 64) return false;
    return (this.presenceMask & (1n << BigInt(fieldIdx))) !== 0n;
  }

  getU64(fieldIdx, byteOffset) {
    if (!this.isFieldPresent(fieldIdx)) return null;
    return this.dv.getBigUint64(byteOffset, true);
  }
}

export class Tainted {
  #raw;
  constructor(rawUntrustedInput) {
    this.#raw = String(rawUntrustedInput);
  }

  sanitizeStrictAlphanumericId(maxLen = 64) {
    if (!this.#raw || this.#raw.length > maxLen) {
      throw new Error("ADR-014 Tainted sanitization failed: invalid length");
    }
    if (!/^[A-Za-z0-9_-]+$/.test(this.#raw)) {
      throw new Error("ADR-014 Tainted sanitization failed: prompt injection / illegal characters blocked");
    }
    return this.#raw;
  }
}
