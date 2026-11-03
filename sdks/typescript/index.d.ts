export declare const TrafficClass: {
  readonly P0Control: 0;
  readonly P1RealtimeRpc: 1;
  readonly P2Interactive: 2;
  readonly P3BulkFlow: 3;
};

export interface HnxShortHeaderOptions {
  keyPhase?: boolean;
  spinBit?: boolean;
  pnByteLen?: 1 | 2 | 4;
  trafficClass?: number;
  pathId?: number;
  keyEpochLo?: number;
  dcid?: bigint;
  truncatedPn?: number;
}

export declare class HnxShortHeaderV3 {
  keyPhase: boolean;
  spinBit: boolean;
  pnByteLen: number;
  trafficClass: number;
  pathId: number;
  keyEpochLo: number;
  dcid: bigint;
  truncatedPn: number;
  constructor(opts: HnxShortHeaderOptions);
  encode(): Uint8Array;
  static decode(bytes: Uint8Array): HnxShortHeaderV3;
}

export declare class HesArenaVerifier {
  highWaterMark: number;
  constructor(bytes: Uint8Array, fixedSectionEnd: number, maxDepth?: number);
  resolveForwardSlice(ptrFieldOffset: number, rawPtrWord: bigint): Uint8Array;
}

export declare class HesStructView {
  presenceMask: bigint;
  constructor(bytes: Uint8Array, slotCount: number);
  isFieldPresent(fieldIdx: number): boolean;
  getU64(fieldIdx: number, byteOffset: number): bigint | null;
}

export declare class Tainted<T = string> {
  constructor(rawUntrustedInput: T);
  sanitizeStrictAlphanumericId(maxLen?: number): string;
}
