// bytes.ts — Writer / Reader: little-endian, length-prefixed, strict (no trailing bytes) · hex · utf8 · concat · eq (LEASE_SPEC §3)

export const utf8 = (s: string) => new TextEncoder().encode(s);
export const hex = (u: Uint8Array) => Buffer.from(u).toString("hex");
export const unhex = (s: string) => {
  if (!/^(?:[0-9a-f]{2})*$/.test(s)) throw new Error("bad hex");
  return new Uint8Array(Buffer.from(s, "hex"));
};
export const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
export const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);
export const u16le = (n: number) => new Uint8Array([n & 255, (n >>> 8) & 255]);

/** Constant-time comparison for MACs and proofs. */
export function timingEq(a: Uint8Array, b: Uint8Array) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

const MAX_U64 = Number.MAX_SAFE_INTEGER; // timestamps: 2^53 − 1 is enough (LEASE_SPEC §3)

export class Writer {
  private parts: Uint8Array[] = [];
  raw(b: Uint8Array) { this.parts.push(b); return this; }
  u8(n: number) { int(n, 0xff); return this.raw(new Uint8Array([n])); }
  u16(n: number) { int(n, 0xffff); return this.raw(u16le(n)); }
  u32(n: number) { int(n, 0xffffffff); const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return this.raw(b); }
  u64(n: number) {
    if (!Number.isSafeInteger(n) || n < 0) throw new Error("u64 out of range");
    const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return this.raw(b);
  }
  fixed(b: Uint8Array, len: number) { if (b.length !== len) throw new Error(`expected ${len} bytes`); return this.raw(b); }
  bytes8(b: Uint8Array) { return this.u8(b.length).raw(b); }
  bytes16(b: Uint8Array) { return this.u16(b.length).raw(b); }
  done() { return concat(...this.parts); }
}

export class Reader {
  private o = 0;
  constructor(private b: Uint8Array) {}
  get offset() { return this.o; }
  take(n: number) {
    if (this.o + n > this.b.length) throw new Error("truncated");
    const s = this.b.subarray(this.o, this.o + n); this.o += n; return s;
  }
  u8() { return this.take(1)[0]!; }
  u16() { const s = this.take(2); return s[0]! | (s[1]! << 8); }
  u32() { return new DataView(this.take(4).slice().buffer).getUint32(0, true); }
  u64() {
    const v = new DataView(this.take(8).slice().buffer).getBigUint64(0, true);
    if (v > BigInt(MAX_U64)) throw new Error("u64 out of range");
    return Number(v);
  }
  bytes8() { return this.take(this.u8()); }
  bytes16() { return this.take(this.u16()); }
  end() { if (this.o !== this.b.length) throw new Error("trailing bytes"); }
}

function int(n: number, max: number) {
  if (!Number.isInteger(n) || n < 0 || n > max) throw new Error(`int out of range 0..${max}`);
}
