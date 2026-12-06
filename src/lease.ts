// lease.ts — encodeBody(lease) → bytes that are signed · encodeLease(lease, sigs) → wire · decodeLease(wire) → { lease, body, sigs }
// Positional, little-endian, strict: canonical order, exact sizes, no trailing bytes (LEASE_SPEC §3).
import { Reader, Writer, eq, utf8 } from "./bytes";
import { LIMIT, MAGIC, SIZE, VERSION } from "./consts";
import type { LeaseModule, LeaseSigs } from "./crypto";

export type Lease = {
  kid: number;
  licenseId: Uint8Array;
  deviceId: Uint8Array;
  product: string;
  features: number[];
  issuedAt: number;
  expiresAt: number;
  graceS: number;
  devicePub: Uint8Array;
  modules: LeaseModule[];
  watermark: Uint8Array;
};

export function encodeBody(l: Lease): Uint8Array {
  validate(l);
  const w = new Writer().raw(MAGIC).u8(VERSION).u8(l.kid)
    .fixed(l.licenseId, SIZE.id).fixed(l.deviceId, SIZE.id)
    .bytes8(utf8(l.product)).u16(l.features.length);
  for (const f of l.features) w.u16(f);
  w.u64(l.issuedAt).u64(l.expiresAt).u32(l.graceS).bytes16(l.devicePub).u8(l.modules.length);
  for (const m of l.modules) w.u16(m.moduleId).bytes16(m.enc).bytes16(m.wrapped);
  return w.fixed(l.watermark, SIZE.id).done();
}

export function encodeLease(l: Lease, s: LeaseSigs): Uint8Array {
  // the same size rule as decode: never emit a lease we would refuse to read
  if (s.mldsa65.length !== SIZE.mldsaSig) throw new Error("mldsa sig size");
  return new Writer().raw(encodeBody(l)).fixed(s.ed25519, SIZE.edSig).bytes16(s.mldsa65).done();
}

export function decodeLease(wire: Uint8Array): { lease: Lease; body: Uint8Array; sigs: LeaseSigs } {
  const r = new Reader(wire);
  if (!eq(r.take(MAGIC.length), MAGIC)) throw new Error("magic");
  if (r.u8() !== VERSION) throw new Error("version");
  const kid = r.u8();
  const licenseId = r.take(SIZE.id).slice(), deviceId = r.take(SIZE.id).slice();
  const productBytes = r.bytes8();
  const product = String.fromCharCode(...productBytes);
  const features = Array.from({ length: r.u16() }, () => r.u16());
  const issuedAt = r.u64(), expiresAt = r.u64(), graceS = r.u32();
  const devicePub = r.bytes16().slice();
  const modules = Array.from({ length: r.u8() }, () => ({ moduleId: r.u16(), enc: r.bytes16().slice(), wrapped: r.bytes16().slice() }));
  const watermark = r.take(SIZE.id).slice();
  const body = wire.slice(0, r.offset);
  const sigs = { ed25519: r.take(SIZE.edSig).slice(), mldsa65: r.bytes16().slice() };
  r.end();
  const lease: Lease = { kid, licenseId, deviceId, product, features, issuedAt, expiresAt, graceS, devicePub, modules, watermark };
  validate(lease);
  if (sigs.mldsa65.length !== SIZE.mldsaSig) throw new Error("mldsa sig size");
  // defence in depth: re-encoding must give the same bytes
  if (!eq(encodeBody(lease), body)) throw new Error("non-canonical");
  return { lease, body, sigs };
}

function validate(l: Lease) {
  if (!LIMIT.productRe.test(l.product)) throw new Error("product");
  if (l.features.length > LIMIT.features || !ascending(l.features)) throw new Error("features");
  if (!(l.expiresAt > l.issuedAt)) throw new Error("expires_at");
  if (l.graceS > LIMIT.graceMax) throw new Error("grace");
  if (l.devicePub.length !== SIZE.devicePub) throw new Error("device_pub size");
  if (l.modules.length > LIMIT.modules || !ascending(l.modules.map((m) => m.moduleId))) throw new Error("modules");
  for (const m of l.modules) {
    if (m.enc.length !== SIZE.kemCt) throw new Error("module enc size");
    if (m.wrapped.length !== SIZE.wrapped) throw new Error("module wrapped size");
  }
}

const ascending = (a: number[]) => a.every((x, i) => i === 0 || x > a[i - 1]!);
