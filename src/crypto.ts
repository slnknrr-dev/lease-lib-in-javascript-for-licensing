// crypto.ts — signerFromSeeds → signBody / verifyBody (Ed25519 AND ML-DSA-65) · deviceKeys / deviceId (X-Wing)
// · wrapModuleKey / unwrapModuleKey (X-Wing → HKDF-SHA256 → XChaCha20-Poly1305) (LEASE_SPEC §4–§6)
import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concat, u16le } from "./bytes";
import { LABEL, SIZE } from "./consts";

export type Signer = { kid: number; edSecret: Uint8Array; edPub: Uint8Array; mldsaSecret: Uint8Array; mldsaPub: Uint8Array };
export type TrustedKey = { kid: number; edPub: Uint8Array; mldsaPub: Uint8Array };
export type LeaseSigs = { ed25519: Uint8Array; mldsa65: Uint8Array };

/** Server signing keys from two 32-byte seeds. */
export function signerFromSeeds(kid: number, edSeed: Uint8Array, mldsaSeed: Uint8Array): Signer {
  if (edSeed.length !== 32 || mldsaSeed.length !== 32) throw new Error("seeds: 32 bytes each");
  const d = ml_dsa65.keygen(mldsaSeed);
  return { kid, edSecret: edSeed, edPub: ed25519.getPublicKey(edSeed), mldsaSecret: d.secretKey, mldsaPub: d.publicKey };
}
export const trusted = (s: Signer): TrustedKey => ({ kid: s.kid, edPub: s.edPub, mldsaPub: s.mldsaPub });

export const signedMessage = (body: Uint8Array) => concat(LABEL.sig, body);

/** Deterministic ML-DSA keeps vectors reproducible; `hedged` for production. Verifiers accept both. */
export function signBody(s: Signer, body: Uint8Array, hedged = false): LeaseSigs {
  const m = signedMessage(body);
  return {
    ed25519: ed25519.sign(m, s.edSecret),
    mldsa65: ml_dsa65.sign(m, s.mldsaSecret, hedged ? {} : { extraEntropy: false }),
  };
}

/** Both signatures must hold: AND, never OR (LEASE_SPEC §4). */
export function verifyBody(k: TrustedKey, body: Uint8Array, sigs: LeaseSigs): boolean {
  const m = signedMessage(body);
  let ok = false;
  try { ok = ed25519.verify(sigs.ed25519, m, k.edPub, { zip215: false }); } catch { ok = false; }
  if (!ok) return false;
  try { return ml_dsa65.verify(sigs.mldsa65, m, k.mldsaPub); } catch { return false; }
}

/** Device key pair: X-Wing from a 32-byte seed made on the device; the seed never leaves it (LEASE_SPEC §5). */
export function deviceKeys(seed: Uint8Array) {
  if (seed.length !== SIZE.deviceSeed) throw new Error("device seed: 32 bytes");
  const k = xwing.keygen(seed);
  return { secret: k.secretKey, pub: k.publicKey };
}

export const deviceId = (devicePub: Uint8Array) => sha256(concat(LABEL.device, devicePub)).slice(0, SIZE.id);

/** HKDF → 32-byte key ‖ 24-byte nonce; safe because every shared secret is used once (LEASE_SPEC §6, §11). */
export function aeadKey(ss: Uint8Array, info: Uint8Array) {
  const okm = hkdf(sha256, ss, new Uint8Array(0), info, 32 + 24);
  return { key: okm.slice(0, 32), nonce: okm.slice(32) };
}

const moduleInfo = (moduleId: number, licenseId: Uint8Array, devId: Uint8Array) => concat(LABEL.module, u16le(moduleId), licenseId, devId);

export type LeaseModule = { moduleId: number; enc: Uint8Array; wrapped: Uint8Array };

/** eseed — 64 bytes of encapsulation randomness; pass it only for test vectors. */
export function wrapModuleKey(devicePub: Uint8Array, moduleId: number, licenseId: Uint8Array, moduleKey: Uint8Array, eseed?: Uint8Array): LeaseModule {
  if (moduleKey.length !== SIZE.moduleKey) throw new Error("module key: 32 bytes");
  if (licenseId.length !== SIZE.id) throw new Error("license id: 16 bytes");
  const { cipherText, sharedSecret } = xwing.encapsulate(devicePub, eseed);
  const { key, nonce } = aeadKey(sharedSecret, moduleInfo(moduleId, licenseId, deviceId(devicePub)));
  return { moduleId, enc: cipherText, wrapped: xchacha20poly1305(key, nonce).encrypt(moduleKey) };
}

/** The module key, or an error when the tag does not match (another device, license or module). */
export function unwrapModuleKey(deviceSecret: Uint8Array, devicePub: Uint8Array, licenseId: Uint8Array, m: LeaseModule): Uint8Array {
  const ss = xwing.decapsulate(m.enc, deviceSecret);
  const { key, nonce } = aeadKey(ss, moduleInfo(m.moduleId, licenseId, deviceId(devicePub)));
  try { return xchacha20poly1305(key, nonce).decrypt(m.wrapped); } catch { throw new Error("module: tag"); }
}
