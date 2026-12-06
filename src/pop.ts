// pop.ts — proof of possession of the device key on renewal (LEASE_SPEC §10). Stateless on the server:
// server: newChallenge(K, …) → { token, enc } · checkProof(K, …, token, proof) → ok | reason
// client: proveChallenge(deviceSecret, enc, token) → proof = HMAC-SHA256(ss, LABEL.pop ‖ token), ss = X-Wing decaps
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { hmac } from "@noble/hashes/hmac.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { Reader, Writer, concat, timingEq } from "./bytes";
import { LABEL, LIMIT, SIZE } from "./consts";
import { deviceId } from "./crypto";

/** The tag binds the token to one device of one license and to its deadline */
const tagOf = (k: Uint8Array, nonce: Uint8Array, deadline: number, devId: Uint8Array, licenseId: Uint8Array) =>
  hmac(sha256, k, concat(LABEL.challenge, nonce, new Writer().u64(deadline).done(), devId, licenseId));

/** Encapsulation randomness is derived, not stored: the server recomputes ss from the token alone */
export const eseedOf = (k: Uint8Array, nonce: Uint8Array, devId: Uint8Array) => hkdf(sha256, k, new Uint8Array(0), concat(LABEL.eseed, nonce, devId), 64);

export const proofOf = (ss: Uint8Array, token: Uint8Array) => hmac(sha256, ss, concat(LABEL.pop, token));

/** Server: a challenge for the device of a verified lease. K — 32-byte server secret, nonce — 16 random bytes */
export function newChallenge(k: Uint8Array, devicePub: Uint8Array, licenseId: Uint8Array, now: number, nonce: Uint8Array) {
  if (k.length !== 32) throw new Error("server secret: 32 bytes");
  if (nonce.length !== SIZE.nonce) throw new Error("nonce: 16 bytes");
  const devId = deviceId(devicePub), deadline = now + LIMIT.challengeTtl;
  const token = concat(nonce, new Writer().u64(deadline).done(), tagOf(k, nonce, deadline, devId, licenseId));
  const { cipherText } = xwing.encapsulate(devicePub, eseedOf(k, nonce, devId));
  return { token, enc: cipherText, deadline };
}

export type ProofCheck = "ok" | "token" | "expired" | "proof";

/** Server: recompute ss from the token, compare the proof in constant time */
export function checkProof(k: Uint8Array, devicePub: Uint8Array, licenseId: Uint8Array, now: number, token: Uint8Array, proof: Uint8Array): ProofCheck {
  if (token.length !== SIZE.token || proof.length !== SIZE.proof) return "token";
  const r = new Reader(token);
  const nonce = r.take(SIZE.nonce);
  let deadline: number;
  try { deadline = r.u64(); } catch { return "token"; }
  const tag = r.take(32);
  const devId = deviceId(devicePub);
  if (!timingEq(tag, tagOf(k, nonce, deadline, devId, licenseId))) return "token";
  if (now >= deadline || deadline - now > LIMIT.challengeTtl) return "expired";
  const { sharedSecret } = xwing.encapsulate(devicePub, eseedOf(k, nonce, devId));
  return timingEq(proof, proofOf(sharedSecret, token)) ? "ok" : "proof";
}

/** Client: only the holder of the device secret can answer */
export const proveChallenge = (deviceSecret: Uint8Array, enc: Uint8Array, token: Uint8Array) => {
  if (enc.length !== SIZE.kemCt) throw new Error("enc: 1120 bytes");
  return proofOf(xwing.decapsulate(enc, deviceSecret), token);
};
