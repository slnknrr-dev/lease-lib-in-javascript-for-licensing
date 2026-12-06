// offline.ts — offline renewal by files (LEASE_SPEC §11): the request is the current lease as is; the reply is the new lease sealed to the device
// server: sealReply(devicePub, licenseId, lease) · client: openReply(deviceSecret, devicePub, licenseId, reply) → lease (then install)
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { concat, eq } from "./bytes";
import { LABEL, MAGIC_REPLY, REPLY_VERSION, SIZE } from "./consts";
import { aeadKey, deviceId } from "./crypto";

const HEAD = MAGIC_REPLY.length + 1;
const replyInfo = (licenseId: Uint8Array, devId: Uint8Array) => concat(LABEL.offline, licenseId, devId);

/** Server: only the holder of the device secret can open it. eseed — 64 bytes of encapsulation randomness, for test vectors only */
export function sealReply(devicePub: Uint8Array, licenseId: Uint8Array, lease: Uint8Array, eseed?: Uint8Array): Uint8Array {
  if (licenseId.length !== SIZE.id) throw new Error("license id: 16 bytes");
  const { cipherText, sharedSecret } = xwing.encapsulate(devicePub, eseed);
  const { key, nonce } = aeadKey(sharedSecret, replyInfo(licenseId, deviceId(devicePub)));
  return concat(MAGIC_REPLY, new Uint8Array([REPLY_VERSION]), cipherText, xchacha20poly1305(key, nonce).encrypt(lease));
}

export type ReplyError = "short" | "magic" | "version" | "tag";

/** Client: the lease inside, or an error; the lease itself still goes through install() */
export function openReply(deviceSecret: Uint8Array, devicePub: Uint8Array, licenseId: Uint8Array, reply: Uint8Array): { ok: true; lease: Uint8Array } | { ok: false; error: ReplyError } {
  if (reply.length < HEAD + SIZE.kemCt + 16) return { ok: false, error: "short" };
  if (!eq(reply.subarray(0, MAGIC_REPLY.length), MAGIC_REPLY)) return { ok: false, error: "magic" };
  if (reply[MAGIC_REPLY.length] !== REPLY_VERSION) return { ok: false, error: "version" };
  const enc = reply.subarray(HEAD, HEAD + SIZE.kemCt), ct = reply.subarray(HEAD + SIZE.kemCt);
  const { key, nonce } = aeadKey(xwing.decapsulate(enc, deviceSecret), replyInfo(licenseId, deviceId(devicePub)));
  try { return { ok: true, lease: xchacha20poly1305(key, nonce).decrypt(ct) }; } catch { return { ok: false, error: "tag" }; }
}
