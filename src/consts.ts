// consts.ts — wire constants of lease v1: magic, labels, fixed sizes, limits (LEASE_SPEC §2, §3, §10, §11)
import { utf8 } from "./bytes";

export const VERSION = 1;
export const MAGIC = utf8("LEASE");
export const MAGIC_REPLY = utf8("LEASEREPLY");
export const REPLY_VERSION = 1;

// every signature / hash / MAC / KDF input starts with its own label; the trailing NUL is part of it (LEASE_SPEC §2)
export const LABEL = {
  sig: utf8("lease/v1/sig\0"),
  device: utf8("lease/v1/device\0"),
  module: utf8("lease/v1/module\0"),
  key: utf8("lease/v1/key\0"),
  keyHash: utf8("lease/v1/keyhash\0"),
  challenge: utf8("lease/v1/challenge\0"),
  eseed: utf8("lease/v1/eseed\0"),
  pop: utf8("lease/v1/pop\0"),
  offline: utf8("lease/v1/offline\0"),
  vector: utf8("lease/v1/vector\0"),
} as const;

export const SIZE = {
  id: 16,              // license_id, device_id, watermark
  devicePub: 1216,     // X-Wing public key
  deviceSeed: 32,
  kemCt: 1120,         // X-Wing ciphertext
  moduleKey: 32,
  wrapped: 32 + 16,    // XChaCha20-Poly1305: key + tag
  edSig: 64,
  mldsaSig: 3309,
  edPub: 32,
  mldsaPub: 1952,
  nonce: 16,
  token: 16 + 8 + 32,  // nonce ‖ u64 deadline ‖ HMAC tag (LEASE_SPEC §10)
  proof: 32,
} as const;

export const LIMIT = {
  productRe: /^[a-z0-9._-]{1,64}$/,
  features: 256,
  modules: 16,
  graceMax: 30 * 86400,
  clockSkew: 48 * 3600,  // tolerated clock rollback before need_renew (LEASE_SPEC §7)
  challengeTtl: 120,     // seconds a renew challenge stays valid (LEASE_SPEC §10)
} as const;
