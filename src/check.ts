// check.ts — check(input) → ok | grace | need_renew | invalid, with reason and the next last_seen · install — check of a new lease
// Step order is normative: format → kid → signatures → device → product → clock → expiry (LEASE_SPEC §7).
import { eq } from "./bytes";
import { LIMIT } from "./consts";
import { deviceId, verifyBody, type TrustedKey } from "./crypto";
import { decodeLease, type Lease } from "./lease";

export type Status = "ok" | "grace" | "need_renew" | "invalid";
export type Reason = "format" | "kid" | "signature" | "device" | "product" | "clock" | "expired" | null;
export type CheckInput = {
  wire: Uint8Array;
  /** unix seconds, the device clock */
  now: number;
  /** stored max(now) of earlier checks, 0 if none */
  lastSeen: number;
  /** this device's X-Wing public key */
  devicePub: Uint8Array;
  product: string;
  /** built into the program, by kid */
  keys: TrustedKey[];
};
export type CheckResult = { status: Status; reason: Reason; lastSeen: number; lease: Lease | null };

export function check(i: CheckInput): CheckResult {
  const bad = (reason: Reason, lease: Lease | null = null): CheckResult => ({ status: "invalid", reason, lastSeen: i.lastSeen, lease });
  let d: ReturnType<typeof decodeLease>;
  try { d = decodeLease(i.wire); } catch { return bad("format"); }
  const { lease } = d;
  const key = i.keys.find((k) => k.kid === lease.kid);
  if (!key) return bad("kid");
  if (!verifyBody(key, d.body, d.sigs)) return bad("signature");
  if (!eq(lease.devicePub, i.devicePub) || !eq(lease.deviceId, deviceId(i.devicePub))) return bad("device", lease);
  if (lease.product !== i.product) return bad("product", lease);

  // never shrink last_seen: a rolled-back clock must not buy time
  const lastSeen = Math.max(i.lastSeen, i.now);
  if (i.now + LIMIT.clockSkew < Math.max(lease.issuedAt, i.lastSeen)) return { status: "need_renew", reason: "clock", lastSeen, lease };
  if (i.now < lease.expiresAt) return { status: "ok", reason: null, lastSeen, lease };
  if (i.now < lease.expiresAt + lease.graceS) return { status: "grace", reason: null, lastSeen, lease };
  return { status: "need_renew", reason: "expired", lastSeen, lease };
}

/**
 * Check a lease that is about to replace the stored one (activation, renewal, offline reply).
 * last_seen belongs to a lease: the server's signed issued_at is trusted, so the old last_seen is dropped;
 * otherwise a clock that once ran ahead would lock the device forever (LEASE_SPEC §7).
 * Store the new lease and the returned last_seen only when the status is not "invalid".
 */
export const install = (i: Omit<CheckInput, "lastSeen">): CheckResult => check({ ...i, lastSeen: 0 });
