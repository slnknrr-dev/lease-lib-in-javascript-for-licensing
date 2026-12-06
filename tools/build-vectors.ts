// build-vectors.ts — buildVectors() → { keys, wrap, lease, check, key, sizes, mldsa65, pop, offline }. Pure and deterministic:
// every input comes from seed(name) = SHA-256("lease/v1/vector\0" ‖ name ‖ u8 counter), so any implementation can rebuild it (LEASE_SPEC §12).
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_kem768_x25519 as xwing } from "@noble/post-quantum/hybrid.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { Writer, concat, hex, utf8 } from "../src/bytes";
import { LABEL, MAGIC, MAGIC_REPLY, SIZE, VERSION } from "../src/consts";
import { deviceId, deviceKeys, signBody, signerFromSeeds, trusted, unwrapModuleKey, wrapModuleKey, type LeaseModule, type Signer } from "../src/crypto";
import { encodeBody, encodeLease, type Lease } from "../src/lease";
import { check, install, type CheckInput } from "../src/check";
import { formatKey, keyHash, parseKey } from "../src/key";
import { checkProof, newChallenge, proveChallenge } from "../src/pop";
import { openReply, sealReply } from "../src/offline";

export const seed = (name: string, len = 32) => {
  let out = new Uint8Array(0), i = 0;
  while (out.length < len) out = concat(out, sha256(concat(LABEL.vector, utf8(name), new Uint8Array([i++]))));
  return out.slice(0, len);
};

export const T0 = 1_796_601_600; // 2026-12-07T00:00:00Z: the fixed "server now" of the vectors
const DAY = 86400;
const PRODUCT = "example-app";
const KEY_PREFIX = "DEMO";
const flip = (b: Uint8Array, at: number) => { const c = b.slice(); c[at] = c[at]! ^ 1; return c; };

/** Body writer WITHOUT validation: builds non-canonical leases for the format cases */
type Raw = Omit<Lease, "product"> & { product: Uint8Array; version?: number; magic?: Uint8Array };
function rawBody(l: Raw): Uint8Array {
  const w = new Writer().raw(l.magic ?? MAGIC).u8(l.version ?? VERSION).u8(l.kid).raw(l.licenseId).raw(l.deviceId)
    .bytes8(l.product).u16(l.features.length);
  for (const f of l.features) w.u16(f);
  w.u64(l.issuedAt).u64(l.expiresAt).u32(l.graceS).bytes16(l.devicePub).u8(l.modules.length);
  for (const m of l.modules) w.u16(m.moduleId).bytes16(m.enc).bytes16(m.wrapped);
  return w.raw(l.watermark).done();
}
/** Correctly signed wire around any body: only the format rule can reject it */
function signedWire(s: Signer, body: Uint8Array, mldsaLen: number = SIZE.mldsaSig) {
  const sigs = signBody(s, body);
  return new Writer().raw(body).raw(sigs.ed25519).bytes16(sigs.mldsa65.slice(0, mldsaLen)).done();
}

export function buildVectors() {
  const signer = signerFromSeeds(1, seed("signer/1/ed25519"), seed("signer/1/mldsa65"));
  const otherSigner = signerFromSeeds(2, seed("signer/2/ed25519"), seed("signer/2/mldsa65"));
  const dev = deviceKeys(seed("device/main"));
  const other = deviceKeys(seed("device/other"));
  const licenseId = seed("license/id", 16);

  // ── module key wrap ──
  const moduleKey = seed("module/7/key");
  const eseed = seed("module/7/eseed", 64);
  const m7 = wrapModuleKey(dev.pub, 7, licenseId, moduleKey, eseed);
  const m9 = wrapModuleKey(dev.pub, 9, licenseId, seed("module/9/key"), seed("module/9/eseed", 64));
  const ss = xwing.decapsulate(m7.enc, dev.secret);
  if (hex(unwrapModuleKey(dev.secret, dev.pub, licenseId, m7)) !== hex(moduleKey)) throw new Error("wrap round-trip");
  const unwrapCase = (name: string, secret: Uint8Array, pub: Uint8Array, lid: Uint8Array, m: LeaseModule) => {
    let got: string;
    try { got = hex(unwrapModuleKey(secret, pub, lid, m)); } catch { got = "tag"; }
    return { name, device: pub === dev.pub ? "main" : "other", secret: secret === dev.secret ? "main" : "other", license_id: hex(lid), module_id: m.moduleId, enc: hex(m.enc), wrapped: hex(m.wrapped), expect: got };
  };
  const unwrapCases = [
    unwrapCase("ok", dev.secret, dev.pub, licenseId, m7),
    unwrapCase("tag/other-device", other.secret, other.pub, licenseId, m7),
    unwrapCase("tag/other-license", dev.secret, dev.pub, flip(licenseId, 0), m7),
    unwrapCase("tag/other-module-id", dev.secret, dev.pub, licenseId, { ...m7, moduleId: 8 }),
    unwrapCase("tag/wrapped-flipped", dev.secret, dev.pub, licenseId, { ...m7, wrapped: flip(m7.wrapped, 0) }),
  ];
  for (const c of unwrapCases) if ((c.expect === "tag") !== c.name.startsWith("tag")) throw new Error(`unwrap ${c.name}`);

  // ── lease ──
  const lease: Lease = {
    kid: 1, licenseId, deviceId: deviceId(dev.pub), product: PRODUCT, features: [1, 2, 10],
    issuedAt: T0, expiresAt: T0 + 40 * DAY, graceS: 7 * DAY, devicePub: dev.pub, modules: [m7, m9], watermark: seed("watermark", 16),
  };
  const body = encodeBody(lease);
  const sigs = signBody(signer, body);
  const wire = encodeLease(lease, sigs);

  // ── check ──
  const base: Omit<CheckInput, "wire" | "now" | "lastSeen"> = { devicePub: dev.pub, product: PRODUCT, keys: [trusted(signer)] };
  const mldsaOnlyBroken = encodeLease(lease, { ed25519: sigs.ed25519, mldsa65: flip(sigs.mldsa65, 100) });
  const edOnlyBroken = encodeLease(lease, { ed25519: flip(sigs.ed25519, 10), mldsa65: sigs.mldsa65 });
  // renewed by the server at T0+1d, after the device clock once ran 300 days ahead
  const renewed = { ...lease, issuedAt: T0 + DAY, expiresAt: T0 + 41 * DAY };
  const renewedWire = encodeLease(renewed, signBody(signer, encodeBody(renewed)));
  const bare = { ...lease, features: [], modules: [] };
  const bareWire = encodeLease(bare, signBody(signer, encodeBody(bare)));
  const otherProductLease = { ...lease, product: "other-app" };
  const otherProductWire = encodeLease(otherProductLease, signBody(signer, encodeBody(otherProductLease)));
  const kid2Wire = encodeLease({ ...lease, kid: 2 }, signBody(otherSigner, encodeBody({ ...lease, kid: 2 })));

  const raw: Raw = { ...lease, product: utf8(lease.product) };
  const fmt = (r: Partial<Raw>) => signedWire(signer, rawBody({ ...raw, ...r }));
  const formatCases = [
    { name: "invalid/format-magic", wire: fmt({ magic: utf8("LEASF") }) },
    { name: "invalid/format-version-2", wire: fmt({ version: 2 }) },
    { name: "invalid/format-features-unsorted", wire: fmt({ features: [2, 1] }) },
    { name: "invalid/format-features-duplicate", wire: fmt({ features: [1, 1] }) },
    { name: "invalid/format-features-257", wire: fmt({ features: Array.from({ length: 257 }, (_, i) => i) }) },
    { name: "invalid/format-expires-not-after-issued", wire: fmt({ expiresAt: lease.issuedAt }) },
    { name: "invalid/format-grace-over-30d", wire: fmt({ graceS: 30 * DAY + 1 }) },
    { name: "invalid/format-product-uppercase", wire: fmt({ product: utf8("Example-app") }) },
    { name: "invalid/format-product-empty", wire: fmt({ product: new Uint8Array(0) }) },
    { name: "invalid/format-product-high-byte", wire: fmt({ product: new Uint8Array([0x65, 0xff, 0x65]) }) },
    { name: "invalid/format-device-pub-short", wire: fmt({ devicePub: dev.pub.slice(0, SIZE.devicePub - 1) }) },
    { name: "invalid/format-modules-duplicate", wire: fmt({ modules: [m7, m7] }) },
    { name: "invalid/format-modules-unsorted", wire: fmt({ modules: [m9, m7] }) },
    { name: "invalid/format-module-enc-short", wire: fmt({ modules: [{ ...m7, enc: m7.enc.slice(1) }] }) },
    { name: "invalid/format-module-wrapped-long", wire: fmt({ modules: [{ ...m7, wrapped: concat(m7.wrapped, new Uint8Array(1)) }] }) },
    { name: "invalid/format-mldsa-sig-short", wire: signedWire(signer, body, SIZE.mldsaSig - 1) },
    // expires_at with its top byte 0xff: over 2^53 − 1, signed like any other case
    { name: "invalid/format-u64-over-2^53", wire: (() => { const b = rawBody(raw); const at = 5 + 1 + 1 + 16 + 16 + 1 + PRODUCT.length + 2 + 2 * 3 + 8; b[at + 7] = 0xff; return signedWire(signer, b); })() },
  ].map((c) => ({ ...c, now: T0, lastSeen: 0 }));

  type C = { name: string; wire: Uint8Array; now: number; lastSeen: number; install?: boolean; device?: "other"; product?: string; kids?: number[] };
  const cases: C[] = [
    { name: "ok/fresh", wire, now: T0 + 60, lastSeen: 0 },
    { name: "ok/no-features-no-modules", wire: bareWire, now: T0 + 60, lastSeen: 0 },
    { name: "ok/last-second", wire, now: T0 + 40 * DAY - 1, lastSeen: T0 },
    { name: "grace/at-expiry", wire, now: T0 + 40 * DAY, lastSeen: T0 },
    { name: "grace/last-second", wire, now: T0 + 47 * DAY - 1, lastSeen: T0 },
    { name: "need_renew/expired", wire, now: T0 + 47 * DAY, lastSeen: T0 },
    { name: "ok/clock-behind-within-skew", wire, now: T0 - 48 * 3600, lastSeen: 0 },
    { name: "need_renew/clock-behind-issued", wire, now: T0 - 48 * 3600 - 1, lastSeen: 0 },
    { name: "ok/rolled-back-within-skew", wire, now: T0 + 8 * DAY, lastSeen: T0 + 10 * DAY },
    { name: "need_renew/clock-rolled-back", wire, now: T0 + 1 * DAY, lastSeen: T0 + 10 * DAY },
    { name: "ok/last-seen-kept-when-clock-behind", wire, now: T0 + 2 * DAY, lastSeen: T0 + 3 * DAY },
    { name: "need_renew/renewed-but-stale-last-seen", wire: renewedWire, now: T0 + DAY + 60, lastSeen: T0 + 300 * DAY },
    { name: "ok/install-resets-last-seen", wire: renewedWire, now: T0 + DAY + 60, lastSeen: T0 + 300 * DAY, install: true },
    { name: "invalid/install-other-device", wire: renewedWire, now: T0 + DAY + 60, lastSeen: T0 + 300 * DAY, install: true, device: "other" },
    { name: "invalid/format-empty", wire: new Uint8Array(0), now: T0, lastSeen: 0 },
    { name: "invalid/format-truncated", wire: wire.slice(0, wire.length - 1), now: T0, lastSeen: 0 },
    { name: "invalid/format-trailing", wire: concat(wire, new Uint8Array([0])), now: T0, lastSeen: 0 },
    ...formatCases,
    { name: "invalid/kid-unknown", wire, now: T0, lastSeen: 0, kids: [2] },
    { name: "ok/kid-2-trusted", wire: kid2Wire, now: T0, lastSeen: 0, kids: [1, 2] },
    { name: "invalid/signature-body-tampered", wire: flip(wire, body.length - 1), now: T0, lastSeen: 0 },
    { name: "invalid/signature-mldsa-only-broken", wire: mldsaOnlyBroken, now: T0, lastSeen: 0 },
    { name: "invalid/signature-ed25519-only-broken", wire: edOnlyBroken, now: T0, lastSeen: 0 },
    { name: "invalid/signature-kid-1-signed-by-2", wire: signedWire(otherSigner, body), now: T0, lastSeen: 0, kids: [1, 2] },
    { name: "invalid/device-other", wire, now: T0, lastSeen: 0, device: "other" },
    { name: "invalid/product-other", wire: otherProductWire, now: T0, lastSeen: 0 },
  ];
  const keysByKid: Record<number, ReturnType<typeof trusted>> = { 1: trusted(signer), 2: trusted(otherSigner) };
  const checkVectors = cases.map((c) => {
    const kids = c.kids ?? [1];
    const input = { ...base, wire: c.wire, now: c.now, lastSeen: c.lastSeen, devicePub: c.device ? other.pub : dev.pub, product: c.product ?? PRODUCT, keys: kids.map((k) => keysByKid[k]!) };
    const r = c.install ? install(input) : check(input);
    const want = c.name.split("/")[0];
    if (r.status !== want) throw new Error(`check ${c.name}: ${r.status} ${r.reason}`);
    // the name says the reason: invalid/<reason>-…, need_renew/expired or a clock case
    const rest = c.name.split("/")[1]!;
    const reason = want === "invalid" ? (rest.startsWith("install-other-device") ? "device" : rest.split("-")[0]) : want === "need_renew" ? (rest === "expired" ? "expired" : "clock") : null;
    if (r.reason !== reason) throw new Error(`check ${c.name}: reason ${r.reason}, want ${reason}`);
    return {
      name: c.name, install: c.install ?? false, wire: hex(c.wire), now: c.now, last_seen: c.lastSeen,
      device: c.device ?? "main", product: c.product ?? PRODUCT, kids,
      expect: { status: r.status, reason: r.reason, last_seen: r.lastSeen },
    };
  });

  // ── license key ──
  const k = formatKey(seed("key/random", 13), KEY_PREFIX);
  const parsed = parseKey(k, KEY_PREFIX);
  if (!parsed.ok) throw new Error("key");
  const zero = formatKey(new Uint8Array(13), KEY_PREFIX); // all-zero data: exercises O→0 and I/L→1
  const typed = [
    k, k.toLowerCase(), k.replace(/-/g, ""), k.slice(KEY_PREFIX.length + 1).replace(/-/g, " "),
    k.replace(/0/g, "O").replace(/1/g, "l"),
    zero.replace(/0/g, "o").replace(/1/g, "I"),
    k.slice(0, -1) + (k.endsWith("0") ? "1" : "0"),
    k.slice(0, -2), k.slice(0, KEY_PREFIX.length + 2) + "U" + k.slice(KEY_PREFIX.length + 3),
    "XYZ1-" + k.slice(KEY_PREFIX.length + 1),
  ];

  return {
    keys: {
      signer: { kid: signer.kid, ed25519_seed: hex(seed("signer/1/ed25519")), mldsa65_seed: hex(seed("signer/1/mldsa65")), ed25519_pub: hex(signer.edPub), mldsa65_pub: hex(signer.mldsaPub) },
      signer_other: { kid: otherSigner.kid, ed25519_seed: hex(seed("signer/2/ed25519")), mldsa65_seed: hex(seed("signer/2/mldsa65")), ed25519_pub: hex(otherSigner.edPub), mldsa65_pub: hex(otherSigner.mldsaPub) },
      device: { seed: hex(seed("device/main")), pub: hex(dev.pub), device_id: hex(deviceId(dev.pub)) },
      device_other: { seed: hex(seed("device/other")), pub: hex(other.pub), device_id: hex(deviceId(other.pub)) },
    },
    wrap: {
      module_id: 7, license_id: hex(licenseId), module_key: hex(moduleKey), eseed: hex(eseed), shared_secret: hex(ss), enc: hex(m7.enc), wrapped: hex(m7.wrapped),
      unwrap: unwrapCases,
    },
    lease: {
      fields: {
        kid: lease.kid, license_id: hex(lease.licenseId), device_id: hex(lease.deviceId), product: lease.product, features: lease.features,
        issued_at: lease.issuedAt, expires_at: lease.expiresAt, grace_s: lease.graceS, device_pub: "keys.device.pub",
        modules: lease.modules.map((m) => ({ module_id: m.moduleId, enc: hex(m.enc), wrapped: hex(m.wrapped) })), watermark: hex(lease.watermark),
      },
      body: hex(body), body_len: body.length, sig_ed25519: hex(sigs.ed25519), sig_mldsa65: hex(sigs.mldsa65), wire: hex(wire), wire_len: wire.length,
    },
    check: checkVectors,
    key: {
      prefix: KEY_PREFIX, random: hex(seed("key/random", 13)), key: k, data: parsed.data, key_hash: hex(keyHash(parsed.data)),
      parse: typed.map((t) => ({ typed: t, expect: parseKey(t, KEY_PREFIX) })),
    },
    sizes: { ...SIZE, lease_body: body.length, lease_wire: wire.length },
    mldsa65: mldsaVectors(signer, otherSigner),
    pop: popVectors(dev, other, licenseId),
    offline: offlineVectors(dev, other, licenseId, wire),
  };
}

/** Renewal proof of possession (LEASE_SPEC §10): one challenge, the client answer, server verdicts */
function popVectors(dev: { secret: Uint8Array; pub: Uint8Array }, other: { secret: Uint8Array; pub: Uint8Array }, licenseId: Uint8Array) {
  const key = seed("pop/server-key"), nonce = seed("pop/nonce", 16);
  const ch = newChallenge(key, dev.pub, licenseId, T0, nonce);
  const ss = xwing.decapsulate(ch.enc, dev.secret);
  const proof = proveChallenge(dev.secret, ch.enc, ch.token);
  const proofOther = proveChallenge(other.secret, ch.enc, ch.token);
  const verdicts = [
    { name: "ok", device: "main", now: T0 + 1, token: ch.token, proof },
    { name: "ok/last-second", device: "main", now: ch.deadline - 1, token: ch.token, proof },
    { name: "expired/at-deadline", device: "main", now: ch.deadline, token: ch.token, proof },
    { name: "expired/deadline-too-far", device: "main", now: T0 - 1, token: ch.token, proof },
    { name: "proof/other-device-secret", device: "main", now: T0 + 1, token: ch.token, proof: proofOther },
    { name: "proof/flipped", device: "main", now: T0 + 1, token: ch.token, proof: flip(proof, 0) },
    { name: "token/other-device", device: "other", now: T0 + 1, token: ch.token, proof },
    { name: "token/nonce-flipped", device: "main", now: T0 + 1, token: flip(ch.token, 0), proof },
    { name: "token/deadline-moved", device: "main", now: T0 + 1, token: flip(ch.token, 16), proof },
    { name: "token/tag-flipped", device: "main", now: T0 + 1, token: flip(ch.token, 55), proof },
    { name: "token/short", device: "main", now: T0 + 1, token: ch.token.slice(1), proof },
    { name: "token/proof-short", device: "main", now: T0 + 1, token: ch.token, proof: proof.slice(1) },
  ].map((v) => ({
    name: v.name, device: v.device, now: v.now, token: hex(v.token), proof: hex(v.proof),
    expect: checkProof(key, v.device === "main" ? dev.pub : other.pub, licenseId, v.now, v.token, v.proof),
  }));
  for (const v of verdicts) if (v.expect !== v.name.split("/")[0]) throw new Error(`pop vector ${v.name}: ${v.expect}`);
  return {
    server_key: hex(key), nonce: hex(nonce), now: T0, license_id: hex(licenseId), deadline: ch.deadline,
    token: hex(ch.token), enc: hex(ch.enc), shared_secret: hex(ss), proof: hex(proof), proof_other_device: hex(proofOther), verdicts,
  };
}

/** Offline renewal reply (LEASE_SPEC §11): the main lease sealed to the main device; every way to break it */
function offlineVectors(dev: { secret: Uint8Array; pub: Uint8Array }, other: { secret: Uint8Array; pub: Uint8Array }, licenseId: Uint8Array, wire: Uint8Array) {
  const eseed = seed("offline/eseed", 64);
  const reply = sealReply(dev.pub, licenseId, wire, eseed);
  const head = MAGIC_REPLY.length;
  const outcome = (secret: Uint8Array, lid: Uint8Array, r: Uint8Array) => {
    const o = openReply(secret, dev.pub, lid, r);
    return o.ok ? (hex(o.lease) === hex(wire) ? "ok" : "other") : o.error;
  };
  const cases = [
    { name: "ok", secret: "main", license_id: licenseId, reply },
    { name: "tag/other-device-secret", secret: "other", license_id: licenseId, reply },
    { name: "tag/other-license-id", secret: "main", license_id: flip(licenseId, 0), reply },
    { name: "tag/ct-flipped", secret: "main", license_id: licenseId, reply: flip(reply, reply.length - 1) },
    { name: "tag/enc-flipped", secret: "main", license_id: licenseId, reply: flip(reply, head + 1 + 5) },
    { name: "magic/flipped", secret: "main", license_id: licenseId, reply: flip(reply, 0) },
    { name: "version/2", secret: "main", license_id: licenseId, reply: (() => { const c = reply.slice(); c[head] = 2; return c; })() },
    { name: "short/no-ciphertext", secret: "main", license_id: licenseId, reply: reply.slice(0, head + 1 + SIZE.kemCt + 15) },
    { name: "short/empty", secret: "main", license_id: licenseId, reply: new Uint8Array(0) },
  ].map((c) => ({
    name: c.name, secret: c.secret, license_id: hex(c.license_id), reply: hex(c.reply),
    expect: outcome(c.secret === "main" ? dev.secret : other.secret, c.license_id, c.reply),
  }));
  for (const c of cases) if (c.expect !== c.name.split("/")[0]) throw new Error(`offline vector ${c.name}: ${c.expect}`);
  return { eseed: hex(eseed), license_id: hex(licenseId), lease_wire: "lease.wire", reply: hex(reply), reply_len: reply.length, cases };
}

/**
 * Differential ML-DSA-65 cases for implementations with their own verify: noble's verdict is the ground truth.
 * The message is raw (pure ML-DSA, empty context); lease signing adds LABEL.sig on top (LEASE_SPEC §4).
 */
function mldsaVectors(s: Signer, other: Signer) {
  const verdict = (pk: Uint8Array, msg: Uint8Array, sig: Uint8Array) => {
    try { return ml_dsa65.verify(sig, msg, pk); } catch { return false; }
  };
  const C = 48, Z = 48 + 3200, OMEGA = 55, K = 6; // c̃ | z (5 × 640) | hint (ω + k)
  const out: { name: string; pk: "signer" | "other"; msg: string; sig: string; valid: boolean }[] = [];
  const add = (name: string, msg: Uint8Array, sig: Uint8Array, pk: "signer" | "other" = "signer") =>
    out.push({ name, pk, msg: hex(msg), sig: hex(sig), valid: verdict(pk === "signer" ? s.mldsaPub : other.mldsaPub, msg, sig) });
  const set = (sig: Uint8Array, at: number, v: number) => { const c = sig.slice(); c[at] = v; return c; };
  const xor = (sig: Uint8Array, at: number) => set(sig, at, sig[at]! ^ 0x01);

  const msgs = Array.from({ length: 40 }, (_, i) => seed(`mldsa/msg/${i}`, [0, 1, 31, 32, 33, 64, 200, 1000][i % 8]!));
  const sigs = msgs.map((m) => ml_dsa65.sign(m, s.mldsaSecret, { extraEntropy: false }));
  msgs.forEach((m, i) => add(`valid/${i}`, m, sigs[i]!));

  const m0 = msgs[6]!, s0 = sigs[6]!;
  // a signature whose hint section has set bits, so hint mutations mean something
  const hinted = sigs.findIndex((x) => x[Z + OMEGA + K - 1]! > 0);
  const mh = msgs[hinted]!, sh = sigs[hinted]!, last = sh[Z + OMEGA + K - 1]!;

  add("invalid/msg-changed", xor(m0, 0), s0);
  add("invalid/msg-empty-vs-signed", new Uint8Array(0), s0);
  add("invalid/other-key", m0, s0, "other");
  for (const at of [0, 17, C - 1]) add(`invalid/ctilde-${at}`, m0, xor(s0, at));
  for (const at of [C, C + 1, C + 639, C + 640, C + 1999, Z - 1]) add(`invalid/z-${at}`, m0, xor(s0, at));
  // first z coefficient encoded as 2^20 − 1 → z = γ1 − (2^20 − 1) = −524287: fails the norm check
  { const c = s0.slice(); c[C] = 0xff; c[C + 1] = 0xff; c[C + 2] = c[C + 2]! | 0x0f; add("invalid/z-norm", m0, c); }
  add("invalid/hint-count-over-omega", mh, set(sh, Z + OMEGA, OMEGA + 1));
  add("invalid/hint-counts-decreasing", mh, set(sh, Z + OMEGA + K - 1, 0));
  if (last > 1) {
    // two equal indices inside the last polynomial: not strictly increasing
    const c = sh.slice(); c[Z + last - 1] = c[Z + last - 2]!; add("invalid/hint-index-repeat", mh, c);
  }
  add("invalid/hint-padding-nonzero", mh, set(sh, Z + OMEGA - 1, last < OMEGA ? 1 : sh[Z + OMEGA - 1]! ^ 1));
  add("invalid/hint-index-changed", mh, xor(sh, Z + Math.max(0, last - 1)));
  add("invalid/all-zero", m0, new Uint8Array(s0.length));
  add("invalid/all-ff", m0, new Uint8Array(s0.length).fill(0xff));
  if (out.filter((x) => x.valid).length !== 40) throw new Error("mldsa vectors: unexpected verdicts");
  return { pub: hex(s.mldsaPub), other_pub: hex(other.mldsaPub), cases: out };
}
