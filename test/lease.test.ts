// lease.test.ts — vectors on disk == buildVectors() · every vector re-runs from the files · codec, crypto, check, key, pop, offline edges
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { buildVectors, T0 } from "../tools/build-vectors";
import {
  check, checkProof, decodeLease, deviceId, deviceKeys, encodeBody, encodeLease, formatKey, hex, install, keyHash, newChallenge, openReply,
  parseKey, proveChallenge, sealReply, signBody, signerFromSeeds, trusted, unhex, unwrapModuleKey, verifyBody, wrapModuleKey, LIMIT, SIZE,
  type TrustedKey,
} from "../src/index";

const built = buildVectors();
const disk = (name: string) => JSON.parse(readFileSync(join(import.meta.dir, "..", "vectors", `${name}.json`), "utf8"));
const v = Object.fromEntries(Object.keys(built).map((k) => [k, disk(k)])) as unknown as typeof built;

const signer = signerFromSeeds(1, unhex(v.keys.signer.ed25519_seed), unhex(v.keys.signer.mldsa65_seed));
const other: TrustedKey = { kid: 2, edPub: unhex(v.keys.signer_other.ed25519_pub), mldsaPub: unhex(v.keys.signer_other.mldsa65_pub) };
const dev = deviceKeys(unhex(v.keys.device.seed));
const devOther = deviceKeys(unhex(v.keys.device_other.seed));

describe("vectors", () => {
  for (const name of Object.keys(built)) {
    test(`${name}.json matches buildVectors()`, () => expect(disk(name)).toEqual(JSON.parse(JSON.stringify((built as Record<string, unknown>)[name]))));
  }
  test("build is deterministic", () => expect(JSON.stringify(buildVectors())).toBe(JSON.stringify(built)), 60_000);
});

describe("check vectors", () => {
  test("every case re-runs from its hex", () => {
    for (const c of v.check) {
      const input = {
        wire: unhex(c.wire), now: c.now, lastSeen: c.last_seen, product: c.product,
        devicePub: c.device === "main" ? dev.pub : devOther.pub,
        keys: c.kids.map((k) => (k === 1 ? trusted(signer) : other)),
      };
      const r = c.install ? install(input) : check(input);
      expect({ name: c.name, status: r.status, reason: r.reason, last_seen: r.lastSeen }).toEqual({ name: c.name, ...c.expect });
    }
  });
  test("signed format cases carry valid signatures, so only the format rule rejects them", () => {
    const skip = new Set(["invalid/format-empty", "invalid/format-truncated", "invalid/format-trailing", "invalid/format-mldsa-sig-short"]);
    const tail = SIZE.edSig + 2 + SIZE.mldsaSig;
    const f = v.check.filter((x) => x.name.startsWith("invalid/format-") && !skip.has(x.name));
    expect(f.length).toBe(16);
    for (const c of f) {
      const w = unhex(c.wire), body = w.slice(0, w.length - tail);
      const sigs = { ed25519: w.slice(body.length, body.length + SIZE.edSig), mldsa65: w.slice(w.length - SIZE.mldsaSig) };
      expect({ name: c.name, valid: verifyBody(trusted(signer), body, sigs) }).toEqual({ name: c.name, valid: true });
    }
  });
  test("a stale last_seen blocks check but not install of a renewed lease", () => {
    const stale = v.check.find((c) => c.name === "need_renew/renewed-but-stale-last-seen")!;
    const inst = v.check.find((c) => c.name === "ok/install-resets-last-seen")!;
    expect(stale.wire).toBe(inst.wire);
    expect(inst.expect.last_seen).toBe(inst.now);
  });
  test("last_seen never decreases; invalid keeps it", () => {
    for (const c of v.check) {
      if (c.expect.status === "invalid") expect(c.expect.last_seen).toBe(c.install ? 0 : c.last_seen);
      else expect(c.expect.last_seen).toBe(Math.max(c.install ? 0 : c.last_seen, c.now));
    }
  });
  test("vector clock is fixed", () => expect(v.lease.fields.issued_at).toBe(T0));
});

describe("codec", () => {
  const wire = unhex(v.lease.wire);
  test("decode → encode round-trip", () => {
    const d = decodeLease(wire);
    expect(hex(encodeLease(d.lease, d.sigs))).toBe(v.lease.wire);
    expect(hex(d.body)).toBe(v.lease.body);
  });
  test("little-endian: kid is one byte after magic and version", () => {
    expect(hex(wire.slice(0, 7))).toBe(hex(new TextEncoder().encode("LEASE")) + "0101");
  });
  test("rules hold on encode too", () => {
    const d = decodeLease(wire);
    expect(() => encodeBody({ ...d.lease, features: [2, 1] })).toThrow("features");
    expect(() => encodeBody({ ...d.lease, expiresAt: d.lease.issuedAt })).toThrow("expires_at");
    expect(() => encodeBody({ ...d.lease, product: "Bad" })).toThrow("product");
    expect(() => encodeLease(d.lease, { ...d.sigs, mldsa65: d.sigs.mldsa65.slice(0, 10) })).toThrow("mldsa sig size");
  });
});

describe("crypto", () => {
  const body = unhex(v.lease.body);
  test("hedged ML-DSA verifies too", () => {
    const sigs = signBody(signer, body, true);
    expect(hex(sigs.mldsa65)).not.toBe(v.lease.sig_mldsa65);
    expect(verifyBody(trusted(signer), body, sigs)).toBe(true);
  });
  test("unwrap vectors", () => {
    for (const c of v.wrap.unwrap) {
      const d = c.secret === "main" ? dev : devOther;
      const pub = c.device === "main" ? dev.pub : devOther.pub;
      let got: string;
      try { got = hex(unwrapModuleKey(d.secret, pub, unhex(c.license_id), { moduleId: c.module_id, enc: unhex(c.enc), wrapped: unhex(c.wrapped) })); } catch { got = "tag"; }
      expect({ name: c.name, got }).toEqual({ name: c.name, got: c.expect });
    }
  });
  test("fresh wraps differ, both unwrap", () => {
    const lic = unhex(v.wrap.license_id), key = unhex(v.wrap.module_key);
    const a = wrapModuleKey(dev.pub, 7, lic, key), b = wrapModuleKey(dev.pub, 7, lic, key);
    expect(hex(a.enc)).not.toBe(hex(b.enc));
    expect(hex(unwrapModuleKey(dev.secret, dev.pub, lic, b))).toBe(v.wrap.module_key);
  });
  test("device_id is bound to the public key", () => {
    expect(hex(deviceId(dev.pub))).toBe(v.keys.device.device_id);
    expect(dev.pub.length).toBe(SIZE.devicePub);
  });
});

describe("license key", () => {
  test("format: prefix + 5 groups of 5", () => expect(v.key.key).toMatch(/^DEMO(-[0-9A-HJKMNP-TV-Z]{5}){5}$/));
  test("vector parses", () => {
    for (const p of v.key.parse) expect(parseKey(p.typed, v.key.prefix)).toEqual(p.expect as never);
    expect(hex(keyHash(v.key.data))).toBe(v.key.key_hash);
  });
  test("tolerant input maps to the same key; typos are caught", () => {
    for (const p of v.key.parse.slice(0, 5)) expect(p.expect).toEqual({ ok: true, key: v.key.key, data: v.key.data });
    expect(v.key.parse[5]!.expect).toMatchObject({ ok: true, data: "0".repeat(20) });
    expect(v.key.parse.slice(6, 9).map((p) => p.expect.ok)).toEqual([false, false, false]);
  });
  test("random keys parse back", () => {
    for (let i = 0; i < 200; i++) {
      const k = formatKey(crypto.getRandomValues(new Uint8Array(13)), "SLNK");
      expect(parseKey(k, "SLNK")).toMatchObject({ ok: true, key: k });
    }
  });
  test("prefix rules", () => {
    expect(() => formatKey(new Uint8Array(13), "slnk")).toThrow();
    expect(() => formatKey(new Uint8Array(13), "TOOLONGPX")).toThrow();
  });
});

describe("renewal proof of possession", () => {
  const lic = unhex(v.pop.license_id), key = unhex(v.pop.server_key);
  test("the vector challenge is reproducible from its inputs", () => {
    const ch = newChallenge(key, dev.pub, lic, v.pop.now, unhex(v.pop.nonce));
    expect(hex(ch.token)).toBe(v.pop.token);
    expect(hex(ch.enc)).toBe(v.pop.enc);
    expect(ch.deadline - v.pop.now).toBe(LIMIT.challengeTtl);
    expect(hex(proveChallenge(dev.secret, ch.enc, ch.token))).toBe(v.pop.proof);
  });
  test("verdicts re-run", () => {
    for (const x of v.pop.verdicts) {
      const got = checkProof(key, x.device === "main" ? dev.pub : devOther.pub, lic, x.now, unhex(x.token), unhex(x.proof));
      expect({ name: x.name, got }).toEqual({ name: x.name, got: x.expect });
    }
  });
  test("only the device secret answers, for any fresh challenge", () => {
    for (let i = 0; i < 10; i++) {
      const k = crypto.getRandomValues(new Uint8Array(32)), now = 1_800_000_000 + i;
      const ch = newChallenge(k, dev.pub, lic, now, crypto.getRandomValues(new Uint8Array(16)));
      expect(checkProof(k, dev.pub, lic, now + 5, ch.token, proveChallenge(dev.secret, ch.enc, ch.token))).toBe("ok");
      expect(checkProof(k, dev.pub, lic, now + 5, ch.token, proveChallenge(devOther.secret, ch.enc, ch.token))).toBe("proof");
    }
  });
});

describe("offline renewal reply", () => {
  const lic = unhex(v.offline.license_id), wire = unhex(v.lease.wire);
  test("the vector reply is rebuilt from its eseed and opens to the lease", () => {
    expect(hex(sealReply(dev.pub, lic, wire, unhex(v.offline.eseed)))).toBe(v.offline.reply);
    expect(openReply(dev.secret, dev.pub, lic, unhex(v.offline.reply))).toEqual({ ok: true, lease: wire });
  });
  test("every broken reply fails with its reason", () => {
    for (const c of v.offline.cases) {
      const o = openReply(c.secret === "main" ? dev.secret : devOther.secret, dev.pub, unhex(c.license_id), unhex(c.reply));
      expect({ name: c.name, got: o.ok ? "ok" : o.error }).toEqual({ name: c.name, got: c.expect });
    }
  });
  test("a fresh reply each time; the lease inside installs on the device only", () => {
    const a = sealReply(dev.pub, lic, wire), b = sealReply(dev.pub, lic, wire);
    expect(hex(a)).not.toBe(hex(b));
    const o = openReply(dev.secret, dev.pub, lic, a);
    if (!o.ok) throw new Error(o.error);
    expect(install({ wire: o.lease, now: T0 + 60, product: v.lease.fields.product, devicePub: dev.pub, keys: [trusted(signer)] }).status).toBe("ok");
    expect(openReply(devOther.secret, devOther.pub, lic, a)).toEqual({ ok: false, error: "tag" });
  });
});
