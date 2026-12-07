# lease-lib

Licenses leased to a device, for software sold by subscription or by seat. A program runs in full mode while it holds a lease:
a file signed by the server with a term and a grace period, bound to a key that never leaves the device. Leases renew quietly
online, or by a file for machines without a network; revoking a license means not renewing it. Paid modules ship encrypted, and
their keys travel inside the lease, wrapped for that one device.

- signatures: Ed25519 **and** ML-DSA-65, so the lease holds if either algorithm breaks;
- device keys and wrapped module keys: X-Wing (X25519 + ML-KEM-768) → HKDF-SHA256 → XChaCha20-Poly1305;
- renewal proves possession of the device key with a stateless challenge;
- a clock turned back gets "renew", never a permanent lock.

This is the reference implementation in TypeScript (Bun, noble). The format is in [LEASE_SPEC.md](LEASE_SPEC.md);
`vectors/` lets implementations in other languages prove they produce the same bytes and the same decisions.

A lease with two modules is about 7 KB: most of it is the ML-DSA-65 signature (3 309 bytes), the X-Wing device key (1 216)
and one X-Wing ciphertext per module (1 120).

Implementations checked against these vectors: [Rust](https://github.com/slnknrr-dev/lease-lib-in-rust-for-licensing) and [Zig](https://github.com/slnknrr-dev/lease-lib-in-zig-for-licensing) (Zig 0.17 on `std`; branch `zig-0.14` with its own ML-DSA-65, X-Wing and a fixed ML-KEM-768). Both are clients: issuing, challenges and offline replies are here.

## Use

```ts
import {
  signerFromSeeds, trusted, deviceKeys, deviceId, wrapModuleKey, encodeBody, signBody, encodeLease, check, install, unwrapModuleKey,
} from "lease-lib";

// server
const signer = signerFromSeeds(1, edSeed, mldsaSeed);
const body = { kid: 1, licenseId, deviceId: deviceId(devicePub), product: "my-app", features: [1],
  issuedAt: now, expiresAt: now + 40 * 86400, graceS: 7 * 86400, devicePub,
  modules: [wrapModuleKey(devicePub, 7, licenseId, moduleKey)], watermark };
const lease = encodeLease(body, signBody(signer, encodeBody(body), true));

// program
const r = install({ wire: lease, now: Date.now() / 1000 | 0, devicePub, product: "my-app", keys: [trusted(signer)] });
if (r.status === "ok" || r.status === "grace") {
  const key = unwrapModuleKey(deviceSecret, devicePub, r.lease!.licenseId, r.lease!.modules[0]!);
}
```

Also: `formatKey` / `parseKey` / `keyHash` for license keys people type, `newChallenge` / `proveChallenge` / `checkProof` for
online renewal, `sealReply` / `openReply` for offline renewal.

## Develop

```sh
bun install
bun test               # vectors on disk == a fresh build, every vector re-run
bun run typecheck
bun run vectors        # rebuild vectors/*.json after a deliberate format change
```

## License

MIT
