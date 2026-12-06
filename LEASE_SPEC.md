# lease v1: a license leased to a device

Русская версия: [LEASE_RU_SPEC.md](LEASE_RU_SPEC.md).

A program runs in full mode while it holds a **lease**: a file signed by the server, with a term (typically 40 days) and a grace
period (typically 7 days). A lease is bound to a device key and is renewed quietly, online or by a file offline. Revoking means
the server stops renewing. The paid modules of the program are encrypted with keys that the server wraps for the device inside the lease.

The reference implementation is this repository (TypeScript). Other implementations check themselves against `vectors/*.json`.

## 1. Overview

```mermaid
flowchart LR
    subgraph SRV["server"]
        B["encodeBody(lease)"] --> S["Ed25519 + ML-DSA-65<br/>over label ‖ body"]
        MK["module key"] --> W["X-Wing encaps(device_pub)<br/>→ HKDF → XChaCha20-Poly1305"]
        W --> B
    end
    S --> WIRE["lease = body ‖ sig_ed25519 ‖ sig_mldsa65"]
    subgraph DEV["program"]
        WIRE --> C["check()"]
        C -->|ok / grace| U["unwrap → module key"]
        C -->|need_renew| R["renew: online (§10) or by file (§11)"]
        C -->|invalid| X["full mode off"]
    end
```

| does | does not |
|---|---|
| limit work to a term and renew without a person | protect against someone who patches the program: the module key ends up in memory |
| bind a license to devices (the device key never leaves the machine) | revoke instantly: a device works until its current lease ends |
| revoke by not renewing | |
| trace a leak (watermark) | |
| survive the break of one signature algorithm (hybrid Ed25519 + ML-DSA-65) | |

Policy (how many devices, who may unbind them, terms) is the server's business and is not part of the format.

## 2. Primitives and labels

| what | value |
|---|---|
| byte order | little-endian everywhere |
| signature 1 | Ed25519 (RFC 8032), verified without the cofactor, `S < L` |
| signature 2 | ML-DSA-65 (FIPS 204, pure, empty context) |
| KEM | X-Wing: X25519 + ML-KEM-768 (draft-connolly-cfrg-xwing-kem) |
| KDF | HKDF-SHA256, empty salt |
| AEAD | XChaCha20-Poly1305 |
| MAC, hash | HMAC-SHA256, SHA-256 |

Every input of a signature, hash, MAC or KDF starts with its own label; the zero byte is part of the label.

| label | where |
|---|---|
| `lease/v1/sig\0` | signed message: `M = label ‖ body` |
| `lease/v1/device\0` | `device_id` |
| `lease/v1/module\0` | module key wrap |
| `lease/v1/key\0` | check symbols of the license key |
| `lease/v1/keyhash\0` | the license key hash the server stores |
| `lease/v1/challenge\0` | renewal challenge tag |
| `lease/v1/eseed\0` | challenge encapsulation randomness |
| `lease/v1/pop\0` | challenge answer |
| `lease/v1/offline\0` | offline reply |
| `lease/v1/vector\0` | the vector generator only |

One label for both signature algorithms instead of the ML-DSA context: a label in the message works the same in every implementation.

## 3. Format

Positional, no tags. `uN` are unsigned little-endian; `bytes8` / `bytes16` are a `u8` / `u16` length, then the bytes.

| # | field | type | rule |
|---|---|---|---|
| 1 | magic | 5 bytes | ASCII `LEASE` |
| 2 | version | u8 | `1` |
| 3 | kid | u8 | signing key number |
| 4 | license_id | 16 | |
| 5 | device_id | 16 | §5 |
| 6 | product | bytes8 | ASCII `[a-z0-9._-]{1,64}` |
| 7 | features | u16 count × u16 | strictly ascending, at most 256 |
| 8 | issued_at | u64 | server time, unix seconds |
| 9 | expires_at | u64 | `> issued_at` |
| 10 | grace_s | u32 | at most 30 days (2 592 000) |
| 11 | device_pub | bytes16 | exactly 1216 bytes (X-Wing) |
| 12 | modules | u8 count × { module_id u16 · enc bytes16 · wrapped bytes16 } | `module_id` strictly ascending, at most 16; `enc` 1120 bytes, `wrapped` 48 |
| 13 | watermark | 16 | |
| — | **end of body** | | |
| 14 | sig_ed25519 | 64 | |
| 15 | sig_mldsa65 | bytes16 | exactly 3309 bytes |

- `issued_at` and `expires_at` are at most `2^53 − 1` (every implementation reads them without loss).
- Parsing is strict: a wrong magic or version, any broken rule, trailing bytes — a format error.
- The lengths of fixed fields are written out for future versions, but in v1 they must have the exact value.
- `features` are numbers of capabilities the program turns on by the lease; their meaning is up to the product.

## 4. Signatures

`M = "lease/v1/sig\0" ‖ body`. A lease is valid only when **both** signatures are (AND, not OR). The reference signs ML-DSA
deterministically (for the vectors); a server may sign hedged — verification does not depend on it.

## 5. Device

The device key is an X-Wing pair from 32 random bytes (the seed) made on the device; the seed never leaves the machine.
`device_id = SHA-256("lease/v1/device\0" ‖ device_pub)[0..16]`. There is no separate hardware id: the device is its key.

## 6. Module key wrap

```
ss, enc = X-Wing.Encaps(device_pub)                         a new encapsulation for every wrap
okm     = HKDF-SHA256(ikm = ss, info = "lease/v1/module\0" ‖ u16 module_id ‖ license_id ‖ device_id, L = 56)
wrapped = XChaCha20-Poly1305(key = okm[0..32], nonce = okm[32..56], AAD = empty)(module_key[32])
```

Key and nonce come from a single-use shared secret, so a fixed nonce derivation is safe. Swapping the module, the license or
the device breaks the tag.

## 7. `check`

Input: the lease, `now` (the device clock), `last_seen` (the stored maximum of `now`), this device's `device_pub`, `product`,
public keys by `kid` (Ed25519 + ML-DSA-65 pairs). Output: status, reason, the new `last_seen`, the lease.

The step order is normative; the first step that fires gives the result.

| step | condition | status · reason |
|---|---|---|
| 1 | parsing by §3 fails | `invalid · format` |
| 2 | no key for `kid` | `invalid · kid` |
| 3 | at least one signature is wrong | `invalid · signature` |
| 4 | the lease's `device_pub` is not ours, or `device_id` does not match it | `invalid · device` |
| 5 | `product` is not ours | `invalid · product` |
| 6 | `now + 48 h < max(issued_at, last_seen)` | `need_renew · clock` |
| 7 | `now < expires_at` | `ok` |
| 8 | `now < expires_at + grace_s` | `grace` |
| 9 | otherwise | `need_renew · expired` |

- The new `last_seen = max(last_seen, now)` for every status except `invalid` (then it stays). The program stores it.
- Bounds: `now = expires_at` is already `grace`; `now = expires_at + grace_s` is already `need_renew`.
- **`last_seen` belongs to a lease.** A new lease (activation, renewal, offline reply) is checked by `install`: `check` with
  `last_seen = 0`, since the server's signed `issued_at` can be trusted. Store the new lease and `last_seen` only when the status
  is not `invalid`. Without the reset, a clock that once ran ahead would lock even a fresh lease forever.
- `need_renew · clock` is not a lock: after a renewal everything works.

## 8. License key for people

`<PREFIX>-XXXXX-XXXXX-XXXXX-XXXXX-CCCCC`, Crockford base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`). The seller picks the prefix,
`[A-Z0-9]{1,8}` (e.g. `SLNK`); it is not part of the check.

- 20 data symbols: the first 100 bits of random bytes (at least 13), high bit first.
- 5 check symbols: the first 25 bits of `SHA-256("lease/v1/key\0" ‖ the 20 data symbols in ASCII)`.
- Input is tolerant: case, spaces and dashes; the prefix is optional; `O → 0`, `I` and `L → 1`. Errors: `length`, `symbol`, `check`.
- The server keeps only `SHA-256("lease/v1/keyhash\0" ‖ the 20 data symbols)`.

100 bits cannot be brute-forced; 25 check bits let a random typo through once in 33 million.

## 9. Activation

Activation exchanges the license key and `device_pub` for the first lease. The exchange itself (HTTP, request format) is the
server's; the program checks the lease it gets with `install` (§7). Activation has no proof of possession: the license key is
itself the right to take a device slot.

## 10. Online renewal with proof of possession

Without a proof, a copy of a lease could be renewed from any machine. X-Wing is a key exchange, not a signature, so possession is
proven by a challenge and an answer. The server keeps no state: everything is derived from its secret `K` (32 bytes).

```mermaid
sequenceDiagram
    participant U as program (seed)
    participant S as server (secret K)
    U->>S: renew {lease}
    S->>S: our lease? license active? device bound?
    S-->>U: challenge {token, enc}
    U->>U: ss = X-Wing.Decaps(enc, seed)<br/>proof = HMAC(ss, label ‖ token)
    U->>S: {lease, token, proof}
    S->>S: tag, deadline, ss from eseed → proof?
    S-->>U: new lease
```

| what | rule |
|---|---|
| `token` | 56 bytes: `nonce[16] ‖ u64 deadline ‖ tag[32]`; `tag = HMAC-SHA256(K, "lease/v1/challenge\0" ‖ nonce ‖ u64 deadline ‖ device_id ‖ license_id)` |
| `deadline` | `now + 120` |
| `eseed` | `HKDF-SHA256(ikm = K, info = "lease/v1/eseed\0" ‖ nonce ‖ device_id, L = 64)` |
| `enc` | `X-Wing.Encaps(device_pub, eseed)`, 1120 bytes |
| `proof` | `HMAC-SHA256(ss, "lease/v1/pop\0" ‖ token)`, 32 bytes |
| server verdicts | `ok` · `token` (length, tag, another device or license) · `expired` (`now ≥ deadline` or `deadline − now > 120`) · `proof` |

A replay within 120 s gives a new lease for the same device, useless without its seed. A leak of `K` lets someone forge
challenges, not leases. The client needs only X-Wing decaps and HMAC-SHA256.

## 11. Offline renewal by files

The request is the current lease as is (an expired one is fine). The reply is sealed to the device:

```
reply = "LEASEREPLY" ‖ u8 version = 1 ‖ enc[1120] ‖ ct
ss, enc = X-Wing.Encaps(device_pub)
okm = HKDF-SHA256(ikm = ss, info = "lease/v1/offline\0" ‖ license_id ‖ device_id, L = 56)
ct  = XChaCha20-Poly1305(key = okm[0..32], nonce = okm[32..56], AAD = empty)(the new lease)
```

The program opens the reply with its seed and checks the lease inside with `install`. Opening errors: `short`, `magic`,
`version`, `tag`. Someone with a copy of the lease gets only ciphertext. Its own `info` label: a reply cannot pass for a module wrap.

## 12. Vectors

`bun run vectors` builds `vectors/*.json` from `tools/build-vectors.ts`; a test compares the files on disk with a fresh build.
Every input is `seed(name, n)`: blocks of `SHA-256("lease/v1/vector\0" ‖ name ‖ u8 counter)`, counter 0, 1, …, the first `n` bytes
(32 by default). The "server time" of the vectors is `T0 = 1796601600` (2026-12-07T00:00:00Z).

| file | what |
|---|---|
| `keys.json` | signing seeds and public keys (kid 1 and a second kid 2); seeds, keys and `device_id` of two devices |
| `wrap.json` | module wrap: `eseed`, shared secret, `enc`, `wrapped`; unwrap cases |
| `lease.json` | fields, `body`, both signatures, the whole lease |
| `check.json` | cases: lease, `now`, `last_seen`, device, product, keys, `install` → status, reason, `last_seen` |
| `key.json` | a key from random bytes, its hash, typed variants → parse result |
| `pop.json` | challenge, shared secret, `proof`; server verdicts |
| `offline.json` | the reply from `eseed`; opening and errors |
| `mldsa65.json` | differential ML-DSA-65 cases for implementations with their own verify |
| `sizes.json` | field and lease sizes |

Format cases carry **real signatures** over a non-canonical body: an implementation that checks the signature before the format,
or skips a rule, gets the wrong reason.
