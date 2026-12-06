// key.ts — license key for people: <PREFIX>-XXXXX-XXXXX-XXXXX-XXXXX-CCCCC (Crockford base32, 100 random bits + 25-bit check)
// formatKey(random, prefix) · parseKey(typed, prefix) → canonical | error · keyHash(data) — what the server stores (LEASE_SPEC §8)
import { sha256 } from "@noble/hashes/sha2.js";
import { concat, utf8 } from "./bytes";
import { LABEL } from "./consts";

export const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const DATA = 20, CHECK = 5;
const PREFIX_RE = /^[A-Z0-9]{1,8}$/;

/** 5-bit symbols from the first n*5 bits of bytes, high bit first */
function bitsToSymbols(b: Uint8Array, n: number): string {
  let out = "", acc = 0, bits = 0, i = 0;
  while (out.length < n) {
    if (bits < 5) { acc = (acc << 8) | (b[i++] ?? 0); bits += 8; }
    out += ALPHABET[(acc >>> (bits - 5)) & 31];
    bits -= 5;
    acc &= (1 << bits) - 1;
  }
  return out;
}

const checkOf = (data: string) => bitsToSymbols(sha256(concat(LABEL.key, utf8(data))), CHECK);

/** random — at least 13 bytes; only the first 100 bits are used */
export function formatKey(random: Uint8Array, prefix: string): string {
  if (!PREFIX_RE.test(prefix)) throw new Error("prefix: 1–8 of [A-Z0-9]");
  if (random.length < 13) throw new Error("need 13 random bytes");
  const data = bitsToSymbols(random, DATA);
  return prefix + "-" + (data + checkOf(data)).match(/.{5}/g)!.join("-");
}

export type ParsedKey = { ok: true; key: string; data: string } | { ok: false; error: "length" | "symbol" | "check" };

/** Tolerant input: case, spaces, dashes, the prefix optional, O→0, I/L→1 (Crockford) */
export function parseKey(typed: string, prefix: string): ParsedKey {
  if (!PREFIX_RE.test(prefix)) throw new Error("prefix: 1–8 of [A-Z0-9]");
  let s = typed.toUpperCase().replace(/[\s-]/g, "");
  if (s.startsWith(prefix) && s.length === prefix.length + DATA + CHECK) s = s.slice(prefix.length);
  s = s.replace(/O/g, "0").replace(/[IL]/g, "1");
  if (s.length !== DATA + CHECK) return { ok: false, error: "length" };
  if ([...s].some((c) => !ALPHABET.includes(c))) return { ok: false, error: "symbol" };
  const data = s.slice(0, DATA);
  if (s.slice(DATA) !== checkOf(data)) return { ok: false, error: "check" };
  return { ok: true, key: prefix + "-" + s.match(/.{5}/g)!.join("-"), data };
}

/** The server keeps only this hash, never the key */
export const keyHash = (data: string) => sha256(concat(LABEL.keyHash, utf8(data)));
