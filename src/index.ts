// index.ts — public API of lease v1 (LEASE_SPEC)
export { VERSION, MAGIC, MAGIC_REPLY, REPLY_VERSION, LABEL, SIZE, LIMIT } from "./consts";
export { hex, unhex, concat, eq, utf8 } from "./bytes";
export {
  signerFromSeeds, trusted, signBody, verifyBody, signedMessage, deviceKeys, deviceId, wrapModuleKey, unwrapModuleKey,
} from "./crypto";
export type { Signer, TrustedKey, LeaseSigs, LeaseModule } from "./crypto";
export { encodeBody, encodeLease, decodeLease } from "./lease";
export type { Lease } from "./lease";
export { check, install } from "./check";
export type { Status, Reason, CheckInput, CheckResult } from "./check";
export { formatKey, parseKey, keyHash, ALPHABET } from "./key";
export type { ParsedKey } from "./key";
export { newChallenge, checkProof, proveChallenge, proofOf } from "./pop";
export type { ProofCheck } from "./pop";
export { sealReply, openReply } from "./offline";
export type { ReplyError } from "./offline";
