// typed-signer.js — SIMD-0759 (Typed Transaction Signers, status: Idea) v2
// transactions with an ML-DSA-44 fee payer. Pure functions, no network, no
// persistent keys. The wire format follows the draft as read on 2026-12-18
// and the v1 layout of SIMD-0385; EdgeNet runs a build of it, so verify
// against the cluster before relying on any detail here.

import { concatBytes, utf8, u8, u16, u32, u64, base58Decode, sha256, findProgramAddress,
         isOnCurve, equalBytes } from "./base.js";
import { ml_dsa44 } from "../vendor/mldsa.js";

export const VERSION_V2 = 130;
export const SCHEME_ED25519 = 0x00;
export const SCHEME_MLDSA44 = 0x01; // transaction scheme id; the PQ key registry uses 0x20 for the same algorithm
export const PK_LEN = 1312, SIG_LEN = 2420, BUMP_LEN = 1;
export const TYPED_SIG_LEN = 1 + BUMP_LEN + PK_LEN + SIG_LEN; // 3734
export const SYSTEM_PROGRAM = new Uint8Array(32);
export const LIMIT_V2_8K = 8192;
const KDF_TAG = "solana-ml-dsa-44-key-derive-v1";

/** seed (32 bytes) -> { publicKey, secretKey } per SIMD-0759 "Key derivation". */
export async function deriveKeypair(seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error("seed must be 32 bytes");
  const xi = await sha256(concatBytes(utf8(KDF_TAG), seed));
  return ml_dsa44.keygen(xi);
}

/** PDA of the System Program: seeds "typed-signer", scheme, sha256(pk); highest off-curve bump. */
export async function typedSignerAddress(publicKey, scheme = SCHEME_MLDSA44) {
  const { address, bump } = await findProgramAddress(
    [utf8("typed-signer"), u8(scheme), await sha256(publicKey)], SYSTEM_PROGRAM);
  return { address, bump };
}

/** ML-DSA.Sign with the 32-byte typed signer address as the FIPS 204 context. */
export function signTyped(secretKey, message, address) {
  return ml_dsa44.sign(message, secretKey, { context: address });
}

export function encodeTypedSignature({ scheme = SCHEME_MLDSA44, bump, publicKey, signature }) {
  if (publicKey.length !== PK_LEN || signature.length !== SIG_LEN) throw new Error("bad key/signature length");
  return concatBytes(u8(scheme), u8(bump), publicKey, signature);
}

/** v1/v2 message: SIMD-0385 layout. System transfer from `payer` to `to`. */
// Config mask bits (SIMD-0385): [0,1] priority fee u64, [2] compute-unit limit u32,
// [3] loaded-accounts data size limit u32. Values are laid out in bit order.
export function buildTransferMessage({ payer, to, lamports, blockhash, priorityFeeLamports = null,
                                       computeUnitLimit = null, loadedAccountsDataSizeLimit = null }) {
  if (payer.length !== 32 || to.length !== 32 || blockhash.length !== 32) throw new Error("32-byte addresses/blockhash required");
  if (equalBytes(payer, to)) throw new Error("payer and recipient must differ");
  const lamportsBig = BigInt(lamports);
  if (lamportsBig < 0n || lamportsBig >= 1n << 64n) throw new Error("lamports out of range");
  const u32Cap = (n, name) => {
    if (!Number.isSafeInteger(n) || n < 0 || n > 0xffffffff) throw new Error(`${name} must be a u32`);
    return u32(n);
  };
  let mask = 0; const cfg = [];
  if (priorityFeeLamports !== null) { mask |= 0b11; cfg.push(u64(priorityFeeLamports)); }
  if (computeUnitLimit !== null) { mask |= 0b100; cfg.push(u32Cap(computeUnitLimit, "computeUnitLimit")); }
  if (loadedAccountsDataSizeLimit !== null) { mask |= 0b1000; cfg.push(u32Cap(loadedAccountsDataSizeLimit, "loadedAccountsDataSizeLimit")); }
  const config = concatBytes(...cfg);
  const data = concatBytes(u32(2), u64(lamportsBig)); // SystemInstruction::Transfer
  return concatBytes(
    u8(VERSION_V2), Uint8Array.of(1, 0, 1), u32(mask), blockhash,
    u8(1), u8(3), payer, to, SYSTEM_PROGRAM, config,
    Uint8Array.of(2, 2), u16(data.length),   // (program idx, #accounts, #data bytes)
    Uint8Array.of(0, 1), data);
}

export function assembleTransaction(message, typedSignatures) {
  return concatBytes(message, ...typedSignatures);
}

/** Parse + verify a one-signer-per-address v2 tx as sigverify would (scheme 0x01 only here). */
export async function verifyV2Transaction(tx) {
  if (tx[0] !== VERSION_V2) throw new Error("not a v2 transaction");
  const nSigs = tx[1], nRoSigned = tx[2];
  if (nSigs < 1 || nRoSigned >= nSigs) throw new Error("bad header");
  let o = 4 + 4 + 32;                      // version, header, mask, blockhash
  const mask = new DataView(tx.buffer, tx.byteOffset + 4, 4).getUint32(0, true);
  const nIx = tx[o++], nAddr = tx[o++];
  const addrs = []; for (let i = 0; i < nAddr; i++) { addrs.push(tx.slice(o, o + 32)); o += 32; }
  let pop = 0; for (let m = mask; m; m &= m - 1) pop++;
  o += 4 * pop;
  const headers = [];
  for (let i = 0; i < nIx; i++) { headers.push([tx[o], tx[o + 1], tx[o + 2] | tx[o + 3] << 8]); o += 4; }
  for (const [, na, nd] of headers) o += na + nd;
  const message = tx.slice(0, o);
  for (let i = 0; i < nSigs; i++) {
    const scheme = tx[o++];
    if (scheme !== SCHEME_MLDSA44) throw new Error(`scheme 0x${scheme.toString(16)} unknown or not handled here`);
    const bump = tx[o]; o += BUMP_LEN;
    const pk = tx.slice(o, o + PK_LEN); o += PK_LEN;
    const sig = tx.slice(o, o + SIG_LEN); o += SIG_LEN;
    const addr = await sha256(concatBytes(utf8("typed-signer"), u8(scheme), await sha256(pk), u8(bump),
      SYSTEM_PROGRAM, utf8("ProgramDerivedAddress")));
    if (isOnCurve(addr) || !equalBytes(addr, addrs[i])) return false;
    if (!ml_dsa44.verify(sig, message, pk, { context: addr })) return false;
  }
  if (o !== tx.length) throw new Error("trailing data after typed signatures");
  return true;
}

/** Decode a v2 tx that is exactly one System transfer (what buildTransferMessage emits). */
export function parseSingleTransfer(tx) {
  if (tx[0] !== VERSION_V2 || tx[1] !== 1 || tx[2] !== 0 || tx[3] !== 1) throw new Error("not a one-signer v2 transfer");
  const mask = new DataView(tx.buffer, tx.byteOffset + 4, 4).getUint32(0, true);
  const blockhash = tx.slice(8, 40);
  if (tx[40] !== 1 || tx[41] !== 3) throw new Error("expected 1 instruction and 3 addresses");
  const addrs = [0, 1, 2].map(i => tx.slice(42 + 32 * i, 74 + 32 * i));
  if (!equalBytes(addrs[2], SYSTEM_PROGRAM)) throw new Error("third address is not the System Program");
  if ((mask & 0b11) !== 0 && (mask & 0b11) !== 0b11) throw new Error("priority fee bits must both be set");
  if (mask & ~0b1111) throw new Error("unsupported config mask 0x" + mask.toString(16));
  let o = 138, priorityFee = null, computeUnitLimit = null, loadedAccountsDataSizeLimit = null;
  const cdv = (n) => new DataView(tx.buffer, tx.byteOffset + o, n);
  if (mask & 0b11) { priorityFee = cdv(8).getBigUint64(0, true); o += 8; }
  if (mask & 0b100) { computeUnitLimit = cdv(4).getUint32(0, true); o += 4; }
  if (mask & 0b1000) { loadedAccountsDataSizeLimit = cdv(4).getUint32(0, true); o += 4; }
  const dv = new DataView(tx.buffer, tx.byteOffset + o, 4 + 14);
  if (tx[o] !== 2 || tx[o + 1] !== 2 || dv.getUint16(2, true) !== 12 || tx[o + 4] !== 0 || tx[o + 5] !== 1) throw new Error("not a single System transfer");
  if (new DataView(tx.buffer, tx.byteOffset + o + 6, 4).getUint32(0, true) !== 2) throw new Error("not SystemInstruction::Transfer");
  const lamports = new DataView(tx.buffer, tx.byteOffset + o + 10, 8).getBigUint64(0, true);
  return { payer: addrs[0], to: addrs[1], lamports, blockhash, priorityFee, computeUnitLimit, loadedAccountsDataSizeLimit };
}
