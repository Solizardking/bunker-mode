// cosign.js — 2-of-2 ML-DSA-44 co-signing of one Transaction v2 (SIMD-0759 draft)
// on EdgeNet. Pure functions: no network, no storage, no persistent keys.
//
// Party A (proposer, fee payer) builds a v2 message that moves test lamports out
// of BOTH A's and B's ML-DSA-44 typed-signer addresses, plus a Memo carrying the
// SHA-256 digest of the proposal text, so the runtime needs both signatures.
// A partial-signs, leaving B's slot as a 65-byte zero placeholder, and hands B a
// base64 JSON envelope. B checks the TxV2 ID, the proposal digest, the memo and
// A's signature, co-signs, and the fully signed wire can be simulated or sent.
//
// Wire layout (matches @solana/web3.js experimental TransactionV2):
//   message: 0x82 | 2 sigs, 0 ro-signed, 2 ro-unsigned | mask u32 = 0x0c
//            | blockhash(32) | 3 ix | 5 addresses [A, B, recipient, System, Memo]
//            | cu limit u32 | loaded-accounts limit u32
//            | ix headers (4 B each) | ix payloads
//   signatures: slot A (3734 B typed ML-DSA-44) | slot B (3734 B, or 65 zero bytes if missing)
// TxV2 ID = hex(BLAKE3("solana-tx-message-v1" || message)); it never depends on signatures.

import { concatBytes, utf8, u8, u16, u32, u64, base58Decode, base58Encode, sha256, equalBytes, bytesToHex } from "./base.js";
import { ml_dsa44 } from "../vendor/mldsa.js";
import { blake3 } from "../vendor/blake3.js";
import { VERSION_V2, SCHEME_MLDSA44, PK_LEN, SIG_LEN, TYPED_SIG_LEN, SYSTEM_PROGRAM, LIMIT_V2_8K,
         typedSignerAddress, signTyped, encodeTypedSignature } from "./typed-signer.js";

export const MEMO_PROGRAM = base58Decode("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
export const PLACEHOLDER_LEN = 65; // unsigned slot in a partially signed v2 wire
export const COSIGN_CU_LIMIT = 300_000;
export const COSIGN_LOADED_ACCOUNTS_LIMIT = 1_000_000;
export const MEMO_PREFIX = "pq-vault-2of2 proposal sha256=";
export const ENVELOPE_KIND = "txv2-cosign-request";
export const MAX_NOTE_LEN = 280;
const TX_ID_PREFIX = utf8("solana-tx-message-v1");

const hex32 = b => bytesToHex(b);

/** SHA-256 hex digest of the proposal text (UTF-8). */
export async function proposalDigest(proposal) {
  return hex32(await sha256(utf8(proposal)));
}

/** Proposal text bound into the memo: the note plus who pays whom, so the digest covers the transfer. */
export function proposalText({ a, b, to, lamportsA, lamportsB, note = "" }) {
  if (note.length > MAX_NOTE_LEN) throw new Error(`proposal note is longer than ${MAX_NOTE_LEN} characters`);
  return JSON.stringify({ type: "vault-withdrawal-2of2", from: [base58Encode(a), base58Encode(b)],
    to: base58Encode(to), lamportsA: BigInt(lamportsA).toString(), lamportsB: BigInt(lamportsB).toString(), note });
}

export function memoText(digestHex) {
  if (!/^[0-9a-f]{64}$/.test(digestHex)) throw new Error("digest must be 64 lowercase hex characters");
  return MEMO_PREFIX + digestHex;
}

/** TxV2 ID of serialized message bytes. */
export function txV2Id(message) {
  return hex32(blake3(concatBytes(TX_ID_PREFIX, message)));
}

function u64InRange(n, name) {
  const v = BigInt(n);
  if (v <= 0n || v >= 1n << 64n) throw new Error(`${name} must be between 1 and 2^64-1 lamports`);
  return v;
}

/** Unsigned 2-of-2 message: A -> recipient, B -> recipient, Memo(digest) signed by A and B. */
export function buildCosignMessage({ a, b, to, lamportsA, lamportsB, blockhash, digestHex,
                                     computeUnitLimit = COSIGN_CU_LIMIT,
                                     loadedAccountsDataSizeLimit = COSIGN_LOADED_ACCOUNTS_LIMIT }) {
  for (const [k, v] of [["A", a], ["B", b], ["recipient", to], ["blockhash", blockhash]]) {
    if (!(v instanceof Uint8Array) || v.length !== 32) throw new Error(`${k} must be 32 bytes`);
  }
  if (equalBytes(a, b)) throw new Error("Party A and Party B must be different addresses");
  if (equalBytes(a, to) || equalBytes(b, to)) throw new Error("recipient must differ from Party A and Party B");
  const la = u64InRange(lamportsA, "amount from A"), lb = u64InRange(lamportsB, "amount from B");
  for (const [n, name] of [[computeUnitLimit, "computeUnitLimit"], [loadedAccountsDataSizeLimit, "loadedAccountsDataSizeLimit"]]) {
    if (!Number.isSafeInteger(n) || n < 0 || n > 0xffffffff) throw new Error(`${name} must be a u32`);
  }
  const memo = utf8(memoText(digestHex));
  const transfer = l => concatBytes(u32(2), u64(l));
  const ixHeader = (prog, nAcc, nData) => concatBytes(u8(prog), u8(nAcc), u16(nData));
  return concatBytes(
    u8(VERSION_V2), Uint8Array.of(2, 0, 2), u32(0b1100), blockhash,
    u8(3), u8(5), a, b, to, SYSTEM_PROGRAM, MEMO_PROGRAM,
    u32(computeUnitLimit), u32(loadedAccountsDataSizeLimit),
    ixHeader(3, 2, 12), ixHeader(3, 2, 12), ixHeader(4, 2, memo.length),
    Uint8Array.of(0, 2), transfer(la),
    Uint8Array.of(1, 2), transfer(lb),
    Uint8Array.of(0, 1), memo);
}

const isZero = b => b.every(x => x === 0);

/**
 * Strict parser for the 2-of-2 wire. Returns message, addresses, transfers, memo,
 * and slots [{ present, bump?, publicKey?, signature?, offset }].
 * Throws on anything that is not exactly this layout.
 */
export function parseCosignWire(tx) {
  if (!(tx instanceof Uint8Array)) throw new Error("transaction must be bytes");
  if (tx.length > LIMIT_V2_8K) throw new Error(`transaction is ${tx.length} bytes, over the ${LIMIT_V2_8K} limit`);
  if (tx.length < 42) throw new Error("transaction too short");
  if (tx[0] !== VERSION_V2) throw new Error("not a v2 transaction");
  if (tx[1] !== 2 || tx[2] !== 0 || tx[3] !== 2) throw new Error("expected a 2-signer v2 header (2 required, 0 readonly signed, 2 readonly unsigned)");
  const mask = new DataView(tx.buffer, tx.byteOffset + 4, 4).getUint32(0, true);
  if (mask !== 0b1100) throw new Error("expected config with compute-unit and loaded-accounts limits only");
  const blockhash = tx.slice(8, 40);
  if (tx[40] !== 3 || tx[41] !== 5) throw new Error("expected 3 instructions and 5 addresses");
  const addrs = [0, 1, 2, 3, 4].map(i => tx.slice(42 + 32 * i, 74 + 32 * i));
  if (!equalBytes(addrs[3], SYSTEM_PROGRAM)) throw new Error("address 3 is not the System Program");
  if (!equalBytes(addrs[4], MEMO_PROGRAM)) throw new Error("address 4 is not the Memo program");
  const dv = (o, n) => new DataView(tx.buffer, tx.byteOffset + o, n);
  const computeUnitLimit = dv(202, 4).getUint32(0, true);
  const loadedAccountsDataSizeLimit = dv(206, 4).getUint32(0, true);
  let o = 210;
  const need = n => { if (o + n > tx.length) throw new Error("transaction truncated"); };
  const headers = [];
  for (let i = 0; i < 3; i++) { need(4); headers.push([tx[o], tx[o + 1], tx[o + 2] | (tx[o + 3] << 8)]); o += 4; }
  const [h0, h1, h2] = headers;
  if (h0[0] !== 3 || h0[1] !== 2 || h0[2] !== 12 || h1[0] !== 3 || h1[1] !== 2 || h1[2] !== 12) throw new Error("first two instructions must be System transfers");
  if (h2[0] !== 4 || h2[1] !== 2) throw new Error("third instruction must be a Memo with 2 accounts");
  const readTransfer = (from, to) => {
    need(14);
    if (tx[o] !== from || tx[o + 1] !== to) throw new Error("transfer accounts are not as expected");
    if (dv(o + 2, 4).getUint32(0, true) !== 2) throw new Error("not SystemInstruction::Transfer");
    const lamports = dv(o + 6, 8).getBigUint64(0, true);
    o += 14;
    return lamports;
  };
  const lamportsA = readTransfer(0, 2);
  const lamportsB = readTransfer(1, 2);
  need(2 + h2[2]);
  if (tx[o] !== 0 || tx[o + 1] !== 1) throw new Error("memo must be signed by Party A and Party B");
  const memo = new TextDecoder("utf-8", { fatal: true }).decode(tx.slice(o + 2, o + 2 + h2[2]));
  o += 2 + h2[2];
  if (!memo.startsWith(MEMO_PREFIX) || !/^[0-9a-f]{64}$/.test(memo.slice(MEMO_PREFIX.length))) throw new Error("memo does not carry a proposal sha256 digest");
  const message = tx.slice(0, o);
  const slots = [];
  for (let i = 0; i < 2; i++) {
    const rest = tx.length - o;
    const placeholderHere = rest >= PLACEHOLDER_LEN && isZero(tx.subarray(o, o + PLACEHOLDER_LEN)) &&
      (i === 0 ? (rest === PLACEHOLDER_LEN + TYPED_SIG_LEN || rest === 2 * PLACEHOLDER_LEN) : rest === PLACEHOLDER_LEN);
    if (placeholderHere) {
      slots.push({ present: false, offset: o });
      o += PLACEHOLDER_LEN;
      continue;
    }
    need(TYPED_SIG_LEN);
    const scheme = tx[o];
    if (scheme !== SCHEME_MLDSA44) throw new Error(`slot ${i}: scheme 0x${scheme.toString(16)} is not ML-DSA-44`);
    slots.push({ present: true, scheme, bump: tx[o + 1], publicKey: tx.slice(o + 2, o + 2 + PK_LEN),
      signature: tx.slice(o + 2 + PK_LEN, o + TYPED_SIG_LEN), offset: o });
    o += TYPED_SIG_LEN;
  }
  if (o !== tx.length) throw new Error("trailing data after typed signatures");
  return { message, blockhash, a: addrs[0], b: addrs[1], to: addrs[2], lamportsA, lamportsB, memo,
    digestHex: memo.slice(MEMO_PREFIX.length), computeUnitLimit, loadedAccountsDataSizeLimit, slots, txId: txV2Id(message) };
}

/** Why a present slot is invalid for the signer address, or null if it verifies. */
async function slotProblem(slot, message, addr, who) {
  if (!slot.present) return `${who} has not signed`;
  const derived = await typedSignerAddress(slot.publicKey);
  if (!equalBytes(derived.address, addr)) return `${who}: ML-DSA-44 public key does not derive the signer's address (swapped key?)`;
  if (derived.bump !== slot.bump) return `${who}: bump ${slot.bump} is not the canonical bump ${derived.bump}`;
  if (!ml_dsa44.verify(slot.signature, message, slot.publicKey, { context: addr })) return `${who}: ML-DSA-44 signature invalid (wrong key, message or FIPS 204 context?)`;
  return null;
}

/** Verify slots. requireAll=false accepts a missing Party B slot but never a missing Party A slot. */
export async function verifyCosignWire(tx, { requireAll = true } = {}) {
  const p = parseCosignWire(tx);
  const problems = [];
  const pa = await slotProblem(p.slots[0], p.message, p.a, "Party A");
  if (pa) problems.push(pa);
  if (p.slots[1].present || requireAll) {
    const pb = await slotProblem(p.slots[1], p.message, p.b, "Party B");
    if (pb) problems.push(pb);
  }
  return { ok: problems.length === 0, problems, parsed: p, signedBy: [p.slots[0].present, p.slots[1].present] };
}

async function typedSigFor(key, message, addr, who) {
  const derived = await typedSignerAddress(key.publicKey);
  if (!equalBytes(derived.address, addr)) throw new Error(`${who}'s key does not match the ${who} address in this transaction`);
  return encodeTypedSignature({ bump: derived.bump, publicKey: key.publicKey, signature: signTyped(key.secretKey, message, addr) });
}

/** Party A: build, compute the pre-signing ID, partial-sign, and package the handoff envelope. */
export async function proposeCosign({ keyA, b, to, lamportsA, lamportsB, blockhash, note = "" }) {
  const { address: a } = await typedSignerAddress(keyA.publicKey);
  const proposal = proposalText({ a, b, to, lamportsA, lamportsB, note });
  const intentDigest = await proposalDigest(proposal);
  const message = buildCosignMessage({ a, b, to, lamportsA, lamportsB, blockhash, digestHex: intentDigest });
  const txId = txV2Id(message); // pre-signing: no signature exists yet
  const sigA = await typedSigFor(keyA, message, a, "Party A");
  const wire = concatBytes(message, sigA, new Uint8Array(PLACEHOLDER_LEN));
  const v = await verifyCosignWire(wire, { requireAll: false });
  if (!v.ok) throw new Error("Party A partial signature failed local verification: " + v.problems.join("; "));
  const envelope = { kind: ENVELOPE_KIND, v: 1, txId, wireBase64: encodeB64(wire), proposal, intentDigest };
  return { a, message, txId, proposal, intentDigest, wire, envelope, handoff: encodeHandoff(envelope) };
}

/** Party B: co-sign a verified partially signed wire. */
export async function cosignAsB(wire, keyB) {
  const v = await verifyCosignWire(wire, { requireAll: false });
  if (!v.ok) throw new Error("refusing to co-sign: " + v.problems.join("; "));
  const p = v.parsed;
  if (p.slots[1].present) throw new Error("Party B slot is already signed");
  const sigB = await typedSigFor(keyB, p.message, p.b, "Party B");
  const full = concatBytes(p.message, wire.subarray(p.slots[0].offset, p.slots[0].offset + TYPED_SIG_LEN), sigB);
  const all = await verifyCosignWire(full);
  if (!all.ok) throw new Error("co-signed transaction failed local verification: " + all.problems.join("; "));
  if (all.parsed.txId !== p.txId) throw new Error("TxV2 ID changed while co-signing");
  return full;
}

// ---- base64 (browser-safe, no Buffer) ----
export function encodeB64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x2000) s += String.fromCharCode(...bytes.subarray(i, i + 0x2000));
  return btoa(s);
}
export function decodeB64(text) {
  const clean = String(text).replace(/\s+/g, "");
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) throw new Error("input is not base64");
  return Uint8Array.from(atob(clean), c => c.charCodeAt(0));
}
export function encodeHandoff(envelope) {
  return encodeB64(utf8(JSON.stringify(envelope)));
}

/**
 * Party B: open and check a handoff envelope. Checks the envelope shape, the TxV2 ID,
 * the proposal digest, that the memo carries that digest, that the proposal matches the
 * wire, that A signed and B has not, and A's partial signature.
 */
export async function openHandoff(handoff) {
  let env;
  try { env = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(decodeB64(handoff))); }
  catch (e) { throw new Error("handoff is not a base64 JSON envelope: " + e.message); }
  if (!env || typeof env !== "object" || env.kind !== ENVELOPE_KIND) throw new Error("handoff is not a " + ENVELOPE_KIND + " envelope");
  for (const k of ["txId", "wireBase64", "proposal", "intentDigest"]) {
    if (typeof env[k] !== "string") throw new Error(`envelope field ${k} missing`);
  }
  const wire = decodeB64(env.wireBase64);
  const p = parseCosignWire(wire);
  const checks = [];
  const add = (name, ok, detail = "") => checks.push({ name, ok, detail });
  add("TxV2 ID matches the wire", p.txId === env.txId, p.txId);
  const digest = await proposalDigest(env.proposal);
  add("Proposal text matches its SHA-256 digest", digest === env.intentDigest, digest);
  add("Memo carries the proposal digest", p.digestHex === env.intentDigest, p.digestHex);
  let prop = null;
  try { prop = JSON.parse(env.proposal); } catch { /* checked below */ }
  const bound = !!prop && Array.isArray(prop.from) && prop.from[0] === base58Encode(p.a) && prop.from[1] === base58Encode(p.b) &&
    prop.to === base58Encode(p.to) && prop.lamportsA === p.lamportsA.toString() && prop.lamportsB === p.lamportsB.toString();
  add("Proposal names the same signers, recipient and amounts as the wire", bound);
  add("Party A signed", p.slots[0].present);
  add("Party B has not signed yet", !p.slots[1].present);
  const va = await slotProblem(p.slots[0], p.message, p.a, "Party A");
  add("Party A partial signature valid", va === null, va ?? "");
  return { ok: checks.every(c => c.ok), checks, envelope: env, wire, parsed: p };
}
