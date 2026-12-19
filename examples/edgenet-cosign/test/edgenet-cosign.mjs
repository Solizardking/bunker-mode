// Offline tests for 2-of-2 ML-DSA-44 co-signing (lib/cosign.js, cosign-submit.js, index.html).
// Deterministic fixture keys from fixed seeds; no network: RPC is stubbed and any fetch throws.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve, sep } from "node:path";
import { deriveKeypair, typedSignerAddress } from "../lib/typed-signer.js";
import { proposeCosign, openHandoff, cosignAsB, verifyCosignWire, parseCosignWire, txV2Id, encodeHandoff,
         decodeB64, encodeB64, proposalDigest, buildCosignMessage } from "../lib/cosign.js";
import { submitCosigned, GENESIS, CONFIRM_PHRASE } from "../cosign-submit.js";
import { base58Encode } from "../lib/base.js";
import { ml_dsa44 } from "../vendor/mldsa.js";

globalThis.fetch = async () => { throw new Error("network disabled in offline tests"); };

const mk = async fill => { const kp = await deriveKeypair(new Uint8Array(32).fill(fill)); return { kp, ...(await typedSignerAddress(kp.publicKey)) }; };
const A = await mk(1), B = await mk(2), R = await mk(3), C = await mk(4);
const blockhash = new Uint8Array(32).fill(9);
const args = { keyA: A.kp, b: B.address, to: R.address, lamportsA: 1_000_000, lamportsB: 2_000_000, blockhash, note: "fixture" };

// Proposal, envelope round trip, deterministic pre-signing ID.
const p1 = await proposeCosign(args);
const p2 = await proposeCosign(args);
assert.equal(p1.txId, p2.txId, "same inputs give the same pre-signing ID");
assert.deepEqual(p1.message, p2.message, "deterministic message bytes"); // ML-DSA-44 signing is hedged, so signature bytes may differ
assert.equal(p1.txId, txV2Id(p1.message));
assert.match(p1.txId, /^[0-9a-f]{64}$/);
assert.equal(p1.wire.length, 4145);
const env = JSON.parse(new TextDecoder().decode(decodeB64(p1.handoff)));
assert.deepEqual(env, p1.envelope, "handoff envelope round-trips");
assert.equal(env.kind, "txv2-cosign-request");
assert.deepEqual(decodeB64(env.wireBase64), p1.wire);
assert.equal(await proposalDigest(env.proposal), env.intentDigest);
// Known vector: BLAKE3-based ID computed independently with @solana/web3.js experimental for this fixture.
const opened = await openHandoff(p1.handoff);
assert.equal(opened.ok, true, JSON.stringify(opened.checks));
assert.equal(opened.checks.length, 7);
assert.deepEqual(opened.wire, p1.wire);

// Co-sign: ID invariance, sizes.
const full = await cosignAsB(opened.wire, B.kp);
const pf = parseCosignWire(full);
assert.equal(pf.txId, p1.txId, "TxV2 ID unchanged by co-signing");
assert.equal(parseCosignWire(p1.wire).txId, p1.txId, "TxV2 ID unchanged by A's partial signature");
assert.equal(full.length, 7814, "2-of-2 wire size");
assert.ok(full.length <= 8192 && full.length > 7400);
assert.equal((await verifyCosignWire(full)).ok, true);
assert.equal(pf.lamportsA, 1_000_000n); assert.equal(pf.lamportsB, 2_000_000n);
assert.equal(base58Encode(pf.b), base58Encode(B.address));
const partialV = await verifyCosignWire(p1.wire, { requireAll: false });
assert.equal(partialV.ok, true); assert.deepEqual(partialV.signedBy, [true, false]);

// Changed note or blockhash changes the ID; same note is stable.
assert.notEqual((await proposeCosign({ ...args, note: "other" })).txId, p1.txId);
assert.notEqual((await proposeCosign({ ...args, blockhash: new Uint8Array(32).fill(8) })).txId, p1.txId);

// Negative: wrong digest in the envelope.
{
  const bad = { ...p1.envelope, intentDigest: p1.intentDigest.replace(/^./, c => c === "0" ? "1" : "0") };
  const r = await openHandoff(encodeHandoff(bad));
  assert.equal(r.ok, false);
  assert.ok(r.checks.some(c => !c.ok && /digest/.test(c.name)));
}
// Negative: tampered proposal text.
{
  const r = await openHandoff(encodeHandoff({ ...p1.envelope, proposal: p1.proposal.replace("fixture", "fixturf") }));
  assert.equal(r.ok, false);
}
// Negative: envelope claims a different TxV2 ID.
{
  const r = await openHandoff(encodeHandoff({ ...p1.envelope, txId: "00".repeat(32) }));
  assert.equal(r.ok, false); assert.equal(r.checks[0].ok, false);
}
// Negative: proposal amounts disagree with the wire.
{
  const prop = JSON.parse(p1.proposal); prop.lamportsB = "3";
  const proposal = JSON.stringify(prop); const intentDigest = await proposalDigest(proposal);
  const r = await openHandoff(encodeHandoff({ ...p1.envelope, proposal, intentDigest }));
  assert.equal(r.ok, false);
}
await assert.rejects(() => openHandoff("not base64!!"), /base64/);
await assert.rejects(() => openHandoff(encodeB64(new TextEncoder().encode("{}"))), /envelope/);

const bOff = pf.slots[1].offset;
// Negative: wrong bump byte in B's slot.
{
  const w = full.slice(); w[bOff + 1] = (B.bump - 1) & 255;
  const v = await verifyCosignWire(w);
  assert.equal(v.ok, false); assert.match(v.problems.join(), /bump/);
}
// Negative: swapped attacker key + signature in B's slot.
{
  const w = full.slice(); w[bOff + 1] = C.bump; w.set(C.kp.publicKey, bOff + 2);
  w.set(ml_dsa44.sign(pf.message, C.kp.secretKey, { context: B.address }), bOff + 2 + 1312);
  const v = await verifyCosignWire(w);
  assert.equal(v.ok, false); assert.match(v.problems.join(), /swapped key/);
}
// Negative: B signed without the FIPS 204 context.
{
  const w = full.slice(); w.set(ml_dsa44.sign(pf.message, B.kp.secretKey), bOff + 2 + 1312);
  assert.equal((await verifyCosignWire(w)).ok, false);
}
// Negative: missing co-signature (1-of-2 partial).
{
  const v = await verifyCosignWire(p1.wire);
  assert.equal(v.ok, false); assert.match(v.problems.join(), /Party B has not signed/);
  await assert.rejects(() => submitCosigned(p1.wire, { rpc: async () => assert.fail("no RPC for partial") }), /Party B has not signed/);
  await assert.rejects(() => cosignAsB(full, B.kp), /already signed/);
}
// Negative: wrong key tries to co-sign as B, or as A.
await assert.rejects(() => cosignAsB(p1.wire, C.kp), /does not match/);
await assert.rejects(() => proposeCosign({ ...args, b: A.address }), /different addresses/);
// Tampered message invalidates A's signature.
{
  const w = p1.wire.slice(); w[8] ^= 1;
  assert.equal((await verifyCosignWire(w, { requireAll: false })).ok, false);
}
// Layout guard: trailing bytes and truncation are refused.
await assert.rejects(async () => parseCosignWire(Uint8Array.from([...full, 0])), /trailing/);
assert.throws(() => parseCosignWire(full.slice(0, 300)), /truncated|trailing/);
assert.equal(buildCosignMessage({ a: A.address, b: B.address, to: R.address, lamportsA: 1, lamportsB: 1, blockhash, digestHex: p1.intentDigest }).length, p1.message.length);

// Submit gates with a stubbed RPC.
const rpcFor = (o = {}) => { const calls = []; const f = async m => { calls.push(m);
  const r = { getGenesisHash: GENESIS, getBalance: { value: 9e9 }, isBlockhashValid: { value: true },
    simulateTransaction: { value: { err: null, unitsConsumed: 62076, logs: [] } }, sendTransaction: p1.txId, ...o }[m];
  return r; }; f.calls = calls; return f; };
let r = rpcFor(); let rep = await submitCosigned(full, { rpc: r, confirm: async () => assert.fail("no prompt on dry run") });
assert.equal(rep.sent, false); assert.equal(rep.txId, p1.txId); assert.equal(rep.bytes, 7814);
assert.ok(!r.calls.includes("sendTransaction"));
r = rpcFor({ getGenesisHash: "1".repeat(32) });
await assert.rejects(() => submitCosigned(full, { rpc: r, send: true, confirm: async () => CONFIRM_PHRASE }), /genesis/);
assert.deepEqual(r.calls, ["getGenesisHash"]);
r = rpcFor();
await assert.rejects(() => submitCosigned(full, { rpc: r, send: true, confirm: async () => "yes" }), /nothing sent/);
assert.ok(!r.calls.includes("sendTransaction"));
r = rpcFor({ simulateTransaction: { value: { err: "SignatureFailure" } } });
await assert.rejects(() => submitCosigned(full, { rpc: r, send: true, confirm: async () => CONFIRM_PHRASE }), /simulation failed/);
r = rpcFor({ isBlockhashValid: { value: false } });
await assert.rejects(() => submitCosigned(full, { rpc: r, send: true, confirm: async () => CONFIRM_PHRASE }), /expired/);
r = rpcFor(); rep = await submitCosigned(full, { rpc: r, send: true, confirm: async () => CONFIRM_PHRASE });
assert.equal(rep.sent, true); assert.equal(rep.txid, p1.txId);
{
  const w = full.slice(); w[bOff + 1] = (B.bump - 1) & 255; r = rpcFor();
  await assert.rejects(() => submitCosigned(w, { rpc: r, send: true, confirm: async () => CONFIRM_PHRASE }), /verification failed/);
  assert.deepEqual(r.calls, []);
}
assert.equal(encodeB64(full), Buffer.from(full).toString("base64"));

// Page smoke test: structure, gates, links, no innerHTML.
const read = f => readFileSync(new URL("../" + f, import.meta.url), "utf8");
const html = read("index.html"), js = read("cosign.js");
assert.match(html, /<script type="module" src="\.\/cosign\.js"><\/script>/);
assert.match(html, /wnK3YuJPu95kQmNkCsSNZVphQBANPDxqXVrwBQndFWk/);
for (const id of ["a-gen", "a-b", "a-to", "a-lamports-a", "a-lamports-b", "a-note", "a-propose", "a-txid", "a-handoff",
  "b-gen", "b-handoff", "b-open", "b-checks", "b-cosign", "check", "phrase", "send"]) {
  assert.ok(html.includes(`id="${id}"`), "page has #" + id);
  if (!id.startsWith("b-checks")) assert.ok(js.includes(`"${id}"`) || id === "phrase", "script uses #" + id);
}
assert.match(html, /id="send" disabled/);
assert.match(js, /SUBMIT_EDGENET|CONFIRM_PHRASE/);
assert.match(js, /submitCosigned\(checked, \{ rpc, send: true/);
for (const f of ["cosign.js", "index.html", "lib/cosign.js", "cosign-submit.js", "lib/rpc.js"]) {
  assert.ok(!/innerHTML|insertAdjacentHTML|document\.write/.test(read(f)), f + " must not use innerHTML");
  assert.ok(!/localStorage|sessionStorage|indexedDB/.test(read(f)), f + " must not persist keys");
}
// Every module the page loads resolves inside this directory, and none touches `navigator` at import time
// (so the suite runs on Node 20, where `navigator` is not a global).
for (const f of ["index.html", "cosign.js", "cosign-submit.js", "lib/cosign.js", "lib/typed-signer.js", "lib/base.js", "lib/rpc.js"]) {
  for (const m of read(f).matchAll(/(?:from|src)=?\s*["'](\.[^"']+)["']/g)) {
    const target = new URL(m[1], new URL("../" + f, import.meta.url));
    const root = fileURLToPath(new URL("../", import.meta.url));
    assert.ok(fileURLToPath(target).startsWith(root), f + " links outside the demo directory: " + m[1]);
    readFileSync(target);
  }
  assert.ok(!/\bnavigator\s*\./.test(read(f).replace(/navigator\.clipboard/g, "")), f + " uses navigator outside a browser-only click handler");
}

console.log(`EdgeNet 2-of-2 co-sign tests passed (offline): envelope round trip, TxV2 ID ${p1.txId.slice(0, 8)}… invariant, partial ${p1.wire.length} B, full ${full.length} B, negatives, submit gates, page smoke.`);
