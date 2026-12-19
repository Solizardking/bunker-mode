#!/usr/bin/env node
// 2-of-2 ML-DSA-44 co-signing of one Transaction v2 on EdgeNet (Node-only harness).
//
//   Party A builds a v2 tx that moves test lamports out of BOTH A's and B's ML-DSA-44
//   addresses, plus a Memo with the proposal's SHA-256 digest. A computes the pre-signing
//   TxV2 ID, partial-signs, and hands B a base64 JSON envelope.
//   Party B opens the envelope, checks the ID, digest, memo and A's signature, co-signs,
//   verifies both signatures, and simulates on EdgeNet.
//
// Then 4 negative cases: N1 missing FIPS 204 context, N2 wrong bump, N3 swapped attacker
// key in B's slot, N4 1-of-2 partial (B missing).
//
// Run from this directory:
//   node cosign.mjs             co-sign + EdgeNet simulate + negatives (simulate only)
//   node cosign.mjs --offline   co-sign + negatives locally, no RPC at all
//   node cosign.mjs --send      also broadcast + confirm the good 2-of-2 tx, and try N4 send
// EdgeNet only, pinned to genesis wnK3YuJPu95kQmNkCsSNZVphQBANPDxqXVrwBQndFWk.
// All keys are ephemeral, generated in memory, never written to disk. Never fund them with real SOL.
import assert from 'node:assert/strict';
import * as W from '@solana/web3.js';
import { deriveKeypair, typedSignerAddress } from '../lib/typed-signer.js';
import { proposeCosign, openHandoff, cosignAsB, verifyCosignWire, parseCosignWire, encodeB64 } from '../lib/cosign.js';
import { base58Encode, base58Decode, randomBytes } from '../lib/base.js';
import { ml_dsa44 } from '../vendor/mldsa.js';
import { makeRpc, RPC, GENESIS } from '../lib/rpc.js';
import { submitCosigned } from '../cosign-submit.js';

const SEND = process.argv.includes('--send');
const OFFLINE = process.argv.includes('--offline');
if (SEND && OFFLINE) { console.error('--send and --offline are exclusive'); process.exit(2); }
const sleep = ms => new Promise(r => setTimeout(r, ms));
const rpc = makeRpc();

async function assertEdgenet() {
  const g = await rpc('getGenesisHash');
  if (g !== GENESIS) throw new Error(`refusing: genesis ${g} is not the pinned EdgeNet genesis ${GENESIS}`);
  console.log('EdgeNet', RPC, 'genesis', g);
}
async function fund(addr, sol = 2) {
  const a = base58Encode(addr);
  await rpc('requestAirdrop', [a, sol * 1e9]);
  for (let i = 0; i < 40; i++) {
    if ((await rpc('getBalance', [a, { commitment: 'confirmed' }])).value > 0) return;
    await sleep(500);
  }
  throw new Error('airdrop to ' + a + ' did not arrive');
}
async function simulate(wire) {
  try {
    const r = await rpc('simulateTransaction', [encodeB64(wire), { encoding: 'base64', sigVerify: true, commitment: 'confirmed' }]);
    return { ok: r.value.err === null, detail: r.value.err === null ? 'err=null' : 'err=' + JSON.stringify(r.value.err), units: r.value.unitsConsumed };
  } catch (e) { return { ok: false, detail: 'RPC error: ' + e.message }; }
}
async function web3Check(wire, requireAll = true) {
  try { const t = await W.TransactionV2.from(wire); const v = await t.verifySignatures(requireAll); return { text: `web3 from() ok, verifySignatures(${requireAll})=${v}`, rejected: !v, id: t.id }; }
  catch (e) { return { text: 'web3 from() threw: ' + e.message, rejected: true }; }
}
async function localCheck(wire) {
  try { const v = await verifyCosignWire(wire); return { text: 'local verify ok=' + v.ok + (v.problems.length ? ' (' + v.problems.join('; ') + ')' : ''), rejected: !v.ok }; }
  catch (e) { return { text: 'local parse threw: ' + e.message, rejected: true }; }
}

async function main() {
  if (!OFFLINE) await assertEdgenet();

  // ephemeral parties
  const mk = async () => { const seed = randomBytes(32); const kp = await deriveKeypair(seed); seed.fill(0); return { kp, ...(await typedSignerAddress(kp.publicKey)) }; };
  const A = await mk(), B = await mk(), R = await mk(), C = await mk();
  console.log('Party A (proposer/fee payer):', base58Encode(A.address), 'bump', A.bump);
  console.log('Party B (co-signer):         ', base58Encode(B.address), 'bump', B.bump);
  console.log('recipient:                   ', base58Encode(R.address));
  let blockhash;
  if (OFFLINE) blockhash = new Uint8Array(32).fill(3);
  else {
    await fund(A.address); await fund(B.address);
    blockhash = base58Decode((await rpc('getLatestBlockhash', [{ commitment: 'confirmed' }])).value.blockhash);
  }

  // ---- Party A ----
  const p = await proposeCosign({ keyA: A.kp, b: B.address, to: R.address, lamportsA: 1_000_000, lamportsB: 1_000_000,
    blockhash, note: 'harness 2-of-2 ' + Date.now() });
  console.log('\n[A] pre-signing TxV2 ID:', p.txId);
  console.log('[A] proposal digest:', p.intentDigest);
  console.log('[A] partial wire:', p.wire.length, 'B; handoff envelope:', p.handoff.length, 'base64 chars');
  const wa = await W.TransactionV2.from(p.wire);
  assert.equal(wa.id, p.txId, 'web3.js TxV2 ID equals local pre-signing ID');

  // ---- Party B ----
  const opened = await openHandoff(p.handoff);
  for (const c of opened.checks) console.log('[B] check', c.ok ? 'OK    ' : 'FAILED', c.name);
  assert.equal(opened.ok, true);
  const full = await cosignAsB(opened.wire, B.kp);
  const v = await verifyCosignWire(full);
  const wf = await W.TransactionV2.from(full);
  console.log('[B] co-signed; full wire', full.length, 'B; local verify:', v.ok, '; web3 verifySignatures:', await wf.verifySignatures(), '; ID unchanged:', parseCosignWire(full).txId === p.txId, '; web3 id match:', wf.id === p.txId);
  assert.equal(v.ok, true); assert.equal(await wf.verifySignatures(), true); assert.equal(wf.id, p.txId);
  assert.ok(full.length <= 8192);

  let simOk = true;
  if (!OFFLINE) {
    const s = await simulate(full);
    simOk = s.ok;
    console.log('[B] EdgeNet simulate (sigVerify=true):', s.detail, 'CU', s.units);
  }
  if (SEND) {
    const rep = await submitCosigned(full, { rpc, send: true, confirm: async () => 'SUBMIT_EDGENET' });
    console.log('[B] sent, EdgeNet returned id', rep.txid, 'matches pre-signing ID:', rep.txid === p.txId);
    for (let i = 0; i < 30; i++) {
      const st = await rpc('getSignatureStatuses', [[rep.txid]]);
      const s = st.value?.[0];
      if (s && (s.confirmationStatus === 'confirmed' || s.confirmationStatus === 'finalized')) { console.log('[B] status', s.confirmationStatus, 'slot', s.slot, 'err', JSON.stringify(s.err)); break; }
      await sleep(1000);
    }
    console.log('[B] recipient balance:', (await rpc('getBalance', [base58Encode(R.address)])).value);
  } else console.log(OFFLINE ? '\n(offline: no RPC)' : '\n(dry run: pass --send to broadcast the 2-of-2 tx)');

  // ---- negatives ----
  console.log('\n===== negative tests =====');
  const parsed = parseCosignWire(full);
  const bOff = parsed.slots[1].offset;
  const msg = parsed.message;
  const negs = [];
  const record = async (name, wire, extra = '') => {
    const l = await localCheck(wire); const w = await web3Check(wire);
    const s = OFFLINE ? null : await simulate(wire);
    negs.push({ name, localRejected: l.rejected && w.rejected, simRejected: s ? !s.ok : true });
    console.log('\n' + name);
    console.log('  local:  ', l.text, '|', w.text, extra, '=> rejected:', l.rejected && w.rejected);
    if (s) console.log('  EdgeNet simulate:', s.detail, '=> rejected:', !s.ok);
  };
  { // N1: B signed without the FIPS 204 context
    const w = full.slice(); w.set(ml_dsa44.sign(msg, B.kp.secretKey), bOff + 2 + 1312);
    await record('N1 missing FIPS 204 context (B signed with empty context)', w);
  }
  { // N2: wrong bump byte
    const w = full.slice(); w[bOff + 1] = (B.bump - 1) & 255;
    await record(`N2 wrong PDA bump byte (B bump ${B.bump} -> ${(B.bump - 1) & 255})`, w);
  }
  { // N3: attacker C's key, bump and signature in B's slot
    const w = full.slice(); w[bOff + 1] = C.bump; w.set(C.kp.publicKey, bOff + 2);
    w.set(ml_dsa44.sign(msg, C.kp.secretKey, { context: B.address }), bOff + 2 + 1312);
    await record("N3 swapped ML-DSA-44 public key (attacker C in B's slot)", w);
  }
  { // N4: 1-of-2 partial
    const l = await localCheck(p.wire); const wAll = await web3Check(p.wire, true); const wPart = await web3Check(p.wire, false);
    const s = OFFLINE ? null : await simulate(p.wire);
    negs.push({ name: 'N4', localRejected: wAll.rejected, simRejected: s ? !s.ok : true });
    console.log(`\nN4 1-of-2 partial (B missing), wire ${p.wire.length} B`);
    console.log('  local:  ', l.text, '|', wPart.text, '|', wAll.text, '=> rejected as complete:', wAll.rejected);
    if (s) console.log('  EdgeNet simulate:', s.detail, '=> rejected:', !s.ok);
    if (SEND) {
      try { const id = await rpc('sendTransaction', [encodeB64(p.wire), { encoding: 'base64', preflightCommitment: 'confirmed' }]); console.log('  EdgeNet sendTransaction: ACCEPTED?! id', id); negs[3].simRejected = false; }
      catch (e) { console.log('  EdgeNet sendTransaction: rejected:', e.message); }
    }
  }
  const allRejected = negs.every(n => n.localRejected && n.simRejected);
  console.log('\nall negative tests rejected locally' + (OFFLINE ? '' : ' and by EdgeNet') + ':', allRejected);
  if (!simOk || !allRejected) process.exitCode = 2;
}

main().catch(e => { console.error(e); process.exit(1); });
