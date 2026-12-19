// 2-of-2 ML-DSA-44 co-signing page. Keys are throwaway seeds made here, held in
// memory only, never stored or sent. Checking and sending use the gates: genesis pin, local verification, simulation, valid blockhash and
// the typed SUBMIT_EDGENET phrase. Status text is set with textContent only.
import { deriveKeypair, typedSignerAddress, LIMIT_V2_8K } from "./lib/typed-signer.js";
import { proposeCosign, openHandoff, cosignAsB, verifyCosignWire, parseCosignWire } from "./lib/cosign.js";
import { base58Encode, base58Decode, randomBytes, equalBytes } from "./lib/base.js";
import { makeRpc, CONFIRM_PHRASE } from "./lib/rpc.js";
import { submitCosigned } from "./cosign-submit.js";

const el = id => document.getElementById(id);
const rpc = makeRpc((url, init) => fetch(url, init));
let keyA = null;     // { kp, address, bump }
let keyB = null;
let opened = null;   // result of openHandoff that passed every check
let full = null;     // fully co-signed wire
let checked = null;  // the co-signed bytes that passed the dry run

const sol = lamports => (Number(lamports) / 1e9).toLocaleString(undefined, { maximumFractionDigits: 9 });
function say(id, text, bad = false) { el(id).textContent = text; el(id).classList.toggle("bad", bad); }
function decode32(s, name) {
  let b; try { b = base58Decode(s.trim()); } catch { throw new Error(`${name} is not valid base58`); }
  if (b.length !== 32) throw new Error(`${name} must decode to 32 bytes`);
  return b;
}
function lamportsOf(id, name) {
  const v = el(id).value.trim();
  if (!/^\d+$/.test(v) || BigInt(v) <= 0n) throw new Error(`${name} must be a whole number of lamports above 0`);
  return BigInt(v);
}
async function copyText(text, button, label = "Copy") {
  try { await navigator.clipboard.writeText(text); button.textContent = "Copied"; }
  catch { button.textContent = "Copy failed"; }
  setTimeout(() => { button.textContent = label; }, 1500);
}

function resetSend() {
  checked = null;
  el("send").disabled = true;
  el("report").hidden = true;
  el("done").hidden = true;
  el("phrase").value = "";
}
function resetCosign() {
  full = null;
  el("check").disabled = true;
  el("b-meter").value = 0;
  el("b-size").textContent = "";
  say("b-cosign-status", "");
  resetSend();
}

window.addEventListener("beforeunload", e => { if (keyA || keyB) e.preventDefault(); });

async function newKey() {
  const seed = randomBytes(32);
  const kp = await deriveKeypair(seed);
  seed.fill(0);
  const { address, bump } = await typedSignerAddress(kp.publicKey);
  return { kp, address, bump };
}

async function showBalance(key, id) {
  if (!key) return;
  el(id).textContent = "checking…";
  try {
    const r = await rpc("getBalance", [base58Encode(key.address), { commitment: "finalized" }]);
    el(id).textContent = `${sol(r.value)} test SOL (${r.value.toLocaleString()} lamports)`;
  } catch (e) { el(id).textContent = "could not read: " + e.message; }
}
async function fundKey(key, btn, id) {
  if (!key) return;
  const addr = base58Encode(key.address);
  btn.disabled = true;
  try {
    el(id).textContent = "asking the EdgeNet faucet…";
    const before = (await rpc("getBalance", [addr, { commitment: "confirmed" }])).value;
    await rpc("requestAirdrop", [addr, 1_000_000_000]);
    for (let i = 0; i < 30; i++) {
      await new Promise(res => setTimeout(res, 1000));
      const now = (await rpc("getBalance", [addr, { commitment: "confirmed" }])).value;
      if (now > before) { el(id).textContent = `${sol(now)} test SOL (${now.toLocaleString()} lamports)`; return; }
    }
    el(id).textContent = "faucet accepted the request; balance not updated yet, check again shortly";
  } catch (e) { el(id).textContent = "faucet request failed: " + e.message; }
  finally { btn.disabled = !key; }
}

// ---------------- Party A ----------------
el("a-gen").addEventListener("click", async () => {
  if (keyA && !confirm("Replace key A? Any test SOL on the current address is lost when the key is discarded.")) return;
  keyA = await newKey();
  el("a-addr").textContent = base58Encode(keyA.address);
  el("a-scheme").textContent = `0x01 ML-DSA-44 / bump ${keyA.bump}`;
  el("a-bal").textContent = "not checked";
  el("a-key").hidden = false;
  el("a-propose").disabled = false;
  el("a-out").hidden = true; el("a-handoff").value = ""; el("a-copy-handoff").disabled = true;
  say("a-status", "Key A ready, in this tab's memory only. Enter Party B's address and propose.");
});
el("a-copy").addEventListener("click", () => copyText(el("a-addr").textContent, el("a-copy")));
el("a-checkbal").addEventListener("click", () => showBalance(keyA, "a-bal"));
el("a-fund").addEventListener("click", () => fundKey(keyA, el("a-fund"), "a-bal"));
el("a-copy-handoff").addEventListener("click", () => copyText(el("a-handoff").value, el("a-copy-handoff"), "Copy handoff"));

el("a-propose").addEventListener("click", async () => {
  if (!keyA) return;
  el("a-propose").disabled = true;
  try {
    const b = decode32(el("a-b").value, "Party B address");
    const to = decode32(el("a-to").value, "Recipient");
    const lamportsA = lamportsOf("a-lamports-a", "Amount from A");
    const lamportsB = lamportsOf("a-lamports-b", "Amount from B");
    say("a-status", "Reading a fresh blockhash from EdgeNet…");
    const bh = await rpc("getLatestBlockhash", [{ commitment: "confirmed" }]);
    if (!bh?.value?.blockhash) throw new Error("unexpected blockhash result");
    const p = await proposeCosign({ keyA: keyA.kp, b, to, lamportsA, lamportsB,
      blockhash: decode32(bh.value.blockhash, "Blockhash"), note: el("a-note").value });
    el("a-txid").textContent = p.txId;
    el("a-digest").textContent = p.intentDigest;
    el("a-size").textContent = `${p.wire.length.toLocaleString()} bytes (B's slot is an empty placeholder)`;
    el("a-bh").textContent = bh.value.blockhash;
    el("a-out").hidden = false;
    el("a-handoff").value = p.handoff;
    el("a-copy-handoff").disabled = false;
    say("a-status", "Partial-signed as A and verified locally. Copy the handoff to Party B.");
  } catch (e) { say("a-status", "Error: " + e.message, true); }
  finally { el("a-propose").disabled = !keyA; }
});

// ---------------- Party B ----------------
el("b-gen").addEventListener("click", async () => {
  if (keyB && !confirm("Replace key B? Any test SOL on the current address is lost when the key is discarded.")) return;
  keyB = await newKey();
  el("b-addr").textContent = base58Encode(keyB.address);
  el("b-scheme").textContent = `0x01 ML-DSA-44 / bump ${keyB.bump}`;
  el("b-bal").textContent = "not checked";
  el("b-key").hidden = false;
  resetCosign();
  el("b-cosign").disabled = true;
  opened = null;
  say("b-status", "Key B ready. Give its address to Party A, then paste A's handoff.");
});
el("b-copy").addEventListener("click", () => copyText(el("b-addr").textContent, el("b-copy")));
el("b-checkbal").addEventListener("click", () => showBalance(keyB, "b-bal"));
el("b-fund").addEventListener("click", () => fundKey(keyB, el("b-fund"), "b-bal"));

function showChecks(checks) {
  const list = el("b-checks");
  list.replaceChildren();
  for (const c of checks) {
    const li = document.createElement("li");
    li.textContent = `${c.ok ? "OK" : "FAILED"} · ${c.name}${!c.ok && c.detail ? ": " + c.detail : ""}`;
    li.classList.toggle("bad", !c.ok);
    list.append(li);
  }
}

el("b-open").addEventListener("click", async () => {
  opened = null;
  el("b-cosign").disabled = true;
  el("b-review").hidden = true;
  resetCosign();
  try {
    const r = await openHandoff(el("b-handoff").value);
    const p = r.parsed;
    const checks = [...r.checks];
    if (keyB) {
      const mine = equalBytes(keyB.address, p.b);
      checks.push({ name: "This tab's key B is the Party B signer", ok: mine,
        detail: mine ? "" : `transaction names ${base58Encode(p.b)}` });
    }
    showChecks(checks);
    el("b-txid").textContent = p.txId;
    el("b-a").textContent = base58Encode(p.a);
    el("b-b").textContent = base58Encode(p.b);
    el("b-to").textContent = base58Encode(p.to);
    el("b-amounts").textContent = `${p.lamportsA.toLocaleString()} / ${p.lamportsB.toLocaleString()} lamports`;
    el("b-proposal").textContent = r.envelope.proposal;
    el("b-review").hidden = false;
    if (!checks.every(c => c.ok)) { say("b-status", "Handoff failed verification. Do not co-sign it.", true); return; }
    opened = r;
    if (!keyB) { say("b-status", "Handoff verified. Make key B to co-sign."); return; }
    el("b-cosign").disabled = false;
    say("b-status", "Handoff verified: ID, proposal digest, memo and Party A's signature all check out. Review the details, then co-sign.");
  } catch (e) { showChecks([]); say("b-status", "Could not open handoff: " + e.message, true); }
});

el("b-cosign").addEventListener("click", async () => {
  if (!opened || !keyB) return;
  el("b-cosign").disabled = true;
  resetCosign();
  try {
    const wire = await cosignAsB(opened.wire, keyB.kp);
    const v = await verifyCosignWire(wire);
    if (!v.ok) throw new Error(v.problems.join("; "));
    const p = parseCosignWire(wire);
    full = wire;
    el("b-meter").value = wire.length;
    el("b-size").textContent = `${wire.length.toLocaleString()} bytes: ${(wire.length / LIMIT_V2_8K * 100).toFixed(0)}% of the 8,192-byte v2 limit.`;
    el("check").disabled = false;
    say("b-cosign-status", `Both ML-DSA-44 signatures verified locally. TxV2 ID ${p.txId} (same as before signing: ${p.txId === opened.parsed.txId}). Next: check it on EdgeNet.`);
    say("sendstatus", "Co-signed. Run the dry run before sending.");
  } catch (e) { say("b-cosign-status", "Not co-signed: " + e.message, true); el("b-cosign").disabled = false; }
});

// ---------------- check and send ----------------
el("check").addEventListener("click", async () => {
  if (!full) return;
  resetSend();
  say("sendstatus", "Checking genesis, balances, blockhash and simulating on EdgeNet…");
  try {
    const r = await submitCosigned(full, { rpc, send: false });
    el("r-txid").textContent = r.txId;
    el("r-bytes").textContent = `${r.bytes.toLocaleString()} bytes`;
    el("r-genesis").textContent = r.genesis;
    el("r-abal").textContent = `${sol(r.a_lamports)} test SOL`;
    el("r-bbal").textContent = `${sol(r.b_lamports)} test SOL`;
    el("r-sim").textContent = r.simulation.err ? "FAILED: " + JSON.stringify(r.simulation.err) : `OK, ${r.simulation.units ?? "?"} compute units`;
    el("report").hidden = false;
    if (r.simulation.err) {
      const hint = JSON.stringify(r.simulation.err).includes("Blockhash") ? " The blockhash expired: propose again." :
        (r.a_lamports === 0 || r.b_lamports === 0) ? " A signer has no test SOL yet: fund both first." : "";
      say("sendstatus", "Simulation failed, so this can't be sent." + hint, true);
    } else if (!r.blockhash_valid) {
      say("sendstatus", "The blockhash expired. Propose again, then co-sign again.", true);
    } else {
      checked = full;
      say("sendstatus", `Simulation passed. To send, type ${CONFIRM_PHRASE} below.`);
      el("phrase").focus();
    }
  } catch (e) { say("sendstatus", "Check refused: " + e.message, true); }
});

el("phrase").addEventListener("input", () => {
  el("send").disabled = !(checked && checked === full && el("phrase").value.trim() === CONFIRM_PHRASE);
});

el("send").addEventListener("click", async () => {
  if (!checked || checked !== full) return;
  const expected = parseCosignWire(checked).txId;
  el("send").disabled = true;
  say("sendstatus", "Sending…");
  try {
    const r = await submitCosigned(checked, { rpc, send: true, confirm: async () => el("phrase").value.trim() });
    checked = null; full = null; el("check").disabled = true; el("phrase").value = "";
    el("txid").textContent = r.txid;
    el("txid-match").textContent = r.txid === expected ? "(matches the pre-signing TxV2 ID)" : "(differs from the pre-signing TxV2 ID)";
    el("done").hidden = false;
    say("sendstatus", "Sent to EdgeNet.");
  } catch (e) { say("sendstatus", "Not sent: " + e.message, true); }
});
