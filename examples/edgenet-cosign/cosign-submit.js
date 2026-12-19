// cosign-submit.js — check/submit step for a co-signed 2-of-2 ML-DSA-44 v2 transaction.
// Fixed EdgeNet endpoint, genesis pin, local
// verification, dry run by default; sending needs a passing simulation, a valid
// blockhash and the exact confirmation phrase. Holds no keys. RPC is injected.

import { verifyCosignWire, encodeB64 } from "./lib/cosign.js";
import { base58Encode } from "./lib/base.js";
import { RPC, GENESIS, CONFIRM_PHRASE } from "./lib/rpc.js";

export { RPC, GENESIS, CONFIRM_PHRASE };

/** Throws before any RPC call unless the wire is the fully co-signed 2-of-2 transaction. */
export async function assertFullyCosigned(txBytes) {
  const v = await verifyCosignWire(txBytes);
  if (!v.ok) throw new Error("local 2-of-2 verification failed; refusing to submit: " + v.problems.join("; "));
  return v.parsed;
}

export async function submitCosigned(txBytes, { rpc, send = false, confirm = async () => "" }) {
  const t = await assertFullyCosigned(txBytes);
  const genesis = await rpc("getGenesisHash");
  if (genesis !== GENESIS) throw new Error(`genesis ${genesis} does not match the pin; not submitting (cluster may have reset)`);
  const b64 = encodeB64(txBytes);
  const a = base58Encode(t.a), b = base58Encode(t.b);
  const bal = async addr => (await rpc("getBalance", [addr, { commitment: "finalized" }])).value;
  const report = { cluster: RPC, genesis, bytes: txBytes.length, txId: t.txId,
    a, b, to: base58Encode(t.to), lamportsA: t.lamportsA.toString(), lamportsB: t.lamportsB.toString(),
    digest: t.digestHex, a_lamports: await bal(a), b_lamports: await bal(b),
    blockhash_valid: (await rpc("isBlockhashValid", [base58Encode(t.blockhash), { commitment: "processed" }])).value };
  const sim = await rpc("simulateTransaction", [b64, { encoding: "base64", sigVerify: true, commitment: "processed" }]);
  report.simulation = { err: sim.value.err, units: sim.value.unitsConsumed ?? null, logs: sim.value.logs ?? [] };
  report.sent = false;
  if (!send) return report;
  if (report.simulation.err) throw new Error("simulation failed; not sending: " + JSON.stringify(report.simulation.err));
  if (!report.blockhash_valid) throw new Error("blockhash expired; propose a fresh transaction");
  if ((await confirm(report)) !== CONFIRM_PHRASE) throw new Error("confirmation phrase not entered; nothing sent");
  report.txid = await rpc("sendTransaction", [b64, { encoding: "base64", preflightCommitment: "processed", maxRetries: 3 }]);
  report.sent = true;
  return report;
}
