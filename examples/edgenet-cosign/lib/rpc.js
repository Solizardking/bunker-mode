// rpc.js — EdgeNet RPC helper and pins for the 2-of-2 ML-DSA-44 co-signing demo.
// Holds no keys. Fixed public EdgeNet endpoint; callers check the genesis pin.
// Runs in Node and in the browser (no Buffer).

export const RPC = "https://edgenet.solana.com/";
export const GENESIS = "wnK3YuJPu95kQmNkCsSNZVphQBANPDxqXVrwBQndFWk";
export const CONFIRM_PHRASE = "SUBMIT_EDGENET";

export function makeRpc(fetcher = fetch) {
  let id = 0;
  return async (method, params = []) => {
    const res = await fetcher(RPC, { method: "POST", credentials: "omit", redirect: "error",
      headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }) });
    if (!res.ok) throw new Error(`RPC ${method}: HTTP ${res.status}`);
    const j = await res.json();
    if (j.error) throw new Error(`RPC ${method}: ${j.error.message}`);
    return j.result;
  };
}
