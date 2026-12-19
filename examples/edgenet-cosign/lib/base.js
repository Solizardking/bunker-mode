// base.js — dependency-free primitives for Bunker Mode.
//
// Everything here is plain Web Platform JS (WebCrypto for SHA-256/512,
// BigInt for ed25519 field math) so the exact same code runs in the
// browser and in the Node test harness. No keys are ever stored here;
// this module only does math.

// ---------------------------------------------------------------- bytes

export function concatBytes(...parts) {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

export function bytesToHex(b) {
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

export function utf8(s) { return new TextEncoder().encode(s); }

export function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

// ---------------------------------------------------------------- base58

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Map([...B58_ALPHABET].map((c, i) => [c, BigInt(i)]));

export function base58Encode(bytes) {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let n = 0n;
  for (const b of bytes) n = (n << 8n) + BigInt(b);
  let s = "";
  while (n > 0n) { s = B58_ALPHABET[Number(n % 58n)] + s; n /= 58n; }
  return "1".repeat(zeros) + s;
}

export function base58Decode(str) {
  let n = 0n;
  for (const c of str.trim()) {
    const v = B58_MAP.get(c);
    if (v === undefined) throw new Error(`invalid base58 character: ${c}`);
    n = n * 58n + v;
  }
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros++;
  const body = [];
  while (n > 0n) { body.unshift(Number(n & 0xffn)); n >>= 8n; }
  const out = new Uint8Array(zeros + body.length);
  out.set(body, zeros);
  return out;
}

export function isValidPubkey(str) {
  try {
    return base58Decode(str).length === 32;
  } catch { return false; }
}

// ---------------------------------------------------------------- hashes

export async function sha256(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

export async function sha512(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-512", data));
}

// ------------------------------------------------------- borsh write/read

export function u8(n) { return Uint8Array.of(n & 0xff); }
export function u16(n) { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, n, true); return b; }
export function u32(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, true); return b; }
export function u64(n) {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n), true);
  return b;
}
export function vecOf(items) { return concatBytes(u32(items.length), ...items); }
export function optPubkey(pkBytesOrNull) {
  return pkBytesOrNull === null ? Uint8Array.of(0) : concatBytes(Uint8Array.of(1), pkBytesOrNull);
}
export function optString(sOrNull) {
  if (sOrNull === null) return Uint8Array.of(0);
  const e = utf8(sOrNull);
  return concatBytes(Uint8Array.of(1), u32(e.length), e);
}

export class Reader {
  constructor(bytes) { this.b = bytes; this.off = 0; }
  take(n) { const r = this.b.slice(this.off, this.off + n); this.off += n; return r; }
  u8() { return this.take(1)[0]; }
  u16() { const v = new DataView(this.b.buffer, this.b.byteOffset + this.off, 2).getUint16(0, true); this.off += 2; return v; }
  u32() { const v = new DataView(this.b.buffer, this.b.byteOffset + this.off, 4).getUint32(0, true); this.off += 4; return v; }
  u64() { const v = new DataView(this.b.buffer, this.b.byteOffset + this.off, 8).getBigUint64(0, true); this.off += 8; return v; }
  i64() { const v = new DataView(this.b.buffer, this.b.byteOffset + this.off, 8).getBigInt64(0, true); this.off += 8; return v; }
  pubkey() { return this.take(32); }
  bytesVec() { const n = this.u32(); return this.take(n); }
  vec(itemFn) { const n = this.u32(); const out = []; for (let i = 0; i < n; i++) out.push(itemFn(this)); return out; }
  optPubkey() { return this.u8() === 0 ? null : this.pubkey(); }
}

// Solana shortvec (compact-u16) length encoding.
export function shortvec(n) {
  const out = [];
  let v = n;
  for (;;) {
    const byte = v & 0x7f;
    v >>= 7;
    if (v === 0) { out.push(byte); break; }
    out.push(byte | 0x80);
  }
  return Uint8Array.from(out);
}

// ---------------------------------------------------------------- ed25519
// Twisted-Edwards (a = -1) arithmetic over p = 2^255 - 19 with BigInt,
// extended coordinates. Used for: (1) PDA on-curve checks, (2) generating
// and signing with the ephemeral multisig "create key" in the browser
// (the user's wallet remains the fee payer / primary signer; the create
// key is generated fresh per bunker, used once, and never persisted).

const P = (1n << 255n) - 19n;
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const mod = (a) => { const r = a % P; return r >= 0n ? r : r + P; };
function modpow(base, exp, m) {
  let result = 1n; let b = base % m; let e = exp;
  while (e > 0n) { if (e & 1n) result = (result * b) % m; b = (b * b) % m; e >>= 1n; }
  return result;
}
const modInv = (a) => modpow(mod(a), P - 2n, P);
const D = mod(-121665n * modInv(121666n));
const I = modpow(2n, (P - 1n) / 4n, P); // sqrt(-1)

function xFromY(y) {
  // x^2 = (y^2 - 1) / (d y^2 + 1)
  const yy = mod(y * y);
  const xx = mod(mod(yy - 1n) * modInv(mod(D * yy + 1n)));
  let x = modpow(xx, (P + 3n) / 8n, P);
  if (mod(x * x - xx) !== 0n) x = mod(x * I);
  return x;
}

const BY = mod(4n * modInv(5n));
let bxRaw = xFromY(BY);
if (bxRaw & 1n) bxRaw = P - bxRaw; // canonical base point has even x
const BX = bxRaw;
const BASE = [BX, BY, 1n, mod(BX * BY)]; // extended [X, Y, Z, T]

function pointAdd([x1, y1, z1, t1], [x2, y2, z2, t2]) {
  const a = mod((y1 - x1) * (y2 - x2));
  const b = mod((y1 + x1) * (y2 + x2));
  const c = mod(2n * D * t1 * t2);
  const d = mod(2n * z1 * z2);
  const e = mod(b - a), f = mod(d - c), g = mod(d + c), h = mod(b + a);
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

function pointDouble([x, y, z]) {
  const a = mod(x * x), b = mod(y * y), c = mod(2n * z * z);
  const d = mod(-a), e = mod((x + y) * (x + y) - a - b), g = mod(d + b);
  const f = mod(g - c), h = mod(d - b);
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}

function scalarMult(point, scalar) {
  let result = [0n, 1n, 1n, 0n]; // neutral element
  let addend = point;
  let s = scalar;
  while (s > 0n) {
    if (s & 1n) result = pointAdd(result, addend);
    addend = pointDouble(addend);
    s >>= 1n;
  }
  return result;
}

function encodePoint([x, y, z]) {
  const zi = modInv(z);
  const ax = mod(x * zi), ay = mod(y * zi);
  const out = new Uint8Array(32);
  let v = ay;
  for (let i = 0; i < 32; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
  if (ax & 1n) out[31] |= 0x80;
  return out;
}

function bytesToBigIntLE(bytes) {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) + BigInt(bytes[i]);
  return n;
}
function bigIntToBytesLE(n, len) {
  const out = new Uint8Array(len);
  let v = n;
  for (let i = 0; i < len; i++) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
}

function clampScalar(h32) {
  const a = Uint8Array.from(h32.slice(0, 32));
  a[0] &= 248; a[31] &= 63; a[31] |= 64;
  return bytesToBigIntLE(a);
}

export async function ed25519PublicKey(seed32) {
  const h = await sha512(seed32);
  const a = clampScalar(h);
  return encodePoint(scalarMult(BASE, a));
}

export async function ed25519Sign(seed32, message) {
  const h = await sha512(seed32);
  const a = clampScalar(h);
  const pub = encodePoint(scalarMult(BASE, a));
  const rHash = await sha512(concatBytes(h.slice(32, 64), message));
  const r = bytesToBigIntLE(rHash) % L;
  const rEncoded = encodePoint(scalarMult(BASE, r));
  const kHash = await sha512(concatBytes(rEncoded, pub, message));
  const k = bytesToBigIntLE(kHash) % L;
  const s = (r + k * a) % L;
  return concatBytes(rEncoded, bigIntToBytesLE(s, 32));
}

export function ed25519Verify(signature, message, pubkeyBytes) {
  // Synchronous verify is not possible without a sync SHA-512; the app
  // only verifies in tests via the async helper below.
  throw new Error("use ed25519VerifyAsync");
}

export async function ed25519VerifyAsync(signature, message, pubkeyBytes) {
  if (signature.length !== 64 || pubkeyBytes.length !== 32) return false;
  const rEncoded = signature.slice(0, 32);
  const s = bytesToBigIntLE(signature.slice(32, 64));
  if (s >= L) return false;
  const aPoint = decodePoint(pubkeyBytes);
  const rPoint = decodePoint(rEncoded);
  if (!aPoint || !rPoint) return false;
  const kHash = await sha512(concatBytes(rEncoded, pubkeyBytes, message));
  const k = bytesToBigIntLE(kHash) % L;
  const left = scalarMult(BASE, s);
  const right = pointAdd(rPoint, scalarMult(aPoint, k));
  return equalBytes(encodePoint(left), encodePoint(right));
}

function decodePoint(bytes) {
  const signBit = (bytes[31] & 0x80) !== 0;
  const yBytes = Uint8Array.from(bytes); yBytes[31] &= 0x7f;
  const y = bytesToBigIntLE(yBytes);
  if (y >= P) return null;
  let x = xFromY(y);
  if (mod(x * x - mod(mod(y * y - 1n) * modInv(mod(D * y * y + 1n)))) !== 0n) return null;
  if (x === 0n && signBit) return null;
  if ((x & 1n) !== (signBit ? 1n : 0n)) x = P - x;
  return [x, y, 1n, mod(x * y)];
}

// Solana PDA validity: the derived hash must NOT be an ed25519 curve point.
export function isOnCurve(bytes) {
  return decodePoint(bytes) !== null;
}

export async function findProgramAddress(seeds, programIdBytes) {
  for (let bump = 255; bump >= 0; bump--) {
    const hash = await sha256(concatBytes(...seeds, Uint8Array.of(bump), programIdBytes, utf8("ProgramDerivedAddress")));
    if (!isOnCurve(hash)) return { address: hash, bump };
  }
  throw new Error("no viable PDA bump found");
}

export function randomBytes(n) {
  const out = new Uint8Array(n);
  crypto.getRandomValues(out);
  return out;
}
