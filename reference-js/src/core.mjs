// Renaissance Protocol v3 core: audited primitives only.
// AES-256-GCM (WebCrypto) + Shamir 3-of-5 (shamir-secret-sharing, audited) + ML-KEM-768 (@noble/post-quantum, FIPS 203).
import { split, combine } from 'shamir-secret-sharing';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

const subtle = globalThis.crypto.subtle;
const rand = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const enc = new TextEncoder(), dec = new TextDecoder();

export const toHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
export const fromHex = (h) => {
  if (!/^([0-9a-f]{2})+$/i.test(h)) throw new Error('bad hex');
  return Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
};

async function aesKey(raw, usage) {
  return subtle.importKey('raw', raw, 'AES-GCM', false, usage);
}
async function aesSeal(rawKey, plaintext, aad) {
  const iv = rand(12);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, await aesKey(rawKey, ['encrypt']), plaintext));
  return { iv: toHex(iv), ct: toHex(ct) };
}
async function aesOpen(rawKey, box, aad) {
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: fromHex(box.iv), additionalData: aad }, await aesKey(rawKey, ['decrypt']), fromHex(box.ct)));
}

/** Heir generates this once and keeps secretKey offline. */
export function generateHeirKeys() {
  const { publicKey, secretKey } = ml_kem768.keygen();
  return { publicKey: toHex(publicKey), secretKey: toHex(secretKey) };
}

/** Encrypt payload, split the key 3-of-5, and escrow a copy of the key to the heir via ML-KEM. */
export async function seal(text, heirPublicKeyHex, { threshold = 3, shares = 5 } = {}) {
  const key = rand(32);
  const aad = enc.encode('renaissance-v3');
  const box = await aesSeal(key, enc.encode(text), aad);
  const parts = await split(key, shares, threshold);
  let heirBlob = null;
  if (heirPublicKeyHex) {
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(fromHex(heirPublicKeyHex));
    heirBlob = { kem: toHex(cipherText), ...(await aesSeal(sharedSecret, key, aad)) };
  }
  key.fill(0);
  return { package: { v: 3, threshold, ...box }, shares: parts.map(toHex), heirBlob };
}

/** Recover with any `threshold` shares. */
export async function openWithShares(pkg, shareHexes) {
  const key = await combine(shareHexes.map(fromHex));
  return dec.decode(await aesOpen(key, pkg, enc.encode('renaissance-v3')));
}

/** Heir path: release the blob only after the float matures, then open with the heir's secret key. */
export async function openAsHeir(pkg, heirBlob, heirSecretKeyHex) {
  const aad = enc.encode('renaissance-v3');
  const ss = ml_kem768.decapsulate(fromHex(heirBlob.kem), fromHex(heirSecretKeyHex));
  const key = await aesOpen(ss, heirBlob, aad);
  return dec.decode(await aesOpen(key, pkg, aad));
}

/** Dead Man's Float state machine. Enforcement requires a custodian (contract/escrow) holding heirBlob. */
export function floatStatus({ lastHeartbeatMs, nowMs, heartbeatPeriodMs, graceMs }) {
  const idle = nowMs - lastHeartbeatMs;
  if (idle <= heartbeatPeriodMs) return { state: 'ACTIVE', releaseInMs: null };
  if (idle <= heartbeatPeriodMs + graceMs) return { state: 'FLOATING', releaseInMs: heartbeatPeriodMs + graceMs - idle };
  return { state: 'RELEASED', releaseInMs: 0 };
}
