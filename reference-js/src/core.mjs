// Renaissance Protocol v3 core: audited primitives only.
// AES-256-GCM (WebCrypto) + Shamir (shamir-secret-sharing) + ML-KEM-768 (@noble/post-quantum).
import { split, combine } from 'shamir-secret-sharing';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ed25519 } from '@noble/curves/ed25519.js';

const subtle = globalThis.crypto.subtle;
const rand = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const enc = new TextEncoder(), dec = new TextDecoder();
const AAD = enc.encode('renaissance-v3');

export const toHex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
export const fromHex = (h) => {
  if (typeof h !== 'string' || !/^(?:[0-9a-f]{2})+$/i.test(h)) throw new Error('bad hex');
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

/** Encrypt payload, split its key, and optionally escrow a copy to the heir using ML-KEM. */
export async function seal(text, heirPublicKeyHex, { threshold = 3, shares = 5 } = {}) {
  if (!Number.isInteger(threshold) || !Number.isInteger(shares) ||
      threshold < 2 || shares < threshold || shares > 255) {
    throw new RangeError('require 2 <= threshold <= shares <= 255');
  }
  const key = rand(32);
  const box = await aesSeal(key, enc.encode(text), AAD);
  const parts = await split(key, shares, threshold);
  let heirBlob = null;
  if (heirPublicKeyHex) {
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(fromHex(heirPublicKeyHex));
    heirBlob = { kem: toHex(cipherText), ...(await aesSeal(sharedSecret, key, AAD)) };
    sharedSecret.fill(0);
  }

  const sk = ed25519.utils.randomSecretKey();
  const pkg = {
    v: 3,
    packageId: toHex(rand(16)),
    threshold,
    ...box,
    signerPublicKey: toHex(ed25519.getPublicKey(sk))
  };
  const signed = parts.map((part) => {
    const shareHex = toHex(part);
    return `${shareHex}:${toHex(ed25519.sign(shareMsg(pkg, shareHex), sk))}`;
  });
  sk.fill(0);
  key.fill(0);
  return { package: pkg, shares: signed, heirBlob };
}

// The signature binds the share to the complete public package envelope, not just its IV.
const shareMsg = (pkg, shareHex) => enc.encode([
  'renaissance-v3-share',
  pkg.v,
  pkg.packageId,
  pkg.threshold,
  pkg.iv,
  pkg.ct,
  pkg.signerPublicKey,
  shareHex
].join('|'));

function validatePackage(pkg) {
  if (!pkg || pkg.v !== 3 || typeof pkg.packageId !== 'string' ||
      !/^[0-9a-f]{32}$/i.test(pkg.packageId) ||
      !Number.isInteger(pkg.threshold) || pkg.threshold < 2 || pkg.threshold > 255 ||
      typeof pkg.signerPublicKey !== 'string' ||
      fromHex(pkg.signerPublicKey).length !== 32 ||
      fromHex(pkg.iv).length !== 12 || fromHex(pkg.ct).length < 16) {
    throw new Error('invalid package metadata');
  }
}

/** Verify signatures and reject duplicate share material. */
export function verifyShares(pkg, signedShares) {
  const valid = [], invalid = [], seen = new Set();
  try { validatePackage(pkg); }
  catch (e) { return { valid, invalid: [{ index: -1, reason: e.message }] }; }
  if (!Array.isArray(signedShares)) {
    return { valid, invalid: [{ index: -1, reason: 'shares must be an array' }] };
  }
  signedShares.forEach((entry, index) => {
    try {
      if (typeof entry !== 'string') throw new Error('share must be a string');
      const pieces = entry.trim().replace(/^Share \d+:\s*/, '').split(':');
      if (pieces.length !== 2) throw new Error('malformed signed share');
      const [shareHex, sigHex] = pieces;
      const share = fromHex(shareHex), sig = fromHex(sigHex);
      if (share.length < 2 || sig.length !== 64) throw new Error('invalid share or signature length');
      if (seen.has(shareHex.toLowerCase())) throw new Error('duplicate share');
      if (!ed25519.verify(sig, shareMsg(pkg, shareHex.toLowerCase()), fromHex(pkg.signerPublicKey))) {
        throw new Error('bad signature');
      }
      seen.add(shareHex.toLowerCase());
      valid.push(shareHex.toLowerCase());
    } catch (e) { invalid.push({ index, reason: e.message }); }
  });
  return { valid, invalid };
}

export class TamperError extends Error {
  constructor(invalid) {
    super('Tamper detected on share(s): ' + invalid.map((i) => i.index + 1).join(', '));
    this.name = 'TamperError';
    this.invalid = invalid;
  }
}

/** Recover with any threshold distinct, authenticated shares. */
export async function openWithShares(pkg, signedShares) {
  const { valid, invalid } = verifyShares(pkg, signedShares);
  if (invalid.length) throw new TamperError(invalid);
  if (valid.length < pkg.threshold) throw new Error(`need ${pkg.threshold} distinct shares`);
  const key = await combine(valid.map(fromHex));
  try {
    return dec.decode(await aesOpen(key, pkg, AAD));
  } finally {
    key.fill(0);
  }
}

/** Open the heir escrow. Release timing must be enforced by an external custodian. */
export async function openAsHeir(pkg, heirBlob, heirSecretKeyHex) {
  validatePackage(pkg);
  if (!heirBlob || typeof heirBlob.kem !== 'string') throw new Error('invalid heir escrow');
  const sharedSecret = ml_kem768.decapsulate(fromHex(heirBlob.kem), fromHex(heirSecretKeyHex));
  let key;
  try {
    key = await aesOpen(sharedSecret, heirBlob, AAD);
    return dec.decode(await aesOpen(key, pkg, AAD));
  } finally {
    sharedSecret.fill(0);
    if (key) key.fill(0);
  }
}

/** Dead Man's Float state machine; it does not itself enforce escrow release. */
export function floatStatus({ lastHeartbeatMs, nowMs, heartbeatPeriodMs, graceMs }) {
  if (![lastHeartbeatMs, nowMs, heartbeatPeriodMs, graceMs].every(Number.isFinite) ||
      heartbeatPeriodMs < 0 || graceMs < 0) throw new RangeError('invalid float timing');
  const idle = nowMs - lastHeartbeatMs;
  if (idle <= heartbeatPeriodMs) return { state: 'ACTIVE', releaseInMs: null };
  if (idle <= heartbeatPeriodMs + graceMs) return { state: 'FLOATING', releaseInMs: heartbeatPeriodMs + graceMs - idle };
  return { state: 'RELEASED', releaseInMs: 0 };
}
