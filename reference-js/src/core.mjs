// Renaissance Protocol v3 core: owner-authenticated package manifests.
// AES-256-GCM + Shamir + ML-KEM-768 + Ed25519 owner signatures.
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

/** Generate this once; keep secretKey offline and distribute publicKey through a trusted channel. */
export function generateOwnerKeys() {
  const secretKey = ed25519.utils.randomSecretKey();
  return { publicKey: toHex(ed25519.getPublicKey(secretKey)), secretKey: toHex(secretKey) };
}

/** Heir generates this once and keeps secretKey offline. */
export function generateHeirKeys() {
  const { publicKey, secretKey } = ml_kem768.keygen();
  return { publicKey: toHex(publicKey), secretKey: toHex(secretKey) };
}

const manifestMessage = (pkg) => enc.encode([
  'renaissance-v3-owner-manifest',
  pkg.v, pkg.packageId, pkg.threshold, pkg.iv, pkg.ct, pkg.ownerPublicKey
].join('|'));

const heirMessage = (pkg, heirBlob) => enc.encode([
  'renaissance-v3-owner-heir-escrow',
  pkg.packageId,
  pkg.ownerPublicKey,
  heirBlob.kem,
  heirBlob.iv,
  heirBlob.ct
].join('|'));

const shareMessage = (pkg, shareHex) => enc.encode([
  'renaissance-v3-owner-share',
  toHex(manifestMessage(pkg)),
  pkg.ownerSignature,
  shareHex
].join('|'));

function ownerKeyBytes(trustedOwnerPublicKeyHex) {
  const key = fromHex(trustedOwnerPublicKeyHex);
  if (key.length !== 32) throw new Error('trusted owner public key must be 32 bytes');
  return key;
}

function validatePackage(pkg, trustedOwnerPublicKeyHex) {
  if (!pkg || pkg.v !== 3 || typeof pkg.packageId !== 'string' ||
      !/^[0-9a-f]{32}$/i.test(pkg.packageId) ||
      !Number.isInteger(pkg.threshold) || pkg.threshold < 2 || pkg.threshold > 255 ||
      typeof pkg.ownerPublicKey !== 'string' ||
      fromHex(pkg.ownerPublicKey).length !== 32 ||
      fromHex(pkg.iv).length !== 12 || fromHex(pkg.ct).length < 16 ||
      typeof pkg.ownerSignature !== 'string' || fromHex(pkg.ownerSignature).length !== 64) {
    throw new Error('invalid package metadata');
  }
  const trusted = ownerKeyBytes(trustedOwnerPublicKeyHex);
  const embedded = fromHex(pkg.ownerPublicKey);
  if (toHex(trusted) !== toHex(embedded)) throw new Error('untrusted package owner');
  if (!ed25519.verify(fromHex(pkg.ownerSignature), manifestMessage(pkg), trusted)) {
    throw new Error('invalid owner manifest signature');
  }
}

/** Seal requires the long-lived owner secret key; there is no ephemeral-identity fallback. */
export async function seal(text, heirPublicKeyHex, {
  ownerSecretKeyHex, threshold = 3, shares = 5
} = {}) {
  if (!Number.isInteger(threshold) || !Number.isInteger(shares) ||
      threshold < 2 || shares < threshold || shares > 255) {
    throw new RangeError('require 2 <= threshold <= shares <= 255');
  }
  if (typeof ownerSecretKeyHex !== 'string') throw new Error('owner secret key required');
  const ownerSecretKey = fromHex(ownerSecretKeyHex);
  if (ownerSecretKey.length !== 32) throw new Error('owner secret key must be 32 bytes');
  const ownerPublicKey = toHex(ed25519.getPublicKey(ownerSecretKey));
  const key = rand(32);
  try {
    const box = await aesSeal(key, enc.encode(text), AAD);
    const parts = await split(key, shares, threshold);
    let heirBlob = null;
    if (heirPublicKeyHex) {
      const { cipherText, sharedSecret } = ml_kem768.encapsulate(fromHex(heirPublicKeyHex));
      try {
        heirBlob = { kem: toHex(cipherText), ...(await aesSeal(sharedSecret, key, AAD)) };
      } finally {
        sharedSecret.fill(0);
      }
    }
    const pkg = {
      v: 3,
      packageId: toHex(rand(16)),
      threshold,
      ...box,
      ownerPublicKey,
      ownerSignature: ''
    };
    pkg.ownerSignature = toHex(ed25519.sign(manifestMessage(pkg), ownerSecretKey));
    if (heirBlob) heirBlob.ownerSignature = toHex(ed25519.sign(heirMessage(pkg, heirBlob), ownerSecretKey));
    const signedShares = parts.map((part) => {
      const shareHex = toHex(part);
      return `${shareHex}:${toHex(ed25519.sign(shareMessage(pkg, shareHex), ownerSecretKey))}`;
    });
    return { package: pkg, shares: signedShares, heirBlob };
  } finally {
    key.fill(0);
    ownerSecretKey.fill(0);
  }
}

/** Verify owner-authenticated package metadata and every supplied share. */
export function verifyShares(pkg, signedShares, trustedOwnerPublicKeyHex) {
  const valid = [], invalid = [], seen = new Set();
  try { validatePackage(pkg, trustedOwnerPublicKeyHex); }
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
      if (!ed25519.verify(sig, shareMessage(pkg, shareHex.toLowerCase()), fromHex(pkg.ownerPublicKey))) {
        throw new Error('bad owner signature');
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

/** Recover with any threshold distinct shares and the independently pinned owner public key. */
export async function openWithShares(pkg, signedShares, trustedOwnerPublicKeyHex) {
  const { valid, invalid } = verifyShares(pkg, signedShares, trustedOwnerPublicKeyHex);
  if (invalid.length) throw new TamperError(invalid);
  if (valid.length < pkg.threshold) throw new Error(`need ${pkg.threshold} distinct shares`);
  const key = await combine(valid.map(fromHex));
  try {
    return dec.decode(await aesOpen(key, pkg, AAD));
  } finally {
    key.fill(0);
  }
}

/** Open heir escrow only after verifying the independently pinned owner identity. */
export async function openAsHeir(pkg, heirBlob, heirSecretKeyHex, trustedOwnerPublicKeyHex) {
  validatePackage(pkg, trustedOwnerPublicKeyHex);
  if (!heirBlob || typeof heirBlob.kem !== 'string' || typeof heirBlob.ownerSignature !== 'string' ||
      fromHex(heirBlob.ownerSignature).length !== 64 ||
      !ed25519.verify(fromHex(heirBlob.ownerSignature), heirMessage(pkg, heirBlob), ownerKeyBytes(trustedOwnerPublicKeyHex))) {
    throw new Error('invalid owner-authenticated heir escrow');
  }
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
