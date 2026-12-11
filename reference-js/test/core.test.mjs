import assert from 'node:assert/strict';
import { combine } from 'shamir-secret-sharing';
import {
  generateOwnerKeys, generateHeirKeys, seal, openWithShares, openAsHeir, floatStatus,
  verifyShares, TamperError
} from '../src/core.mjs';


// Cross-language Shamir golden vector.
// GF(256) polynomial: x^8 + x^4 + x^3 + x + 1 (0x11b reduction).
// Secret byte 0x42; polynomial f(x) = 0x42 + 0x13*x + 0x37*x^2.
// Wire format is [y-bytes | x], so each one-byte share is [y, x].
const shamirGoldenShares = [
  Uint8Array.of(0x66, 0x01),
  Uint8Array.of(0xb8, 0x02),
  Uint8Array.of(0xe3, 0x03),
  Uint8Array.of(0x53, 0x04)
];
for (const subset of [
  [0, 1, 2], [0, 1, 3], [0, 2, 3], [1, 2, 3]
]) {
  const recovered = await combine(subset.map((i) => shamirGoldenShares[i]));
  assert.equal(Buffer.from(recovered).toString('hex'), '42');
}

const owner = generateOwnerKeys();
const heir = generateHeirKeys();
const msg = 'CALL_BTC_USD_STRIKE_65000_EXPIRY_60S';
const s = await seal(msg, heir.publicKey, { ownerSecretKeyHex: owner.secretKey });
assert.equal(s.shares.length, 5);
assert.equal(s.package.v, 3);
assert.equal(s.package.packageId.length, 32);
assert.equal(s.package.ownerPublicKey, owner.publicKey);

// The owner public key must be independently pinned by the verifier.
const unrelatedOwner = generateOwnerKeys();
assert.equal(verifyShares(s.package, s.shares, unrelatedOwner.publicKey).valid.length, 0);
assert.match(verifyShares(s.package, s.shares, unrelatedOwner.publicKey).invalid[0].reason, /untrusted package owner/);
await assert.rejects(seal(msg, heir.publicKey), /owner secret key/);

// Every 3-of-5 combination must recover (10 combinations).
for (let a = 0; a < 5; a++) {
  for (let b = a + 1; b < 5; b++) {
    for (let c = b + 1; c < 5; c++) {
      assert.equal(await openWithShares(s.package, [s.shares[a], s.shares[b], s.shares[c]], owner.publicKey), msg);
    }
  }
}
await assert.rejects(openWithShares(s.package, [s.shares[0], s.shares[1]], owner.publicKey), /need 3/);
assert.equal(await openAsHeir(s.package, s.heirBlob, heir.secretKey, owner.publicKey), msg);
await assert.rejects(openAsHeir(s.package, s.heirBlob, heir.secretKey, unrelatedOwner.publicKey), /untrusted package owner/);

const wrongHeir = generateHeirKeys();
await assert.rejects(openAsHeir(s.package, s.heirBlob, wrongHeir.secretKey, owner.publicKey));
await assert.rejects(openAsHeir(s.package, { ...s.heirBlob, kem: '00'.repeat(1088) }, heir.secretKey, owner.publicKey));
await assert.rejects(openAsHeir(s.package, { ...s.heirBlob, iv: '00'.repeat(12) }, heir.secretKey, owner.publicKey), /owner-authenticated heir escrow/);
await assert.rejects(openAsHeir(s.package, { ...s.heirBlob, ownerSignature: '00'.repeat(64) }, heir.secretKey, owner.publicKey), /owner-authenticated heir escrow/);

// The owner signature authenticates the complete package manifest.
const tamperedCiphertext = { ...s.package, ct: s.package.ct.slice(0, -2) + (s.package.ct.endsWith('00') ? '01' : '00') };
assert.equal(verifyShares(tamperedCiphertext, s.shares, owner.publicKey).valid.length, 0);
await assert.rejects(openWithShares(tamperedCiphertext, s.shares.slice(0, 3), owner.publicKey), TamperError);
const tamperedThreshold = { ...s.package, threshold: 4 };
assert.equal(verifyShares(tamperedThreshold, s.shares, owner.publicKey).valid.length, 0);
const tamperedId = { ...s.package, packageId: '00'.repeat(16) };
assert.equal(verifyShares(tamperedId, s.shares, owner.publicKey).valid.length, 0);
const forgedOwnerSignature = { ...s.package, ownerSignature: '00'.repeat(64) };
assert.equal(verifyShares(forgedOwnerSignature, s.shares, owner.publicKey).valid.length, 0);

// Even a wholesale replacement of package + shares cannot pass the pinned owner check.
const attacker = generateOwnerKeys();
const replacement = await seal(msg, heir.publicKey, { ownerSecretKeyHex: attacker.secretKey });
assert.equal(verifyShares(replacement.package, replacement.shares, owner.publicKey).valid.length, 0);

// Share-byte tampering, signature substitution, replay, unsigned and duplicate inputs.
const flip = (share) => (share[0] === '0' ? '1' : '0') + share.slice(1);
const forged = flip(s.shares[1]);
await assert.rejects(openWithShares(s.package, [s.shares[0], forged, s.shares[2]], owner.publicKey), TamperError);
const swapped = s.shares[0].split(':')[0] + ':' + s.shares[1].split(':')[1];
assert.equal(verifyShares(s.package, [swapped], owner.publicKey).invalid.length, 1);
assert.equal(verifyShares(s.package, ['deadbeef'], owner.publicKey).invalid.length, 1);
assert.equal(verifyShares(s.package, [s.shares[0], s.shares[0]], owner.publicKey).invalid.length, 1);
const other = await seal(msg, heir.publicKey, { ownerSecretKeyHex: owner.secretKey });
assert.equal(verifyShares(s.package, [other.shares[0]], owner.publicKey).invalid.length, 1);
assert.equal(verifyShares(s.package, s.shares, owner.publicKey).valid.length, 5);

await assert.rejects(seal(msg, heir.publicKey, { ownerSecretKeyHex: owner.secretKey, threshold: 1, shares: 5 }), /threshold/);
await assert.rejects(seal(msg, heir.publicKey, { ownerSecretKeyHex: owner.secretKey, threshold: 6, shares: 5 }), /threshold/);

const h = 3600e3, timing = { lastHeartbeatMs: 0, heartbeatPeriodMs: 24 * h, graceMs: 12 * h };
assert.equal(floatStatus({ ...timing, nowMs: 10 * h }).state, 'ACTIVE');
assert.equal(floatStatus({ ...timing, nowMs: 30 * h }).state, 'FLOATING');
assert.equal(floatStatus({ ...timing, nowMs: 40 * h }).state, 'RELEASED');
assert.throws(() => floatStatus({ ...timing, nowMs: NaN }), /timing/);
console.log('all tests passed');
