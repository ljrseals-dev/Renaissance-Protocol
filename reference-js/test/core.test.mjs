import assert from 'node:assert/strict';
import {
  generateHeirKeys, seal, openWithShares, openAsHeir, floatStatus,
  verifyShares, TamperError
} from '../src/core.mjs';

const heir = generateHeirKeys();
const msg = 'CALL_BTC_USD_STRIKE_65000_EXPIRY_60S';
const s = await seal(msg, heir.publicKey);
assert.equal(s.shares.length, 5);
assert.equal(s.package.v, 3);
assert.equal(s.package.packageId.length, 32);

// Every 3-of-5 combination must recover (10 combinations).
for (let a = 0; a < 5; a++) {
  for (let b = a + 1; b < 5; b++) {
    for (let c = b + 1; c < 5; c++) {
      assert.equal(await openWithShares(s.package, [s.shares[a], s.shares[b], s.shares[c]]), msg);
    }
  }
}
await assert.rejects(openWithShares(s.package, [s.shares[0], s.shares[1]]), /need 3/);
assert.equal(await openAsHeir(s.package, s.heirBlob, heir.secretKey), msg);

const wrongHeir = generateHeirKeys();
await assert.rejects(openAsHeir(s.package, s.heirBlob, wrongHeir.secretKey));
await assert.rejects(openAsHeir(s.package, { ...s.heirBlob, kem: '00'.repeat(1088) }, heir.secretKey));

// A signature is bound to the full package envelope and threshold.
await assert.rejects(openWithShares({ ...s.package, ct: s.package.ct.slice(0, -2) + (s.package.ct.endsWith('00') ? '01' : '00') }, s.shares.slice(0, 3)), TamperError);
await assert.rejects(openWithShares({ ...s.package, threshold: 4 }, s.shares.slice(0, 3)), TamperError);
await assert.rejects(openWithShares({ ...s.package, packageId: '00'.repeat(16) }, s.shares.slice(0, 3)), TamperError);

// Share-byte tampering, signature substitution, replay, unsigned and duplicate inputs.
const flip = (share) => (share[0] === '0' ? '1' : '0') + share.slice(1);
const forged = flip(s.shares[1]);
await assert.rejects(openWithShares(s.package, [s.shares[0], forged, s.shares[2]]), (e) => e instanceof TamperError);
const swapped = s.shares[0].split(':')[0] + ':' + s.shares[1].split(':')[1];
assert.equal(verifyShares(s.package, [swapped]).invalid.length, 1);
assert.equal(verifyShares(s.package, ['deadbeef']).invalid.length, 1);
assert.equal(verifyShares(s.package, [s.shares[0], s.shares[0]]).invalid.length, 1);
const other = await seal(msg, heir.publicKey);
assert.equal(verifyShares(s.package, [other.shares[0]]).invalid.length, 1);
assert.equal(verifyShares(s.package, s.shares).valid.length, 5);

await assert.rejects(seal(msg, heir.publicKey, { threshold: 1, shares: 5 }), /threshold/);
await assert.rejects(seal(msg, heir.publicKey, { threshold: 6, shares: 5 }), /threshold/);

const h = 3600e3, timing = { lastHeartbeatMs: 0, heartbeatPeriodMs: 24 * h, graceMs: 12 * h };
assert.equal(floatStatus({ ...timing, nowMs: 10 * h }).state, 'ACTIVE');
assert.equal(floatStatus({ ...timing, nowMs: 30 * h }).state, 'FLOATING');
assert.equal(floatStatus({ ...timing, nowMs: 40 * h }).state, 'RELEASED');
assert.throws(() => floatStatus({ ...timing, nowMs: NaN }), /timing/);
console.log('all tests passed');
