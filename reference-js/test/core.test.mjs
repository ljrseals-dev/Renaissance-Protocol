import assert from 'node:assert/strict';
import { generateHeirKeys, seal, openWithShares, openAsHeir, floatStatus, verifyShares, TamperError } from '../src/core.mjs';
const heir = generateHeirKeys();
const msg = 'CALL_BTC_USD_STRIKE_65000_EXPIRY_60S';
const s = await seal(msg, heir.publicKey);
assert.equal(s.shares.length, 5);
assert.equal(await openWithShares(s.package, [s.shares[0], s.shares[2], s.shares[4]]), msg);
assert.equal(await openWithShares(s.package, [s.shares[1], s.shares[3], s.shares[4]]), msg);
await assert.rejects(openWithShares(s.package, [s.shares[0], s.shares[1]]));       // 2 shares fail
assert.equal(await openAsHeir(s.package, s.heirBlob, heir.secretKey), msg);
const otherHeir = generateHeirKeys();
await assert.rejects(openAsHeir(s.package, s.heirBlob, otherHeir.secretKey));          // wrong heir fails
const bad = { ...s.package, ct: s.package.ct.replace(/^../, '00') };
await assert.rejects(openWithShares(bad, s.shares.slice(0, 3)));                    // tamper detected
const h = 3600e3, p = { lastHeartbeatMs: 0, heartbeatPeriodMs: 24 * h, graceMs: 12 * h };
assert.equal(floatStatus({ ...p, nowMs: 10 * h }).state, 'ACTIVE');
assert.equal(floatStatus({ ...p, nowMs: 30 * h }).state, 'FLOATING');
assert.equal(floatStatus({ ...p, nowMs: 40 * h }).state, 'RELEASED');
// share authentication
const flip = (sh) => (sh[0] === '0' ? '1' : '0') + sh.slice(1);
const forged = flip(s.shares[1]);                                                   // altered share, old signature
await assert.rejects(openWithShares(s.package, [s.shares[0], forged, s.shares[2]]), (e) => e instanceof TamperError && e.invalid[0].index === 1);
const other = await seal(msg, heir.publicKey);                                      // share from a different package
assert.equal(verifyShares(s.package, [other.shares[0]]).invalid.length, 1);
assert.equal(verifyShares(s.package, s.shares).valid.length, 5);
assert.equal(verifyShares(s.package, ['deadbeef']).invalid.length, 1);              // unsigned
const swapped = s.shares[0].split(':')[0] + ':' + s.shares[1].split(':')[1];        // signature from another share
assert.equal(verifyShares(s.package, [swapped]).invalid.length, 1);
console.log('all tests passed');
