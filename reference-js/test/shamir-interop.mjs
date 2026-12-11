// Real runtime-to-runtime Shamir interchange; no hand-authored share vectors.
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { combine, split } from 'shamir-secret-sharing';

const directory = process.argv[2];
if (!directory) throw new Error('usage: node test/shamir-interop.mjs <build-directory>');
const readLines = async (name) => (await readFile(`${directory}/${name}`, 'utf8'))
  .trim().split(/\r?\n/).filter(Boolean);
const writeLines = async (name, values) =>
  writeFile(`${directory}/${name}`, values.join('\n') + '\n');

const nativeShares = (await readLines('native-shares.txt')).map((hex) =>
  Uint8Array.from(Buffer.from(hex, 'hex')));
const nativeExpected = Buffer.from((await readLines('native-secret.txt'))[0], 'hex');
assert.equal(nativeShares.length, 5);
for (let a = 0; a < 5; a++) {
  for (let b = a + 1; b < 5; b++) {
    for (let c = b + 1; c < 5; c++) {
      const recovered = await combine([nativeShares[a], nativeShares[b], nativeShares[c]]);
      assert.deepEqual(Buffer.from(recovered), nativeExpected,
        `JavaScript failed native shares subset ${a},${b},${c}`);
    }
  }
}

// Generate genuinely random JavaScript shares through the same library used by
// the reference runtime, then hand those bytes to the native implementation.
const jsSecret = new Uint8Array(randomBytes(32));
const jsShares = await split(jsSecret, 5, 3);
assert.equal(jsShares.length, 5);
await writeLines('javascript-secret.txt', [Buffer.from(jsSecret).toString('hex')]);
await writeLines('javascript-shares.txt', jsShares.map((share) => Buffer.from(share).toString('hex')));
jsSecret.fill(0);
console.log('JavaScript recovered native-generated shares (10 subsets) and emitted five randomized shares');
