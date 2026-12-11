// Loads renaissance.wasm (built from src/renaissance.cpp) and wires the UI.
const $ = (id) => document.getElementById(id);
const enc = new TextEncoder(), dec = new TextDecoder();
const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (h) => Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16));
const K = 3, N = 5;

// Standalone wasm may import WASI stubs; satisfy any of them with no-ops.
const imports = { wasi_snapshot_preview1: new Proxy({}, { get: () => () => 0 }), env: new Proxy({}, { get: () => () => 0 }) };
const { instance } = await WebAssembly.instantiateStreaming(fetch('renaissance.wasm'), imports);
const w = instance.exports;
const mem = () => new Uint8Array(w.memory.buffer);   // re-read after any call: memory may grow

// Copy bytes into wasm memory, return pointer. Arena is reset at the start of each operation.
function put(bytes) { const p = w.rp_alloc(bytes.length || 1); if (!p) throw new Error('WASM arena exhausted'); mem().set(bytes, p); return p; }
function take(p, n) { return mem().slice(p, p + n); }
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));

window.showTab = (id, el) => {
  document.querySelectorAll('.panel').forEach((p) => (p.style.display = 'none'));
  document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
  $(id).style.display = 'block'; el.classList.add('active');
};
const guard = (fn) => async () => { try { await fn(); } catch (e) { w.rp_reset(); alert('Error: ' + e.message); } };

let last = null;   // { len, hash }
$('btnSeal').onclick = guard(() => {
  const data = enc.encode($('payload').value);
  const len = data.length;
  if (!len || len > 4000) throw new Error('payload must be 1..4000 bytes');
  w.rp_reset();
  const dp = put(data), hp = w.rp_alloc(32);
  w.sha256(dp, len, hp);
  const hash = take(hp, 32);
  const key = rnd(len);                                 // fresh OTP key, as long as the payload
  const kp = put(key), cp = w.rp_alloc(len);
  w.otp_xor(dp, kp, len, cp);
  const ct = take(cp, len);
  const coeffs = rnd(len * (K - 1));                    // Shamir random coefficients from WebCrypto
  const cop = put(coeffs), sp = w.rp_alloc(N * (1 + len));
  if (w.split_secret(kp, len, K, N, cop, sp) !== 0) throw new Error('split failed');
  const shares = take(sp, N * (1 + len));
  $('hashOut').textContent = hex(hash);
  $('ctOut').textContent = hex(ct);
  key.fill(0); coeffs.fill(0);
  $('sharesOut').textContent = Array.from({ length: N }, (_, i) => `Share ${i + 1}: ` + hex(shares.slice(i * (1 + len), (i + 1) * (1 + len)))).join('\n');
  last = { ct, hash, len };
  w.rp_reset();
});

$('btnRecover').onclick = guard(() => {
  if (!last) throw new Error('Run Encrypt & Split first');
  const lines = $('sharesIn').value.split('\n').map((l) => l.trim().replace(/^Share \d+:\s*/, '')).filter(Boolean);
  if (lines.length < K) throw new Error(`need ${K} shares`);
  if (lines.slice(0, K).some((line) => !/^([0-9a-f]{2})+$/i.test(line) || line.length !== 2 * (1 + last.len))) throw new Error('share must be exact-length hexadecimal');
  const sh = lines.slice(0, K).map(unhex);
  if (sh.some((s) => s.length !== 1 + last.len)) throw new Error('share length mismatch');
  w.rp_reset();
  const sp = put(Uint8Array.from(sh.flatMap((s) => Array.from(s)))), kp = w.rp_alloc(last.len);
  if (w.recover_secret(sp, K, last.len, kp) !== 0) throw new Error('recover failed (duplicate or invalid shares)');
  sh.forEach((share) => share.fill(0));
  const cp = put(last.ct), pp = w.rp_alloc(last.len);
  w.otp_xor(cp, kp, last.len, pp);
  const plain = take(pp, last.len);
  const hp = put(plain), op = w.rp_alloc(32);
  w.sha256(hp, last.len, op);
  const ok = hex(take(op, 32)) === hex(last.hash);
  $('recoverOut').textContent = dec.decode(plain) + `\n\nSHA-256 matches original: ${ok ? 'YES' : 'NO (wrong shares or tampered)'}`;
  w.rp_reset();
});

$('btnFloat').onclick = guard(() => {
  const days = Number($('days').value);
  if (!Number.isFinite(days) || days < 0 || days > 100000) throw new Error('days must be between 0 and 100000');
  const now = Math.floor(days * 86400);
  const state = w.execute_dead_mans_float(now, 0, 86400, 43200);
  const labels = ['ACTIVE: heartbeat within 24-hour grace', 'FLOATING: grace expired; 12-hour delay window', 'RELEASED (simulated): grace + delay elapsed'];
  $('floatOut').textContent = labels[state] + '\nSimulation only: no VDF, heartbeat verification, custodian, or key release is running.';
});

w.rp_reset();
const tp = w.rp_alloc(4096), n = w.threat_model_report(tp, 4096);
$('threatOut').textContent = dec.decode(take(tp, n));
