import { generateHeirKeys, seal, openWithShares, openAsHeir, floatStatus, verifyShares, TamperError } from '../src/core.mjs';
const $ = (id) => document.getElementById(id);
let state = { heir: null, sealed: null, last: Date.now() };
window.showTab = (id, el) => {
  document.querySelectorAll('.panel').forEach((p) => (p.style.display = 'none'));
  document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
  $(id).style.display = 'block'; el.classList.add('active');
};
const guard = (fn) => async () => { try { await fn(); } catch (e) { alert('Error: ' + e.message); } };
$('btnHeir').onclick = guard(() => { state.heir = generateHeirKeys(); $('heirOut').textContent = 'Heir public key:\n' + state.heir.publicKey.slice(0, 96) + '...\n\nHeir secret key is held in this page only (demo). In real use the heir generates it offline.'; });
$('btnSeal').onclick = guard(async () => {
  if (!state.heir) state.heir = generateHeirKeys();
  state.sealed = await seal($('payload').value, state.heir.publicKey);
  state.last = Date.now();
  $('pkgOut').textContent = JSON.stringify(state.sealed.package, null, 1);
  $('sharesOut').textContent = state.sealed.shares.map((s, i) => `Share ${i + 1}: ${s}`).join('\n');
});
$('btnRecover').onclick = guard(async () => {
  if (!state.sealed) throw new Error('Seal a payload first');
  const shares = $('sharesIn').value.split('\n').map((l) => l.trim().replace(/^Share \d+:\s*/, '')).filter(Boolean);
  const out = $('recoverOut');
  out.style.color = '';
  const { valid, invalid } = verifyShares(state.sealed.package, shares);
  out.textContent = shares.map((_, i) => `Share ${i + 1}: ` + (invalid.find((x) => x.index === i) ? 'INVALID (' + invalid.find((x) => x.index === i).reason + ')' : 'signature OK')).join('\n');
  try {
    out.textContent += '\n\n' + await openWithShares(state.sealed.package, shares);
  } catch (e) {
    if (e instanceof TamperError) { out.style.color = '#ff4d4d'; out.textContent = 'TAMPER DETECTED. Reconstruction aborted.\n\n' + out.textContent; }
    else throw e;
  }
});
function render() {
  const h = 3600e3;
  const s = floatStatus({ lastHeartbeatMs: state.last, nowMs: Date.now() + Number($('skip').value || 0) * h, heartbeatPeriodMs: 24 * h, graceMs: 12 * h });
  $('floatOut').textContent = `State: ${s.state}` + (s.releaseInMs != null ? `\nRelease in: ${(s.releaseInMs / h).toFixed(1)} h` : '');
  return s;
}
$('btnBeat').onclick = () => { state.last = Date.now(); $('skip').value = 0; render(); };
$('btnFloat').onclick = guard(async () => {
  const s = render();
  if (s.state !== 'RELEASED') return;
  if (!state.sealed) throw new Error('Seal a payload first');
  const m = await openAsHeir(state.sealed.package, state.sealed.heirBlob, state.heir.secretKey);
  $('floatOut').textContent += '\nHeir recovered: ' + m;
});
$('skip').oninput = render; render();
