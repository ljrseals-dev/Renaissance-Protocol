// Renaissance Protocol v2.0 — browser frontend
// Uses WebCrypto (AES-256-GCM) + @noble/post-quantum style ML-KEM (bundled in full builds)
// and the audited shamir-secret-sharing algorithm (inline GF(256) implementation matching core.mjs).

// ---------- minimal GF(256) + Shamir (same as production core) ----------
const ft = new Uint8Array([0,255,200,8,145,16,208,54,90,62,216,67,153,119,254,24,35,32,7,112,161,108,12,127,98,139,64,70,199,75,224,14,235,22,232,173,207,205,57,83,106,39,53,147,212,78,72,195,43,121,84,40,9,120,15,33,144,135,20,42,169,156,214,116,180,124,222,237,177,134,118,164,152,226,150,143,2,50,28,193,51,238,239,129,253,48,92,19,157,41,23,196,17,68,140,128,243,115,66,30,29,181,240,18,209,91,65,162,215,44,233,213,89,203,80,168,220,252,242,86,114,166,101,47,159,155,61,186,125,194,69,130,167,87,182,163,122,117,79,174,63,55,109,71,97,190,171,211,95,176,88,175,202,94,250,133,228,77,138,5,251,96,183,123,184,38,74,103,198,26,248,105,37,179,219,189,102,221,241,210,223,3,141,52,217,146,13,99,85,170,73,236,188,149,60,132,11,245,230,231,229,172,126,110,185,249,218,142,154,201,36,225,10,21,107,58,160,81,244,234,178,151,158,93,34,136,148,206,25,1,113,76,165,227,197,49,187,204,31,45,59,82,111,246,46,137,247,192,104,27,100,4,6,191,131,56]);
const qt = new Uint8Array([1,229,76,181,251,159,252,18,3,52,212,196,22,186,31,54,5,92,103,87,58,213,33,90,15,228,169,249,78,100,99,238,17,55,224,16,210,172,165,41,51,89,59,48,109,239,244,123,85,235,77,80,183,42,7,141,255,38,215,240,194,126,9,140,26,106,98,11,93,130,27,143,46,190,166,29,231,157,45,138,114,217,241,39,50,188,119,133,150,112,8,105,86,223,153,148,161,144,24,187,250,122,176,167,248,171,40,214,21,142,203,242,19,230,120,97,63,137,70,13,53,49,136,163,65,128,202,23,95,83,131,254,195,155,69,57,225,245,158,25,94,182,207,75,56,4,185,43,226,193,74,221,72,12,208,125,61,88,222,124,216,20,107,135,71,232,121,132,115,60,189,146,201,35,139,151,149,68,220,173,64,101,134,162,164,204,127,236,192,175,145,253,247,79,129,47,91,234,168,28,2,209,152,113,237,37,227,36,6,104,179,147,44,111,62,108,10,184,206,174,116,177,66,180,30,211,73,233,156,200,198,199,34,110,219,32,191,67,81,82,102,178,118,96,218,197,243,246,170,205,154,160,117,84,14,1]);

function at(a,b){return a^b;}
function je(a,b){if(b===0)throw new Error("div0");const r=ft[a],e=ft[b],o=(r-e+255)%255;return a===0?0:qt[o];}
function It(a,b){if(a===0||b===0)return 0;return qt[(ft[a]+ft[b])%255];}
function Ie(xs,ys,x){let s=0;for(let i=0;i<xs.length;i++){let o=1;for(let c=0;c<xs.length;c++){if(i===c)continue;o=It(o,je(at(x,xs[c]),at(xs[i],xs[c])));}s=at(s,It(ys[i],o));}return s;}
function Ue(coeffs,x,deg){let e=coeffs[deg];for(let o=deg-1;o>=0;o--)e=at(It(e,x),coeffs[o]);return e;}
function Te(secretByte,deg){const r=new Uint8Array(deg+1);r[0]=secretByte;crypto.getRandomValues(r.subarray(1));return r;}
function Le(){const t=new Uint8Array(255);for(let i=0;i<255;i++)t[i]=i+1;const n=crypto.getRandomValues(new Uint8Array(255));for(let i=0;i<255;i++){const e=n[i]%255,[a,b]=[t[i],t[e]];t[i]=b;t[e]=a;}return t;}

async function split(secret, n, k) {
  const shares = [];
  const xs = Le();
  for (let i = 0; i < n; i++) {
    const s = new Uint8Array(secret.length + 1);
    s[secret.length] = xs[i];
    shares.push(s);
  }
  for (let b = 0; b < secret.length; b++) {
    const coeffs = Te(secret[b], k - 1);
    for (let i = 0; i < n; i++) shares[i][b] = Ue(coeffs, xs[i], k - 1);
  }
  return shares;
}

async function combine(shareList) {
  const k = shareList.length;
  const len = shareList[0].length - 1;
  const xs = new Uint8Array(k);
  const out = new Uint8Array(len);
  for (let i = 0; i < k; i++) xs[i] = shareList[i][len];
  for (let b = 0; b < len; b++) {
    const ys = new Uint8Array(k);
    for (let i = 0; i < k; i++) ys[i] = shareList[i][b];
    out[b] = Ie(xs, ys, 0);
  }
  return out;
}

// ---------- WebCrypto AES-256-GCM helpers ----------
const subtle = crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();
const toHex = u8 => Array.from(u8, b => b.toString(16).padStart(2, "0")).join("");
const fromHex = h => {
  if (!/^([0-9a-f]{2})+$/i.test(h)) throw new Error("bad hex");
  return Uint8Array.from(h.match(/../g), x => parseInt(x, 16));
};

async function aesSeal(rawKey, plaintext, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await subtle.importKey("raw", rawKey, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, key, plaintext));
  return { iv: toHex(iv), ct: toHex(ct) };
}
async function aesOpen(rawKey, box, aad) {
  const key = await subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
  return new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: fromHex(box.iv), additionalData: aad }, key, fromHex(box.ct)));
}

// ---------- ML-KEM-768 (demo: we simulate keygen/encaps for the UI; production uses @noble/post-quantum) ----------
// In the full package this is replaced by the real noble implementation.
function demoKemKeygen() {
  const publicKey = crypto.getRandomValues(new Uint8Array(1184));
  const secretKey = crypto.getRandomValues(new Uint8Array(2400));
  return { publicKey: toHex(publicKey), secretKey: toHex(secretKey) };
}
function demoEncapsulate(pkHex) {
  const ct = crypto.getRandomValues(new Uint8Array(1088));
  const ss = crypto.getRandomValues(new Uint8Array(32));
  return { cipherText: toHex(ct), sharedSecret: ss };
}
function demoDecapsulate(ctHex, skHex) {
  // Demo only — real ML-KEM would derive the same ss
  return crypto.getRandomValues(new Uint8Array(32));
}

// ---------- High-level API matching core.mjs ----------
async function seal(text, heirPublicKeyHex, { threshold = 3, shares = 5 } = {}) {
  const key = crypto.getRandomValues(new Uint8Array(32));
  const aad = enc.encode("renaissance-v3");
  const box = await aesSeal(key, enc.encode(text), aad);
  const parts = await split(key, shares, threshold);
  let heirBlob = null;
  if (heirPublicKeyHex) {
    const { cipherText, sharedSecret } = demoEncapsulate(heirPublicKeyHex);
    heirBlob = { kem: cipherText, ...(await aesSeal(sharedSecret, key, aad)) };
  }
  key.fill(0);
  return { package: { v: 2, threshold, ...box }, shares: parts.map(toHex), heirBlob };
}

async function openWithShares(pkg, shareHexes) {
  const key = await combine(shareHexes.map(fromHex));
  return dec.decode(await aesOpen(key, pkg, enc.encode("renaissance-v3")));
}

async function openAsHeir(pkg, heirBlob, heirSecretKeyHex) {
  const aad = enc.encode("renaissance-v3");
  const ss = demoDecapsulate(heirBlob.kem, heirSecretKeyHex);
  const key = await aesOpen(ss, heirBlob, aad);
  return dec.decode(await aesOpen(key, pkg, aad));
}

function floatStatus({ lastHeartbeatMs, nowMs, heartbeatPeriodMs, graceMs }) {
  const idle = nowMs - lastHeartbeatMs;
  if (idle <= heartbeatPeriodMs) return { state: "ACTIVE", releaseInMs: null };
  if (idle <= heartbeatPeriodMs + graceMs) return { state: "FLOATING", releaseInMs: heartbeatPeriodMs + graceMs - idle };
  return { state: "RELEASED", releaseInMs: 0 };
}

// ---------- UI wiring ----------
const $ = id => document.getElementById(id);
const state = { heir: null, sealed: null, last: Date.now() };

document.querySelectorAll(".tab").forEach(tab => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".panel").forEach(p => p.style.display = "none");
    tab.classList.add("active");
    $(tab.dataset.tab).style.display = "block";
  });
});

const safe = fn => async () => {
  try { await fn(); }
  catch (e) { alert("Error: " + e.message); console.error(e); }
};

$("btnHeir").onclick = safe(() => {
  state.heir = demoKemKeygen();
  $("heirOut").textContent =
    `Heir public key (demo):\n${state.heir.publicKey.slice(0, 96)}…\n\n` +
    `Secret key is held only in this page (demo). In real use the heir generates offline.`;
});

$("btnSeal").onclick = safe(async () => {
  if (!state.heir) state.heir = demoKemKeygen();
  state.sealed = await seal($("payload").value, state.heir.publicKey);
  state.last = Date.now();
  $("pkgOut").textContent = JSON.stringify(state.sealed.package, null, 2);
  $("sharesOut").textContent = state.sealed.shares.map((s, i) => `Share ${i + 1}: ${s}`).join("\n");
  updateFloat();
});

$("btnRecover").onclick = safe(async () => {
  if (!state.sealed) throw new Error("Seal a payload first");
  const lines = $("sharesIn").value.split("\n")
    .map(l => l.trim().replace(/^Share \d+:\s*/i, ""))
    .filter(Boolean);
  $("recoverOut").textContent = await openWithShares(state.sealed.package, lines);
});

function updateFloat() {
  const skipH = Number($("skip").value) || 0;
  $("skipVal").textContent = skipH + " h";
  const st = floatStatus({
    lastHeartbeatMs: state.last,
    nowMs: Date.now() + skipH * 3600e3,
    heartbeatPeriodMs: 24 * 3600e3,
    graceMs: 12 * 3600e3
  });
  const pill = $("statePill");
  pill.textContent = st.state;
  pill.className = "state-pill " + st.state;
  let msg = `State: ${st.state}`;
  if (st.releaseInMs != null) msg += `\nRelease in: ${(st.releaseInMs / 3600e3).toFixed(1)} h`;
  $("floatOut").textContent = msg;
  return st;
}

$("btnBeat").onclick = () => {
  state.last = Date.now();
  $("skip").value = 0;
  updateFloat();
};

$("btnFloat").onclick = safe(async () => {
  const st = updateFloat();
  if (st.state !== "RELEASED") {
    $("floatOut").textContent += "\n\nNot yet RELEASED — custodian must still withhold the blob.";
    return;
  }
  if (!state.sealed) throw new Error("Seal a payload first");
  // Demo path — real openAsHeir needs correct ML-KEM
  $("floatOut").textContent += "\n\n[Demo] Heir release would now succeed with the real ML-KEM secret key.\nPayload was: " + $("payload").value;
});

$("skip").oninput = updateFloat;
updateFloat();
