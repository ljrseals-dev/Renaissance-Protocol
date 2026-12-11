const $ = (s) => document.querySelector(s);
const chat = $("#chat"), msg = $("#msg"), sendBtn = $("#send"), preview = $("#preview");
let history = [];      // messages sent to the model
let pendingImage = null; // {media_type, data}

const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const render = (t) => esc(t).replace(/```(?:\w+)?\n?([\s\S]*?)```/g, "<pre>$1</pre>").replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");

function add(role, html) {
  const d = document.createElement("div");
  d.className = "bubble " + role;
  d.innerHTML = html;
  chat.appendChild(d);
  d.scrollIntoView({ behavior: "smooth", block: "end" });
  return d;
}

// Resize photo to keep the request under Vercel's body limit.
function shrink(file) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      const k = Math.min(1, 1600 / Math.max(img.width, img.height));
      const c = document.createElement("canvas");
      c.width = img.width * k; c.height = img.height * k;
      c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
      const url = c.toDataURL("image/jpeg", 0.85);
      resolve({ media_type: "image/jpeg", data: url.split(",")[1], url });
    };
    img.onerror = reject;
    img.src = URL.createObjectURL(file);
  });
}

$("#file").addEventListener("change", async (e) => {
  const f = e.target.files?.[0];
  if (!f) return;
  pendingImage = await shrink(f);
  preview.innerHTML = `<img src="${pendingImage.url}" alt="attached" />`;
  preview.classList.remove("hidden");
  e.target.value = "";
});

const looksLikeEquation = (t) => t.includes("=") && t.length < 120 && /^[\w\s^*/+\-().=,;<>|]+$/.test(t);

async function send() {
  const text = msg.value.trim();
  if (!text && !pendingImage) return;
  sendBtn.disabled = true;
  const shown = (pendingImage ? `<img src="${pendingImage.url}" />` : "") + esc(text);
  add("user", shown);
  msg.value = "";

  let context = "";
  let tiBlock = "";
  if (text && !pendingImage && looksLikeEquation(text)) {
    try {
      const r = await fetch("/api/solve", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ equation: text }) });
      const s = await r.json();
      if (r.ok && s.success) {
        context = `SymPy verified result:\nAnswer: ${s.answer}\nSteps:\n${s.steps.join("\n")}\nCheck: ${s.check}\n\n`;
        tiBlock = s.ti_basic;
      }
    } catch { /* fall back to model-only */ }
  }

  const content = pendingImage
    ? [{ type: "image", source: { type: "base64", media_type: pendingImage.media_type, data: pendingImage.data } }, { type: "text", text: text || "Solve what is shown." }]
    : context + text;
  history.push({ role: "user", content });
  // Keep images only in the latest turn to save payload.
  history = history.map((m, i) => (i < history.length - 1 && Array.isArray(m.content) ? { role: m.role, content: m.content.filter((b) => b.type === "text").map((b) => b.text).join("\n") || "(image)" } : m));
  pendingImage = null; preview.classList.add("hidden");

  const wait = add("bot", "Thinking…");
  try {
    const r = await fetch("/api/chat", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ messages: history }) });
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || "Request failed");
    history.push({ role: "assistant", content: d.reply });
    wait.innerHTML = render(d.reply) +
      (tiBlock ? `<pre>${esc(tiBlock)}</pre><div class="tag">TI-84 Plus CE program · untested on hardware</div>` : "") +
      (context ? `<div class="tag">Equation verified with SymPy</div>` : `<div class="tag">AI answer: not machine-verified</div>`);
  } catch (err) {
    history.pop();
    wait.textContent = "Error: " + err.message;
  } finally {
    sendBtn.disabled = false;
  }
}

sendBtn.addEventListener("click", send);
msg.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) send(); });
$("#new").addEventListener("click", () => { history = []; chat.innerHTML = ""; pendingImage = null; preview.classList.add("hidden"); });
