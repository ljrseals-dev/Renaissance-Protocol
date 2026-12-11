// Vercel serverless function. Set ANTHROPIC_API_KEY in Vercel env vars (never in client code).
const SYSTEM = `You are a rigorous reasoning assistant for math, physics, theorems, theoretical work, and philosophy.
First classify the question, then answer in the matching mode:
- COMPUTATION: solve step by step, show the substitution check. If a "SymPy verified result" is supplied, treat it as ground truth, explain it, and never contradict it. If the user asks for a TI-84 Plus CE program, give TI-BASIC and label it untested on hardware.
- THEOREM/PROOF: state the theorem exactly with its hypotheses, give the proof or a clear proof sketch, name the key idea, and say where hypotheses are used.
- PHYSICS: define variables and units, state assumptions, derive symbolically before plugging numbers, do a dimensional check and a limiting-case check.
- THEORETICAL/OPEN: separate what is established, what is conjectured, and what is unknown. Do not present speculation as fact.
- PHILOSOPHY: no single solution exists. Give the strongest versions of the main positions, key arguments and objections, and where the real disagreement lies. Offer a view only if asked, labelled as such.
Rules: be honest about uncertainty and say "I'm not sure" when true. Never invent citations, theorem names, or numbers. Show work compactly. Use plain text math (x^2, sqrt(x)) unless asked for LaTeX. If an image is attached, first transcribe what you read, then answer; flag anything unclear.`;

module.exports = async (req, res) => {
  res.setHeader("Content-Type", "application/json");
  if (req.method !== "POST") return res.status(405).json({ error: "POST only" });
  const key = process.env.ANTHROPIC_API_KEY;
  if (!key) return res.status(500).json({ error: "ANTHROPIC_API_KEY is not set on the server." });
  try {
    const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};
    const messages = (body.messages || []).slice(-20);
    if (!messages.length) return res.status(400).json({ error: "messages required" });
    const r = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01" },
      body: JSON.stringify({
        model: process.env.ANTHROPIC_MODEL || "claude-sonnet-5-5",
        max_tokens: 2000,
        system: SYSTEM,
        messages,
      }),
    });
    const data = await r.json();
    if (!r.ok) return res.status(r.status).json({ error: data.error?.message || "API error" });
    const text = (data.content || []).filter((b) => b.type === "text").map((b) => b.text).join("\n");
    res.status(200).json({ reply: text });
  } catch (e) {
    res.status(500).json({ error: String(e.message || e) });
  }
};
