# Equation Solver + TI-84 Companion

Mobile-first web app that:

1. Accepts a typed equation, image upload, or camera capture.
2. Solves with **SymPy** (numbered steps, substitution check).
3. Emits a **TI-84 Plus CE TI-BASIC** program (always marked untested on hardware).

Also includes a research/weights scaffold for scoring biology test items (data-dependent; see report).

## Quick start (local)

```bash
# Already has SymPy in many environments; otherwise:
# pip install sympy pillow pytesseract

cd equation-solver
python app/server.py
# open http://localhost:8000
```

API:

```bash
curl -X POST http://localhost:8000/api/solve \
  -H 'Content-Type: application/json' \
  -d '{"equation": "x**2 - 5*x + 6 = 0"}'
```

## Project layout

```
equation-solver/
├── app/server.py          # stdlib HTTP server + /api/solve
├── lib/solver.py          # SymPy core, steps, TI-BASIC generator
├── public/                # static frontend (Vercel-ready)
│   ├── index.html
│   ├── styles.css
│   └── app.js
├── data/weights.json      # placeholder weights + honest status
├── tests/
│   ├── test_equations.json
│   └── solved_examples.json
├── docs/RESULTS_REPORT.md
└── README.md
```

## Vercel / static deploy

The `public/` folder is a static site. Deploy it to Vercel, Netlify, or any static host.

For the solver API you need a Python runtime:

- Option A: Vercel Python serverless function that imports `lib/solver.py` and exposes the same JSON contract.
- Option B: Keep the stdlib server on Railway / Render / Fly and set `API` in `app.js` to that origin (CORS already open).
- No secrets or API keys are required.

## TI-84 notes

- Generated programs use single-letter variables, `Input`, `Disp`, `Pause`.
- No symbolic CAS; numeric values of exact solutions are shown when possible.
- Always labelled **UNTESTED ON HARDWARE**. Do not assume they run until you transfer and execute them yourself.
- Practical token / memory limits on the CE are modest; long programs may need trimming.

## Research pipeline (Part 1)

Requires the answer-key PDFs and the four Google Drive question folders. Once available:

1. OCR keys → table `(topic, test_name, qnum, letter)`.
2. Match questions by the same keys.
3. Extract features (keyword overlap, option elimination, …).
4. Feed discrete weight grids into Brute Genius (`ljrseals-dev/redesigned-fiesta`) or a local Cartesian product.
5. Report train / held-out accuracy vs 20 % baseline.

See `data/weights.json` and `docs/RESULTS_REPORT.md` for the current honest state.

## License

Code in this deliverable is provided as-is for the requested evaluation. Brute Genius retains its own license.

## v2: Reasoning Chat (math, theorems, physics, theory, philosophy)

- `public/` is now a chat UI with photo/camera attach (resized in the browser, read by the model's vision).
- `api/solve.py` (Python, SymPy) verifies typed equations first; `api/chat.js` (Node) sends the conversation to the Anthropic API.
- Equations get a SymPy-verified answer plus a TI-84 Plus CE program. Everything else gets a mode-specific answer (proof, physics with unit and limit checks, open-vs-established theory, philosophy as positions and objections).
- Deploy on Vercel: import the repo, set `ANTHROPIC_API_KEY` (optional `ANTHROPIC_MODEL`, default `claude-sonnet-5-5`). The key stays server-side.
- Honest limits: non-equation answers are AI-generated and not machine-verified; proofs and physics derivations should be checked. Philosophy questions get a map of positions, not a "solution". The old `app/server.py` is local-only and does not serve the chat API.
