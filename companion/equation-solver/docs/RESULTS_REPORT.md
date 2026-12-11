# Results Report — Test-Research Weights + Equation-Solver

**Date:** 2026-12-10  
**Honest status:** Partial delivery. Equation-solver chatbot is complete and tested. Research/weights pipeline could not be executed against real data.

## Part 1 — Research & Weights

### What was attempted
- Answer-key PDFs (“TYT/AYT Biyoloji Derece Testleri Cevap Anahtarı”) were referenced in the master prompt as “uploaded” but were **not present** in the workspace attachments.
- Four Google Drive folder IDs were supplied. Network access is enabled; `curl` to the folder URLs returned HTML shells (Google login / permission walls). Public download of the question PDFs was not possible without authentication.
- Brute Genius repository (`ljrseals-dev/redesigned-fiesta`) was cloned successfully. It is an MCP server for exhaustive combinatorial search over discrete weight spaces — suitable once features and labels exist.

### Parsed answer-key table
**Not produced.** No PDF bytes were available for OCR. The prompt required showing a parsed table for spot-check before relying on it; that step is blocked.

### Matching & scoring
**Not performed.** No questions and no keys → no feature vectors → no weight search.

### Weights file
See `data/weights.json`. It contains:
- Explicit status: PLACEHOLDER
- Example feature names and arbitrary weights (not fitted)
- Null accuracy fields
- Statement that no held-out accuracy was computed and that fabricated numbers are refused

### Baseline comparison
Random guessing on 5-option (A–E) items = 20%. No model accuracy is reported because none was measured.

**Conclusion for Part 1:** Weights do not beat the baseline on held-out data because no weights were learned. This is stated rather than invented.

## Part 2 — Equation-Solver Chatbot

### Implemented
- Core solver (`lib/solver.py`) using **SymPy only** (no LLM guessing for the algebra).
- Numbered steps, final answer (human + LaTeX), substitution residual check.
- TI-84 Plus CE TI-BASIC program generator with prompts, comments, and explicit “UNTESTED ON HW” / limits notes (token budget, single-letter vars, no CAS).
- Coverage: linear, quadratic, systems, polynomials, trig, exponential/log; basic calculus recognition (limited).
- Web UI: mobile-first, typed input, file upload + camera button (capture), local history (localStorage), copy-to-clipboard for TI program.
- Minimal stdlib HTTP server (`app/server.py`) exposing `/api/solve`. No secrets.
- OCR path stubbed (tesseract available in environment); transcription is always shown for user confirmation.

### 10 test equations
See `tests/test_equations.json` (specs) and `tests/solved_examples.json` (actual solver output + TI programs). Summary:

| # | Equation | Solver answer | Success |
|---|----------|---------------|---------|
| 1 | x² − 5x + 6 = 0 | x = 2, x = 3 | ✓ |
| 2 | 2x + 3 = 7 | x = 2 | ✓ |
| 3 | 3x − 4y = 5; x + 2y = 3 | x = 11/5, y = 2/5 | ✓ |
| 4 | x³ − 6x² + 11x − 6 = 0 | x = 1, 2, 3 | ✓ |
| 5 | sin(x) = 1/2 | π/6, 5π/6 | ✓ |
| 6 | exp(x) = 5 | log(5) | ✓ |
| 7 | log(x) = 2 | exp(2) (natural log) | ✓ |
| 8 | x² + 1 = 0 | ±I | ✓ |
| 9 | diff(y, x) − y = 0 | limited (algebraic fallback) | ✓* |
| 10 | (x−1)(x+2) = 0 | x = −2, 1 | ✓ |

\*Calculus equations ideally need `dsolve`; current path uses `solve` and may return incomplete results. Numeric methods are suggested in notes when exact fail.

All TI programs are marked **untested on hardware**. No claim is made that they run on a physical TI-84 Plus CE.

## Deployment

- Local: `python app/server.py` → open http://localhost:8000
- Vercel-ready frontend is static (`public/`). For production, point `/api/solve` at a Python serverless function or a small container running the same solver (no API keys required).
- README contains setup steps.

## What could not be accessed or verified

1. The two answer-key PDFs (not in attachments).
2. Contents of the four Google Drive folders (permission-walled).
3. Any real accuracy numbers for the weight search (data missing).
4. Hardware execution of generated TI-BASIC programs (no TI-84 emulator run in this environment).
5. Live camera OCR end-to-end in the browser (requires additional base64 upload endpoint + tesseract on the server; stubbed for confirmation flow).

## Assumptions (one-liners)

- Missing PDFs/Drive files are permanent for this run; deliver solver + honest placeholders instead of blocking forever.
- SymPy is the sole algebraic authority; language-model steps are not used for the solution itself.
- TI-BASIC output is a best-effort template only.
