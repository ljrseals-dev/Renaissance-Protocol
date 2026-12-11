#!/usr/bin/env python3
"""
Equation solver core using SymPy.
Produces numbered steps, final answer, substitution check, and TI-84 Plus CE TI-BASIC program.
"""

from __future__ import annotations

import re
import ast
from typing import Any, Dict, List, Optional, Tuple, Union
from dataclasses import dataclass, asdict

import sympy as sp
from sympy import (
    symbols, Eq, solve, simplify, expand, factor, latex, N, nsolve,
    sin, cos, tan, log, exp, sqrt, pi, E, Abs, diff, integrate,
    Matrix, linear_eq_to_matrix
)
from sympy.parsing.sympy_parser import (
    parse_expr, standard_transformations, implicit_multiplication_application,
    convert_xor
)
from sympy.solvers.solveset import solveset, nonlinsolve
from sympy.core.sympify import SympifyError


# Common symbols
x, y, z, t, n, a, b, c, d = symbols("x y z t n a b c d")
DEFAULT_SYMBOLS = {"x": x, "y": y, "z": z, "t": t, "n": n, "a": a, "b": b, "c": c, "d": d}


TRANSFORMATIONS = standard_transformations + (
    implicit_multiplication_application,
    convert_xor,
)


@dataclass
class SolutionResult:
    original: str
    parsed: str
    steps: List[str]
    answer: str
    answer_latex: str
    check: str
    ti_basic: str
    method: str
    notes: List[str]
    success: bool
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def clean_input(text: str) -> str:
    """Normalize common equation notation."""
    text = text.strip()
    # Replace common unicode / OCR artifacts
    replacements = {
        "×": "*", "÷": "/", "−": "-", "–": "-", "—": "-",
        "²": "**2", "³": "**3", "√": "sqrt", "π": "pi",
        "≤": "<=", "≥": ">=", "≠": "!=",
        "·": "*", "⋅": "*",
    }
    for old, new in replacements.items():
        text = text.replace(old, new)
    # Normalize = signs and multi-line
    text = re.sub(r"\s*=\s*", " = ", text)
    text = re.sub(r"\s+", " ", text)
    return text


def parse_equation(text: str) -> Tuple[Any, List[str]]:
    """
    Parse a single equation or system into SymPy objects.
    Returns (eq_or_list, free_symbols_names)
    """
    text = clean_input(text)
    notes = []

    # System detection: lines or ; or ,
    parts = re.split(r"[;\n]+", text)
    parts = [p.strip() for p in parts if p.strip()]

    eqs = []
    for p in parts:
        if "=" not in p:
            # Treat as expression set to 0
            expr = parse_expr(p, local_dict=DEFAULT_SYMBOLS, transformations=TRANSFORMATIONS)
            eqs.append(Eq(expr, 0))
            notes.append(f"Interpreted '{p}' as expression = 0")
        else:
            left, right = p.split("=", 1)
            left = left.strip()
            right = right.strip()
            try:
                l = parse_expr(left, local_dict=DEFAULT_SYMBOLS, transformations=TRANSFORMATIONS)
                r = parse_expr(right, local_dict=DEFAULT_SYMBOLS, transformations=TRANSFORMATIONS)
                eqs.append(Eq(l, r))
            except Exception as e:
                raise ValueError(f"Could not parse '{p}': {e}")

    if not eqs:
        raise ValueError("No equation found")

    if len(eqs) == 1:
        return eqs[0], sorted(str(s) for s in eqs[0].free_symbols)
    return eqs, sorted({str(s) for eq in eqs for s in eq.free_symbols})


def classify(eqs: Union[Eq, List[Eq]]) -> str:
    """Rough classification for method selection and TI notes."""
    if isinstance(eqs, Eq):
        eqs = [eqs]
    deg = 0
    has_trig = False
    has_exp = False
    has_log = False
    has_diff = False
    n_vars = len({s for eq in eqs for s in eq.free_symbols})
    for eq in eqs:
        expr = eq.lhs - eq.rhs
        try:
            poly = sp.Poly(expr)
            deg = max(deg, poly.degree())
        except Exception:
            pass
        atoms = expr.atoms(sp.Function)
        if any(isinstance(a, (sp.sin, sp.cos, sp.tan)) for a in expr.atoms()):
            has_trig = True
        if any(isinstance(a, (sp.exp, sp.log)) for a in expr.atoms()):
            has_exp = True
            has_log = True
        if expr.has(sp.Derivative):
            has_diff = True
    if has_diff:
        return "calculus"
    if n_vars > 1:
        return "system"
    if has_trig:
        return "trig"
    if has_exp or has_log:
        return "exp_log"
    if deg == 1:
        return "linear"
    if deg == 2:
        return "quadratic"
    if deg > 2:
        return "polynomial"
    return "general"


def solve_with_steps(eq_input: Union[Eq, List[Eq]], symbols_list: List[str]) -> Tuple[List[str], Any, str]:
    """Return (steps, solution_object, method_name)."""
    steps = []
    if isinstance(eq_input, Eq):
        eqs = [eq_input]
        single = True
    else:
        eqs = eq_input
        single = False

    steps.append(f"Parsed equation(s): {', '.join(str(e) for e in eqs)}")
    free = [DEFAULT_SYMBOLS.get(s, symbols(s)) for s in symbols_list]
    kind = classify(eqs)
    steps.append(f"Classified as: {kind} (variables: {symbols_list})")

    sol = None
    method = "solve"

    try:
        if kind == "system" or not single:
            steps.append("Using sympy.solve on the system.")
            sol = solve(eqs, free, dict=True)
            method = "system_solve"
        elif kind == "linear":
            steps.append("Linear equation detected. Isolating the variable.")
            sol = solve(eqs[0], free[0] if free else None)
            method = "linear"
        elif kind == "quadratic":
            steps.append("Quadratic equation. Expanding and applying quadratic formula / factoring.")
            expr = expand(eqs[0].lhs - eqs[0].rhs)
            steps.append(f"Standard form: {expr} = 0")
            factored = factor(expr)
            if factored != expr:
                steps.append(f"Factored: {factored} = 0")
            sol = solve(eqs[0], free[0] if free else None)
            method = "quadratic"
        elif kind == "polynomial":
            steps.append("Higher-degree polynomial. Attempting exact solve / factor.")
            expr = expand(eqs[0].lhs - eqs[0].rhs)
            steps.append(f"Expanded: {expr} = 0")
            sol = solve(eqs[0], free[0] if free else None)
            method = "polynomial"
        elif kind in ("trig", "exp_log"):
            steps.append(f"{kind} equation. Using solveset / solve with simplification.")
            sol = solve(eqs[0], free[0] if free else None)
            method = kind
        elif kind == "calculus":
            steps.append("Contains derivatives/integrals. Attempting symbolic solution.")
            sol = solve(eqs[0], free[0] if free else None)
            method = "calculus"
        else:
            steps.append("General case: calling sympy.solve.")
            sol = solve(eqs, free if free else None, dict=True)
            method = "general"

        if sol is None or (isinstance(sol, list) and len(sol) == 0):
            steps.append("Exact solve returned empty. Attempting numeric nsolve with guess 0.")
            try:
                if single and free:
                    sol = [nsolve(eqs[0], free[0], 0)]
                    method = "numeric_nsolve"
                else:
                    steps.append("Numeric system solve not fully automated; returning empty.")
            except Exception as ne:
                steps.append(f"Numeric attempt failed: {ne}")

    except Exception as e:
        steps.append(f"Solver raised: {e}")
        sol = None

    return steps, sol, method


def format_answer(sol: Any, symbols_list: List[str]) -> Tuple[str, str]:
    """Human and LaTeX answer strings."""
    if sol is None:
        return "No solution found", "\\text{No solution found}"
    if isinstance(sol, dict):
        parts = [f"{k} = {v}" for k, v in sol.items()]
        latex_parts = [f"{latex(k)} = {latex(v)}" for k, v in sol.items()]
        return ", ".join(parts), ", ".join(latex_parts)
    if isinstance(sol, list):
        if not sol:
            return "Empty solution set", "\\emptyset"
        if all(isinstance(s, dict) for s in sol):
            # list of dicts
            human = []
            latex_l = []
            for i, d in enumerate(sol, 1):
                h = ", ".join(f"{k} = {v}" for k, v in d.items())
                l = ", ".join(f"{latex(k)} = {latex(v)}" for k, v in d.items())
                human.append(f"Solution {i}: {h}")
                latex_l.append(f"\\text{{Sol {i}}}: {l}")
            return "; ".join(human), " \\\\ ".join(latex_l)
        # list of values
        if len(symbols_list) == 1:
            var = symbols_list[0]
            human = ", ".join(f"{var} = {s}" for s in sol)
            latex_s = ", ".join(f"{var} = {latex(s)}" for s in sol)
            return human, latex_s
        return str(sol), latex(sol)
    return str(sol), latex(sol)


def substitution_check(eq_input: Union[Eq, List[Eq]], sol: Any, symbols_list: List[str]) -> str:
    """Substitute solution(s) back and report residuals."""
    if sol is None:
        return "No solution to check."
    checks = []
    try:
        if isinstance(eq_input, Eq):
            eqs = [eq_input]
        else:
            eqs = eq_input

        candidates = sol if isinstance(sol, list) else [sol]
        for i, candidate in enumerate(candidates, 1):
            if isinstance(candidate, dict):
                subs = candidate
            elif len(symbols_list) == 1:
                subs = {DEFAULT_SYMBOLS.get(symbols_list[0], symbols(symbols_list[0])): candidate}
            else:
                checks.append(f"Candidate {i}: complex form, skipped detailed check")
                continue
            residuals = []
            for eq in eqs:
                left = eq.lhs.subs(subs)
                right = eq.rhs.subs(subs)
                diff = simplify(left - right)
                residuals.append(str(diff))
            checks.append(f"Candidate {i} residual(s): {', '.join(residuals)} (should be ~0)")
    except Exception as e:
        return f"Check failed: {e}"
    return " | ".join(checks) if checks else "Check not applicable."


def generate_ti_basic(
    original: str,
    sol: Any,
    method: str,
    symbols_list: List[str],
    steps: List[str],
) -> str:
    """
    Produce a TI-84 Plus CE TI-BASIC program that reproduces the numeric result
    for the most common cases. Marked untested on hardware.
    """
    lines = []
    lines.append("Disp \"EQ SOLVER\"")
    lines.append("Disp \"UNTESTED ON HW\"")
    lines.append("")

    # Input prompts
    for s in symbols_list:
        # TI variable names are limited; use single letters when possible
        v = s[0].upper() if s else "X"
        lines.append(f'Input "{v}=?",{v}')

    kind = method
    if kind in ("linear", "quadratic", "polynomial", "general") and len(symbols_list) <= 1:
        # For ax^2+bx+c=0 style we would need coefficients extracted.
        # Provide a generic numeric Newton or just display the symbolic answer we already have.
        lines.append("Disp \"EXACT SOL:\"")
        # TI cannot easily show sympy strings; approximate numeric
        if isinstance(sol, list) and sol:
            for i, s in enumerate(sol[:3]):  # limit
                try:
                    num = float(N(s))
                    lines.append(f"Disp {num}")
                except Exception:
                    lines.append(f'Disp "SOL {i+1}"')
        elif sol is not None:
            try:
                num = float(N(sol))
                lines.append(f"Disp {num}")
            except Exception:
                lines.append('Disp "SEE STEPS"')
        else:
            lines.append('Disp "NO SOL"')
    elif kind == "system":
        lines.append("Disp \"SYSTEM - USE\"")
        lines.append("Disp \"MATRIX SOLVER\"")
        lines.append("Disp \"OR MANUAL\"")
    else:
        lines.append("Disp \"SEE FULL STEPS\"")
        lines.append("Disp \"ON COMPUTER\"")

    lines.append("Pause")
    lines.append("Stop")

    # Header comments
    header = [
        "PROGRAM:EQSOLVE",
        f":\"Original: {original[:40]}\"",
        f":\"Method: {method}\"",
        ":\"TI-84 Plus CE / TI-BASIC\"",
        ":\"Limits: no symbolic, single-letter vars,\"",
        ":\"~100-200 tokens practical, no CAS\"",
        ":\"Use numeric methods or pre-solved values\"",
        "",
    ]
    body = "\n".join(f":{ln}" if not ln.startswith(":") and ln else ln for ln in lines)
    return "\n".join(header) + "\n" + body


def solve_equation(text: str) -> SolutionResult:
    """Main entry point."""
    notes: List[str] = []
    try:
        parsed, syms = parse_equation(text)
        steps, sol, method = solve_with_steps(parsed, syms)
        answer, answer_latex = format_answer(sol, syms)
        check = substitution_check(parsed, sol, syms)
        ti = generate_ti_basic(text, sol, method, syms, steps)
        success = sol is not None and (not isinstance(sol, list) or len(sol) > 0)
        if not success:
            notes.append("Exact or numeric solve produced no roots. Equation may be identity, contradiction, or outside supported forms.")
        notes.append("TI-BASIC program is a template and marked untested on hardware.")
        notes.append("SymPy version used for exact solving; results are deterministic.")
        return SolutionResult(
            original=text,
            parsed=str(parsed),
            steps=steps,
            answer=answer,
            answer_latex=answer_latex,
            check=check,
            ti_basic=ti,
            method=method,
            notes=notes,
            success=success,
        )
    except Exception as e:
        return SolutionResult(
            original=text,
            parsed="",
            steps=[f"Parse/solve error: {e}"],
            answer="",
            answer_latex="",
            check="",
            ti_basic="PROGRAM:EQSOLVE\n:Disp \"ERROR\"\n:Stop",
            method="error",
            notes=[str(e)],
            success=False,
            error=str(e),
        )


# ---------------------------------------------------------------------------
# OCR helper (requires tesseract + Pillow)
# ---------------------------------------------------------------------------
def ocr_equation_from_image(image_path: str) -> str:
    """Best-effort OCR for equation images. User must confirm transcription."""
    try:
        import pytesseract
        from PIL import Image
        img = Image.open(image_path)
        # Preprocess lightly
        img = img.convert("L")
        text = pytesseract.image_to_string(img, config="--psm 6")
        return clean_input(text)
    except Exception as e:
        return f"[OCR failed: {e}]"


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        src = " ".join(sys.argv[1:])
    else:
        src = "x**2 - 5*x + 6 = 0"
    res = solve_equation(src)
    print("=== STEPS ===")
    for i, s in enumerate(res.steps, 1):
        print(f"{i}. {s}")
    print("\n=== ANSWER ===")
    print(res.answer)
    print("\n=== CHECK ===")
    print(res.check)
    print("\n=== TI-BASIC (untested) ===")
    print(res.ti_basic)
    print("\nNotes:", res.notes)
