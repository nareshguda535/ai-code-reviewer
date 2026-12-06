# AI Code Reviewer — Static Checks + LLM Review, Severity-Ranked

Reviews Python code the way a careful senior engineer would triage it:
deterministic static checks find the known-bad patterns first, an optional
LLM pass adds free-text commentary, and every finding is ranked by
severity into a single report.

## What it demonstrates

- An AST-based static analysis engine (Python `ast` module, no external
  services) covering three check families:
  - **Security** — `eval`/`exec`, `os.system`, `subprocess` with
    `shell=True`, `pickle.loads`, SQL built by string formatting
    (injection), hardcoded secrets, weak hashes (MD5/SHA1)
  - **Complexity** — per-function cyclomatic complexity (branch counting
    over the AST) and function length
  - **Style** — wildcard imports, missing docstrings, over-long lines,
    leftover TODO/FIXME markers
- Severity ranking (`critical → high → medium → low`) so the report leads
  with what matters — the same triage order a human reviewer uses
- An optional LLM layer (OpenAI / Azure OpenAI) that adds narrative review
  notes per file. It is **additive**: static findings are the ground truth,
  and the demo verifies them exactly, with no API key
- Sample files with planted issues — a vulnerable API module, a messy
  high-complexity utility, and a clean module that should come back
  (almost) empty — so the reviewer's precision is visible, not just recall

## Tech stack

Python (standard library `ast`) · OpenAI / Azure OpenAI (live mode only)

## Architecture

```mermaid
flowchart LR
    SRC[Python source] --> AST[ast parse + line rules]
    AST --> CHK[checks<br/>security · complexity · style]
    CHK --> RANK[severity ranking]
    SRC -.->|live mode| LLM[LLM narrative review]
    LLM --> RANK
    RANK --> REP[console + reports/review_report.md]
```

## Setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt   # demo also runs with no installs (stdlib only)
cp .env.example .env              # only needed for LLM notes
```

## Run the demo

```bash
python demo.py
```

Sample output (excerpt):

```
=== samples/vulnerable_api.py: 14 finding(s) ===
  [critical] line 8  security/hardcoded-secret: hardcoded credential ...
  [critical] line 14 security/sql-injection: SQL statement built by
             string formatting — use bound parameters
  [critical] line 32 security/eval-exec: eval() executes arbitrary code ...

Total: 21 findings (4 critical) across 3 files — the clean sample
contributes 0, exactly as it should.
```

## Project structure

```
reviewer.py   static checks (AST + line rules), complexity scoring,
              optional LLM review, report rendering
demo.py       CLI runner over samples/ + report writer
samples/      vulnerable_api.py (planted security issues),
              messy_utils.py (complexity/style), clean_module.py (control)
.env.example  environment-variable template for live mode
```

## Skills demonstrated

Static code analysis (AST) · secure-code review patterns (OWASP-style) ·
cyclomatic complexity measurement · LLM-assisted review workflows ·
severity-based triage and reporting · precision/recall thinking in
tooling design

*Author: Naresh Guda*
