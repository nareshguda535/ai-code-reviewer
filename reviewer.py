"""AI code reviewer: deterministic static checks + optional LLM review.

The static engine (always available, no API keys) uses Python's `ast`
module plus line-level rules to find:
- security:   eval/exec, os.system, subprocess with shell=True,
              pickle.loads, SQL built by string formatting, hardcoded
              secrets, weak hashes (md5/sha1 for passwords)
- style:      lines > 100 chars, missing module/function docstrings,
              TODO/FIXME markers, wildcard imports
- complexity: cyclomatic complexity per function (branch counting),
              functions longer than 50 lines

Live mode: when OPENAI_API_KEY / AZURE_OPENAI_* are set, an LLM adds a
free-text review per file; its findings are merged with the static ones.
The static findings are the ground truth the demo verifies — the LLM
layer is additive commentary, never the only check.
"""
from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    file: str
    line: int
    severity: str  # critical | high | medium | low
    category: str  # security | style | complexity
    rule: str
    message: str


@dataclass
class FileReview:
    file: str
    findings: list[Finding] = field(default_factory=list)
    llm_notes: str = ""


# --------------------------------------------------------------------------
# Static checks
# --------------------------------------------------------------------------

SECRET_RE = re.compile(
    r"(password|passwd|secret|api_key|apikey|token)\s*=\s*['\"][^'\"]{4,}['\"]",
    re.I)
TODO_RE = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b")


def _call_name(node: ast.Call) -> str:
    fn = node.func
    if isinstance(fn, ast.Name):
        return fn.id
    if isinstance(fn, ast.Attribute):
        parts = []
        while isinstance(fn, ast.Attribute):
            parts.append(fn.attr)
            fn = fn.value
        if isinstance(fn, ast.Name):
            parts.append(fn.id)
        return ".".join(reversed(parts))
    return ""


def cyclomatic_complexity(fn: ast.FunctionDef) -> int:
    branch_nodes = (ast.If, ast.For, ast.While, ast.ExceptHandler,
                    ast.IfExp, ast.comprehension)
    score = 1
    for node in ast.walk(fn):
        if isinstance(node, branch_nodes):
            score += 1
        elif isinstance(node, ast.BoolOp):
            score += len(node.values) - 1
    return score


def review_source(source: str, filename: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = source.splitlines()

    def add(line, severity, category, rule, message):
        findings.append(Finding(filename, line, severity, category, rule, message))

    # ---- line-level rules -------------------------------------------------
    for i, line in enumerate(lines, start=1):
        if len(line) > 100:
            add(i, "low", "style", "line-length",
                f"line is {len(line)} characters (limit 100)")
        if TODO_RE.search(line):
            add(i, "low", "style", "todo-marker",
                "TODO/FIXME marker left in code")
        if SECRET_RE.search(line):
            add(i, "critical", "security", "hardcoded-secret",
                "hardcoded credential assigned in source — move to env/secret store")

    # ---- AST rules --------------------------------------------------------
    try:
        tree = ast.parse(source)
    except SyntaxError as e:
        add(e.lineno or 1, "high", "style", "syntax-error",
            f"file does not parse: {e.msg}")
        return findings

    if ast.get_docstring(tree) is None:
        add(1, "low", "style", "missing-module-docstring",
            "module has no docstring")

    # Names assigned a string-formatted expression (f-string / % / + /
    # .format) — an execute() call on one of these is string-built SQL even
    # though the formatting happened on an earlier line.
    formatted_names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(
                node.value, (ast.JoinedStr, ast.BinOp)):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    formatted_names.add(target.id)

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
            add(node.lineno, "medium", "style", "wildcard-import",
                "wildcard import pollutes the namespace and hides dependencies")
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name in ("eval", "exec"):
                add(node.lineno, "critical", "security", "eval-exec",
                    f"{name}() executes arbitrary code — never on untrusted input")
            if name in ("os.system", "os.popen"):
                add(node.lineno, "high", "security", "os-system",
                    f"{name} builds a shell command — use subprocess with an arg list")
            if name.endswith("subprocess.run") or name.endswith("subprocess.call") \
                    or name.endswith("subprocess.Popen"):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) \
                            and kw.value.value is True:
                        add(node.lineno, "high", "security", "shell-true",
                            "subprocess with shell=True enables shell injection")
            if name in ("pickle.loads", "pickle.load"):
                add(node.lineno, "high", "security", "pickle-loads",
                    "unpickling untrusted data executes arbitrary code")
            if name in ("hashlib.md5", "hashlib.sha1"):
                add(node.lineno, "medium", "security", "weak-hash",
                    f"{name} is a weak hash — unsuitable for passwords or integrity")
            if name.endswith("execute") or name.endswith("executemany"):
                if node.args and (isinstance(node.args[0], (ast.JoinedStr, ast.BinOp))
                                  or (isinstance(node.args[0], ast.Name)
                                      and node.args[0].id in formatted_names)):
                    add(node.lineno, "critical", "security", "sql-injection",
                        "SQL statement built by string formatting — use bound parameters")
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if ast.get_docstring(node) is None and not node.name.startswith("_"):
                add(node.lineno, "low", "style", "missing-docstring",
                    f"public function '{node.name}' has no docstring")
            cx = cyclomatic_complexity(node)
            if cx > 10:
                add(node.lineno, "medium", "complexity", "high-complexity",
                    f"function '{node.name}' has cyclomatic complexity {cx} (limit 10)")
            length = (node.end_lineno or node.lineno) - node.lineno + 1
            if length > 50:
                add(node.lineno, "low", "complexity", "long-function",
                    f"function '{node.name}' is {length} lines (limit 50)")
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.line))
    return findings


# --------------------------------------------------------------------------
# Optional LLM layer (live mode)
# --------------------------------------------------------------------------

def llm_available() -> bool:
    return bool(os.getenv("OPENAI_API_KEY") or os.getenv("AZURE_OPENAI_API_KEY"))


def llm_review(source: str, filename: str) -> str:
    """Free-text LLM review of one file. Requires openai + keys."""
    from openai import AzureOpenAI, OpenAI  # imported lazily for demo mode

    prompt = (f"Review this Python file for bugs, security issues and design "
              f"problems. Be specific and cite line numbers.\n\n"
              f"File: {filename}\n```python\n{source}\n```")
    if os.getenv("AZURE_OPENAI_API_KEY"):
        client = AzureOpenAI(
            api_key=os.environ["AZURE_OPENAI_API_KEY"],
            azure_endpoint=os.environ["AZURE_OPENAI_ENDPOINT"],
            api_version=os.getenv("AZURE_OPENAI_API_VERSION", "2024-06-01"))
        model = os.environ["AZURE_OPENAI_DEPLOYMENT"]
    else:
        client = OpenAI()
        model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    resp = client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        temperature=0.2,
    )
    return resp.choices[0].message.content.strip()


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------

def review_file(path: str, with_llm: bool = False) -> FileReview:
    with open(path) as f:
        source = f.read()
    review = FileReview(file=path, findings=review_source(source, path))
    if with_llm and llm_available():
        review.llm_notes = llm_review(source, path)
    return review


def render_report(reviews: list[FileReview]) -> str:
    all_findings = [f for r in reviews for f in r.findings]
    all_findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.file, f.line))
    lines = ["# Code Review Report", ""]
    counts = {}
    for f in all_findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(f"{counts[s]} {s}" for s in
                        sorted(counts, key=lambda s: SEVERITY_ORDER[s]))
    lines.append(f"**{len(all_findings)} findings** across "
                 f"{len(reviews)} files: {summary or 'none'}")
    lines.append("")
    lines.append("| Severity | File | Line | Category | Rule | Finding |")
    lines.append("|---|---|---|---|---|---|")
    for f in all_findings:
        lines.append(f"| {f.severity} | {f.file} | {f.line} | {f.category} "
                     f"| {f.rule} | {f.message} |")
    for r in reviews:
        if r.llm_notes:
            lines += ["", f"## LLM notes — {r.file}", "", r.llm_notes]
    return "\n".join(lines) + "\n"
