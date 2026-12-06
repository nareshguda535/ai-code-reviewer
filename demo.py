"""CLI demo: review the sample files and write a severity-ranked report.

Runs with no API key (static engine, labelled [DEMO MODE]).
Set OPENAI_API_KEY or the AZURE_OPENAI_* variables to add LLM notes.
"""
import glob
import os

from reviewer import SEVERITY_ORDER, llm_available, render_report, review_file


def main() -> None:
    with_llm = llm_available()
    print("AI Code Reviewer — mode: "
          + ("static + live-llm" if with_llm else "static  [DEMO MODE: no API key]"))
    files = sorted(glob.glob(os.path.join("samples", "*.py")))
    reviews = [review_file(p, with_llm=with_llm) for p in files]

    total = 0
    for r in reviews:
        print(f"\n=== {r.file}: {len(r.findings)} finding(s) ===")
        for f in r.findings:
            print(f"  [{f.severity:<8}] line {f.line:<3} {f.category}/"
                  f"{f.rule}: {f.message}")
        total += len(r.findings)

    all_f = sorted((f for r in reviews for f in r.findings),
                   key=lambda f: SEVERITY_ORDER[f.severity])
    critical = sum(1 for f in all_f if f.severity == "critical")
    print(f"\nTotal: {total} findings ({critical} critical) across "
          f"{len(files)} files. Most severe: "
          f"{all_f[0].rule} in {all_f[0].file}:{all_f[0].line}")

    os.makedirs("reports", exist_ok=True)
    path = os.path.join("reports", "review_report.md")
    with open(path, "w") as f:
        f.write(render_report(reviews))
    print(f"Full report written to {path}")


if __name__ == "__main__":
    main()
