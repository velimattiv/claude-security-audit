#!/usr/bin/env python3
"""Turn an audit's findings.json into the format the RealVuln benchmark scores.

  scripts/to-realvuln.py docs/security-audit-output/findings.json > results.json

RealVuln (https://github.com/kolega-ai/Real-Vuln-Benchmark) reads Semgrep-style
JSON and matches on file, CWE and line. Each place in `sibling_sites` becomes a
result of its own, because the benchmark labels every place. When reports of
different types were joined into one finding, all its types are given at its own
place; the scorer counts each type that matches nothing as an extra report. Open questions
(`decided: false`) and the appendix are left out: the audit does not put them
forward. Flaws behind a guardrail are included.
See docs/BENCHMARKS.md for how to run a fair comparison.
"""
import json
import sys


def convert(doc):
    out, seen = [], set()
    for f in doc["findings"]:
        if not f.get("decided", True) or f.get("appendix") or f["severity"] == "INFO":
            continue
        places = [(f, cwe) for cwe in [f["cwe"], *(f.get("also_cwe") or [])]] + [(p, f["cwe"]) for p in f.get("sibling_sites") or []]
        for place, cwe in places:
            key = (place.get("file"), place.get("line"), cwe)
            if None in key or key in seen:
                continue
            seen.add(key)
            out.append({"check_id": f"{f['category']}/{cwe}", "path": place["file"], "start": {"line": place["line"]},
                        "extra": {"severity": f["severity"], "message": f["title"],
                                  "metadata": {"cwe": [cwe], "finding_id": f["id"]}}})
    return {"results": out}


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        sys.exit(__doc__)
    with open(sys.argv[1], encoding="utf-8") as fh:
        json.dump(convert(json.load(fh)), sys.stdout, indent=1)
    print()
