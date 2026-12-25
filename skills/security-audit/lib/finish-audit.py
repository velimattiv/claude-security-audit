#!/usr/bin/env python3
"""Rate, report, check for leaked credentials, publish locally, save the baseline.

  finish-audit.py [--fail-on HIGH]

Run after merge-findings.py. Writes the report, findings.json and findings.sarif
to the output directory. Nothing leaves this machine.

Exit 0: done. 1: done, but governance failures need a decision, or --fail-on
matched. 2: it could not finish, and nothing was published.
"""
import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_common import (is_protected, keep_out_of_git, CUR, LIB, RANK, SEVERITIES, die, fingerprint, load_sibling, no_links, now, output_dir, plain, read_json,  # noqa: E402
                          read_jsonl, severity, write_json, write_jsonl, write_text)

ROWS = CUR / "phase-07-findings-computed.jsonl"
LEAK = CUR / "self-leak.jsonl"
MARKER = CUR / "phase-07-gate-fired.marker"
OUTPUTS = {"phase-07-report.md": "security-audit-report.md", "phase-07-details.md": "security-audit-details.md",
           "findings.json": "findings.json", "findings.sarif": "findings.sarif"}


def run(script, *args, ok=(0,)):
    r = subprocess.run([sys.executable, str(LIB / script), *map(str, args)], capture_output=True, text=True)
    if r.returncode not in ok:
        die(f"{script} failed (exit {r.returncode}): {(r.stderr or r.stdout).strip()[-800:]}")
    return r


def rate(diff):
    args = [CUR / "phase-07-findings-annexed.jsonl", "--profile", CUR / "phase-00-profile.json", "--out", CUR / "phase-07-governance.jsonl",
            "--rewrite", ROWS, "--json-summary", CUR / "phase-07-severity-gate.json",
            "--run-id", (read_json(CUR / "phase-00-profile.json", {}) or {}).get("audit_id") or now()]
    if (CUR / "baseline-used.json").exists() and not diff:
        args += ["--baseline", CUR / "baseline-used.json"]
    for name in ("phase-07-findings-computed.jsonl", "phase-07-severity-gate.json"):
        (CUR / name).unlink(missing_ok=True)
    if not read_jsonl(CUR / "phase-07-findings-annexed.jsonl")[0]:
        # The gate treats empty input as an error. Here merge-findings.py has
        # already established that nothing was found.
        write_text(ROWS, "")
        write_text(CUR / "phase-07-governance.jsonl", "")
        write_json(CUR / "phase-07-severity-gate.json", {"findings": 0, "escalations": 0, "governance_blocking": 0, "blocking": False})
        out = subprocess.CompletedProcess([], 0, "no findings\n", "")
    else:
        out = run("compose-attack-paths.py", *args, ok=(0, 1))  # 1 also means "ratings were raised"
    if not ROWS.exists() or not (CUR / "phase-07-severity-gate.json").exists():
        die(f"the severity gate left no result: {(out.stderr or out.stdout)[-600:]}")
    write_text(CUR / "severity-gate.log", out.stdout)
    with_root_cause()
    if LEAK.exists():
        write_jsonl(ROWS, read_jsonl(ROWS)[0] + read_jsonl(LEAK)[0])


def with_root_cause():
    """The gate rates flaws by which ones could be combined, which made a small timing leak critical in a measured
    run. Where an agent has weighed the root cause, with its combinations, that rating is the upper limit."""
    roots = {x["id"]: x for x in read_json(CUR / "root-causes.json", []) }
    all_rows = read_jsonl(ROWS)[0]
    before = {r["fingerprint"]: r["severity"] for r in read_jsonl(CUR / "phase-07-findings-annexed.jsonl")[0]}
    for r in all_rows:
        x = roots.get(r.get("root_cause"))
        limit = x["without_guardrail" if r.get("protected_by") else "today"].upper() if x and not x.get("auto") else None
        if r.get("own_rating"):  # checked on its own
            limit = before.get(r.get("fingerprint"), limit)
        if limit and RANK[severity(r)] > RANK[limit]:
            r["severity"] = r["severity_computed"] = limit
            r.pop("escalation_rules", None)
            r["severity_history"] = [h for h in r.get("severity_history") or [] if not (
                h.get("reason_kind") == "chain_escalation" and RANK.get(h.get("severity"), 0) > RANK[limit])]
    write_jsonl(ROWS, all_rows)


def credential_gate():
    """Nothing an agent wrote may carry a credential out of this directory."""
    files = [p for g in ("phase-0[5-7]*.json*", "phase-07-report.md", "phase-07-details.md", "findings.*", "verdicts-*.json", "join*.json", "github-settings.*", "group*.json", "prove-in-*.json", "root-causes.json", "inspect-*.json", "unsure-*.json",
                         "scanner-findings.jsonl", "report-summary.md", "coverage-gaps.json", "phase-06-stride/*.md")
             for p in CUR.glob(g) if p.is_file()]
    r = run("verify-deliverable.py", "--redact", "--json-report", CUR / "deliverable-gate.json", *files, ok=(0, 3))
    return r.returncode == 3


def leak_finding():
    hits = str((CUR / "deliverable-gate.json").read_text(encoding="utf-8"))
    row = {"id": "global:secret_sprawl:self-leak", "severity": "CRITICAL", "confidence": "CONFIRMED", "evidence_class": "external_scanner",
           "category": "secret_sprawl", "partition": "global", "file": ".claude-audit/current/deliverable-gate.json", "line": 1,
           "cwe": "CWE-532", "owasp_ids": ["ASVS-V7.1.1"], "sources": [{"kind": "scanner", "detail": "verify-deliverable"}],
           "title": "The audit's own pipeline carried credential material into a deliverable (skill defect)", "skill_self_leak": "true",
           "description": "This is a defect in the audit tool, not in the audited code. An agent wrote a credential into its output. It was "
                          "removed before publishing. deliverable-gate.json names the detector, file and line, never the value.",
           "suggested_fix": "Rotate the credential: it was in an agent's context and in local files. Then remove it from the code and history.",
           "run_status": "new"}
    row["fingerprint"] = fingerprint(row)
    write_jsonl(LEAK, [row])
    return len(hits)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--fail-on", choices=SEVERITIES[:4], help="exit 1 when a new finding is this serious or worse")
    a = ap.parse_args()
    plan = read_json(CUR / "agent-plan.json", required=True)
    if not (CUR / "phase-06.done").exists():
        die("merge-findings.py has not finished; run it first")
    diff = plan["mode"] in ("diff", "fix-check")
    (CUR / "phase-07.done").unlink(missing_ok=True)
    rate(diff)
    print(run("build-report.py").stdout.strip())
    if credential_gate():
        MARKER.touch()
        leak_finding()
        rate(diff)
        print(run("build-report.py").stdout.strip())
        if credential_gate():
            die("a credential came back after it was removed; nothing was published. See deliverable-gate.json")
        if not any(r.get("skill_self_leak") == "true" for r in read_jsonl(ROWS)[0]):
            die("the credential gate fired but the report does not say so")
        MARKER.unlink()
        print("WARNING: an agent wrote a credential into the audit files. It was removed; rotate it. The report says where.")

    keep_out_of_git()
    out = Path(output_dir())
    if diff:
        out = out / "last-diff"
        if not out.is_absolute():
            out = Path(no_links(out))
    for src, dst in {**OUTPUTS, "findings.cyclonedx.json": "findings.cyclonedx.json"}.items():
        if src in OUTPUTS or (CUR / src).exists():  # the SBOM only when it was asked for
            write_text(out / dst, (CUR / src).read_text(encoding="utf-8"))
    write_text(CUR / "phase-07.done", now() + "\n")
    print(f"written to {out}/")

    agents = load_sibling("plan-agents.py")
    left = agents.unchecked(True)
    if left:
        n = sum(len(m) for _, m in left)
        usd = agents.prove_price(n)
        print(f"NOT CHECKED YET: {n} findings in {len(left)} root causes. `plan-agents.py prove --rest` has them checked, for very roughly "
              f"${max(1, round(usd * 0.7))} to ${max(1, round(usd * 1.6))} at list price.")
    code = 0
    gate = read_json(CUR / "phase-07-severity-gate.json")
    if not diff and gate.get("governance_blocking"):
        print(f"{gate['governance_blocking']} governance failure(s) need a decision:")
        for g in read_jsonl(CUR / "phase-07-governance.jsonl")[0]:
            print(f"  {plain(g['title'])}")
        code = 1
    if not diff and not plan.get("scope") and not plan.get("only_categories"):
        r = subprocess.run([sys.executable, str(LIB / "baseline.py"), "write"], capture_output=True, text=True)
        print((r.stdout + r.stderr).strip())
        code = max(code, 1 if r.returncode else 0)
    if a.fail_on:
        bad = [r for r in read_jsonl(ROWS)[0] if r.get("run_status") in ("new", "reopened") and r.get("attacked") != "refuted"
               and r["evidence_class"] in ("agent_judgement", "external_scanner") and not r.get("annexed_to")
               and r.get("confidence") != "POSSIBLE" and not is_protected(r) and RANK[severity(r)] >= RANK[a.fail_on]]
        for r in bad:
            print(plain(f"FAIL: {severity(r)} {r['id']} {r['file']}:{r['line']} {r['title']}"))
        gaps = read_json(CUR / "coverage-gaps.json", {"areas": []}).get("areas")
        if gaps:
            print(f"FAIL: not reviewed: {', '.join(gaps)}")
        code = 1 if bad or gaps else code
    return code


if __name__ == "__main__":
    sys.exit(main())
