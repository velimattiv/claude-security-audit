#!/usr/bin/env python3
"""Turn the joined findings into a report, a fix list and a SARIF file.

Reads .claude-audit/current/phase-07-findings-computed.jsonl and writes
phase-07-report.md, phase-07-details.md, findings.json and findings.sarif beside it.
The report is what a person reads to decide: root causes, open questions, gaps. The
details hold every single finding and the rest. The lead may report-summary.md: a few plain sentences that open the report.

findings.sarif holds only what is worth tracking: live findings, LOW and above,
that a second agent confirmed, and serious ones also without that. Raw scanner
output, leads, open questions, disputed, accepted and unchecked smaller findings
stay out of it, so an upload never floods an alert list.
"""
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_common import (is_protected, CUR, SERIOUS, RANK, SEVERITIES, git, now, plain, read_json, read_jsonl, severity,  # noqa: E402
                          version, write_json, write_text)

SCORE = {"CRITICAL": "9.0", "HIGH": "7.0", "MEDIUM": "5.0", "LOW": "3.0", "INFO": "0.0"}
LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
TOOL = "security-audit-skill"
DETAILS, SHOWN = "security-audit-details.md", 12  # findings a root cause shows in the report itself
METHODS = [("OWASP ASVS", "ASVS-"), ("OWASP Top 10 (web)", "A"), ("OWASP API Top 10", "API"),
           ("OWASP LLM Top 10", "LLM"), ("OWASP Agentic Top 10", "ASI")]


def prose(s):
    """Text an agent wrote from code it read. It may look like markup, and must not work as any."""
    s = re.sub(r"[^\S\n]", " ", re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]", " ", str(s or "")))
    out = []
    # what counts as code here must count as code for every Markdown reader, or it hides markup
    for i, part in enumerate(re.split(r"(?<!`)((`+)(?!`).+?(?<!`)\2(?!`))", s, flags=re.S)):
        if i % 3 == 1:
            if re.fullmatch(r"```[^`\n]*\n(?:(?!```).)*\n```", part, re.S):
                out.append("\n" * (not "".join(out).endswith("\n")) + part + "\n")
            else:
                out.append(re.sub(r"\s*\n\s*", " ", part))
        elif i % 3 == 0:
            part += "\\" * ((len(part) - len(part.rstrip("\\"))) % 2)  # it would undo the start of the code after it
            part = re.sub(r"[<`]|!(?=\[)", lambda m: {"<": "&lt;", "`": "\\`", "!": "\\!"}[m[0]], part)
            out.append(re.sub(r"(?m)^((?:\s|>|[-*+]\s|\d+[.)]\s)*)(#+\s|=+\s*$|-+\s*$|~~~)", r"\1\\\2", part))
    return "".join(out)


def line(s):
    return prose(re.sub(r"\s+", " ", str(s or "")))


def cell(s):
    return line(s).replace("|", "\\|")


def code(s):
    """A name from the project, inside a code span it cannot end."""
    return "`" + plain(s).replace("`", "'") + "`"


def at(r):
    return code(f"{r['file']}:{r['line']}")


def places(r):
    return ", ".join(dict.fromkeys([at(r), *[at({'file': s.get('file'), 'line': s.get('line')}) for s in r.get("sibling_sites") or []]]))


def sort(rows):
    conf = {"CONFIRMED": 0, "LIKELY": 1, "POSSIBLE": 2}
    return sorted(rows, key=lambda r: (-RANK[severity(r)], conf.get(r.get("confidence"), 3), r["file"], r["line"]))


def counts(rows):
    n = Counter(severity(r) for r in rows)
    return " · ".join(f"{s} {n[s]}" for s in SEVERITIES if n[s]) or "none"


def route(rows):
    """Every row lands in exactly one place."""
    out = {k: [] for k in ("annexed", "closed", "disputed", "leads", "accepted", "open_questions", "governance",
                           "scanner", "protected", "judgement")}
    for r in rows:
        if r.get("annexed_to"):
            k = "annexed"
        elif r.get("run_status") == "closed":
            k = "closed"
        elif r.get("attacked") == "refuted":
            k = "disputed"
        elif r["evidence_class"] == "heuristic_inventory":
            k = "leads"
        elif r.get("run_status") == "accepted":
            k = "accepted"
        elif r["evidence_class"] == "governance":
            k = "governance"
        elif r["evidence_class"] == "external_scanner":
            k = "scanner"
        elif is_protected(r):
            k = "protected"
        elif r.get("confidence") == "POSSIBLE":
            k = "open_questions"
        else:
            k = "judgement"
        out[k].append(r)
    assert sum(map(len, out.values())) == len(rows)
    return out


def block(r):
    status = {"open": "known, still open", "reopened": "**back again**"}.get(r.get("run_status"), "new")
    x = [f"##### {line(r['title'])}", "",
         f"`{r['id']}` · **{severity(r)}** · {r.get('confidence')} · {', '.join(cwes(r))} · {at(r)} · {status}", "", prose(r["description"])]
    if r.get("first_seen_at") and r.get("run_status") != "new":
        x += ["", f"**First seen:** {str(r['first_seen_at'])[:10]}"]
    if r.get("attacked"):
        x += ["", f"**An independent check:** {r['attacked']}. {prose(r.get('notes'))}"]
    elif r.get("notes"):
        x += ["", f"**Note:** {prose(r['notes'])}"]
    asserted = r.get("severity_asserted")
    if asserted and asserted != severity(r):
        x += ["", f"**Rating:** the reviewer proposed {asserted}; the severity gate made it {severity(r)} "
                  f"({', '.join(r.get('escalation_rules') or ['see severity_history'])})."]
    if r.get("limits"):
        x += ["", "**What limits it:** " + "; ".join(f"{line(m.get('what'))} ({code(m.get('at'))})" for m in r["limits"])]
    elif r.get("limits_searched"):
        x += ["", f"**What limits it:** nothing was found. Looked at: {line(r['limits_searched'])}"]
    if r.get("sibling_sites"):
        x += ["", "**Same flaw elsewhere:** " + "; ".join(
            f"{at({'file': s.get('file'), 'line': s.get('line')})} {line(s.get('note'))}".strip() for s in r["sibling_sites"])]
    if r.get("suggested_fix"):
        x += ["", f"**Suggested fix** ({r.get('fix_confidence', 'untested')}): {prose(r['suggested_fix'])}"]
    p = r.get("verification_probe")
    if isinstance(p, dict):
        x += ["", f"**Proves the fix:** {line(p.get('request'))} → {line(p.get('expected'))}"]
    return "\n".join(x) + "\n"


def bands(rows):
    out = []
    for s in SEVERITIES:
        g = [r for r in sort(rows) if severity(r) == s]
        if g and s in ("LOW", "INFO"):  # one line each; findings.json has the details
            out += [f"#### {s}\n", "| Finding | Location | Fix |", "|---|---|---|",
                    *[f"| {'**Back again.** ' if r.get('run_status') == 'reopened' else ''}{cell(r['title'])} (`{r['id']}`) "
                      f"| {places(r)} | {cell(r.get('suggested_fix'))} |" for r in g], ""]
        elif g:
            out += [f"#### {s}\n", *[block(r) for r in g]]
    return out


def causes(rows):
    """[(root cause, its findings)], the first to fix first. Only causes that still have a finding."""
    out = []
    for x in read_json(CUR / "root-causes.json", []):
        mine = sort([r for r in rows if r.get("root_cause") == x["id"]])
        if mine:
            out.append((x, mine))
    return out


def checked(mine):
    n = sum(r.get("attacked") in ("confirmed", "partial") for r in mine)
    return "yes" if n == len(mine) else f"{n} of {len(mine)}" if n else "not yet"


def cause_table(rows, start=1):
    return ["| # | Today | Without the guardrail | Root cause | Findings | Checked | ID |", "|---|---|---|---|---|---|---|",
            *[f"| {i} | {x['today']} | {x['without_guardrail']} | {cell(x['title'])} | {len(mine)} | {checked(mine)} | `{x['id']}` |"
              for i, (x, mine) in enumerate(rows, start)], ""]


def cause_block(i, x, mine):
    out = [f"### {i}. {cell(x['title'])}\n", f"`{x['id']}` · **{x['today']}** today, {x['without_guardrail']} without the guardrail · "
           f"checked: {checked(mine)}\n"]
    if x.get("attack"):
        out.append(f"**Attack:** {cell(x['attack'])}\n")
    else:
        out.append("**Attack:** not in the committed baseline, which leaves attacks out. The full audit's report has it.\n")
    if x.get("rerated"):
        out.append(f"**After checking:** {cell(x['rerated'])}\n")
    if x.get("fix"):
        out.append(f"**Fix:** {cell(x['fix'])}\n")
    if x.get("also"):
        out.append(f"**Also reported as:** {'; '.join(cell(t) for t in x['also'])}\n")
    for r in mine[:SHOWN]:
        shield = f" Stopped today by: {cell(r['protected_by'])}." if r.get("protected_by") else ""
        out.append(f"- {severity(r)}: {cell(r['title'])}, {places(r)}{shield} (`{r['id']}`)")
    if len(mine) > SHOWN:
        out.append(f"- and {len(mine) - SHOWN} more, in {DETAILS}")
    return out + [""]


def governance_rows():
    f = CUR / "phase-07-governance.jsonl"
    return read_jsonl(f)[0] if f.exists() else []


def report(b, plan):
    gate = read_json(CUR / "phase-07-severity-gate.json", {}) or {}
    prof = read_json(CUR / "phase-00-profile.json", {}) or {}
    parts = (read_json(CUR / "partitions.json", {}) or {}).get("partitions") or []
    surf = (read_json(CUR / "phase-02-surface.json", {}) or {}).get("surfaces") or []
    gaps = read_json(CUR / "coverage-gaps.json", {"gaps": []})["gaps"]
    mode = plan.get("mode", "full")
    diff = mode in ("diff", "fix-check")
    if diff:  # a change is judged on what it did, not on what was there before
        live = [r for r in b["judgement"] + b["scanner"] if r.get("run_status") in ("new", "reopened")]
        old = [r for r in b["judgement"] + b["scanner"] + b["open_questions"] + b["protected"] if r.get("run_status") == "open"]
        rechecked = {k.get("fingerprint") for k in read_json(CUR / "known-findings.json", {"findings": []})["findings"]
                     if k.get("recheck")}
        old = [r for r in old if r["fingerprint"] in rechecked]
    else:
        live, old = b["judgement"] + b["scanner"], []
    questions = [r for r in b["open_questions"] if not diff or r.get("run_status") == "new"]
    shielded = [r for r in b["protected"] if not diff or r.get("run_status") in ("new", "reopened")]
    roots = causes(live + shielded + questions)
    first = [c for c in roots if c[0]["today"] in SERIOUS]
    n = Counter(r.get("run_status") for r in live)
    W = ["# Security Audit Report\n",
         f"**Project:** {prof.get('project_name') or Path.cwd().name}  ",
         f"**Audit ID:** {prof.get('audit_id', 'unknown')}  ",
         f"**Skill version:** {version()}  ",
         f"**Generated:** {now()}  ",
         f"**Code audited:** `{(git('rev-parse', '--short=12', 'HEAD') or 'unknown').strip()}`  ",
         f"**Scope:** {mode}{' — ' + plan['scope'] if plan.get('scope') else ''}\n", "## Executive Summary\n"]
    failed = governance_rows()
    if gate.get("governance_blocking") and not diff:
        W += ["> ## ⛔ AUDIT GATE: FAILED", f"> {gate['governance_blocking']} unresolved governance failure(s):"]
        W += [f"> - {cell(g['title'])}" for g in failed] + [""]
    if (CUR / "report-summary.md").exists():
        W.append((CUR / "report-summary.md").read_text(encoding="utf-8").strip() + "\n")
    W.append(f"- **Root causes:** {len(roots)}, of which {len(first)} are critical or high today")
    W.append(f"- **Findings behind them:** {len(live)}: {counts(live)}")
    todo = [r for _, mine in roots for r in mine if checked([r]) != "yes"]
    W.append(f"- **Checked by a second agent:** {sum(len(m) for _, m in roots) - len(todo)}; not checked yet: {len(todo)}")
    W.append(f"- **Compared with the last audit:** {n['new']} new, {n['reopened']} back again, {n['open'] + len(old)} still open, "
             f"{len(b['closed'])} closed, {len(b['accepted'])} accepted")
    W.append(f"- **How they were found:** {sum(r in b['judgement'] for r in live)} by a reviewer reading the code, "
             f"{sum(r in b['scanner'] for r in live)} by an external scanner")
    W.append(f"- **Not counted:** {len(shielded)} unsafe but currently protected, {len(questions)} open questions, {len(b['disputed'])} disputed, {len(b['leads'])} unchecked leads")
    W.append(f"- **Not covered:** {len(gaps)} gaps, listed below" if gaps else "- **Not covered:** every planned check was done. The code was read, not run")
    raised = sum(RANK[severity(r)] > RANK.get(r.get("severity_asserted"), 9) for r in live)
    if raised:
        W.append(f"- **Raised because flaws combine into an attack path:** {raised}")
    placed = {r["id"] for _, mine in roots for r in mine}
    alone = sort([r for r in live if r["id"] not in placed and RANK[severity(r)] >= RANK["HIGH"]])
    if roots or alone:
        W += ["\n## Start here\n"]
    if alone:
        W += ["These belong to no root cause. Look at them first.\n", "| Rating | Finding | Location | What to do |", "|---|---|---|---|",
              *[f"| {severity(r)} | {cell(r['title'])} | {at(r)} | {cell(r.get('suggested_fix'))} |" for r in alone], ""]
    if roots:
        if first:
            W += ["What to deal with first, in this order. Decide per root cause: fix now, later, or accept.\n", *cause_table(first)]
            for i, c in enumerate(first, 1):
                W += cause_block(i, *c)
        else:
            W.append("Nothing is critical or high today.\n")
        if len(roots) > len(first):
            W += ["## The other root causes\n", ("Real, but less urgent. Nothing was left out: look at the third column before you "
                                                  "change or remove a control.\n"), *cause_table(roots[len(first):], len(first) + 1)]

    W += ["## Findings\n", f"{len(live)}: {counts(live)}. Each one with its places and its fix is in [{DETAILS}]({DETAILS}), and for agents in findings.json.\n"
          if live else "No finding. That covers only what the coverage section says was reviewed.\n"]
    if questions:
        W += ["## Open questions\n", "Each is a finding or nothing, depending on one fact the code does not show.\n",
              "| Would be | Claim | Location | What decides it |", "|---|---|---|---|"]
        W += [f"| {severity(r)} | {cell(r['title'])} | {at(r)} | {cell(r.get('notes'))} |" for r in sort(questions)]
        W.append("")
    known = []
    if old or b["closed"] or b["accepted"]:
        known = ["## Known findings\n", "| Now | Rating | Finding | Location | Evidence |", "|---|---|---|---|---|"]
        for name, rows in (("still open", old), ("closed", b["closed"]), ("accepted", b["accepted"])):
            for r in sort(rows):
                lc = r.get("lifecycle") or {}
                why = f"until {lc.get('expiry') or 'further notice'}: {lc.get('rationale') or ''}" if name == "accepted" else \
                    r["description"] if name == "closed" else r.get("notes")
                known.append(f"| {lc.get('kind') or name} | {severity(r) if name != 'closed' else '-'} | {cell(r['title'])} | {at(r)} | {cell(why)} |")
        known.append("")
    if diff:  # whether the known ones are fixed is what a fix-check is asked
        W += known
    skipped = plan.get("skipped_folders") or {}
    W.append("## Coverage and gaps\n")
    if gaps:
        W += ["| Not covered | Why |", "|---|---|"] + [f"| {cell(g['what'])} | {cell(g['why'])} |" for g in gaps] + [""]
    if skipped:
        W.append("Skipped because of the folder's name: " + ", ".join(f"{code(f)} ({n} lines)" for f, n in list(skipped.items())[:15])
                 + (f" and {len(skipped) - 15} more" if len(skipped) > 15 else "") + ". If one of these is deployed, it was not reviewed.\n")
    scans = (read_json(CUR / "phase-04-scanners/summary.json", {}) or {}).get("scanners") or []
    if scans:
        W.append("**Scanners:** " + ", ".join(f"{x['name']} ({x['status']})" for x in scans) + "\n")
    write_text(CUR / "phase-07-report.md", "\n".join(W).rstrip() + "\n")

    W = ["# Security Audit Details\n", ("Everything behind the report, for whoever fixes it. Start with security-audit-report.md: "
                                        "it says what to decide first.\n"), "## Findings\n"]
    if not live:
        W.append("No finding.\n")
    a, s = [r for r in live if r in b["judgement"]], [r for r in live if r in b["scanner"]]
    if a:
        W += ["### A. Agent judgement\n", "A reviewer read the code.\n", *bands(a)]
    if s:
        W += ["### B. External scanner\n", *bands(s)]
    if failed and not diff:
        W += ["### C. Governance\n", "About this audit's own records, not your code.\n",
              *[f"- **{g['severity']}** {cell(g['title'])}: {cell(g.get('description'))}" for g in failed], ""]
    if shielded:
        W += ["## Unsafe, but currently protected\n", ("The code is wrong, and one control elsewhere is all that stops an attack today. "
                                                       "Fix these when you are in the file, and before you change that control.\n"),
              "| If the control fails | Flaw | Location | Protected by |", "|---|---|---|---|"]
        W += [f"| {severity(r)} | {cell(r['title'])} | {places(r)} | {cell(r['protected_by'])} |" for r in sort(shielded)]
        W.append("")
    W += known
    if b["disputed"]:
        W += ["## Disputed\n", ("Someone tried to prove these and could not, or found the control that stops them. "
                               "A disproof can be wrong, and covers only what its scope says.\n"), "| Proposed | Claim | Location | What was examined |", "|---|---|---|---|"]
        W += [f"| {r.get('severity_asserted') or r['severity']} | {cell(r['title'])} | {at(r)} | {cell(r.get('refutation_scope'))} |"
              for r in sort(b["disputed"])]
        W.append("")
    if b["leads"] and not diff:
        W += ["## Unchecked leads\n", "From mechanical rules that are usually wrong. The reviewers had this list and filed what held up.\n",
              "| Rule | Location | Lead |", "|---|---|---|"]
        W += [f"| {cell(r.get('rule_family'))} | {at(r)} | {cell(r['title'])} |" for r in sort(b["leads"])[:100]]
        if len(b["leads"]) > 100:
            W.append(f"\n{len(b['leads']) - 100} more are in `.claude-audit/current/phase-07-findings-computed.jsonl`.")
        W.append("")
    if parts and not diff:
        W += ["## Areas\n", "| Area | Lines | Risk | Depth | Findings |", "|---|---|---|---|---|"]
        for p in parts:
            risk = p["risk"].get("score") if isinstance(p.get("risk"), dict) else p.get("risk_score", "")
            W.append(f"| {p['id']} | {p.get('loc', '')} | {risk} | {p.get('depth')} | {sum(r['partition'] == p['id'] for r in live)} |")
        W.append("")
    if surf and not diff:
        W += ["## Attack Surface Summary\n",
              " · ".join(f"{k} {v}" for k, v in Counter(x.get("category") for x in surf).most_common()) + "\n"]
        anon = [x for x in surf if x.get("category") == "http" and x.get("auth_required") is False]
        if anon:
            W.append(f"Reachable without signing in ({len(anon)}): " + ", ".join(
                code(f"{x.get('method') or ''} {x.get('path') or x.get('id')}") for x in anon[:60]) + "\n")
    if not diff:
        W += ["## Methodology Coverage\n", "Which published lists the findings map to. This is not a compliance statement.\n",
              "| List | Findings |", "|---|---|"]
        for name, prefix in METHODS:
            hit = [r for r in live if any(re.match(prefix + (r"\d" if prefix == "A" else ""), str(o)) for o in r.get("owasp_ids") or [])]
            W.append(f"| {name} | {len(hit)} |")
        asvs = CUR / "phase-06-asvs.jsonl"
        if asvs.exists():
            c = Counter(x.get("status") for x in read_jsonl(asvs)[0])
            W += ["", "ASVS checklist: " + " · ".join(f"{k} {v}" for k, v in c.most_common())]
        for f in sorted((CUR / "phase-06-stride").glob("*.md")) if (CUR / "phase-06-stride").is_dir() else []:
            W += ["", re.sub(r"^\\?#+", "###", prose(f.read_text(encoding="utf-8").strip()), flags=re.M)]
        W.append("")
    agents = plan.get("agents") or []
    if agents:
        used = Counter((a["model"] or "harness default") + (f" ({a['effort']} effort)" if a.get("effort") else "") for a in agents)
        W += ["## How this audit was run\n", f"{len(agents)} agents: " + ", ".join(f"{v} × {k}" for k, v in used.most_common())
              + ". Models are as planned; the harness does not confirm them.\n"]
    write_text(CUR / "phase-07-details.md", "\n".join(W).rstrip() + "\n")
    return live


def cwes(r):
    """Its flaw type, then those of the reports joined into it."""
    return [str(r.get("cwe")), *(r.get("also_cwe") or [])]


def fixlist(b, plan):
    keep = ("id", "fingerprint", "title", "description", "confidence", "category", "cwe", "also_cwe", "partition", "file", "line", "run_status",
            "first_seen_at", "sibling_sites", "protected_by", "suggested_fix", "fix_confidence", "verification_probe", "attacked", "notes", "limits", "found_by", "root_cause")
    rows = [{"severity": severity(r), "decided": r not in b["open_questions"], **{k: r[k] for k in keep if r.get(k) is not None}}
            for r in sort(b["judgement"] + b["scanner"] + b["protected"] + b["open_questions"])]
    roots = [{**{k: x.get(k) for k in ("id", "title", "today", "without_guardrail", "attack", "fix")}, **({"also": x["also"]} if x.get("also") else {}), "checked": checked(mine),
              "findings": [r["id"] for r in mine]}
             for x, mine in causes(b["judgement"] + b["scanner"] + b["protected"] + b["open_questions"])]
    write_json(CUR / "findings.json", {"generated_at": now(), "mode": plan.get("mode"),
                                       "commit": (git("rev-parse", "HEAD") or "").strip(), "root_causes": roots, "findings": rows})


def sarif(b):
    live = sort([r for r in b["judgement"] + b["scanner"] if severity(r) != "INFO" and r.get("confidence") in ("CONFIRMED", "LIKELY")
                 and (checked([r]) == "yes" or RANK[severity(r)] >= RANK["HIGH"])])
    rules, results = {}, []
    for r in live:
        s = severity(r)
        rid = f"{r['category']}/{r.get('cwe')}/{s.lower()}"  # GitHub reads the rating from the rule, so each rating is a rule
        rules.setdefault(rid, {
            "id": rid, "name": re.sub(r"\W+", "", f"{r['category']}{r.get('cwe')}{s.title()}"),
            "shortDescription": {"text": f"{r['category'].replace('_', ' ')} ({r.get('cwe')})"},
            "defaultConfiguration": {"level": LEVEL[s]},
            "properties": {"security-severity": SCORE[s], "tags": ["security", f"external/cwe/{str(r.get('cwe')).lower()}"]}})
        text = r["description"] + (f"\n\nSuggested fix: {r['suggested_fix']}" if r.get("suggested_fix") else "")
        props = {k: r[k] for k in ("id", "category", "cwe", "also_cwe", "confidence", "evidence_class", "run_status", "first_seen_at",
                                   "skill_self_leak", "owasp_ids", "root_cause") if r.get(k)}
        results.append({
            "ruleId": rid, "level": LEVEL[s], "message": {"text": f"{r['title']}\n\n{text}\n\n[SA-{r['fingerprint']}]"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": r["file"]}, "region": {"startLine": r["line"]}}}],
            "partialFingerprints": {"primaryLocationLineHash": f"{r['fingerprint']}:1", "primary": r["fingerprint"]},
            "properties": {"security-severity": SCORE[s], "severity": s, **props}})
    write_json(CUR / "findings.sarif", {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": TOOL, "version": version(), "rules": list(rules.values()),
                                      "informationUri": "https://github.com/velimattiv/claude-security-audit"}},
                  "automationDetails": {"id": f"{TOOL}/"}, "results": results}]})
    return len(results)


def main():
    rows, problems = read_jsonl(CUR / "phase-07-findings-computed.jsonl")
    if problems:
        print("ERROR: " + "; ".join(problems), file=sys.stderr)
        return 2
    plan = read_json(CUR / "agent-plan.json", {"mode": "full", "agents": []})
    b = route(rows)
    live = report(b, plan)
    if plan.get("mode") in ("diff", "fix-check"):  # the files for machines blame a change for what it did only, like the report
        for k in ("judgement", "scanner", "protected", "open_questions"):
            b[k] = [r for r in b[k] if r.get("run_status") in ("new", "reopened")]
    fixlist(b, plan)
    n = sarif(b)
    roots = read_json(CUR / "findings.json")["root_causes"]
    print(f"report: {len(roots)} root causes, {sum(x['today'] in SERIOUS for x in roots)} critical or high today | {len(live)} findings ({counts(live)}), {len(b['protected'])} protected, {len(b['open_questions'])} open questions, {len(b['closed'])} closed | "
          f"SARIF: {n} results")
    return 0


if __name__ == "__main__":
    sys.exit(main())
