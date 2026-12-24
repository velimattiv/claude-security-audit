#!/usr/bin/env python3
"""Plan the review agents: who reads what, with which model, at what rough cost.

  plan-agents.py plan [--mode full|update] [--categories a,b] [--scope PATH] [--asvs]
  plan-agents.py add --id gap-1 --stage gaps --areas a,b --categories auth --task FILE
  plan-agents.py disprove            one agent per ~12 serious findings
  plan-agents.py show

`plan` reads partitions.json and project-rules.md and writes agent-plan.json,
brief.md and one prompt per agent.

How areas are staffed follows the best run measured so far:
  front-line  reachable by strangers, users or admins. One top-model agent per
              area reads it for every category. Then four separate agents
              (access control, record ownership, injection, list scoping) read
              all front-line areas again, without seeing the first results.
  background  other server code. The same four separate agents, plus one for
              keys, network and tokens.
  bundle      plugins, infrastructure, database, web pages. One agent each,
              every category.
  sweep       every function of the front-line and background code, one by one,
              looking for plain mistakes instead of attacks. A script lists the
              functions and merge-findings.py checks that none was skipped.
The lead sets `review` on a partition; otherwise it is guessed and shown.
"""
import argparse
import json
import math
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_common import (CUR, SKILL, Partitions, config, die, is_protected, load_sibling, norm_path, now, read_json,  # noqa: E402
                          read_jsonl, repo_files, risk_score, write_json, write_text)

PLAN = CUR / "agent-plan.json"
CATEGORIES = ["auth", "idor", "token_scope", "mitm", "crypto", "secret_sprawl", "deployment", "injection",
              "llm", "supply_chain", "agentic", "collection_scope"]
SEPARATE = ["auth", "idor", "injection", "collection_scope"]
MINOR = [c for c in CATEGORIES if c not in SEPARATE]

# role -> model and effort. Override in .claude-audit/config.json: {"models": {"deep": {"model": "opus"}}}
MODELS = {
    "critical": {"model": "opus", "effort": None},    # front-line bundles, shared controls
    "deep": {"model": "sonnet", "effort": "high"},    # every other deep dive
    "inventory": {"model": "sonnet", "effort": None},
    "verify": {"model": "opus", "effort": None},      # tries to disprove serious findings
}
# Dollars per agent at list price: (small, large). Large is a measured full audit of
# about 235K lines, small one of 2.5K lines. Between them it grows with the lines the
# agent is given. Two runs: good for an order of magnitude only.
COST = {"critical": (1.1, 2.9), "deep": (0.4, 3.0), "inventory": (0.3, 1.0), "verify": (0.55, 2.2), "gap": (0.35, 1.7),
        "config": (0.45, 2.0), "privacy": (0.45, 1.9)}
AREA_FULL, REPO_FULL = 40000, 200000  # lines at which the large price is reached
SWEEP_LOC, SWEEP_UNITS = 12000, 500
UNIT_RX = re.compile(
    r"^\s*(?:export\s+|default\s+|public\s+|private\s+|protected\s+|internal\s+|static\s+|final\s+|abstract\s+|override\s+|"
    r"suspend\s+|pub(?:\([^)]*\))?\s+|async\s+)*(?:"
    r"(?:def|function\*?|func|fn|fun|sub)\s+(?:\([^)]*\)\s*)?(?P<a>[\w.$?!]+)"
    r"|(?:const|let|var)\s+(?P<b>[\w$]+)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|\w+\s*=>)"
    r"|(?:[\w$.]+\.)(?P<c>get|post|put|patch|delete|all|use|route|on|handle|command)\(\s*[\"'`/]"
    r"|(?:[\w<>\[\],.?]+\s+)?(?P<d>(?!if\b|for\b|while\b|switch\b|catch\b|return\b|else\b|with\b|new\b|throw\b)[A-Za-z_$][\w$]*)"
    r"\s*\([^;]*\)\s*(?::\s*[^={;]+|throws\s+[\w,. ]+)?\{\s*$)")
NOT_SWEPT = re.compile(r"(^|/)(tests?|__tests__|specs?|fixtures|mocks?|node_modules|vendor|dist|build|generated)/|"
                       r"(^|/)(test_[^/]*|tests|conftest)\.py$|[._-](test|spec)\.\w+$|\.(min|generated|pb|d)\.\w+$|Test\.(java|kt|cs)$", re.I)
FRONT_LOC, BACK_LOC = 60000, 120000

BUNDLE_RX = re.compile(r"infra|deploy|ci\b|tooling|plugin|extension|client|front|web|app\b|ui\b|mobile|"
                       r"data|database|db\b|schema|migrat|drizzle|prisma", re.I)


def models():
    merged = {k: dict(v) for k, v in MODELS.items()}
    for role, override in (config().get("models") or {}).items():
        if role not in merged:
            die(f"config.json: unknown model role {role!r}; use {', '.join(MODELS)}")
        merged[role].update(override)
    return merged


def guess_review(p, routes):
    if p.get("review") in ("front-line", "background", "bundle"):
        return p["review"], False
    if routes.get(p["id"], 0):
        return "front-line", True
    return ("bundle" if BUNDLE_RX.search(p["id"]) else "background"), True


def pack(parts, limit):
    """Group areas up to `limit` lines each, riskiest first."""
    groups = []
    for p in sorted(parts, key=risk_score, reverse=True):
        for g in groups:
            if sum(x.get("loc", 0) for x in g) + p.get("loc", 0) <= limit:
                g.append(p)
                break
        else:
            groups.append([p])
    return groups


class Plan:
    def __init__(self, doc=None):
        self.doc = doc or {"generated_at": now(), "mode": "full", "agents": []}
        self.models = models()
        self.loc = {p["id"]: p.get("loc") or 0 for p in (read_json(CUR / "partitions.json", {}) or {}).get("partitions") or []}

    def price(self, kind, areas, files, lines):
        small, large = COST[kind]
        if lines is None and files:
            lines = 5 * sum(count_lines(f) for f in files)
        if lines is None:
            lines = sum(self.loc.get(a, 0) for a in areas) if areas else None
        part = lines / AREA_FULL if lines is not None else sum(self.loc.values()) / REPO_FULL
        return round(small + (large - small) * min(1, part), 2)

    def add(self, aid, stage, role, areas, cats, suffix="", task="", cost=None, files=None, outputs=None, lines=None):
        if any(a["id"] == aid for a in self.doc["agents"]):
            die(f"agent id {aid} is already in the plan")
        m = self.models[role]
        if outputs is None:
            outputs = [f"phase-05-{c}-{a}{suffix}.jsonl" for a in areas for c in cats]
        self.doc["agents"].append({
            "id": aid, "stage": stage, "role": role, "model": m.get("model"), "effort": m.get("effort"),
            "areas": areas, "categories": cats, "suffix": suffix, "outputs": outputs,
            "estimated_cost": self.price(cost or role, areas, files, lines), "prompt": f"prompts/{aid}.md"})
        root = os.getcwd()
        lines = [f"Read {root}/.claude-audit/current/brief.md and follow it exactly.", f"Agent id: {aid}"]
        if areas:
            lines.append("Areas: " + ", ".join(areas))
        if cats:
            lines.append("Categories: " + ", ".join(cats) + " ONLY")
        lines.append(f"Output suffix: {suffix or 'none'}")
        if files:
            lines += ["", "Changed files, your starting point. Follow their callers and what they call:"]
            lines += [f"- {f}" for f in files]
            lines += ["", f"In these files also do the pass in {SKILL}/steps/deepdive/lens-weakness.md, function by function."]
        lines += ["", task.strip()] if task.strip() else []
        write_text(CUR / "prompts" / f"{aid}.md", "\n".join(lines).rstrip() + "\n")

    def save(self):
        cost = sum(a["estimated_cost"] for a in self.doc["agents"])
        self.doc["estimate"] = {"agents": len(self.doc["agents"]), "usd_low": round(cost * 0.7),
                                "usd_high": round(cost * 1.6),
                                "basis": "from two measured runs; the orchestrating session comes on top"}
        write_json(PLAN, self.doc)

    def show(self):
        for a in self.doc["agents"]:
            how = (a["model"] or "harness default") + (f", {a['effort']} effort" if a["effort"] else "")
            print(f"{a['stage']:<10} {a['id']:<34} {how:<20} {', '.join(a['areas'])[:48]} | "
                  f"{'all categories' if len(a['categories']) > 7 else ', '.join(a['categories'])}")
        e = self.doc["estimate"]
        print(f"\n{e['agents']} agents, very roughly ${e['usd_low']} to ${e['usd_high']} ({e['basis']}).")


def count_lines(path):
    try:
        with open(path, "rb") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def units(path):
    """[[line, name]] for each function, handler and route of a file. Rough on purpose: the agent reads all lines."""
    out = [[1, "(top of the file)"]]
    for n, text in enumerate(Path(path).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = UNIT_RX.match(text) if len(text) < 400 else None
        if m:
            out.append([n, next(x for x in m.groups() if x)])
    return out


def sweep(plan, P, parts, cats):
    """One agent per ~12K lines reads every function. Large codebases use the cheaper model for background code."""
    ext = tuple(load_sibling("validate-partition-coverage.py")._SOURCE_EXT)
    wanted = {p["id"]: role for role, ps in parts for p in ps}
    for f in CUR.glob("sweep-in-*.json"):
        f.unlink()
    groups = []
    for f in repo_files():
        area = P.of(f)
        if not area or area["id"] not in wanted or not f.endswith(ext) or NOT_SWEPT.search(f):
            continue
        row = {"file": f, "area": area["id"], "lines": count_lines(f), "units": units(f)}
        role = wanted[area["id"]]
        g = next((g for g in groups if g["role"] == role and g["lines"] + row["lines"] <= SWEEP_LOC
                  and g["units"] + len(row["units"]) <= SWEEP_UNITS), None)
        if g is None:
            g = {"role": role, "lines": 0, "units": 0, "files": []}
            groups.append(g)
        g["files"].append(row)
        g["lines"] += row["lines"]
        g["units"] += len(row["units"])
    for n, g in enumerate(groups, 1):
        write_json(CUR / f"sweep-in-{n}.json", g["files"])
        plan.add(f"sweep-{n}", "deep-dive", g["role"], sorted({f["area"] for f in g["files"]}), cats, f".w{n}", SWEEP_TASK.format(
            n=n, skill=SKILL), outputs=[f"phase-05-sweep-{n}.jsonl", f"sweep-out-{n}.json"], lines=g["lines"])


def focus(parts, cats=None):
    out = []
    for p in parts:
        f = p.get("focus") or []
        if isinstance(f, dict):
            f = [x for c, xs in f.items() if cats is None or c in cats or c == "all" for x in xs]
        out += [f"- {p['id']}: {x}" for x in f]
    return "Where to look:\n" + "\n".join(out) if out else ""


def active_categories(profile, wanted):
    skipped = []
    cats = list(CATEGORIES)
    llm = profile.get("llm_usage") or {}
    if not llm.get("detected") or llm.get("kind") == "internal":
        cats.remove("llm")
        skipped.append(("llm", "no LLM use found in the profile"))
    if not (profile.get("mcp_agentic") or {}).get("detected"):
        cats.remove("agentic")
        skipped.append(("agentic", "no agent or MCP code found in the profile"))
    if wanted:
        if set(wanted) - set(CATEGORIES):
            die(f"unknown categories: {', '.join(sorted(set(wanted) - set(CATEGORIES)))}")
        skipped += [(c, "not requested") for c in cats if c not in wanted]
        cats = [c for c in cats if c in wanted]
    if not cats:
        die("no category is left to review")
    return cats, skipped


def write_brief():
    rules = CUR / "project-rules.md"
    if not rules.exists() or not rules.read_text().strip():
        die(f"write {rules} first: who is trusted, which data matters, what is already accepted (phase-05, step 1)")
    text = (SKILL / "templates/brief.md").read_text(encoding="utf-8")
    text = (text.replace("{{root}}", os.getcwd()).replace("{{skill_dir}}", str(SKILL))
            .replace("{{project_rules}}", rules.read_text(encoding="utf-8").strip()))
    write_text(CUR / "brief.md", text)


def plan_full(plan, P, parts, cats, a, profile):
    routes = {}
    for s in (read_json(CUR / "phase-02-surface.json", {}) or {}).get("surfaces") or []:
        if s.get("category") in ("http", "graphql", "rpc", "websocket", "webhook") or s.get("layer") == "http":
            routes[s.get("partition")] = routes.get(s.get("partition"), 0) + 1
    by = {"front-line": [], "background": [], "bundle": []}
    for p in parts:
        kind, guessed = guess_review(p, routes)
        by[kind].append(p)
        if guessed:
            print(f"note: {p['id']} is treated as {kind}; set `review` in partitions.json to change that")
        if p.get("loc", 0) > (BACK_LOC if kind == "background" else FRONT_LOC * 1.5):
            print(f"warning: {p['id']} has {p['loc']} lines, more than one agent reads well. Split it by concern.")
    separate = [c for c in SEPARATE if c in cats]
    minor = [c for c in MINOR if c in cats]

    for f in sorted(CUR.glob("lists-in-*.json")):
        n = f.stem.removeprefix("lists-in-")
        plan.add(f"lists-{n}", "inventory", "inventory", [], [], outputs=[f"lists-out-{n}.json"], task=LISTS_TASK.format(
            n=n, skill=SKILL))
    if (CUR / "exits-in.json").exists():
        plan.add("exits", "inventory", "inventory", [], [], outputs=["phase-02-sinks.json", "phase-02-credentials.json"],
                 task=EXITS_TASK.format(skill=SKILL))

    for p in by["front-line"]:
        plan.add(f"all-{p['id']}", "deep-dive", "critical", [p["id"]], cats, task=focus([p]))
    for i, g in enumerate(pack(by["front-line"], FRONT_LOC), 1):
        for c in separate:
            plan.add(f"front{i}-{c}", "deep-dive", "deep", [p["id"] for p in g], [c], ".s2",
                     "This is an independent second pass. Do not open existing phase-05 files.\n\n" + focus(g, [c]))
    for i, g in enumerate(pack(by["background"], BACK_LOC), 1):
        for c in separate:
            plan.add(f"back{i}-{c}", "deep-dive", "deep", [p["id"] for p in g], [c], task=focus(g, [c]))
        if minor:
            plan.add(f"back{i}-keys-network-tokens", "deep-dive", "deep", [p["id"] for p in g], minor, task=focus(g, minor))
    for p in by["bundle"]:
        plan.add(f"all-{p['id']}", "deep-dive", "deep", [p["id"]], cats, task=focus([p]))

    if not a.categories:
        sweep(plan, P, [("critical", by["front-line"]), ("deep", by["background"])], cats)
        plan.add("config", "config", "deep", [], [], outputs=["phase-06-config.json"], cost="config",
                 task=CONFIG_TASK.format(skill=SKILL) + (ASVS_TASK.format(skill=SKILL) if a.asvs else ""))
        if a.asvs:
            plan.doc["agents"][-1]["outputs"].append("phase-06-asvs.jsonl")
        if (profile.get("pii") or {}).get("detected"):
            plan.add("privacy", "config", "deep", [], [], outputs=["phase-06-linddun.jsonl"], cost="privacy",
                     task=PRIVACY_TASK.format(skill=SKILL))


def plan_update(plan, P, cats, a, profile):
    ch = read_json(CUR / "changes.json", required=True)
    if ch.get("full_audit_needed"):
        die("a full audit is needed: " + "; ".join(ch["full_audit_needed"]), 1)
    by = {}
    for f in ch["changed"] + ch["added"]:
        p = P.of(f)
        if p and p.get("depth") != "inventory-only":
            by.setdefault(p["id"], []).append(f)
    for pid in ch.get("not_reviewed_last_time") or []:
        by.setdefault(pid, [])
    known = {k["partition"] for k in read_json(CUR / "known-findings.json", {"findings": []})["findings"]
             if k.get("recheck")}
    for pid in known & {p["id"] for p in P.rows if p.get("depth") != "inventory-only"}:
        by.setdefault(pid, [])
    rows = {p["id"]: p for p in P.rows}
    surf = {s.get("partition") for s in (read_json(CUR / "phase-02-surface.json", {}) or {}).get("surfaces") or []
            if s.get("category") == "http"}
    small = []
    for pid, files in sorted(by.items()):
        p = rows.get(pid)
        if p is None:
            print(f"warning: area {pid} no longer exists; its open findings need a home")
            continue
        kind, _ = guess_review(p, {x: 1 for x in surf})
        role = "critical" if kind == "front-line" else "deep"
        whole = pid in (ch.get("not_reviewed_last_time") or [])
        if len(files) >= 30 and kind != "bundle" or whole:
            for c in [c for c in SEPARATE if c in cats]:
                plan.add(f"upd-{pid}-{c}", "deep-dive", "deep", [pid], [c], ".s2", focus([p], [c]), files=files)
        if role == "deep" and not whole and len(files) <= 12:
            small.append((p, files))
            continue
        plan.add(f"upd-{pid}", "deep-dive", role, [pid], cats, task=focus([p]), files=files)
    while small:
        group, n = [], 0
        while small and (not group or n + len(small[0][1]) <= 25):
            group.append(small.pop(0))
            n += len(group[-1][1])
        ids = [p["id"] for p, _ in group]
        plan.add("upd-" + ids[0] + (f"-and-{len(ids) - 1}-more" if len(ids) > 1 else ""), "deep-dive", "deep", ids, cats,
                 task=focus([p for p, _ in group]), files=[f for _, fs in group for f in fs])
    if ch.get("shared_controls"):
        areas = sorted({a for s in ch["shared_controls"] for a in s["used_by"]} & set(rows)) or P.ids()[:1]
        plan.add("shared-controls", "deep-dive", "critical", areas, [c for c in cats if c in ("auth", "idor", "token_scope",
                 "crypto", "collection_scope")] or cats, ".shared", SHARED_TASK, files=[
                     s["path"] + (f" (not reviewed since {s['since'][:12]})" if s.get("since") else "") for s in ch["shared_controls"]])
    elsewhere = known - set(rows) - {None}
    due = ch.get("tasks_due") or []
    if ch.get("config_changed") or "config" in due or elsewhere:
        plan.add("config", "config", "deep", [], [], outputs=["phase-06-config.json"], cost="config",
                 files=ch.get("config_changed"), task=CONFIG_TASK.format(skill=SKILL)
                 + (" The last audit did not finish this task, so cover all of it, and" if "config" in due else
                    " This is an update: cover only what the changed files affect, and") + " the known findings with \"recheck\": true"
                 " that belong to no area.")
    if "privacy" in due:
        plan.add("privacy", "config", "deep", [], [], outputs=["phase-06-linddun.jsonl"], cost="privacy",
                 task=PRIVACY_TASK.format(skill=SKILL))
    if not plan.doc["agents"]:
        print("Nothing that needs a reviewer has changed.")


SWEEP_TASK = """Task: read every function, one by one. Other reviewers look for attacks; you look for plain mistakes.
Method: {skill}/steps/deepdive/lens-weakness.md. Do not open existing phase-05 files, and do not read the cat-*.md files.
Input: .claude-audit/current/sweep-in-{n}.json, your files with the functions a script found: [line, name]. Read each file
completely, line by line; "Search first" in the brief does not apply to you. The list can miss a function: cover it too.
Write all findings to .claude-audit/current/phase-05-sweep-{n}.jsonl (then the .done file), each with the category and
area it belongs to. One mistake per finding: two different mistakes in one function are two findings.
Then write .claude-audit/current/sweep-out-{n}.json: {{"<file>": {{"<line>": "ok" or the finding ids there}}}} with an entry for
every line number in the input. merge-findings.py checks that none is missing."""

LISTS_TASK = """Task: inventory the database reads that return rows, for list scoping.
Input: .claude-audit/current/lists-in-{n}.json, candidates grouped by handler.
For every candidate decide what limits which ROWS come back, by reading the query and the helpers it calls.
Write .claude-audit/current/lists-out-{n}.json as {{"collections": [...], "dismissed": [{{"candidate": "file:line", "reason"}}]}}.
Rows follow {skill}/lib/collection-schema.json. Every candidate must end up in one of the two lists.
File no findings and write no phase-05 files: the reviewers do that.
Reply with counts, and the unscoped lists that return other people's rows."""

EXITS_TASK = """Task: inventory where sensitive data leaves the system, and the credentials that gate it.
Input: .claude-audit/current/exits-in.json, candidate lines found by a script.
Write .claude-audit/current/phase-02-sinks.json ({skill}/lib/sink-schema.json) and
.claude-audit/current/phase-02-credentials.json ({skill}/lib/credential-ledger-schema.json).
Method: {skill}/steps/phase-02-surface.md sections 2.11 and 2.11a. Every candidate is inventoried or dismissed with a reason.
File no findings and write no phase-05 files. Reply with counts, and any exit you believe has no working gate."""

CONFIG_TASK = """Task: configuration and exposure, for the whole system.
Method: {skill}/steps/phase-06-config.md sections 6.1 to 6.8 and {skill}/steps/deepdive/lens-exposure.md.
Write .claude-audit/current/phase-06-config.json as {{"sections": {{...}}, "findings": [...]}}. Findings use the brief's
fields with category "config" and partition "global". Also recheck the known findings with category "config" and write
their status as the brief says."""

ASVS_TASK = """

Also the OWASP ASVS checklist: {skill}/lib/asvs-l2.md and phase-06-config.md section 6.9, except that you do all
chapters yourself. Write one row per requirement to .claude-audit/current/phase-06-asvs.jsonl with asvs_id, status
(PASS, FAIL, N/A, UNKNOWN) and evidence. UNKNOWN is an honest answer; PASS needs a file and line."""

PRIVACY_TASK = """Task: privacy (LINDDUN) and threats per area (STRIDE), one pass over the whole system.
Method: {skill}/steps/phase-06-config.md sections 6.12 and 6.13.
Write findings to .claude-audit/current/phase-06-linddun.jsonl with category "linddun", and one short file per
full-depth area to .claude-audit/current/phase-06-stride/<area>.md. Also recheck the known findings with category
"linddun" and write their status as the brief says."""

SHARED_TASK = """These files are controls that many areas rely on, and they changed. First decide what each control
guaranteed before and what it guarantees now: `git diff` against the commit in .claude-audit/current/changes.json
(`baseline_commit`), or against the commit named beside the file. Then check the callers: is any of them now unprotected, or protected by less? Sample by kind of
caller, not alphabetically, and say how many you checked out of how many."""

DISPROVE_TASK = """You did not write the findings below. Try to disprove each one.
Read .claude-audit/current/{name}. For each finding, read the code it cites and the whole path to it. Look for
the control that stops it, a caller that cannot supply the input, a setting that turns it off. If it holds, work out who
can do it and what they really gain.
Write .claude-audit/current/{out}, a list with one entry per finding:
{{"id", "attacked": "confirmed|partial|refuted", "proposed_severity", "preconditions", "postconditions",
"why": "at most 400 characters", "refutation_scope": "for refuted: exactly what you examined"}}
If the code is wrong and only a control elsewhere stops the attack, that is "partial" with "protected_by": the control and its
file:line. It is refuted only when the code is right or the input cannot get there in any setup.
Do not soften a finding because it is hard to exploit; write the difficulty as a precondition. Do not call something
refuted because one path is safe. Write no phase-05 files. Reply with one line per finding."""


def disprove(plan):
    rows, _ = read_jsonl(CUR / "phase-07-findings-annexed.jsonl") if (CUR / "phase-07-findings-annexed.jsonl").exists() else ([], [])
    if not rows:
        die("run merge-findings.py first")
    done = {v.get("id") for f in CUR.glob("verdicts-*.json") for v in read_json(f, [])}
    floor = ("CRITICAL", "HIGH") if plan.doc.get("mode") in ("diff", "fix-check") else ("CRITICAL", "HIGH", "MEDIUM")
    todo = [r for r in rows if r["severity"] in floor and r.get("evidence_class") == "agent_judgement"
            and r.get("run_status") == "new" and r.get("attacked") not in ("confirmed", "refuted", "partial") and r["id"] not in done
            and not is_protected(r)]
    if not todo:
        print("No unchecked serious finding.")
        return False
    first = 1 + len([a for a in plan.doc["agents"] if a["stage"] == "disprove"])
    for i in range(math.ceil(len(todo) / 12)):
        n = first + i
        write_json(CUR / f"disprove-in-{n}.json", todo[i * 12:(i + 1) * 12])
        plan.add(f"disprove-{n}", "disprove", "verify", [], [], outputs=[f"verdicts-{n}.json"],
                 task=DISPROVE_TASK.format(name=f"disprove-in-{n}.json", out=f"verdicts-{n}.json"))
    return True


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--mode", choices=["full", "update", "diff", "fix-check"], default="full")
    p.add_argument("--categories", default="")
    p.add_argument("--scope", default="")
    p.add_argument("--asvs", action="store_true")
    g = sub.add_parser("add")
    g.add_argument("--id", required=True)
    g.add_argument("--stage", default="gaps")
    g.add_argument("--areas", required=True)
    g.add_argument("--categories", required=True)
    g.add_argument("--role", choices=list(MODELS), default="deep")
    g.add_argument("--task", required=True, help="file with the project-specific task text")
    sub.add_parser("disprove")
    sub.add_parser("show")
    a = ap.parse_args()

    if a.cmd == "plan":
        P = Partitions()
        bad = [x for x in P.ids() if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", x)]
        if bad:
            die(f"area ids become file names, so use a-z, 0-9 and dashes: {', '.join(bad)}")
        profile = read_json(CUR / "phase-00-profile.json", required=True)
        cats, skipped = active_categories(profile, [c for c in a.categories.split(",") if c])
        parts = [x for x in P.rows if x.get("depth") != "inventory-only"]
        scope = norm_path(a.scope).rstrip("/")
        if scope:
            inside = {P.of(f)["id"] for f in repo_files()
                      if (f == scope or f.startswith(scope + "/")) and P.of(f)}
            parts = [x for x in parts if x["id"] in inside]
        if not parts:
            die("no full-depth area to review")
        write_brief()
        plan = Plan({"generated_at": now(), "mode": a.mode, "scope": scope or None, "only_categories": bool(a.categories), "agents": []})
        if scope:
            write_text(CUR / "brief.md", (CUR / "brief.md").read_text().replace(
                "## What counts here", f"**This audit covers only `{scope}`.** Read outside it to trace a path, but "
                f"file findings inside it.\n\n## What counts here", 1))
        if a.mode == "full":
            plan_full(plan, P, parts, cats, a, profile)
        elif a.mode == "update":
            plan_update(plan, P, cats, a, profile)
        else:
            plan_diff(plan, P, cats, a.mode)
        write_json(CUR / "phase-05-skipped.json", {"skipped": [
            {"category": c, "partition": "all", "reason": why} for c, why in skipped]})
        plan.save()
        plan.show()
        return 0

    plan = Plan(read_json(PLAN, required=True))
    if a.cmd == "add":
        areas = [x for x in a.areas.split(",") if x]
        unknown = set(areas) - set(Partitions().ids())
        cats = [x for x in a.categories.split(",") if x]
        if unknown or set(cats) - set(CATEGORIES):
            die(f"unknown area or category: {', '.join(sorted(unknown | (set(cats) - set(CATEGORIES))))}")
        plan.add(a.id, a.stage, a.role, areas, cats, "." + re.sub(r"[^a-z0-9]", "", a.id.lower()),
                 Path(a.task).read_text(encoding="utf-8"), cost="gap" if a.stage == "gaps" else None)
    elif a.cmd == "disprove":
        disprove(plan)
    plan.save()
    plan.show()
    return 0


def plan_diff(plan, P, cats, mode):
    ch = read_json(CUR / "changes.json", required=True)
    rows = {p["id"]: p for p in P.rows}
    files = ch["changed"] + ch["added"]
    areas = sorted({P.of(f)["id"] for f in files + ch["removed"] if P.of(f)})
    known = [k for k in read_json(CUR / "known-findings.json", {"findings": []})["findings"] if k.get("recheck")]
    areas = sorted(set(areas) | ({k["partition"] for k in known} & set(rows)))
    if not areas:
        print("The change touches nothing that needs a reviewer.")
        return
    surf = {s.get("partition") for s in (read_json(CUR / "phase-02-surface.json", {}) or {}).get("surfaces") or []
            if s.get("category") == "http"}
    serious = mode == "fix-check" or ch.get("shared_controls") or any(
        guess_review(rows[a], {x: 1 for x in surf})[0] == "front-line" for a in areas)
    plan.add("review", "deep-dive", "critical" if serious else "deep", areas, cats, ".diff",
             FIX_TASK if mode == "fix-check" else DIFF_TASK, files=files, outputs=["phase-05-review.done"])


DIFF_TASK = """Review a change, not the whole codebase. The diff is .claude-audit/current/review.diff.
Start with the REMOVED lines: which check, filter or limit is gone? Then the added lines, then the callers.
Read the changed functions one by one as well, with the questions in steps/deepdive/lens-weakness.md of the skill.
File a finding only if this change introduces it, brings it back, or exposes something that was out of reach before.
Say which in `notes`: "introduced", "reopened" or "exposed". Older flaws you happen to see go in your reply, not in a file.
Write phase-05 files only for categories where you found something. When finished, write
.claude-audit/current/phase-05-review.done listing the files you read."""

FIX_TASK = """This change is meant to fix known findings. The diff is .claude-audit/current/review.diff.
1. For every finding with "recheck": true in known-findings.json, try the original attack against the new code, at every place
listed for it. Report it `fixed` only if you can name the control that stops it on every path. A fix that covers some places
leaves it `open`; list the places that remain in `evidence`. Add "test" with the regression test's path if one fails without
the fix.
2. Then review the fix itself as new code: did it open anything, or break a control that worked?
File new flaws as findings, with `notes` "introduced", "reopened" or "exposed". Write phase-05 files only for categories where
you found something. When finished, write .claude-audit/current/phase-05-review.done listing the files you read."""


if __name__ == "__main__":
    sys.exit(main())
