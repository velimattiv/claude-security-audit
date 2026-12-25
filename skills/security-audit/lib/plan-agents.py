#!/usr/bin/env python3
"""Plan the review agents: who reads what, with which model, at what rough cost.

  plan-agents.py plan [--mode full|update] [--categories a,b] [--scope PATH] [--asvs]
  plan-agents.py add --id gap-1 --stage gaps --areas a,b --categories auth --task FILE
  plan-agents.py inspect             large projects, after the join: a second look at risky code
  plan-agents.py group               after the join: which root causes are behind the findings
  plan-agents.py prove [--rest]      after joining doubles, when several agents sorted: check the findings of serious root causes; --rest: all others too
  plan-agents.py show

`plan` reads partitions.json and project-rules.md and writes agent-plan.json,
brief.md and one prompt per agent.

Who reads what, and why (measured on one small and one large project):
  read        a plain "find every flaw" prompt, one agent per ~12K lines. In the
              measured comparison nothing else found as much for the money.
  sweep       the same code function by function. A script lists the functions
              and merge-findings.py checks that none was skipped. It finds plain
              mistakes that the first reader passes over. By another model on
              purpose: Sonnet cost as much here and added less.
  specialists access control, record ownership, injection and list scoping, across
              areas. Only for large projects, where a flaw can sit between two
              chunks. On a small one they added nothing.
  inspect     large projects: a stronger model on the riskiest functions (chosen by a
              script, because a reader cannot pass on what it did not notice), on
              what the readers were unsure about, and on how flaws combine. On a
              small project it found nothing new.
  group       a stronger model sorts every finding under its root cause and rates each
              cause twice: today, and if the control that stops it now fell away.
              Nothing is left out. In a test 183 findings became 60 causes, and the
              17 serious ones made a first page a person can act on.
  join        only when several agents sorted: one of them names the root causes that
              appear twice, before anybody pays for proving them twice.
  prove       a mid-size model proves or disproves single findings, by default those of
              serious causes. Asking "is it worth fixing?" hid real flaws; asking "is it
              true?" did not. In a test it got 24 of 24 planted claims right, three
              times, and cost less than the stronger model. It must name what limits
              an attack, with file and line, before it may call a flaw medium or worse.
"""
import argparse
import math
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_common import (load_sibling, reviewable, plain, VERDICTS, AUDIT, CUR, SERIOUS, SKILL, SMALL_LOC, Partitions, config, count_lines, die, norm_path, skipped_by_name,  # noqa: E402
                          now, read_json, read_jsonl, read_loose, repo_files, risk_score, write_json, write_text)

PLAN = CUR / "agent-plan.json"
CATEGORIES = ["auth", "idor", "token_scope", "mitm", "crypto", "secret_sprawl", "deployment", "injection",
              "llm", "supply_chain", "agentic", "collection_scope"]
SEPARATE = ["auth", "idor", "injection", "collection_scope"]

# role -> model and effort. Override in .claude-audit/config.json: {"models": {"deep": {"model": "opus"}}}
MODELS = {
    "reader": {"model": "sonnet", "effort": "high"},     # plain reading, one chunk each
    "functions": {"model": "opus", "effort": "medium"},  # the same chunks, function by function: more found, same cost
    "deep": {"model": "sonnet", "effort": "high"},       # specialists, configuration, privacy
    "inventory": {"model": "sonnet", "effort": "high"},
    "critical": {"model": "opus", "effort": "medium"},   # risky code, shared controls, risky changes
    "group": {"model": "opus", "effort": "medium"},      # findings into rated root causes
    "prove": {"model": "sonnet", "effort": "high"},      # is this one claim true?
}
# Dollars per agent at list price: (small, large). Between them the price grows with the
# lines the agent is given. From a handful of runs, small and large: good for an order
# of magnitude only.
COST = {"reader": (0.6, 5.5), "functions": (1.3, 5.2), "critical": (0.7, 2.9), "deep": (0.4, 3.0), "inventory": (0.4, 2.0), "gap": (0.35, 1.7),
        "config": (0.45, 2.0), "privacy": (0.45, 1.9)}
AREA_FULL, REPO_FULL = 40000, 200000  # lines at which the large price is reached
CHUNK_UNITS = 500  # functions one agent answers for
UNIT_RX = re.compile(
    r"^\s*(?:export\s+|default\s+|public\s+|private\s+|protected\s+|internal\s+|static\s+|final\s+|abstract\s+|override\s+|"
    r"suspend\s+|pub(?:\([^)]*\))?\s+|async\s+)*(?:"
    r"(?:def|function\*?|func|fn|fun|sub)\s+(?:\([^)]*\)\s*)?(?P<a>[\w.$?!]+)"
    r"|(?:const|let|var)\s+(?P<b>[\w$]+)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|\w+\s*=>)"
    r"|(?:[\w$.]+\.)(?P<c>get|post|put|patch|delete|all|use|route|on|handle|command)\(\s*[\"'`/]"
    r"|(?:[\w<>\[\],.?]+\s+)?(?P<d>(?!if\b|for\b|while\b|switch\b|catch\b|return\b|else\b|with\b|new\b|throw\b)[A-Za-z_$][\w$]*)"
    r"\s*\([^;]*\)\s*(?::\s*[^={;]+|throws\s+[\w,. ]+)?\{\s*$)")
FRONT_LOC, BACK_LOC = 60000, 120000
# What makes a function risky enough for a second look by the stronger model.
RISKY = [re.compile(x, re.I) for x in (
    r"passw|login|log_in|sign_?in|authenticat|credential|session|jwt|\botp\b|\bmfa\b|reset_?token",
    r"permission|authori[sz]|\brole|is_?(admin|staff|owner)|\bacl\b|\bpolicy\b|can_?(access|view|edit)|forbidden",
    r"payment|charge|refund|invoice|\bprice|balance|discount|\bfee\b|payout|amount",
    r"upload|multipart|FileField|content.?disposition|extractall|unzip|send_?file",
    r"\bexec\w*\(|\beval\(|spawn|system\(|subprocess|popen|pickle|deseriali|yaml\.load|unserialize|ObjectInputStream|ProcessBuilder",
    r"\.raw\(|raw_?sql|execute\(|\$queryRaw|createNativeQuery|innerHTML|mark_safe|v-html|dangerouslySet|render_template_string",
    r"encrypt|decrypt|\bhmac|signature|\bsecret|api_?key|random",
    r"redirect|webhook|callback|urlopen|requests\.|fetch\(|axios|HttpClient|RestTemplate")]
RISKY_LOC, RISKY_MAX = 4000, 4  # lines per agent, and agents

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

    def add(self, aid, stage, role, areas, cats, suffix="", task="", cost=None, files=None, outputs=None, lines=None, usd=None):
        if any(a["id"] == aid for a in self.doc["agents"]):
            die(f"agent id {aid} is already in the plan")
        m = self.models[role]
        if outputs is None:
            outputs = [f"phase-05-{c}-{a}{suffix}.jsonl" for a in areas for c in cats]
        self.doc["agents"].append({
            "id": aid, "stage": stage, "role": role, "model": m.get("model"), "effort": m.get("effort"),
            "areas": areas, "categories": cats, "suffix": suffix, "outputs": outputs,
            "estimated_cost": round(usd, 2) if usd is not None else self.price(cost or role, areas, files, lines), "prompt": f"prompts/{aid}.md"})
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
        n = len(self.doc["agents"])
        lead = 0.5 + 0.2 * max(0, n - 5)  # it reads every agent's reply, and the more there are the longer it runs
        cost = sum(a["estimated_cost"] for a in self.doc["agents"]) + (self.doc.get("later") or 0) + (lead if n else 0)
        self.doc["estimate"] = {"agents": n, "usd_low": round(cost * 0.7),
                                "usd_high": round(cost * 1.6),
                                "basis": ("this includes the second look later; " if self.doc.get("later") else "") + "the leading session is included, at the price of a mid-size model"}
        write_json(PLAN, self.doc)

    def show(self):
        for a in self.doc["agents"]:
            how = (a["model"] or "harness default") + (f", {a['effort']} effort" if a["effort"] else "")
            print(f"{a['stage']:<10} {a['id']:<34} {how:<20} {', '.join(a['areas'])[:48]} | "
                  f"{'all categories' if len(a['categories']) > 7 else ', '.join(a['categories'])}")
        e = self.doc["estimate"]
        print(f"\n{e['agents']} agents{' now, a few more to check the result' if self.doc.get('later') else ''}, very roughly ${e['usd_low']} to ${e['usd_high']} ({e['basis']}).")


def units(path):
    """[[line, name]] for each function, handler and route of a file. Rough on purpose: the agent reads all lines."""
    out = [[1, "(top of the file)"]]
    for n, text in enumerate(Path(path).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = UNIT_RX.match(text) if len(text) < 400 else None
        if m:
            out.append([n, next(x for x in m.groups() if x)])
    return out


NO_AREA = "(no area)"


def chunks(P, areas, only=None, scope=""):
    """Files in groups one agent reads completely. Neighbours stay together, risky areas come first."""
    order = {p["id"]: i for i, p in enumerate(sorted(areas, key=risk_score, reverse=True))}
    rows = []
    for f in repo_files():
        # a template or workflow no area claims is read all the same; for source files phase 1 stops
        area = P.of(f) or (None if P.left_out(f) else {"id": NO_AREA})
        if not area or area["id"] not in order and area["id"] != NO_AREA or not P.reviewable(f) or only is not None and f not in only:
            continue
        if scope and f != scope and not f.startswith(scope + "/"):
            continue
        rows.append({"file": f, "area": area["id"], "lines": count_lines(f), "units": units(f)})
    rows.sort(key=lambda r: (order.get(r["area"], len(order)), os.path.dirname(r["file"]), r["file"]))
    out, size, n = [], 0, 0
    for r in rows:
        if not out or size + r["lines"] > SMALL_LOC or n + len(r["units"]) > CHUNK_UNITS:
            out.append([])
            size = n = 0
        out[-1].append(r)
        size += r["lines"]
        n += len(r["units"])
    return out


def readers(plan, P, areas, cats, only=None, scope="", sweep=True):
    """Two independent readings of every chunk."""
    for f in CUR.glob("sweep-in-*.json"):
        f.unlink()
    groups = chunks(P, areas, only, scope)
    text = (SKILL / "templates/reader.md").read_text(encoding="utf-8")
    everything = len(groups) == 1 and only is None and not scope
    for n, g in enumerate(groups, 1):
        lines, names = sum(f["lines"] for f in g), sorted({f["area"] for f in g} - {NO_AREA})
        what = "Your files:\n" + "\n".join(f"- {f['file']}" for f in g)
        if everything:
            what = "Your files are the whole repository, settings, templates and dependency lists included. Start with these:\n" + what[12:]
        plan.add(f"read-{n}", "deep-dive", "reader", names, [], lines=lines,
                 outputs=[f"phase-05-read-{n}.jsonl", f"unsure-read-{n}.json"])
        prompt = text.replace("{{files}}", what)
        for k, v in (("root", os.getcwd()), ("out", f"phase-05-read-{n}.jsonl"), ("unsure", f"unsure-read-{n}.json"),
                     ("done", f"phase-05-read-{n}.done")):
            prompt = prompt.replace("{{" + k + "}}", v)
        write_text(CUR / "prompts" / f"read-{n}.md", prompt)
        if sweep:
            write_json(CUR / f"sweep-in-{n}.json", g)
            plan.add(f"sweep-{n}", "deep-dive", "functions", names, cats, f".w{n}", SWEEP_TASK.format(n=n, skill=SKILL)
                     + (SWEEP_KNOWN if everything else ""), lines=lines,
                     outputs=[f"phase-05-sweep-{n}.jsonl", f"sweep-out-{n}.json", f"unsure-sweep-{n}.json"])
    return groups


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
    live = CUR / "github-settings.md"  # read by a script, see github-settings.py
    text = (text.replace("{{root}}", os.getcwd()).replace("{{skill_dir}}", str(SKILL))
            .replace("{{project_rules}}", rules.read_text(encoding="utf-8").strip())
            + ("\n## GitHub\n" + live.read_text(encoding="utf-8").strip() + "\n" if live.exists() else ""))
    write_text(CUR / "brief.md", text)


def plan_full(plan, P, parts, cats, a, profile):
    routes = {}
    for s in (read_json(CUR / "phase-02-surface.json", {}) or {}).get("surfaces") or []:
        if s.get("category") in ("http", "graphql", "rpc", "websocket", "webhook") or s.get("layer") == "http":
            routes[s.get("partition")] = routes.get(s.get("partition"), 0) + 1
    by, small = {"front-line": [], "background": [], "bundle": []}, profile.get("size") == "small"
    for p in parts:
        kind, guessed = guess_review(p, routes)
        by[kind].append(p)
        if guessed:
            print(f"note: {p['id']} is treated as {kind}; set `review` in partitions.json to change that")
        if not small and p.get("loc", 0) > (BACK_LOC if kind == "background" else FRONT_LOC * 1.5):
            print(f"warning: {p['id']} has {p['loc']} lines, more than one specialist reads well. Split it by concern.")

    for f in sorted(CUR.glob("lists-in-*.json")):
        n = f.stem.removeprefix("lists-in-")
        plan.add(f"lists-{n}", "inventory", "inventory", [], [], outputs=[f"lists-out-{n}.json"], task=LISTS_TASK.format(
            n=n, skill=SKILL))
    if (CUR / "exits-in.json").exists():
        plan.add("exits", "inventory", "inventory", [], [], outputs=["phase-02-sinks.json", "phase-02-credentials.json"],
                 task=EXITS_TASK.format(skill=SKILL))

    if not a.categories:
        readers(plan, P, P.rows, cats, scope=plan.doc.get("scope") or "")  # all of it: `top_n` limits the specialists only
    if not small or a.categories:
        # web pages, plugins and infrastructure are read above; only server code gets specialists
        extra = by["bundle"] if a.categories else []
        for kind, areas, limit, suffix in (("front", by["front-line"] + extra, FRONT_LOC, ".s2"), ("back", by["background"], BACK_LOC, "")):
            for i, g in enumerate(pack(areas, limit), 1):
                for c in cats:
                    if c in SEPARATE:
                        plan.add(f"{kind}{i}-{c}", "deep-dive", "deep", [p["id"] for p in g], [c], suffix,
                                 ALONE + "\n\n" + (LISTS_HINT if c == "collection_scope" and (CUR / "list-queries.json").exists() else "")
                                 + focus(g, [c]))
                rest = [c for c in cats if c not in SEPARATE]
                if a.categories and rest:
                    plan.add(f"{kind}{i}-other", "deep-dive", "deep", [p["id"] for p in g], rest, suffix, focus(g, rest))
    if not a.categories and (a.asvs or not small):
        plan.add("config", "config", "deep", [], [], outputs=["phase-06-config.json"], cost="config",
                 task=CONFIG_TASK.format(skill=SKILL) + (ASVS_TASK.format(skill=SKILL) if a.asvs else ""))
        if a.asvs:
            plan.doc["agents"][-1]["outputs"].append("phase-06-asvs.jsonl")
    if not a.categories and not small and (profile.get("pii") or {}).get("detected"):
        plan.add("privacy", "config", "deep", [], [], outputs=["phase-06-linddun.jsonl"], cost="privacy",
                 task=PRIVACY_TASK.format(skill=SKILL))
    if not a.categories:
        total = sum(p.get("loc") or 0 for p in parts)
        plan.doc["later"] = round(COST["critical"][0] * (0 if small else min(RISKY_MAX, 1 + total // 40000))
                                  + group_price(n := min(1500, total // 60)) + prove_price(n * 0.4), 2)


def plan_update(plan, P, cats, a, profile):
    ch = read_json(CUR / "changes.json", required=True)
    if ch.get("full_audit_needed"):
        die("a full audit is needed: " + "; ".join(ch["full_audit_needed"]), 1)
    by = {}
    for f in ch["changed"] + ch["added"]:
        p = P.of(f)
        if p:
            by.setdefault(p["id"], []).append(f)
    # A folder that was skipped by name until now, and that an area names since: nobody has read it yet.
    base = load_sibling("baseline.py")
    last = base.load()
    before = Partitions(rows=base.manifest_rows(last))
    had = before.reviewable if last.get("reads_named_folders") else reviewable
    fresh = [f for f in repo_files() if not had(f) and P.reviewable(f) and f not in ch["changed"] + ch["added"]]
    for f in fresh:
        by.setdefault(P.of(f)["id"], []).append(f)
    plan.doc["fresh"] = fresh  # the second look reads this
    if fresh:
        print(f"note: {len(fresh)} files are read for the first time, because an area names their folder now")
    for pid in ch.get("not_reviewed_last_time") or []:
        by.setdefault(pid, [])
    known = {k["partition"] for k in read_json(CUR / "known-findings.json", {"findings": []})["findings"]
             if k.get("recheck")}
    for pid in known & set(P.ids()):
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
        if p.get("depth") == "inventory-only" and pid not in known:
            continue  # the plain reader takes its changed files
        kind, _ = guess_review(p, {x: 1 for x in surf})
        role = "deep"  # the stronger model checks the result afterwards
        whole = pid in (ch.get("not_reviewed_last_time") or [])
        if len(files) >= 30 and kind != "bundle" or whole:
            for c in [c for c in SEPARATE if c in cats]:
                plan.add(f"upd-{pid}-{c}", "deep-dive", "deep", [pid], [c], ".s2", focus([p], [c]), files=files)
        if not whole and len(files) <= 12:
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
    new = {f for fs in by.values() for f in fs} | {f for f in ch["changed"] + ch["added"] if P.of(f) is None and P.reviewable(f) and not P.left_out(f)}
    # an area without specialists has only this reading: when it did not finish last time, all its files are due
    plain_only = {p["id"] for p in P.rows if p.get("depth") == "inventory-only"} & set(ch.get("not_reviewed_last_time") or [])
    new |= {f for f in repo_files() if plain_only and P.reviewable(f) and (P.of(f) or {}).get("id") in plain_only}
    if new:  # a second reading that does not know what the first is looking for
        readers(plan, P, P.rows, cats, only=new, sweep=False)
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


ALONE = "Do not open existing phase-05 files: others read the same code."
LISTS_HINT = """.claude-audit/current/list-queries.json lists the database reads a script found, by file and `partition`. Filter it by your
areas and look at every one of them. It can miss some: look for others too.

"""

SWEEP_TASK = """Task: read every function, one by one. Another agent reads the same code as a whole; you make sure nothing is passed over.
Method: {skill}/steps/deepdive/lens-weakness.md. Do not open existing phase-05 files, and do not read the cat-*.md files.
Input: .claude-audit/current/sweep-in-{n}.json, your files with the functions a script found: [line, name]. Read each file
completely, line by line; "Search first" in the brief does not apply to you. The list can miss a function: cover it too.
Write all findings to .claude-audit/current/phase-05-sweep-{n}.jsonl (then the .done file), each with the category and
area it belongs to. One mistake per finding: two different mistakes in one function are two findings.
Write .claude-audit/current/unsure-sweep-{n}.json: [{{"file", "line", "question"}}] for places you could not decide or where the
answer depends on how several files work together, [] when there are none. A stronger model looks at those.
Then write .claude-audit/current/sweep-out-{n}.json: {{"<file>": {{"<line>": "ok" or the finding ids there}}}} with an entry for
every line number in the input. merge-findings.py checks that none is missing."""

SWEEP_KNOWN = """
Known findings that name no area, or a file outside your input, are yours to check as well."""

INSPECT_TASK = """You are the second look, at the code where a mistake costs most. Other agents have read all of it already.
Input: .claude-audit/current/inspect-in-{n}.json.
1. `functions`: read each one with everything it calls and everything that calls it. Ask what a determined attacker would try:
   access rules that hold in one place and not in another, checks that trust the caller, steps out of order, two requests at once.
2. `unsure`: places the first readers could not decide. Decide them.
3. `found`: what is already reported. Do not file those again. Look for what they missed, and for two of them, or one and a
   design choice, that together give an attacker something serious.
File only what is not in `found`, in .claude-audit/current/phase-05-inspect-{n}.jsonl (then the .done file), each with the
category and area it belongs to. Method: {skill}/steps/deepdive/lens-weakness.md.
Then write .claude-audit/current/inspect-out-{n}.json: {{"<file>:<line>": "ok" or the finding id}} with an entry for every item in
`functions` and `unsure`."""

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

SCALE = """   - critical: an anonymous person or an ordinary user directly runs code, reads or changes everybody's data, or takes over any account.
   - high: the same, but it takes a staff role, one extra fact or a likely mistake; or an ordinary user gets at data that is clearly not theirs.
   - medium: a real gain that is limited in size or needs luck, time or a second flaw.
   - low: helps an attacker a little, or is a missing extra layer.
   Rate what the attacker gets, not the flaw type. A flaw that depends on a setting is rated by the setting in the code, not by hope."""

GROUP_TASK = """You sort findings into root causes, for the owner of this application. Reviewers reported the findings; you did not write them.
The owner reads your result and decides per root cause: fix now, later, or accept. Agents then repair the single findings underneath, so
every finding must stay reachable. You drop nothing: whether a finding is true is checked by others afterwards.
Read .claude-audit/current/group-in-{n}.json, all of `candidates`.
1. **One entry per root cause.** Findings belong together when one decision covers them: the same mistake in several places, or several
   faults that open the same door. "Password hashes are part of every user record that is returned" is one entry with all its places. Do
   not join findings only because they share a file or a flaw type, and never let a serious flaw disappear in an entry about something
   smaller: name it in `attack`, or give it its own entry. When two flaws together give an attacker something serious, say so and rate that.
2. **Every id of `candidates` is in exactly one entry.** Small points go together in entries that say what they have in common.
   `root_causes` holds entries that exist already, with some of their findings: to add to one, repeat its `id`, and rate it as a whole.
3. **Rate each entry twice.** Open the code wherever the text does not settle it. `today`: as the code and its default settings are.
   `without_guardrail`: if the control that stops it now (a secret, a role check, a setting) fell away.
{scale}
4. **Order** the entries by what the owner should do first.
5. **Repeats.** When reports in one entry describe the very same mistake at the same place, or the same mistake with the same fix, list
   them in `repeats`: the id of the best one, and the ids that say the same. Two different mistakes at one place are not repeats.
{more}Write .claude-audit/current/groups-{n}.json, a JSON list in that order:
{{"id": only for an entry that exists already, "title": "the root cause in plain words, at most 120 characters", "today": "critical|high|medium|low",
"without_guardrail": "critical|high|medium|low", "attack": "who does what and gets what, at most 300 characters", "fix": "at most 300
characters; point to a safe version in this code if there is one", "ids": [...], "repeats": {{"best id": ["same one", ...]}}}}
Then check with a script that every id is there exactly once, and that you invented none. merge-findings.py checks it again.
Reply in under 100 words: how many entries, the worst ones, anything you could not decide."""

GROUP_MORE = """6. **Loose ends, before you sort.** `unsure` holds places the first readers could not decide, and `scanner_hits` what the scanners said, mostly
   wrong or already reported. Look at each in the code. Write what is real and not yet reported to
   .claude-audit/current/phase-05-group-{n}.jsonl, one JSON object per line: {{"file", "line", "cwe", "severity", "title", "description",
   "suggested_fix"}}, or leave that file empty. Then write the empty file .claude-audit/current/phase-05-group-{n}.done. The first line
   gets the id group-{n}:0001, the next group-{n}:0002: put those ids in your entries too.
"""
GROUP_SIZE = 400  # findings one agent sorts

PROVE_TASK = """Prove or disprove claims about this code. Other reviewers made them; you did not. Nothing needs to be run.
Read .claude-audit/current/prove-in-{n}.json: root causes, each with its `findings`. For every finding read the cited lines, the callers
and everything on the path, then decide `attacked`:
- "confirmed": the code does what the claim says. For a missing protection: it is missing, and that allows what the claim says.
- "partial": the code is wrong, but one control elsewhere stops the attack today, or nothing can reach the code today. Name it with its
  file:line in `protected_by`.
- "refuted": only when the code is right, or the input cannot get there in any setup. `refutation_scope` says what you examined and names
  the lines that stop it.
- "unsure": the code alone does not settle it. `why` says which fact is missing and who knows it.
That only a privileged person can do it, that it is minor, or that it looks intended does not disprove a claim: it is confirmed, with a
lower rating. Judge the claim as written, not a neighbouring problem.

Before you rate a claim that holds, look for everything that makes the attack harder or its result smaller, and list it in `limits`:
who or what the attacker needs first; numbers in the code or its settings (rate, size, time, amount); a control or a clean-up job
somewhere else; code that runs only in a demo, a test or a disabled feature; data that is not real or not private. Each one is
{{"what": "in your own words", "at": "file:line", "code": "the part of that line that shows it, copied exactly"}}. Copy numbers from the
code, never from the claim, and never copy a credential: leave `code` out there. When you found nothing, `limits` is [] and `searched`
says where you looked. A script checks both, and the quotes, for every rating of MEDIUM or above, and sends back what is missing.
A limit lowers a rating; it never makes a true claim "refuted".
Then rate what is left with `proposed_severity`; for "partial", what an attacker gets once the control is gone:
{scale}
Write .claude-audit/current/verdicts-{n}.json, a list with one entry per finding:
{{"id", "attacked": "confirmed|partial|refuted|unsure", "proposed_severity": "CRITICAL|HIGH|MEDIUM|LOW", "protected_by", "refutation_scope",
"limits": [...], "searched": "where you looked for limits", "why": "at most 300 characters: who does what, through which lines, and gains what"}}
and one per root cause, {{"id": "RC-...", "proposed_severity", "why"}}: how bad it is today after what you read. Change the rating it has
(`today`) only for a fact you can name in `why`; the limits you found are such facts. Where `part` says that you see only some of its findings, rate the ones you see: the
worst answer counts. `why` is needed also when the rating stays.
Reply in under 80 words: counts, and what you disproved."""
PROVE_SIZE = 40  # findings one agent checks

JOIN_TASK = """Several agents each sorted a part of the findings into root causes, without seeing each other's. Find the root causes that are there twice.
Read .claude-audit/current/join-in-{n}.json: every root cause with its attack, its fix and its places.
Two are the same when one decision and one repair settle both: the same mistake, or the same missing control, described in other words or
at other places. Open the code where the text does not settle it. They are not the same because they share a file, a flaw type or a
theme ("missing limits"), or because one makes the other worse. When in doubt, leave them apart: a double is a nuisance, but a flaw hidden
under another one is lost to the owner.
Write .claude-audit/current/joins-{n}.json: [{{"keep": "RC-...", "same": ["RC-...", ...], "why": "the one repair that settles them"}}], or [].
`keep` is the one whose title and attack cover both best. A script joins them, keeps every finding and the worst rating.
Reply in under 60 words: how many you joined."""


def group_price(n):
    return 0.6 + 0.005 * n


def prove_price(n):
    return 0.1 + 0.03 * n if n else 0


def risky_units(P, scope="", only=None):
    """The functions worth the stronger model, best first, and how many did not fit."""
    keys = {k["path"] for k in (read_json(AUDIT / "cache/keystone-files.json", {}) or {}).get("keystone_files") or []}
    todo = []
    for g in chunks(P, P.rows, only, scope):
        for f in g:
            text = Path(f["file"]).read_text(encoding="utf-8", errors="replace").splitlines()
            starts = [n for n, _ in f["units"]] + [len(text) + 1]
            for (n, name), end in zip(f["units"], starts[1:]):
                body = "\n".join(text[n - 1:end - 1])
                score = sum(bool(x.search(body)) for x in RISKY) + (2 if f["file"] in keys else 0)
                if score >= 2 and end > n:
                    todo.append({"file": f["file"], "line": n, "name": name, "lines": end - n, "score": score})
    todo.sort(key=lambda u: (-u["score"], u["file"], u["line"]))
    kept, size = [], 0
    for u in todo:
        if size + min(u["lines"], RISKY_LOC) > RISKY_LOC * RISKY_MAX:
            break
        kept.append(u)
        size += u["lines"]
    return kept, len(todo) - len(kept)


def inspect(plan):
    """Risky functions and open questions, once per audit."""
    if any(a["stage"] == "inspect" for a in plan.doc["agents"]) or plan.doc["mode"] not in ("full", "update") or plan.doc.get("only_categories"):
        return
    rows, _ = read_jsonl(CUR / "phase-07-findings-annexed.jsonl")
    P = Partitions()
    ch = read_json(CUR / "changes.json", {}) if plan.doc["mode"] == "update" else None
    kept, left = risky_units(P, plan.doc.get("scope") or "", None if ch is None else {*ch.get("changed", []), *ch.get("added", []), *plan.doc.get("fresh", [])})
    unsure = [x for f in sorted(CUR.glob("unsure-*.json")) for x in read_loose(f)[0]
              if isinstance(x.get("file"), str) and isinstance(x.get("line"), int)]
    if left:
        print(f"note: {left} more functions look risky and did not fit; the first readers did read them")
    groups, size = [], 0
    for u in sorted(kept, key=lambda u: (u["file"], u["line"])):
        if not groups or size + u["lines"] > RISKY_LOC and len(groups) < RISKY_MAX:
            groups.append([])
            size = 0
        groups[-1].append(u)
        size += u["lines"]
    if unsure and not groups:
        groups = [[]]
    found = [{k: r.get(k) for k in ("id", "severity", "file", "line", "cwe", "title", "protected_by") if r.get(k)} for r in rows
             if r["category"] != "methodology" and r.get("attacked") != "refuted" and r["evidence_class"] != "heuristic_inventory"
             and r["run_status"] != "closed"]
    cats = active_categories(read_json(CUR / "phase-00-profile.json", required=True), [])[0]
    for n, g in enumerate(groups, 1):
        files = {u["file"] for u in g}
        mine = [x for x in unsure if x["file"] in files] + ([x for x in unsure if not any(
            x["file"] == u["file"] for h in groups for u in h)] if n == 1 else [])
        write_json(CUR / f"inspect-in-{n}.json", {
            "functions": [{k: u[k] for k in ("file", "line", "name")} for u in g], "unsure": mine, "found": found})
        plan.add(f"inspect-{n}", "inspect", "critical", sorted({P.of(f)["id"] for f in files}), cats, f".i{n}",
                 INSPECT_TASK.format(n=n, skill=SKILL), outputs=[f"phase-05-inspect-{n}.jsonl", f"inspect-out-{n}.json"],
                 lines=sum(u["lines"] for u in g))


def open_rows():
    """Findings that still count, without audit notes and leads. For a change, only what the change did."""
    diff = (read_json(PLAN, {}) or {}).get("mode") in ("diff", "fix-check")
    return [r for r in read_jsonl(CUR / "phase-07-findings-annexed.jsonl")[0] if r["category"] != "methodology"
            and r["evidence_class"] in ("agent_judgement", "external_scanner") and r.get("attacked") != "refuted"
            and r["run_status"] in (("new", "reopened") if diff else ("new", "open", "reopened"))]


def handed_out(pattern):
    return {r["id"] for f in CUR.glob(pattern) for r in read_json(f, {}).get("candidates") or []}


def group(plan):
    """Which root causes are behind the findings? Everything that has none yet gets one."""
    rows = open_rows()
    roots = [{**{k: x.get(k) for k in ("id", "title", "today", "without_guardrail")},
              "findings": [{k: r.get(k) for k in ("severity", "file", "line", "title")} for r in rows if r.get("root_cause") == x["id"]][:12]}
             for x in [*read_json(CUR / "root-causes.json", []), *read_json(CUR / "root-causes-idle.json", [])] if not x.get("auto")]
    have, given = {x["id"] for x in roots}, handed_out("group-in-*.json")
    todo = [r for r in rows if r.get("root_cause") not in have
            and not given & {r["id"], *(r.get("aliases") or [])}]
    first = 1 + sum(a["stage"] == "group" for a in plan.doc["agents"])
    extra = first == 1 and read_json(CUR / "phase-00-profile.json", {}).get("size") == "small" and plan.doc["mode"] in ("full", "update")
    unsure, hits = [], []
    if extra:  # on a large project the second look decides the questions, and the lead the scanner hits
        unsure = [x for f in sorted(CUR.glob("unsure-*.json")) for x in read_loose(f)[0] if x.get("file")]
        for f in sorted((CUR / "phase-04-scanners").glob("*.slim.json")):
            doc = read_json(f, {})
            hits += [{"tool": doc.get("tool"), "rule": x.get("rule_id"), "file": x.get("file"), "line": x.get("start_line"),
                      "message": str(x.get("message"))[:200]} for x in doc.get("results") or []]
        if len(hits) > 150:
            print(f"note: only the first 150 of {len(hits)} scanner hits are passed on; read the rest yourself")
    if not todo and not unsure and not hits:
        return
    # one root cause mostly has one kind of flaw, so its findings land in the same hands
    todo.sort(key=lambda r: (r["category"], r["cwe"], r["file"], r["line"]))
    n_agents = max(1, math.ceil(len(todo) / GROUP_SIZE))
    size = math.ceil(len(todo) / n_agents) or 1
    if n_agents > 1:
        print(f"note: {len(todo)} findings are more than one agent sorts, so {n_agents} do; `prove` first has the causes joined that appear twice")
        plan.doc["join_due"] = True
    keep = ("id", "severity", "file", "line", "cwe", "category", "title", "description", "sibling_sites", "protected_by", "notes")
    for i in range(n_agents):
        n, mine = first + i, todo[i * size:(i + 1) * size]
        more = extra and i == 0
        doc = {"candidates": [{k: r[k] for k in keep if r.get(k)} for r in mine],
               "root_causes": roots}
        if more:
            doc.update(unsure=unsure, scanner_hits=hits[:150])
        write_json(CUR / f"group-in-{n}.json", doc)
        plan.add(f"group-{n}", "group", "group", [], [], usd=group_price(len(mine)) + 0.01 * (len(unsure) + len(hits[:150])) * more,
                 outputs=[f"groups-{n}.json"] + ([f"phase-05-group-{n}.jsonl"] if more else []),
                 task=GROUP_TASK.format(n=n, scale=SCALE, more=GROUP_MORE.format(n=n) if more else ""))


def join(plan):
    """Agents that sorted at the same time can each have named the same root cause. -> is there anything to join?"""
    late = [a["id"] for a in plan.doc["agents"] if a["stage"] == "join" and not all((CUR / o).exists() for o in a["outputs"])]
    given_up = {g["what"].split(" (")[0] for g in (read_json(CUR / "coverage-gaps.json", {}) or {}).get("gaps") or []} if (CUR / "phase-05.done").exists() else set()
    if late := [i for i in late if f"agent {i}" not in given_up]:
        print(f"note: {', '.join(late)} has not answered. Wait for it, or start it again; then run merge-findings.py and `prove` again")
        return True
    merged = CUR / "root-causes.json"
    if merged.exists() and any(f.stat().st_mtime_ns > merged.stat().st_mtime_ns for f in CUR.glob("joins-*.json")):
        print("note: the root causes were joined since the last merge. Run merge-findings.py, then `prove` again")
        return True
    if not plan.doc.pop("join_due", False):
        return False
    rows, n = open_rows(), 1 + sum(a["stage"] == "join" for a in plan.doc["agents"])
    roots = []
    for x in read_json(CUR / "root-causes.json", []):
        mine = [r for r in rows if r.get("root_cause") == x["id"]]
        if mine and not x.get("auto"):
            roots.append({**{k: x.get(k) for k in ("id", "title", "today", "without_guardrail", "attack", "fix")},
                          "findings": len(mine), "places": list(dict.fromkeys(f"{r['file']}:{r['line']}" for r in mine))[:15]})
    if len(roots) < 2:
        return False
    write_json(CUR / f"join-in-{n}.json", {"root_causes": roots})
    plan.add(f"join-{n}", "join", "group", [], [], usd=0.4 + 0.01 * len(roots), outputs=[f"joins-{n}.json"], task=JOIN_TASK.format(n=n))
    print("note: several agents sorted the findings. Start this one first, run merge-findings.py, then run `prove` again")
    return True


def unchecked(rest):
    """[(root cause, its findings nobody checked)], serious causes only unless `rest`."""
    out, rows = [], [r for r in open_rows() if r.get("attacked") in (None, "not_attempted")]
    for x in read_json(CUR / "root-causes.json", []):
        mine = [r for r in rows if r.get("root_cause") == x["id"]]
        if mine and (rest or {x["today"], x["without_guardrail"]} & SERIOUS):
            out.append((x, mine))
    return out


def prove(plan, rest):
    """Is it true? By default for serious root causes only: that is where a wrong answer costs most. -> does something have to happen first?"""
    if join(plan):
        return True
    batches, size, given = [], PROVE_SIZE, set()
    for f in CUR.glob("prove-in-*.json"):  # still with an agent, or answered since the last merge
        n, asked = f.stem.removeprefix("prove-in-"), handed_out(f.name)
        if not (CUR / f"verdicts-{n}.json").exists():
            print(f"note: prove-{n} has not answered; if it is not running, start it again")
            given |= asked
        else:
            given |= asked & {str(v.get("id")) for v in read_loose(CUR / f"verdicts-{n}.json")[0]
                              if str(v.get("attacked")).strip().lower() in VERDICTS}
    for x, mine in unchecked(rest):
        mine = [r for r in mine if r["id"] not in given]
        for i in range(0, len(mine), PROVE_SIZE):
            part = mine[i:i + PROVE_SIZE]
            if size + len(part) > PROVE_SIZE:
                batches.append([])
                size = 0
            batches[-1].append((x, part))
            size += len(part)
    first, rows = 1 + sum(a["stage"] == "prove" for a in plan.doc["agents"]), open_rows()
    keep = ("id", "severity", "file", "line", "cwe", "title", "description", "sibling_sites", "protected_by")
    for n, batch in enumerate(batches, first):
        write_json(CUR / f"prove-in-{n}.json", {
            "root_causes": [{**{k: x.get(k) for k in ("id", "title", "today", "without_guardrail", "attack")}, **({"auto": True} if x.get("auto") else {}),
                             **({"part": f"{len(part)} of its {sum(r.get('root_cause') == x['id'] for r in rows)} findings"}
                                if len(part) < sum(r.get("root_cause") == x["id"] for r in rows) else {}),
                             "findings": [{k: r[k] for k in keep if r.get(k)} for r in part]} for x, part in batch],
            "candidates": [{"id": r["id"]} for _, part in batch for r in part]})
        plan.add(f"prove-{n}", "prove", "prove", [], [], usd=prove_price(sum(len(p) for _, p in batch)),
                 outputs=[f"verdicts-{n}.json"], task=PROVE_TASK.format(n=n, scale=SCALE))
    left = [] if rest else unchecked(True)
    left = [(x, m) for x, m in left if not {x["today"], x["without_guardrail"]} & SERIOUS]
    if left:
        print(f"note: {sum(len(m) for _, m in left)} findings in {len(left)} less serious root causes stay unchecked for now")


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
    sub.add_parser("inspect", help="a second look at risky code and open questions")
    sub.add_parser("group", help="which root causes are behind the findings")
    v = sub.add_parser("prove", help="is it true? For the findings of serious root causes")
    v.add_argument("--rest", action="store_true", help="for all findings nobody checked yet")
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
        skipped_dirs = skipped_by_name(P)
        plan.doc["skipped_folders"] = skipped_dirs
        if skipped_dirs and a.mode in ("full", "update"):
            shown = list(skipped_dirs.items())
            print("note: nobody reads these folders, because of their names: " + ", ".join(f"{plain(f)} ({n} lines)" for f, n in shown[:15])
                  + (f" and {len(shown) - 15} more" if len(shown) > 15 else "")
                  + ". If one is deployed or served, name it in `paths_included` of a full-depth area, such as \"mock/**\", and plan again")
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
                 ALONE[:-1] + ", unless the task names one.\n\n" + Path(a.task).read_text(encoding="utf-8"), cost="gap" if a.stage == "gaps" else None)
    else:
        if a.cmd != "show" and not (CUR / "phase-07-findings-annexed.jsonl").exists():
            die("run merge-findings.py first")
        plan.doc.pop("later", None)
        before, wait = len(plan.doc["agents"]), False
        if a.cmd == "inspect":
            inspect(plan)
        elif a.cmd == "group":
            group(plan)
        elif a.cmd == "prove":
            wait = prove(plan, a.rest)
        if a.cmd != "show":
            print("start these: " + ", ".join(x["id"] for x in plan.doc["agents"][before:]) if len(plan.doc["agents"]) > before
                  else "nothing to start yet, see the note" if wait else "nothing left to check")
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
