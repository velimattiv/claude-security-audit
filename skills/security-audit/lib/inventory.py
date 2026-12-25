#!/usr/bin/env python3
"""Split the list and data-exit candidates for the inventory agents, then join.

  inventory.py split    -> lists-in-N.json, exits-in.json
  inventory.py join     -> phase-02-collections.json, leads.json

The mechanical rules that read these inventories were true 16 of 81 and 1 of 73
times when measured. Their output is therefore a list of leads for reviewers,
never findings.
"""
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_common import (AUDIT, CUR, LIB, Partitions, die, load_sibling, now, read_json,  # noqa: E402
                          read_jsonl, version, write_json)

PER_AGENT = 130  # candidates one inventory agent reads carefully
MAX_AGENTS = 12
NOT_SERVED = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|fixtures|migrations?|seeds?|scripts|tools|examples|docs)/|"
                        r"\.(test|spec)\.\w+$", re.I)


def head():
    prof = read_json(CUR / "phase-00-profile.json", {}) or {}
    return {"schema_version": 1, "skill_version": version(), "audit_id": prof.get("audit_id") or "unknown",
            "generated_at": now()}


def split():
    for f in [*CUR.glob("lists-in-*.json"), *CUR.glob("lists-out-*.json"), CUR / "exits-in.json"]:
        f.unlink(missing_ok=True)
    P = Partitions()
    skip = {p["id"] for p in P.rows if p.get("depth") == "inventory-only"}
    surface = read_json(CUR / "phase-02-surface.json", {}) or {}
    route = {s.get("handler_file"): s for s in surface.get("surfaces") or []}
    egress = load_sibling("validate-egress.py")
    ignore = egress.compile_ignore(egress.load_ignore(AUDIT / "ignore.txt"))

    dismissed, by = [], defaultdict(list)
    for c in load_sibling("validate-collection-scoping.py").extract_candidates(".", surface or None):
        area = P.of(c["file"])
        if egress.ignored(c["file"], ignore) or NOT_SERVED.search(c["file"]) or (area and area["id"] in skip):
            dismissed.append({"candidate": f"{c['file']}:{c['line']}", "reason": "test, script or out of scope: no remote caller"})
        else:
            by[c["file"]].append(c)
    total = sum(len(v) for v in by.values())
    # fill one agent after the other; a file with more than one agent can take is split
    parts = [(f, by[f][i:i + PER_AGENT]) for f in sorted(by) for i in range(0, len(by[f]), PER_AGENT)]
    groups, size, left = [], PER_AGENT, 0
    for f, mine in parts:
        s = route.get(f) or {}
        if size + len(mine) > PER_AGENT:
            if len(groups) == MAX_AGENTS:
                left += len(mine)
                continue
            groups.append([])
            size = 0
        size += len(mine)
        groups[-1].append({
            "handler_file": f, "partition": (P.of(f) or {}).get("id"), "surface_id": s.get("id"), "method": s.get("method"),
            "path": s.get("path"), "gates_seen": s.get("auth_middleware"),
            "candidates": [{"line": c["line"], "snippet": c["snippet"][:110]} for c in mine]})
    n = len(groups)
    write_json(CUR / "lists-left.json", left)
    for i, g in enumerate(groups):
        write_json(CUR / f"lists-in-{i + 1}.json", g)
    write_json(CUR / "lists-dismissed.json", dismissed)

    exits = defaultdict(list)
    for c in egress.extract_candidates(".", ignore):
        area = P.of(c["file"])
        if not NOT_SERVED.search(c["file"]) and not (area and area["id"] in skip):
            exits[c["file"]].append([c["line"], c["kind"]])
    if exits:
        write_json(CUR / "exits-in.json", exits)
    else:
        write_json(CUR / "phase-02-sinks.json", {**head(), "sinks": []})
        write_json(CUR / "phase-02-credentials.json", {**head(), "credentials": []})
    print(f"list queries: {total} for {n} agent(s), {len(dismissed)} dismissed as not served | "
          f"data exits: {sum(map(len, exits.values()))} in {len(exits)} files")


def join():
    rows, dismissed, gaps = [], read_json(CUR / "lists-dismissed.json", []), []
    for f in sorted(CUR.glob("lists-in-*.json")):
        out = CUR / f.name.replace("-in-", "-out-")
        if not out.exists():
            gaps.append({"what": f"list-scoping inventory {f.stem}", "why": "the agent left no result"})
            continue
        doc = read_json(out)
        rows += doc.get("collections") or []
        dismissed += doc.get("dismissed") or []
    if left := read_json(CUR / "lists-left.json", 0):
        gaps.append({"what": "list-scoping inventory", "why": f"{left} list queries are more than {MAX_AGENTS} agents take; nobody judged them one by one"})
    seen = defaultdict(int)
    for r in rows:
        seen[r.get("id")] += 1
        if seen[r.get("id")] > 1:
            r["id"] = f"{r['id']}-{seen[r['id']]}"
    write_json(CUR / "phase-02-collections.json", {**head(), "collections": rows, "dismissed": dismissed})
    for name in ("phase-02-sinks.json", "phase-02-credentials.json"):
        if not (CUR / name).exists():
            gaps.append({"what": "data-exit inventory", "why": f"{name} was not written"})
            write_json(CUR / name, {**head(), name.split("-")[2][:-5]: []})

    leads = []
    for script, first, out in (("validate-egress.py", ["phase-02-sinks.json", "phase-02-credentials.json"], "phase-06-egress.jsonl"),
                               ("validate-collection-scoping.py", ["phase-02-collections.json"], "phase-06-collections.jsonl")):
        (CUR / out).unlink(missing_ok=True)
        cmd = [sys.executable, str(LIB / script), *[str(CUR / f) for f in first], str(CUR / "phase-02-surface.json"),
               str(CUR / "phase-00-profile.json"), "--source-root", ".", "--partition", "global", "--out", str(CUR / out)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        # Exit 1 means leads or unaccounted candidates. Anything else, or no file, is a crash.
        if r.returncode not in (0, 1) or not (CUR / out).exists():
            if r.returncode in (0, 1) and "Traceback" not in r.stderr:
                (CUR / out).write_text("")
            else:
                gaps.append({"what": script, "why": f"exit {r.returncode}: {r.stderr.strip()[-200:]}"})
                (CUR / out).write_text("")
        missed = re.findall(r"^\s+[!✗] (.+)$", r.stdout + "\n" + r.stderr, re.M)
        if missed:
            gaps.append({"what": f"{script}: {len(missed)}+ candidates neither listed nor dismissed", "why": "; ".join(missed[:5])[:400]})
        leads += [{"file": x["file"], "line": x["line"], "rule": x.get("rule_family") or x["sources"][0].get("detail"),
                   "lead": x["title"]} for x in read_jsonl(CUR / out)[0]]
    write_json(CUR / "leads.json", leads)
    write_json(CUR / "inventory-gaps.json", gaps)
    (CUR / "phase-02.done").write_text(now() + "\n")
    print(f"{len(rows)} lists, {len(dismissed)} dismissed, {len(leads)} leads for the reviewers")
    for g in gaps:
        print(f"NOT COVERED: {g['what']}: {g['why'][:200]}")


if __name__ == "__main__":
    if sys.argv[1:] == ["split"]:
        split()
    elif sys.argv[1:] == ["join"]:
        join()
    else:
        die(__doc__)
