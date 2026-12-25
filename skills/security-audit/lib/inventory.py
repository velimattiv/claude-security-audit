#!/usr/bin/env python3
"""Split the list and data-exit candidates for the inventory agents, then join.

  inventory.py split [--judge-lists]    -> list-queries.json, exits-in.json, lists-in-N.json
  inventory.py join                     -> phase-02-collections.json, leads.json

The mechanical rules that read these inventories were true 16 of 81 and 1 of 73
times when measured. Their output is therefore a list of leads for reviewers,
never findings.

list-queries.json is the list of database reads for the reviewers of
`collection_scope`. Only --judge-lists starts extra agents that judge every one.
"""
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_common import (AUDIT, CUR, LIB, Partitions, die, load_sibling, now, read_json,  # noqa: E402
                          read_jsonl, repo_files, version, write_json, write_jsonl, RANK)

PER_AGENT = 130  # candidates one inventory agent reads carefully
MAX_AGENTS = 12
NOT_SERVED = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|fixtures|migrations?|seeds?|scripts|tools|examples|docs)/|"
                        r"\.(test|spec)\.\w+$", re.I)


def head():
    prof = read_json(CUR / "phase-00-profile.json", {}) or {}
    return {"schema_version": 1, "skill_version": version(), "audit_id": prof.get("audit_id") or "unknown",
            "generated_at": now()}


def blind(files, found, routes):
    """A gap when the search for list queries clearly missed the way this project reads its database."""
    scoping = load_sibling("validate-collection-scoping.py")
    seen = {c["file"] for c in found}
    sql = [f for f in files if scoping.crude_sql(f)]
    missed = [f for f in sql if f not in seen]
    if len(missed) >= 3 and len(missed) * 5 > len(sql):
        return [f"{len(missed)} of {len(sql)} files that seem to hold SQL gave no list query, such as {', '.join(missed[:5])}"]
    if not found and routes:
        return [f"none found in {len(files)} files, although the project has routes. It may read its data in a way the script does not know"]
    return []


def split(judge=False):
    for f in [*CUR.glob("lists-in-*.json"), *CUR.glob("lists-out-*.json"), CUR / "exits-in.json"]:
        f.unlink(missing_ok=True)
    P = Partitions()
    skip = {p["id"] for p in P.rows if p.get("depth") == "inventory-only"}
    surface = read_json(CUR / "phase-02-surface.json", {}) or {}
    route = {s.get("handler_file"): s for s in surface.get("surfaces") or []}
    egress = load_sibling("validate-egress.py")
    ignore = egress.compile_ignore(egress.load_ignore(AUDIT / "ignore.txt"))

    scoping = load_sibling("validate-collection-scoping.py")
    files = [f for f in repo_files() if scoping.is_server_code(f) or Path(f).suffix in scoping._SOURCE_EXT and P.named(f)]
    found = scoping.extract_candidates(".", files=files)
    write_json(CUR / "list-candidates.json", {"candidates": found})
    write_json(CUR / "list-search.json", blind(files, found, route))

    dismissed, by = [], defaultdict(list)
    for c in found:
        area = P.of(c["file"])
        if egress.ignored(c["file"], ignore) or NOT_SERVED.search(c["file"]) and not P.named(c["file"]) or (area and area["id"] in skip):
            dismissed.append({"candidate": f"{c['file']}:{c['line']}", "reason": "test, script or out of scope: no remote caller"})
        else:
            by[c["file"]].append(c)
    total = sum(len(v) for v in by.values())
    write_json(CUR / "list-queries.json", [{"file": f, "partition": (P.of(f) or {}).get("id"), "lines": sorted({c["line"] for c in by[f]})}
                                           for f in sorted(by)])
    # fill one agent after the other; a file with more than one agent can take is split
    parts = [(f, by[f][i:i + PER_AGENT]) for f in sorted(by if judge else ()) for i in range(0, len(by[f]), PER_AGENT)]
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
        if (P.named(c["file"]) or not NOT_SERVED.search(c["file"])) and not (area and area["id"] in skip):
            exits[c["file"]].append([c["line"], c["kind"]])
    if exits:
        write_json(CUR / "exits-in.json", exits)
    else:
        write_json(CUR / "phase-02-sinks.json", {**head(), "sinks": []})
        write_json(CUR / "phase-02-credentials.json", {**head(), "credentials": []})
    print(f"list queries: {total}, {f'for {n} agent(s)' if judge else 'listed for the reviewers'}, {len(dismissed)} dismissed as not served | "
          f"data exits: {sum(map(len, exits.values()))} in {len(exits)} files")


def quiet(rows):
    """A lead is a hint: one per place, and no rating that somebody could count as a finding."""
    out = {}
    for r in sorted(rows, key=lambda r: -RANK.get(r.get("severity"), 0)):
        first = out.setdefault((r["file"], r["line"]), r)
        if first is not r:
            first["also_rules"] = sorted({*first.get("also_rules", []), r.get("rule_family") or "?"} - {first.get("rule_family")})
    return [{**r, "severity": "INFO"} for r in out.values()]


def join():
    judged = any(CUR.glob("lists-in-*.json"))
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
    gaps += [{"what": "search for list queries", "why": why} for why in read_json(CUR / "list-search.json", [])]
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
        if first[0].endswith("collections.json"):
            if not judged:  # nobody was asked to judge them one by one, so there is nothing to reconcile
                (CUR / out).write_text("")
                continue
            if (CUR / "list-candidates.json").exists():  # what was split, not a second search
                first = [*first, "list-candidates.json"]
        where = ["--source-root", "."]
        cmd = [sys.executable, str(LIB / script), *[str(CUR / f) for f in first], str(CUR / "phase-02-surface.json"),
               str(CUR / "phase-00-profile.json"), *where, "--partition", "global", "--out", str(CUR / out)]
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
        write_jsonl(CUR / out, quiet(read_jsonl(CUR / out)[0]))
        leads += [{"file": x["file"], "line": x["line"], "rule": x.get("rule_family") or x["sources"][0].get("detail"),
                   "lead": x["title"]} for x in read_jsonl(CUR / out)[0]]
    write_json(CUR / "leads.json", leads)
    write_json(CUR / "inventory-gaps.json", gaps)
    (CUR / "phase-02.done").write_text(now() + "\n")
    print(f"{len(rows)} lists, {len(dismissed)} dismissed, {len(leads)} leads for the reviewers")
    for g in gaps:
        print(f"NOT COVERED: {g['what']}: {g['why'][:200]}")


if __name__ == "__main__":
    if sys.argv[1:] in (["split"], ["split", "--judge-lists"]):
        split("--judge-lists" in sys.argv)
    elif sys.argv[1:] == ["join"]:
        join()
    else:
        die(__doc__)
