#!/usr/bin/env python3
"""What changed since the last audit, what was found then, and what was decided.

  baseline.py snapshot                  hash every file, at the start of an audit
  baseline.py changes --mode update     compare with the last audit
  baseline.py changes --mode diff --base origin/main
  baseline.py decide --id ID-OR-ROOT-CAUSE --state accepted|deferred|false-positive
                     --reason TEXT [--owner NAME] [--until YYYY-MM-DD]
  baseline.py list                      open findings, and decisions
  baseline.py write                     save this run (finish-audit.py calls it)

`changes` compares file contents, not commits, so it survives squash merges and
rebases. It writes changes.json and known-findings.json; for a diff also
review.diff.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_common import (AUDIT, CUR, LIB, RANK, Partitions, die, file_hash, git, load_sibling,  # noqa: E402
                          norm_path, now, output_dir, own_output, parse_time, plain, file_lines, identity, read_json, read_jsonl, repo_files,
                          keep_out_of_git, reviewable, risk_score, stray_links,
                          severity, version, write_json)

FULL = AUDIT / "baseline.json"
LEGACY = "docs/security-audit-baseline.json"  # where early versions kept the committed copy
MAX_AGE_DAYS = 90
CONFIG_RX = re.compile(r"(^|/)(nginx|caddy|apache|httpd)[^/]*$|\.config\.\w+$|(^|/)config/|(^|/)Dockerfile|docker-compose|"
                       r"^\.github/workflows/|\.(tf|bicep|bicepparam)$|(^|/)(k8s|helm|deploy)/", re.I)
# What a later run needs. The committed copy leaves descriptions and attacks out: it says how to break in.
PRUNED = ("id", "fingerprint", "title", "severity", "severity_asserted", "severity_computed", "confidence", "evidence_class",
          "category", "cwe", "file", "line", "partition", "first_seen_at", "severity_history", "lifecycle", "rule_family", "line_hash", "accepted_hash", "protected_by", "also_cwe", "attacked", "root_cause")


def pruned_path():
    return Path(output_dir()) / "security-audit-baseline.json"


def decision_log(docs):
    """Every decision, oldest first. The two copies can hold different ones: a
    teammate's arrives through git, yours may only be local."""
    seen = {json.dumps(d, sort_keys=True): d for doc in docs for d in doc.get("decisions") or []}
    return sorted(seen.values(), key=lambda d: parse_time(d["at"]) or datetime.min.replace(tzinfo=timezone.utc))


def with_decisions(doc, log):
    """Apply the last decision on each finding. The log is the record; the rest follows from it."""
    last = {d["fingerprint"]: d for d in log}
    keep, out = [], list(doc.get("refuted_retained") or [])
    for f in doc.get("findings_carryover") or []:
        d = last.get(f.get("fingerprint"))
        if d and d["state"] == "false-positive":
            f = {**f, "attacked": "refuted", "dismissed_by_person": True, "refutation_scope": dismissal(d)}
            out = [x for x in out if x.get("fingerprint") != f["fingerprint"]] + [f]
            continue
        if d and d["state"] == "open":
            f.pop("lifecycle", None)
        elif d:
            f["lifecycle"] = lifecycle(d)
            f["accepted_hash"] = d.get("line_hash")
        keep.append(f)
    return {**doc, "findings_carryover": keep, "refuted_retained": out, "decisions": log}


def moved_files(base, commit):
    """{old path: new path} for files that were renamed since the baseline."""
    out = git("diff", "-M", "--diff-filter=R", "--name-status", "-z", "--end-of-options", commit, "--") if commit else None
    parts = (out or "").split("\0")
    moved = dict(zip(parts[1::3], parts[2::3]))
    cur = (read_json(CUR / "file-hashes.json", {}) or {}).get("files") or {}
    old = base.get("files") or {}
    fresh = {h: f for f, h in cur.items() if f not in old}
    moved.update({f: fresh[h] for f, h in old.items() if f not in cur and h in fresh and f not in moved})
    return {a: b for a, b in moved.items() if a not in cur}


def follow(base, commit):
    """Let findings and decisions move along with a renamed file."""
    moved = moved_files(base, commit)
    if not moved:
        return base
    new = {}
    rows = [f for k in ("findings_carryover", "refuted_retained", "closed") for f in base.get(k) or []]
    for f in rows:
        old = norm_path(f.get("file"))
        if old in moved:
            # the identity holds the path, so derive it again from the same line
            at = {**f, "file": moved[old]}
            for text in {"", *file_lines(moved[old])}:
                n = next((n for n in range(5) if identity(f, text, n) == f.get("fingerprint")), None)
                if n is not None:
                    new[f["fingerprint"]] = identity(at, text, n)
                    break
            f["file"] = moved[old]
        for s in f.get("sibling_sites") or []:
            s["file"] = moved.get(norm_path(s.get("file")), s.get("file"))
    for f in rows:
        f["fingerprint"] = new.get(f.get("fingerprint"), f.get("fingerprint"))
    due = base.get("due") or {}
    due["known"] = [new.get(x, x) for x in due.get("known") or []]
    log = base.get("decisions") or []
    base["decisions"] = log + [{**d, "fingerprint": new[d["fingerprint"]]} for d in log
                               if d["fingerprint"] in new and not any(x["fingerprint"] == new[d["fingerprint"]] for x in log)]
    return base


COMMIT = re.compile(r"[0-9a-f]{7,64}")


def tidy(doc):
    """A baseline is a file from the repository: what it calls a commit goes to git and into prompts."""
    if not isinstance(doc, dict):
        die("the baseline is not a JSON object")
    sha = lambda v: v if isinstance(v, str) and COMMIT.fullmatch(v) else None  # noqa: E731
    doc["git_head"] = sha(doc.get("git_head"))
    for s in (doc.get("due") or {}).get("shared") or []:
        if "since" in s:
            s["since"] = sha(s["since"])
    return doc


def dismissal(d):
    return f"Dismissed by {d.get('owner') or 'the maintainer'}: {d['reason']}"[:400]


def lifecycle(d):
    return {"state": "accepted", "kind": d["state"], "owner": d.get("owner"), "expiry": d.get("until"), "rationale": d["reason"][:400]}


def load(required=True, ref=None):
    """The full local baseline, or the committed one on a fresh clone. Newest wins.

    With `ref`, the committed copy is read from that commit: a pull request must
    not be able to dismiss its own findings.
    """
    paths = (pruned_path(), Path(LEGACY))
    if ref:
        docs = [read_json(FULL)] if FULL.exists() and not git("ls-files", "--", str(FULL)) else []
        for p in paths:
            text = git("show", f"{ref}:{os.path.normpath(p)}")
            if text:
                try:
                    docs.append(json.loads(text))
                except ValueError:
                    die(f"{p} at {ref[:12]} is not valid JSON")
    else:
        docs = [read_json(p) for p in (FULL, *paths) if p.exists()]
    if not docs:
        if required:
            die("no baseline: run a full audit first", 1)
        return None
    docs = [tidy(d) for d in docs]
    best = max(docs, key=lambda d: parse_time(d.get("created_at")) or datetime.min.replace(tzinfo=timezone.utc))
    # same run in both places: the full copy, listed first, has more detail
    doc = next(d for d in docs if d.get("created_at") == best.get("created_at"))
    return with_decisions(doc, decision_log(docs))


def this_run():
    return (read_json(CUR / "file-hashes.json", {}) or {}).get("run")


def previous():
    """The baseline from before this run, also when this run has already saved one."""
    ch = read_json(CUR / "changes.json", {}) or {}
    ref = ch.get("baseline_commit") if ch.get("mode") in ("diff", "fix-check") else None
    doc = load(required=False, ref=ref)
    if doc and doc.get("run") and doc["run"] == this_run():
        old = read_json(CUR / "baseline-used.json")
        return (with_decisions(old, doc["decisions"]) if old else None), doc["decisions"]
    if doc:
        doc = follow(doc, ref or doc.get("git_head"))
    return doc, (doc or {}).get("decisions") or []


def snapshot():
    keep_out_of_git()
    files = {f: file_hash(f) for f in repo_files()}
    write_json(CUR / "file-hashes.json", {"at": now(), "run": uuid.uuid4().hex, "git_head": (git("rev-parse", "HEAD") or "").strip(), "files": files})
    print(f"{len(files)} files recorded")


def is_accepted(f, at=None):
    lc = f.get("lifecycle") or {}
    until = parse_time(lc.get("expiry"))
    return lc.get("state") == "accepted" and (until is None or until > (at or datetime.now(timezone.utc)))


def compare(base):
    """-> (changed, added, removed) paths, or a reason why that is unknown."""
    cur = read_json(CUR / "file-hashes.json", required=True)["files"]
    if base.get("files"):
        old = base["files"]
        return ([f for f in cur if f in old and old[f] != cur[f]], [f for f in cur if f not in old],
                [f for f in old if f not in cur]), None
    head = base.get("git_head")
    out = git("diff", "--name-status", "--no-renames", "--ignore-submodules=none", "-z", "--end-of-options", head, "--") if head else None
    if out is None:  # a v2 baseline has no file hashes
        return None, "the baseline has no file hashes and its commit is not in this clone"
    parts = [x for x in out.split("\0") if x]
    got = {"M": [], "A": [], "D": [], "T": []}
    for st, f in zip(parts[::2], parts[1::2]):
        got.setdefault(st[0], []).append(f)
    return (got["M"] + got["T"], got["A"], got["D"]), None


def manifest_rows(base):
    """The areas of a baseline. v2 wrote them without globs, and sometimes as an object."""
    rows = (base or {}).get("partition_manifest") or []
    if isinstance(rows, dict):
        rows = rows.get("partitions") or [{"id": k, **v} for k, v in rows.items() if isinstance(v, dict)]
    out = []
    for p in rows if isinstance(rows, list) else []:
        if not isinstance(p, dict) or not p.get("id") or not (p.get("paths_included") or p.get("path")):
            continue
        root = norm_path(p.get("path") or "").strip("/")
        globs = p.get("paths_included") or (["**"] if root in ("", ".") else [root if Path(root).is_file() else f"{root}/**"])
        out.append({"kind": "dir", "depth": "full", **p, "paths_included": globs})
    return out


def is_text(path, commit):
    """Would a reviewer want to see the lines of this file, whatever .gitattributes says?"""
    if reviewable(path):
        return True
    try:
        now_ = Path(path).read_bytes() if not os.path.islink(path) else b""
    except OSError:
        now_ = b""
    old = subprocess.run(["git", "show", f"{commit}:./{path}"], capture_output=True).stdout if commit else b""
    return b"\0" not in now_ + old


def patch_of(commit, named):
    """The change as text. `*.py -diff` in .gitattributes would show "Binary files differ" instead."""
    base = ["diff", "--no-renames", "--ignore-submodules=none", "--no-ext-diff", "--no-textconv"]
    rows = [x.split("\t", 2) for x in (git(*base, "--numstat", "-z", commit, "--") or "").split("\0") if x.count("\t") >= 2]
    want = set(named)
    hidden = [f for a, _, f in rows if a == "-" and f in want and is_text(f, commit)]
    rest = [f for f in named if f not in set(hidden)]
    out = ""
    for flags, files in (([], rest), (["--text"], hidden)):
        for i in range(0, len(files), 500):
            got = git(*base, *flags, "--unified=10", commit, "--", *[f":(literal){f}" for f in files[i:i + 500]])
            if got is None:
                die("git could not produce the diff")
            out += got
    return out


def baseline_edits(commit):
    """What a change does to the committed baseline. It is not applied here, but it would be after a merge."""
    if Path(output_dir()).is_absolute():
        return None
    def says(doc):
        rows = {(f"{d.get('fingerprint')} {d.get('state')}", json.dumps(d, sort_keys=True)) for d in doc.get("decisions") or []}
        rows |= {(f"{f.get('fingerprint')} disproved", "") for f in doc.get("refuted_retained") or []}
        for f in doc.get("findings_carryover") or []:
            facts = [severity(f), (f.get("lifecycle") or {}).get("state") or "open", f.get("attacked")]
            rows.add((f"{f.get('fingerprint')} {facts[0]} {facts[1]}", json.dumps([facts, f.get("lifecycle")], sort_keys=True)))
        return rows
    out, touched = set(), False
    for path in dict.fromkeys((str(pruned_path()), LEGACY)):
        if not git("diff", "--name-only", commit, "--", path):
            continue
        touched = True
        old, new = says(json.loads(git("show", f"{commit}:./{path}") or "{}")), says(read_json(path, {}) or {})
        still = {name.split()[0] for name, _ in new}
        out |= {name for name, _ in new - old} | {f"{name} removed" for name, _ in old - new if name.split()[0] not in still}
    return sorted(out) if touched else None


def changes(mode, base_ref):
    base = load() if mode == "update" else None
    if not (CUR / "file-hashes.json").exists():
        snapshot()
    full_needed, doc = [], {"mode": mode, "generated_at": now()}
    if mode in ("diff", "fix-check"):
        if not base_ref:
            die("--base is needed, for example --base origin/main")
        if str(base_ref).startswith("-") or git("rev-parse", "--verify", "--quiet", f"{base_ref}^{{commit}}") is None:
            die(f"unknown commit or branch: {base_ref}")
        mb = (git("merge-base", base_ref, "HEAD") or "").strip()
        if not mb:
            die(f"no common history with {base_ref}; fetch more commits (fetch-depth: 0)")
        own = git("diff", "--name-only", "--diff-filter=d", "-z", mb, "HEAD", "--", f":(icase){AUDIT}")
        if own is None or own:
            die(f"this change edits the audit's own settings or state ({(own or 'unknown').split(chr(0))[0]}), so it could pass its own check. "
                f"A person has to look at that part; bring it in separately")
        names = [x for x in (git("diff", "--name-status", "--no-renames", "--ignore-submodules=none", "-z", mb, "--") or "").split("\0") if x]
        pairs = list(zip(names[::2], names[1::2]))
        # files not committed yet are part of the change too
        fresh = [f for f in (git("ls-files", "-z", "--others", "--exclude-standard") or "").split("\0")
                 if f]
        delta = ([f for s, f in pairs if s[0] in "MT"], [f for s, f in pairs if s[0] == "A"] + fresh,
                 [f for s, f in pairs if s[0] == "D"])
        delta = tuple([f for f in x if not own_output(f)] for x in delta)
        named = [f for x in delta for f in x if f not in fresh]
        patch = patch_of(mb, named) if named else ""
        for f in fresh:
            if own_output(f):
                continue
            r = subprocess.run(["git", "diff", "--no-index", "--no-ext-diff", "--no-textconv",
                                *(["--text"] if is_text(f, None) else []), "--", "/dev/null", f],
                               capture_output=True, text=True, encoding="utf-8", errors="replace")
            patch += r.stdout
        (CUR / "review.diff").write_text(patch, encoding="utf-8")
        doc["baseline_commit"] = mb
        doc["baseline_edits"] = baseline_edits(mb)
        base = load(required=False, ref=mb)
    else:
        delta, why = compare(base)
        if why:
            full_needed.append(why)
            delta = ([], [], [])
        doc["baseline_commit"] = base.get("git_head")
        age = datetime.now(timezone.utc) - (parse_time(base.get("created_at")) or datetime.now(timezone.utc))
        last_full = parse_time(base.get("last_full_audit") or base.get("created_at"))
        if last_full and datetime.now(timezone.utc) - last_full > timedelta(days=MAX_AGE_DAYS):
            doc["advice"] = f"the last full audit was {(datetime.now(timezone.utc) - last_full).days} days ago"
        doc["baseline_age_days"] = age.days
    if base:
        base = follow(base, doc["baseline_commit"])
    stray = set(stray_links())
    changed, added, removed = ([norm_path(f) for f in x if f not in stray] for x in delta)

    if not (CUR / "partitions.json").exists():
        rows = manifest_rows(base)
        if not rows:
            die("write partitions.json first (phase 1); the baseline does not carry one")
        write_json(CUR / "partitions.json", {"schema_version": 2, "skill_version": version(), "audit_id": "from-baseline",
                                             "generated_at": now(), "notes": ["copied from the baseline"], "partitions": rows,
                                             "deep_dive_budget": {"top_n": max(1, len(rows)), "full_depth_count": len(rows),
                                                                  "inventory_only_count": 0}})
    P = Partitions()
    ext = tuple(load_sibling("validate-partition-coverage.py")._SOURCE_EXT)
    source = [f for f in read_json(CUR / "file-hashes.json")["files"] if f.endswith(ext)]
    touched_source = [f for f in changed + added if f.endswith(ext)]
    if mode == "update" and source and len(touched_source) > 0.4 * len(source):
        full_needed.append(f"{len(touched_source)} of {len(source)} source files changed")
    homeless = [f for f in touched_source if P.of(f) is None]
    keys = {k["path"]: k for k in (base or {}).get("keystone_files") or []}
    for k in (read_json(AUDIT / "cache/keystone-files.json", {}) or {}).get("keystone_files") or []:
        keys.setdefault(k["path"], k)
    touched = set(changed) | set(added) | set(removed)
    shared = [{"path": f, "used_by": keys[f].get("partitions") or [], "removed": f in set(removed)}
              for f in sorted(touched) if f in keys and f.endswith(ext)]
    due = (base or {}).get("due") or {} if mode == "update" else {}
    have = {s["path"] for s in shared}
    shared += [{**s, "removed": not Path(s["path"]).exists()} for s in due.get("shared") or [] if s["path"] not in have]
    areas = {P.of(f)["id"] for f in touched if P.of(f)}

    known, twice = [], shared_ids(base)
    for f in (base or {}).get("findings_carryover") or []:
        if f.get("evidence_class") in ("heuristic_inventory", "governance") or f.get("category") == "methodology":
            continue
        places = {norm_path(f.get("file"))} | {norm_path(s.get("file")) for s in f.get("sibling_sites") or []}
        guard = f.get("protected_by") or ""  # a flaw behind a control is looked at again when that control changes
        places |= {t for t in touched if t in guard}
        moved = P.of(f.get("file"))
        accepted = is_accepted(f)
        was_accepted = (f.get("lifecycle") or {}).get("state") == "accepted"
        row = {k: f[k] for k in ("id", "fingerprint", "title", "description", "severity", "category", "cwe", "file", "line",
                                 "suggested_fix", "sibling_sites", "verification_probe", "protected_by") if f.get(k) is not None}
        row["id"] = known_id(f, twice)
        row["partition"] = moved["id"] if moved else f.get("partition")
        row["decision"] = (f.get("lifecycle") or {}) if accepted else None
        if mode == "fix-check":
            row["recheck"] = not accepted and bool(places & touched)
        else:
            row["recheck"] = bool(places & touched) or (was_accepted and not accepted) or (
                mode == "update" and not accepted and row["partition"] in areas) or f["fingerprint"] in (due.get("known") or [])
        known.append(row)
    for f in (base or {}).get("refuted_retained") or []:
        place = P.of(f.get("file"))
        if place and place["id"] in areas:
            known.append({"id": f.get("id"), "title": f.get("title"), "file": f.get("file"), "line": f.get("line"),
                          "partition": place["id"], "category": f.get("category"), "status": "disproved earlier",
                          "why": f.get("refutation_scope"), "recheck": False})
    doc.update(changed=changed, added=added, removed=removed, areas=sorted(areas), without_area=homeless, shared_controls=shared,
               config_changed=[f for f in sorted(touched) if CONFIG_RX.search(f)], tasks_due=due.get("tasks") or [],
               not_reviewed_last_time=[a for a in (base or {}).get("not_reviewed") or [] if a in P.ids()] if mode == "update" else [],
               full_audit_needed=full_needed)
    write_json(CUR / "changes.json", doc)
    write_json(CUR / "known-findings.json", {"findings": known})
    print(f"{len(changed)} changed, {len(added)} new, {len(removed)} removed files in {len(areas)} areas | "
          f"{len(shared)} shared controls | {sum(bool(k['recheck']) for k in known)} of {len(known)} known findings to recheck")
    if doc.get("baseline_edits") is not None:
        print(f"note: this change edits the committed baseline, with {len(doc['baseline_edits'])} changes to findings or decisions. They do not count here, "
              f"but they will after a merge: a person should confirm them")
    if doc.get("advice"):
        print(f"note: {doc['advice']}; consider a full audit")
    if homeless:
        print("new source files belong to no area, add them to partitions.json and run this again:\n  " + "\n  ".join(homeless[:20]))
    if full_needed:
        print("A full audit is needed: " + "; ".join(full_needed))
    return 1 if homeless or full_needed else 0


def shared_ids(base):
    """Ids that name more than one finding, and so cannot name either."""
    n = Counter(f.get("id") for f in (base or {}).get("findings_carryover") or [])
    return {i for i, c in n.items() if c > 1}


def known_id(f, twice):
    return f["fingerprint"] if not f.get("id") or f["id"] in twice else f["id"]


def known_for_full():
    """Before a full audit with a baseline: every open finding is rechecked."""
    base = load(required=False)
    if not base:
        return
    base = follow(base, base.get("git_head"))
    P = Partitions()
    out, twice = [], shared_ids(base)
    for f in base.get("findings_carryover") or []:
        if f.get("evidence_class") in ("heuristic_inventory", "governance") or f.get("category") == "methodology":
            continue
        area = P.of(f.get("file"))
        row = {k: f[k] for k in ("id", "fingerprint", "title", "description", "severity", "category", "cwe", "file", "line") if k in f}
        row["id"] = known_id(f, twice)
        out.append({**row, "partition": area["id"] if area else f.get("partition"), "recheck": True,
                    "decision": f.get("lifecycle") if is_accepted(f) else None})
    write_json(CUR / "known-findings.json", {"findings": out})
    print(f"{len(out)} known findings to recheck")


def save(doc):
    """Write both copies, through the credential gate."""
    small = {k: v for k, v in doc.items() if k not in ("refuted_retained", "closed", "config")}
    small["config"] = {}
    small["root_causes"] = [{k: x[k] for k in ("id", "title", "today", "without_guardrail", "fix") if x.get(k)} for x in doc.get("root_causes") or []]
    # enough to say "back again" on another clone
    small["closed"] = [{k: f[k] for k in ("fingerprint", "id", "file", "cwe", "category", "title", "first_seen_at") if f.get(k)}
                       for f in doc.get("closed") or []]
    small["findings_carryover"] = [{k: f[k] for k in PRUNED if f.get(k) is not None} for f in doc["findings_carryover"]]
    small["surface"] = [{k: s.get(k) for k in ("id", "registration_file", "handler_file", "handler_hash")} for s in doc["surface"]]
    # names and hashes of files that are not in git stay on this machine
    have = set((git("ls-files", "-z") or "").split("\0"))
    small["files"] = {f: h for f, h in (doc.get("files") or {}).items() if f in have}
    # A person's "false positive" must survive a fresh clone, or it comes back.
    small["refuted_retained"] = [{k: f[k] for k in (*PRUNED, "refutation_scope") if f.get(k) is not None}
                                 for f in doc.get("refuted_retained") or [] if f.get("dismissed_by_person")]
    # checked before either replaces the last good copy
    full, pending = CUR / "baseline-full.json", CUR / "security-audit-baseline.json"
    write_json(full, doc)
    write_json(pending, small)
    r = subprocess.run([sys.executable, str(LIB / "verify-deliverable.py"), "--redact", "--json-report",
                        str(CUR / "baseline-gate.json"), str(full), str(pending)], capture_output=True, text=True)
    if r.returncode not in (0, 3):
        die(f"the credential check on the baseline could not run: {r.stderr[-300:]}", 1)
    if r.returncode == 3:
        print("WARNING: a credential was removed from the baseline. The audit wrote it; see baseline-gate.json")
    os.replace(full, FULL)
    write_json(pruned_path(), read_json(pending))


def write():
    # An unexplained downgrade must not save itself as the new truth. Overdue or
    # badly accepted findings are carried as they are, so they cannot hide here.
    gov = read_jsonl(CUR / "phase-07-governance.jsonl")[0] if (CUR / "phase-07-governance.jsonl").exists() else []
    if not (CUR / "phase-07.done").exists():
        die("finish-audit.py has not finished", 1)
    ratchet = [g for g in gov if str(g["sources"][0].get("detail")).endswith("R4")]
    if ratchet:
        die("no baseline is written: a serious finding was lowered or vanished without a reason: "
            + "; ".join(g["title"] for g in ratchet), 1)
    plan = read_json(CUR / "agent-plan.json", {"mode": "full"})
    if plan["mode"] in ("diff", "fix-check"):
        die("a diff or fix check does not replace the baseline", 1)
    if plan.get("scope") or plan.get("only_categories"):
        die("an audit of one path or some categories does not replace the baseline", 1)
    snap = read_json(CUR / "file-hashes.json", required=True)
    old = load(required=False) or {}
    if old and old.get("run") != snap.get("run"):
        old = follow(old, old.get("git_head"))
    prev = {f.get("fingerprint"): f for f in old.get("findings_carryover") or []}
    prof = read_json(CUR / "phase-00-profile.json", {}) or {}
    rows, _ = read_jsonl(CUR / "phase-07-findings-computed.jsonl")
    gaps = read_json(CUR / "coverage-gaps.json", {"gaps": []})
    log = list(old.get("decisions") or [])
    late = {d["fingerprint"]: d for d in log if d["at"] > str(gaps.get("at") or "")}  # decided since the findings were joined
    last = {d["fingerprint"]: d["state"] for d in log}
    carry, disputed, closed = [], [], []
    for r in rows:
        if r.get("annexed_to") or r.get("evidence_class") == "heuristic_inventory" or r.get("skill_self_leak"):
            continue
        f = dict(r)
        f["severity"] = severity(r)
        p = prev.get(r.get("fingerprint")) or {}
        f["first_seen_at"] = p.get("first_seen_at") or r.get("first_seen_at") or (old.get("created_at") if p else None) or now()
        d = late.get(f["fingerprint"])
        if d and d["state"] == "false-positive":
            f.update(attacked="refuted", dismissed_by_person=True, refutation_scope=dismissal(d))
        elif d and d["state"] != "open":
            f["lifecycle"] = lifecycle(d)
        elif last.get(f["fingerprint"], "open") != "open" and r.get("run_status") in ("reopened", "closed"):
            # without this the old decision would come back with the next audit
            log.append({"fingerprint": f["fingerprint"], "state": "open", "reason": r["run_status"], "at": exact_now()})
        r = f
        if r.get("run_status") == "closed":
            closed.append(f)
        elif r.get("attacked") == "refuted":
            disputed.append(f)
        elif r.get("evidence_class") != "governance" and r.get("category") != "methodology":
            carry.append(f)
    carry_fps = {f["fingerprint"] for f in carry}
    missed = set(gaps.get("areas") or [])
    P = Partitions()
    if plan["mode"] == "update":  # areas nobody was due to review keep their earlier debt
        planned = {a for g in plan["agents"] for a in g["areas"]}
        missed |= {a for a in old.get("not_reviewed") or [] if a not in planned and a in P.ids()}
    keys = read_json(AUDIT / "cache/keystone-files.json", {}) or {}
    keystones = [{"path": k["path"], "reason_count": max(1, len(k.get("reasons") or [])), "partitions": k.get("partitions") or []}
                 for k in keys.get("keystone_files") or []] or old.get("keystone_files") or []
    surface = (read_json(CUR / "phase-02-surface.json", {}) or {}).get("surfaces")
    surface = [{"id": s["id"], "registration_file": s.get("registration_file") or s.get("handler_file") or "",
                "handler_file": s.get("handler_file") or "", "handler_hash": s.get("handler_hash"),
                "auth_required": s.get("auth_required", "unknown"), "trust_zone": s.get("trust_zone") or "unknown"}
               for s in surface] if surface is not None else old.get("surface") or []
    scanners = (read_json(CUR / "phase-04-scanners/summary.json", {}) or {}).get("scanners") or []
    created = now()
    doc = {
        "schema_version": 2, "audit_id": prof.get("audit_id") or old.get("audit_id") or created, "skill_version": version(),
        "reads_named_folders": True,  # 3.0.0 skipped mock/ and the like even when an area named them
       
        "git_head": snap.get("git_head") or "", "git_branch": (git("rev-parse", "--abbrev-ref", "HEAD") or "").strip(),
        "created_at": created, "mode": plan["mode"], "run": snap.get("run"), "decisions": log, "due": gaps.get("due") or {},
        "last_full_audit": created if plan["mode"] == "full" and not missed else old.get("last_full_audit") or old.get("created_at") or created,
        "repo_topology": {"kind": (prof.get("topology") or {}).get("kind", "unknown") if isinstance(prof.get("topology"), dict) else "unknown",
                          "partitions": P.ids()},
        "partition_manifest": [{"kind": "dir", **{k: v for k, v in p.items() if k != "risk"}, "risk_score": risk_score(p)} for p in P.rows],
        "surface": surface, "keystone_files": keystones, "config": {},
        "findings_carryover": carry,
        "root_causes": [x for x in read_json(CUR / "root-causes.json", []) if not x.get("auto") and x["id"] in {f.get("root_cause") for f in carry}],
        "refuted_retained": disputed + [f for f in old.get("refuted_retained") or []
                                        if f.get("fingerprint") not in {d["fingerprint"] for d in disputed} | carry_fps],
        "closed": [f for f in old.get("closed") or [] if f.get("fingerprint") not in carry_fps | {c["fingerprint"] for c in closed}] + closed,
        "scanner_versions": {s["name"]: s["status"] for s in scanners}, "methodology_coverage": {},
        "ignored": [x.strip() for x in (AUDIT / "ignore.txt").read_text().splitlines() if x.strip() and x[0] != "#"]
        if (AUDIT / "ignore.txt").exists() else [],
        "not_reviewed": sorted(missed), "files": snap["files"],
    }
    for k in ("github_tracking",):
        if old.get(k):
            doc[k] = old[k]
    save(doc)
    (CUR / "phase-08.done").write_text(created + "\n")
    print(f"baseline: {len(carry)} open or accepted findings, {len(closed)} closed, {len(doc['refuted_retained'])} disputed"
          + (f" | due again next time: {', '.join(sorted(missed))}" if missed else ""))


def exact_now():
    return datetime.now(timezone.utc).isoformat()


def find(doc, key):
    """One finding, or all open findings of a root cause."""
    hits = [f for f in doc["findings_carryover"] if key in (f.get("id"), f.get("fingerprint"))]
    if str(key).startswith("RC-"):
        hits = [f for f in doc["findings_carryover"] if f.get("root_cause") == key and not is_accepted(f)]
    if not hits or len(hits) > 1 and not str(key).startswith("RC-"):
        die(f"{len(hits)} open findings match {key!r}; see baseline.py list", 1)
    return hits


def decide(a):
    doc = load()
    hits = find(doc, a.id)
    if a.state != "false-positive":
        until = a.until
        if any(RANK[severity(f)] >= RANK["HIGH"] for f in hits) and not (a.owner and until):
            die("a HIGH or CRITICAL finding needs --owner and --until", 1)
        if until and (parse_time(until) is None or parse_time(until) <= datetime.now(timezone.utc)):
            die("--until must be a date in the future, as YYYY-MM-DD", 1)
    log = doc["decisions"] + [{"fingerprint": f["fingerprint"], "state": a.state, "reason": a.reason[:400], "owner": a.owner,
                               "line_hash": f.get("line_hash"),
                               "until": a.until if a.state != "false-positive" else None, "at": exact_now()} for f in hits]
    save(with_decisions(doc, log))
    for f in hits:
        print(f"{f.get('id') or f['fingerprint']}: {a.state}" + (f" until {a.until}" if a.until else ""))


def show():
    doc = load()
    twice = shared_ids(doc)
    for f in sorted(doc["findings_carryover"], key=lambda f: -RANK[severity(f)]):
        lc = f.get("lifecycle") or {}
        tag = f"{lc.get('kind') or 'accepted'} until {lc.get('expiry') or 'further notice'}" if is_accepted(f) else "open"
        print(f"{severity(f):<8} {tag:<30} {f.get('root_cause') or '-':<12} {known_id(f, twice)}  {plain(f['file'])}:{f.get('line')}  {plain(f['title'])[:80]}")
    print(dict(Counter(severity(f) for f in doc["findings_carryover"] if not is_accepted(f))), "open")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n in ("snapshot", "write", "list", "known"):
        sub.add_parser(n)
    c = sub.add_parser("changes")
    c.add_argument("--mode", choices=["update", "diff", "fix-check"], required=True)
    c.add_argument("--base")
    d = sub.add_parser("decide")
    d.add_argument("--id", required=True)
    d.add_argument("--state", choices=["accepted", "deferred", "false-positive"], required=True)
    d.add_argument("--reason", required=True)
    d.add_argument("--owner")
    d.add_argument("--until")
    a = ap.parse_args()
    CUR.mkdir(parents=True, exist_ok=True)
    if a.cmd == "changes":
        return changes(a.mode, a.base)
    {"snapshot": snapshot, "write": write, "list": show, "known": known_for_full, "decide": lambda: decide(a)}[a.cmd]()
    return 0


if __name__ == "__main__":
    sys.exit(main())
