#!/usr/bin/env python3
"""Join every agent's output with the last audit, and list what was not covered.

Reads the plan, phase-05 and phase-06 files, scanner-findings.jsonl, verdicts,
statuses of known findings, and the baseline. Writes:
  phase-07-findings-annexed.jsonl   every row, one per flaw
  root-causes.json                  what is behind them, the first to fix first
  coverage-gaps.json                what nobody reviewed, and why
  possible-duplicates.json          pairs for the lead to judge

Two optional files let the lead decide things a script should not guess:
  duplicates.json    [{"keep": id, "drop": [ids], "why": "..."}]
  extra-gaps.json    [{"what": "...", "why": "...", "areas": ["..."]}]

Exit 3: some files are missing or invalid and can still be repaired. Send them
back to their agent, or rerun with --final to record them as gaps.
"""
import argparse
import hashlib
import os
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_common import (AUDIT, VERDICTS, CUR, LIB, RANK, SCALE, SEVERITIES, Partitions, file_lines, fingerprint, git, identity, is_protected, line_hash, load_sibling,  # noqa: E402
                          norm_path, now, read_json, read_jsonl, read_loose, write_json, write_jsonl, stray_links, tracked)

TEXTS = ("description", "suggested_fix", "sibling_pattern", "notes", "protected_by", "refutation_scope", "impact", "rule_family")
# what a checker, a person or a script decides, and never the one who reports the finding
NOT_THEIRS = ("limits", "limits_searched", "root_cause", "severity_history", "severity_asserted", "severity_computed", "escalation_rules", "lifecycle",
              "dismissed_by_person", "first_seen_at", "annexed_to")
NEEDED = ("id", "severity", "category", "partition", "file", "line", "cwe", "title")
composer = load_sibling("compose-attack-paths.py")
baseline = load_sibling("baseline.py")


def same_code(f, line=None):
    """Is the code that was accepted still there? With a reported line, it must be close to that line."""
    want, lines = f.get("accepted_hash") or f.get("line_hash"), file_lines(f.get("file"))
    if want:
        hits = [n for n, text in enumerate(lines, 1) if line_hash(text) == want]
    else:  # accepted before line hashes were kept
        hits = [n for n, text in enumerate(lines, 1) if any(f.get("fingerprint") == identity(f, text, k) for k in range(5))]
    return any(line is None or abs(n - line) <= 2 for n in hits)


def same_file(base, f):
    """Is the whole file as it was? The control in front of a flaw mostly sits on another line."""
    now_ = ((read_json(CUR / "file-hashes.json", {}) or {}).get("files") or {}).get(f.get("file"))
    return now_ is not None and now_ == (base.get("files") or {}).get(f.get("file"))


def hash_at(row, line=None):
    lines, n = file_lines(row.get("file")), line or row.get("line") or 0
    return line_hash(lines[n - 1]) if 0 < n <= len(lines) else None



class Merge:
    def __init__(self):
        self.gaps, self.areas, self.repair = [], set(), []
        self.loose, self.renamed = {}, {}
        self.due = {"known": [], "shared": [], "tasks": []}  # unfinished work that belongs to no single area
        self.base, self.decisions = baseline.previous()
        self.same = {}
        self.rated = set()  # findings a checker gave a rating of their own
        self.joined = {}  # root causes that were joined into another: old id -> new id
        self.heard = set()  # findings that a verdict of this run was applied to
        self.run = (read_json(CUR / "phase-00-profile.json", {}) or {}).get("audit_id") or now()
        self.head = (git("rev-parse", "HEAD") or "").strip()
        self.plan = read_json(CUR / "agent-plan.json", required=True)

    def gap(self, what, why, areas=()):
        self.gaps.append({"what": what, "why": why, "areas": sorted(areas)})

    def said(self, path, kind=list):
        """What an agent wrote. A broken file goes back to it, and is a gap when that does not help."""
        if path not in self.loose:
            self.loose[path], wrong = read_loose(path, kind)
            if wrong:
                self.repair.append(f"{path.name}: {wrong}")
                self.gap(f"output {path.name}", f"it could not be used, or not all of it: {wrong}")
        return self.loose[path]

    def verdict_files(self):
        """[(file, its usable entries)]"""
        out = []
        for f in [*sorted(CUR.glob("verdicts-*.json")), CUR / "lead-verdicts.json"]:
            good = []
            for v in self.said(f):
                sev, a = (str(v.get(k) or "").strip() for k in ("proposed_severity", "attacked"))
                v = {**v, "proposed_severity": sev.upper(), "attacked": a.lower()}
                if isinstance(v.get("id"), str) and (sev.lower() in SCALE and str(v.get("why") or "").strip()
                                                     if v["id"].startswith("RC-") else v["attacked"] in VERDICTS):
                    good.append(v)
            out.append((f, good))
        return out

    @staticmethod
    def unproven(v, had):
        """What is missing before a rating of medium or worse counts as earned, or None. Without a new rating the old one stays: `had`."""
        rating = v["proposed_severity"] if v["proposed_severity"].lower() in SCALE else had.get(v["id"])
        if v["id"].startswith("RC-") or v["attacked"] not in ("confirmed", "partial") or RANK.get(rating, 0) < RANK["MEDIUM"]:
            return None
        limits = v.get("limits")
        if not isinstance(limits, list) or any(not isinstance(x, dict) or not str(x.get("what") or "").strip() for x in limits):
            return "no list `limits` of what makes the attack harder"
        if not limits and not str(v.get("searched") or "").strip():
            return "`limits` is empty and `searched` does not say where it looked"
        for x in limits:
            place = str(x.get("at") or "").strip().strip("`").removeprefix(os.getcwd() + "/")[:1000]
            at = re.match(r"([^\n]+?):L?(\d{1,9})(?!\d)(?::\d{1,9}(?!\d))?(?:\s?[-\u2013]\s?L?(\d{1,9})(?!\d))?", place)  # a.ts:3, a.ts:3:5, a.ts:3-9
            file = at[1] if at else ""
            lines = file_lines(file) if file and not Path(file).is_absolute() and ".." not in Path(file).parts else []
            if not at or not 0 < int(at[2]) <= len(lines):
                return f"no such place: {str(x.get('at'))[:80]!r}"
            said = re.sub(r"\A```\w*\n", "", str(x.get("code") or "").strip()).strip("`").strip()
            said = re.sub(r"\n\s*\n", "\n", said)
            n, more = int(at[2]), said.count("\n")
            end = min(max(n, int(at[3] or n)), n + 100)
            near = [x for x in lines[:n - 1] if x][-5 - more:] + lines[n - 1:end] + [x for x in lines[end:] if x][:5 + more]  # a few lines off is fine
            text, pos = re.sub(r"\s+", "", "".join(near)), 0
            for part in re.split(r"\.\.\.|\u2026", re.sub(r"\s+", "", said)):  # what was left out of a quote
                pos = text.find(part, pos) + len(part) if pos >= 0 and part in text[pos:] else -1
            if pos < 0:
                return f"this is not what {str(x['at'])[:80]} says: {' '.join(str(x['code']).split())[:80]!r}"
        return None

    def groups(self):
        """The entries of the sorting agents, in their order. Broken parts of an entry are left out."""
        out = []
        for f in sorted(CUR.glob("groups-*.json"), key=lambda f: int(re.sub(r"\D", "", f.stem) or 0)):
            agent = f"group-{f.stem.removeprefix('groups-')}"

            def names(xs):  # its own findings can have got another id, because an earlier audit used that one
                return [self.renamed.get((agent, i), i) for i in xs if isinstance(i, str)] if isinstance(xs, list) else []

            for x in self.said(f):
                rid = x.get("id") if isinstance(x.get("id"), str) else None
                title = " ".join(x["title"].split())[:160] if isinstance(x.get("title"), str) else ""
                if rid or title:
                    rep = x.get("repeats") if isinstance(x.get("repeats"), dict) else {}
                    out.append({**x, "id": rid, "title": title, "ids": names(x.get("ids")),
                                "repeats": {names([k])[0]: names(v) for k, v in rep.items()}})
        return out

    # --- did every agent deliver? ---------------------------------------
    def check_outputs(self):
        planned, done = defaultdict(set), set()
        for a in self.plan["agents"]:
            missing = []
            for o in a["outputs"]:
                path = CUR / o
                ok = path.exists()
                if o.startswith("phase-05-") and o.endswith(".jsonl"):
                    ok = ok and path.with_suffix(".done").exists()
                    pair = next(((ar, c) for ar in a["areas"] for c in a["categories"]
                                 if o == f"phase-05-{c}-{ar}{a['suffix']}.jsonl"), None)
                    if pair:
                        planned[pair].add(a["id"])
                        if ok:
                            done.add(pair)
                if not ok:
                    missing.append(o)
            if missing and a["stage"] == "deep-dive" and (self.plan["mode"] in ("diff", "fix-check") or re.match(r"(read|sweep)-\d", a["id"])):
                self.areas |= set(a["areas"])
            if missing and a["stage"] == "config":
                self.due["tasks"].append(a["id"])
            if missing and a["id"] == "shared-controls":
                ch = read_json(CUR / "changes.json", {}) or {}
                self.due["shared"] = [{"path": s["path"], "used_by": s["used_by"], "since": s.get("since") or ch.get("baseline_commit")}
                                      for s in ch.get("shared_controls") or []]
            if missing:
                self.repair.append(f"{a['id']}: no finished {', '.join(missing[:4])}" + (" ..." if len(missing) > 4 else ""))
                self.gap(f"agent {a['id']} ({', '.join(a['areas'])[:80] or a['stage']})",
                         f"it did not finish {len(missing)} of {len(a['outputs'])} outputs: {', '.join(missing[:6])}", a["areas"])
        for f in sorted(CUR.glob("sweep-in-*.json")):
            n = f.stem.removeprefix("sweep-in-")
            out = self.said(CUR / f"sweep-out-{n}.json", dict) if any(a["id"] == f"sweep-{n}" for a in self.plan["agents"]) else None
            if out is None:
                continue
            out = {norm_path(k): v if isinstance(v, dict) else {} for k, v in out.items()}
            left = [f"{x['file']}:{line}" for x in read_json(f) for line, _ in x["units"] if str(line) not in out.get(x["file"], {})]
            if left:
                self.repair.append(f"sweep-{n}: {len(left)} functions have no answer in sweep-out-{n}.json: {', '.join(left[:5])}")
                self.gap(f"function-by-function pass sweep-{n}", f"no answer for {len(left)} functions, such as {', '.join(left[:8])}")
        for f in sorted(CUR.glob("inspect-in-*.json")):
            n, asked = f.stem.removeprefix("inspect-in-"), read_json(f)
            out = {norm_path(k) for k in self.said(CUR / f"inspect-out-{n}.json", dict)}
            left = sorted({f"{norm_path(x['file'])}:{x['line']}" for x in asked["functions"] + asked["unsure"]} - out)
            if left:
                self.repair.append(f"inspect-{n}: {len(left)} places have no answer in inspect-out-{n}.json: {', '.join(left[:5])}")
                self.gap(f"second look inspect-{n}", f"no answer for {len(left)} places, such as {', '.join(left[:8])}")
        told = {i for x in self.groups() for i in x["ids"]} | {
            i for x in self.groups() for best, same in x["repeats"].items() for i in [best, *same]}
        for f in sorted(CUR.glob("group-in-*.json")):
            left = [r["id"] for r in read_json(f)["candidates"] if r["id"] not in told]
            if left:
                n = f.stem.removeprefix("group-in-")
                self.repair.append(f"group-{n}: {len(left)} findings are in no entry of groups-{n}.json: {', '.join(left[:5])}")
                self.gap(f"sorting, group-{n}", f"{len(left)} findings have no root cause, such as {', '.join(left[:8])}; each stands on its own")
        told = {v["id"] for _, entries in self.verdict_files() for v in entries}
        for f in sorted(CUR.glob("prove-in-*.json")):
            n, asked = f.stem.removeprefix("prove-in-"), read_json(f)
            roots = [x["id"] for x in asked["root_causes"] if x["id"] not in told and not x.get("auto")]
            left = [r["id"] for r in asked["candidates"] if r["id"] not in told]
            if roots:
                self.repair.append(f"prove-{n}: {len(roots)} root causes have no entry in verdicts-{n}.json with a rating and a `why`: {', '.join(roots[:5])}")
            if left:
                self.repair.append(f"prove-{n}: {len(left)} findings have no verdict in verdicts-{n}.json that is one of {', '.join(VERDICTS)}: {', '.join(left[:5])}")
                self.gap(f"checking, prove-{n}", f"no verdict on {len(left)} findings, such as {', '.join(left[:8])}; they stay, unchecked")
        had = {r["id"]: r.get("severity") for f in CUR.glob("prove-in-*.json") for x in read_json(f)["root_causes"] for r in x["findings"]}
        for f, entries in self.verdict_files():
            bad = [(v["id"], why) for v in entries if (why := self.unproven(v, had))] if f.name.startswith("verdicts") else []
            if bad:  # the finding and its verdict stay either way
                self.repair.append(f"prove-{f.stem.removeprefix('verdicts-')}: {len(bad)} ratings of MEDIUM or above in {f.name} are not backed: "
                                   + "; ".join(f"{i}: {why}" for i, why in bad[:5]))
                self.gap(f"ratings in {f.name}", f"{len(bad)} are not backed by a complete list of what limits the attack, such as "
                         f"{', '.join(i for i, _ in bad[:8])}. They may be too high")
        never = defaultdict(list)
        for (area, cat) in planned:
            if (area, cat) not in done:
                never[area].append(cat)
        self.areas |= set(never)
        for area, cats in sorted(never.items()):
            self.gap(f"area {area}", f"nobody finished: {', '.join(sorted(cats))}", [area])
        for p in read_json(CUR / "partitions.json", {"partitions": []})["partitions"]:
            if p.get("depth") == "inventory-only":
                self.gap(f"area {p['id']}", "read like the rest, but no specialists went through it")

    # --- read -------------------------------------------------------------
    def load(self):
        rows = []
        files = sorted(CUR.glob("phase-05-*.jsonl")) + [CUR / "phase-06-linddun.jsonl", CUR / "scanner-findings.jsonl"]
        for f in files:
            if not f.exists() or not f.stat().st_size:
                continue
            got, problems = read_jsonl(f)
            plain = f.name.startswith(("phase-05-read-", "phase-05-group-"))
            if plain:  # these agents report the flaw only; the bookkeeping fields are filled in here
                got = self.complete(got, f.stem.removeprefix("phase-05-"))
                if not problems:
                    write_jsonl(f, got)
            r = subprocess.run([sys.executable, str(LIB / "validate-findings.py"), "--schema", str(LIB / "finding-schema.json"),
                                *([] if plain else [
                                    "--require-capabilities", "auth,idor,token_scope,collection_scope"]),
                                "--require-evidence-discipline", str(f)],
                               capture_output=True, text=True)
            if r.returncode or problems:
                why = "; ".join(problems[:2]) or re.sub(r"\s+", " ", (r.stdout + r.stderr))[-300:]
                self.repair.append(f"{f.name}: invalid: {why}")
                self.gap(f"output {f.name}", f"some rows are invalid, read them by hand: {why}"[:400])
            for r in got:
                r["_from"], r["found_by"] = f.name, [self.finder(f.name)]
            rows += self.usable(got, f.name)
        cfg = self.said(CUR / "phase-06-config.json", dict).get("findings")
        rows += self.usable([{**r, "found_by": ["config"]} for r in cfg if isinstance(r, dict)] if isinstance(cfg, list) else [], "phase-06-config.json")
        for r in rows:
            r["file"] = norm_path(r["file"])
            r.pop("fingerprint", None)  # identity is computed here, never by an agent
            r.setdefault("evidence_class", "agent_judgement")
            r.setdefault("confidence", "LIKELY")
            r.setdefault("owasp_ids", [])
            r.setdefault("sources", [{"kind": "manual"}])
            r.setdefault("description", r["title"])
            r["run_status"], r["line_hash"] = "new", hash_at(r)
        leads = []
        for name in ("phase-06-egress.jsonl", "phase-06-collections.jsonl"):
            if (CUR / name).exists():
                leads += read_jsonl(CUR / name)[0]
        for r in leads:  # a lead has no severity and cannot raise anything else's
            r["severity_asserted"], r["severity"] = r["severity"], "INFO"
            r["evidence_class"], r["run_status"] = "heuristic_inventory", "new"
            r.pop("postconditions", None), r.pop("preconditions", None)
            r["file"] = norm_path(r["file"])
        # an agent numbers from 1 again and can hit the id of a known finding
        ids = {i for f in (self.base or {}).get("findings_carryover") or [] for i in (f.get("id"), *(f.get("aliases") or [])) if i}
        for r in rows + leads:
            name, n = r["id"], 2
            while r["id"] in ids:
                r["id"], n = f"{name}-{n}", n + 1
                self.renamed[(name.split(":")[0], name)] = r["id"]
            ids.add(r["id"])
        return rows, leads

    def finder(self, name):
        """The agent that was to write this file."""
        return next((a["id"] for a in self.plan["agents"] if name in a["outputs"]), Path(name).stem.removeprefix("phase-05-"))

    @staticmethod
    def complete(rows, agent):
        cwes, P = read_json(LIB / "cwe-map.json")["mappings"], Partitions()
        schema = read_json(LIB / "finding-schema.json")["properties"]["category"]["enum"]
        for n, r in enumerate(rows, 1):
            r["file"] = norm_path(r.get("file"))
            r["severity"] = str(r.get("severity") or "MEDIUM").upper()
            r["title"], r["description"] = str(r.get("title") or "")[:120], str(r.get("description") or r.get("title") or "")[:800]
            r["cwe"] = str(r["cwe"][0] if isinstance(r.get("cwe"), list) and r["cwe"] else r.get("cwe") or "CWE-1007")
            cat = (cwes.get(r["cwe"]) or {}).get("category")
            cat = "config" if cat in ("llm", "agentic") else cat  # the number alone does not say that
            area = P.of(r["file"])
            for k, v in (("id", f"{agent}:{n:04d}"), ("category", cat if cat in schema else "config"),
                         ("partition", area["id"] if area else "global"), ("confidence", "LIKELY"),
                         ("evidence_class", "agent_judgement"), ("owasp_ids", []), ("sources", [{"kind": "manual"}])):
                r.setdefault(k, v)
            if r.get("suggested_fix"):
                r.setdefault("fix_confidence", "inferred")
            if RANK.get(r["severity"], 0) >= RANK["HIGH"]:  # it reports each place on its own
                r.setdefault("sibling_pattern", "reported per place"), r.setdefault("sibling_sites", [])
            for k in [k for k, v in r.items() if v is None or k == "protected_by" and not v]:
                del r[k]
        return rows

    def usable(self, rows, where):
        good = []
        for r in rows:
            r["severity"] = str(r.get("severity", "")).upper()
            for k in [k for k, v in r.items() if v is None or k in NOT_THEIRS or k in TEXTS and (isinstance(v, bool) or not isinstance(v, (str, int, float)))
                      or k == "verification_probe" and not isinstance(v, dict) or k == "protected_by" and not (isinstance(v, str) and v.strip())]:
                del r[k]
            for k in TEXTS:
                if k in r:
                    r[k] = str(r[k])
            if str(r.get("attacked")).strip().lower() != "refuted":  # only somebody else can confirm it
                r.pop("attacked", None)
            else:
                r["attacked"] = "refuted"
            if where != "scanner-findings.jsonl" or r.get("evidence_class") != "external_scanner":
                r["evidence_class"] = "agent_judgement"
            if r.get("confidence") not in ("CONFIRMED", "LIKELY", "POSSIBLE"):
                r["confidence"] = "LIKELY"
            if isinstance(r.get("line"), str) and re.fullmatch(r"[0-9]{1,9}", r["line"]):
                r["line"] = int(r["line"])
            lost = [k for k in NEEDED if not r.get(k) or k not in ("line", "severity") and not isinstance(r[k], str)]
            for k in ("sibling_sites", "owasp_ids", "sources", "aliases", "also_cwe"):
                if k in r:
                    want = dict if k in ("sibling_sites", "sources") else str
                    r[k] = [x for x in r[k] if isinstance(x, want)] if isinstance(r[k], list) else []
            for s in r.get("sibling_sites") or []:
                s["file"], n = str(s.get("file") or ""), str(s.get("line"))
                s["line"] = int(n) if re.fullmatch(r"[0-9]{1,9}", n) else 1
            for k in ("preconditions", "postconditions"):
                if k in r:
                    r[k] = [x for x in r[k] if isinstance(x, str)] if isinstance(r[k], list) else []
            if not isinstance(r.get("line"), int) or r["severity"] not in SEVERITIES:
                lost.append("line or severity")
            if lost:
                self.gap(f"a row in {where}", f"left out, because it lacks {', '.join(lost)}: {str(r.get('title'))[:120]}")
                self.repair.append(f"{where}: a row lacks {', '.join(lost)}")
            else:
                good.append(r)
        return good

    # --- one row per flaw -------------------------------------------------
    @staticmethod
    def is_claim(r):
        return r["category"] != "methodology" and r.get("attacked") != "refuted" and r["evidence_class"] == "agent_judgement"

    @staticmethod
    def fold(keep, drop):
        types = {drop["cwe"], *(drop.get("also_cwe") or []), *(keep.get("also_cwe") or [])} - {keep["cwe"]}
        if types:  # joining must not hide that reviewers saw another kind of flaw there
            keep["also_cwe"] = sorted(types)
        if not drop.get("protected_by"):  # one reviewer sees a way past the control
            keep.pop("protected_by", None)
        keep["aliases"] = sorted({*(keep.get("aliases") or []), drop["id"], *(drop.get("aliases") or [])} - {keep["id"]})
        if keep.get("found_by") or drop.get("found_by"):
            keep["found_by"] = sorted({*(keep.get("found_by") or []), *(drop.get("found_by") or [])})
        keep["owasp_ids"] = sorted({*(keep.get("owasp_ids") or []), *(drop.get("owasp_ids") or [])})
        sites = list(keep.get("sibling_sites") or [])
        have = {(norm_path(s.get("file")), s.get("line")) for s in sites} | {(keep["file"], keep["line"])}
        extra = []
        for s in [{"file": drop["file"], "line": drop["line"], "note": f"from {drop['id']}"}, *(drop.get("sibling_sites") or [])]:
            place = (norm_path(s.get("file")), s.get("line") or 0)
            if not any(place[0] == f and abs(place[1] - (n or 0)) <= 3 for f, n in have):  # the same few lines are one place
                extra.append(s)
                have.add(place)
        if extra:
            keep["sibling_sites"] = sites + extra
            keep.setdefault("sibling_pattern", drop.get("sibling_pattern") or "same flaw, reported separately")
        if RANK[drop["severity"]] > RANK[keep["severity"]]:
            keep["severity"] = drop["severity"]
        for k in ("suggested_fix", "fix_confidence", "verification_probe", "sibling_pattern", "sibling_sites"):
            if drop.get(k) and not keep.get(k):
                keep[k] = drop[k]

    def dedupe(self, rows):
        # a refuted row must not swallow a live one
        groups = defaultdict(list)
        for r in rows:
            groups[(r["file"], r["line"], r["cwe"], r["category"], r.get("attacked") == "refuted",
                    r["title"] if r["category"] == "methodology" or r["evidence_class"] == "external_scanner" else "")].append(r)
        out = []
        for g in groups.values():
            g.sort(key=lambda r: (-RANK[r["severity"]], -len(r["description"])))
            for d in g[1:]:
                self.fold(g[0], d)
            out.append(g[0])
        # two agents, one mistake, a line or two apart
        for r in sorted(out, key=lambda r: (-RANK[r["severity"]], -len(r["description"]))):
            if not any(r is x for x in out) or not self.is_claim(r):
                continue
            for d in [d for d in out if d is not r and self.is_claim(d) and (d["file"], d["cwe"]) == (r["file"], r["cwe"])
                      and abs(d["line"] - r["line"]) <= 3 and d.get("_from") != r.get("_from")]:
                self.fold(r, d)
                out = [x for x in out if x is not d]
        for r in rows:
            r.pop("_from", None)
        by = {r["id"]: r for r in out}
        alias = {a: r for r in out for a in r.get("aliases") or []}
        known = {f.get("id") for f in (self.base or {}).get("findings_carryover") or []}
        judged = [{"keep": best, "drop": [i for i in same if i != best]} for x in self.groups() for best, same in x["repeats"].items()]
        for d in read_json(CUR / "duplicates.json", []) + judged:
            keep = by.get(d["keep"]) or alias.get(d["keep"])
            for x in d["drop"]:
                drop = by.get(x)
                if keep is None and drop is not None and d["keep"] in known:
                    self.same[x] = d["keep"]  # a known finding, found again under another title
                    continue
                if keep is None or drop is None or drop is keep:
                    print(f"note: repeats: {d['keep']} / {x} not found or already joined")
                    continue
                if keep["cwe"] != drop["cwe"] and (keep["file"] != drop["file"] or abs(keep["line"] - drop["line"]) > 10):
                    print(f"note: repeats: {d['keep']} / {x} are different kinds of flaws in different places; both stay")
                    continue
                self.fold(keep, drop)
                out.remove(drop)
                by.pop(x)
                alias.update({a: keep for a in keep["aliases"]})
        return out

    @staticmethod
    def suggest(rows):
        live = [r for r in rows if r["category"] != "methodology" and r.get("attacked") != "refuted"
                and r["evidence_class"] != "heuristic_inventory"]
        pairs = []
        for i, a in enumerate(live):
            for b in live[i + 1:]:
                sim = composer._title_sim(a["title"], b["title"])
                near = a["file"] == b["file"] and abs(a["line"] - b["line"]) <= 15
                if (near and (a["cwe"] == b["cwe"] or a["category"] == b["category"] or sim >= 0.34)) or sim >= 0.6:
                    pairs.append({"a": a["id"], "b": b["id"], "at": [f"{a['file']}:{a['line']}", f"{b['file']}:{b['line']}"],
                                  "titles": [a["title"], b["title"]]})
        write_json(CUR / "possible-duplicates.json", pairs)
        return pairs

    # --- the independent check ----------------------------------------------
    def verdicts(self, rows, last=False):
        by = {r["id"]: r for r in rows}
        by.update({a: r for r in rows for a in r.get("aliases") or [] if a not in by})
        done = set(self.heard)  # by the first pass: such an id can be another finding's old name by now
        agents, lead = [], []
        for f, entries in self.verdict_files():
            (lead if f.name.startswith("lead") else agents).append((f, entries))
        for files in (agents, lead):
            about = {}
            for f, entries in files:
                for v in entries:
                    if v["id"].startswith("RC-"):
                        continue  # about a root cause, see root_causes()
                    r = by.get(v["id"]) if v["id"] not in done else None
                    if r is not None:
                        about.setdefault(r["id"], (r, []))[1].append(v)
                    elif last and v["id"] not in self.heard:
                        print(f"note: {f.name}: no finding {v['id']}")
            for r, vs in about.values():
                self.heard |= {v["id"] for v in vs}
                # reports that were joined can have been checked one by one: what one check confirmed, another does not undo
                v = max(vs, key=lambda v: (VERDICTS[v["attacked"]], RANK.get(v["proposed_severity"], 0)))
                if VERDICTS[v["attacked"]] and any(x["attacked"] == "refuted" for x in vs):
                    self.gap(f"verdicts on {r['id']}", "one check confirmed a report and another disproved the one joined with it; it stays")
                self.heard.add(r["id"])
                a = v["attacked"]
                if a == "refuted" and not str(v.get("refutation_scope") or "").strip():
                    self.gap(f"verdict on {r['id']}", "called refuted without saying what was examined; kept as a finding")
                    a = "partial"
                if a == "unsure":  # true or not depends on a fact outside the code: a question for the owner
                    a, r["confidence"] = "partial", "POSSIBLE"
                r["attacked"] = a
                why = str(v.get("why") or "")
                r["notes"] = f"Independent check: {why}"[:400]
                if a == "partial" and v.get("protected_by"):
                    r["protected_by"] = str(v["protected_by"])[:300]
                elif a == "confirmed":  # no control stops it, whatever its finder thought
                    r.pop("protected_by", None)
                    if r.get("confidence") == "POSSIBLE":  # its finder had a question, and the check answered it
                        r["confidence"] = "LIKELY"
                limits = v.get("limits")
                if a != "refuted" and isinstance(limits, list):
                    r["limits"] = [{k: str(x[k])[:300] for k in ("what", "at", "code") if x.get(k)} for x in limits if isinstance(x, dict)][:10]
                    if not limits and v.get("searched"):
                        r["limits_searched"] = str(v["searched"])[:400]
                for k in ("preconditions", "postconditions"):
                    if isinstance(v.get(k), list) and v[k]:
                        r[k] = [x for x in v[k] if isinstance(x, str)]
                new = v["proposed_severity"]
                if a == "refuted":  # it keeps its rating, and is reported as disputed
                    r["refutation_scope"] = str(v["refutation_scope"])[:400]
                else:
                    r.pop("refutation_scope", None)
                    if new in RANK and new != r["severity"] and new != "INFO":
                        r.setdefault("severity_history", []).append({
                            "run_id": self.run, "severity": new, "reason": f"Independent check: {why or 're-rated'}"[:400],
                            "reason_kind": "rescoped"})
                        r["severity"] = new
                        if RANK[new] >= RANK["HIGH"] and "sibling_sites" not in r:  # its finder rated it lower and did not have to list them
                            r["sibling_pattern"], r["sibling_sites"] = "reported per place", []
                    if new in RANK and new != "INFO":
                        self.rated.add(r["id"])

    # --- the last audit -------------------------------------------------------
    def with_baseline(self, rows):
        base = self.base
        last = {d["fingerprint"]: d for d in self.decisions}
        if not base:
            for r in rows:  # only decisions taken since this same run saved its first baseline
                self.decided(r, last.get(r["fingerprint"]))
            return rows
        write_json(CUR / "baseline-used.json", base)
        bidx, drift = composer.baseline_index(base)
        twice = baseline.shared_ids(base)
        diff = self.plan["mode"] in ("diff", "fix-check")
        ended = {f.get("fingerprint"): f for f in base.get("closed") or []}
        status = defaultdict(list)
        for f in sorted(CUR.glob("phase-05-known-*.json")):
            for x in self.said(f):
                if isinstance(x.get("id"), str):
                    status[x["id"]].append(x)
        recheck = {k.get("fingerprint") for k in read_json(CUR / "known-findings.json", {"findings": []})["findings"] if k.get("recheck")}
        dismissed = {f["fingerprint"]: f for f in base.get("refuted_retained") or [] if f.get("dismissed_by_person") or
                     str(f.get("refutation_scope", "")).startswith("Dismissed by")}
        again, consumed = {}, set()
        # "the same as a known finding", while the known one was also found again itself: one flaw, one row
        carried, first = {f.get("id"): f for f in base["findings_carryover"]}, {}
        for x, known in list(self.same.items()):
            row = next((r for r in rows if r["id"] == x), None)
            twin = first.get(known) or next((r for r in rows if r["id"] not in self.same and r["fingerprint"] == carried[known].get("fingerprint")), None)
            if row is not None and twin is not None:
                self.fold(twin, row)
                rows = [r for r in rows if r is not row]
                del self.same[x]
            elif row is not None:
                first[known] = row
        for r in sorted(rows, key=lambda r: (r["id"] not in self.same, r["fingerprint"] not in bidx)):
            if r["evidence_class"] == "heuristic_inventory" or r["category"] == "methodology":
                continue
            if r["id"] in self.same:
                entry = next(f for f in base["findings_carryover"] if f.get("id") == self.same[r["id"]])
                fp = entry["fingerprint"]
                consumed.add(fp)
            else:
                entry, fp, how = composer.match_baseline(r, bidx, drift, consumed)
            if entry is not None and fp not in again and entry.get("evidence_class") not in ("heuristic_inventory", "governance"):
                again[fp] = r
            elif r["fingerprint"] in dismissed:
                r.update(attacked="refuted", dismissed_by_person=True,
                         refutation_scope=dismissed[r["fingerprint"]].get("refutation_scope") or "Dismissed earlier")
            elif r["fingerprint"] in ended:  # it was fixed once
                r["run_status"] = "reopened"
                r["first_seen_at"] = ended[r["fingerprint"]].get("first_seen_at") or base.get("created_at")
            else:
                self.decided(r, last.get(r["fingerprint"]))
        out = [r for r in rows]
        for f in base.get("findings_carryover") or []:
            fp = f.get("fingerprint") or composer.fingerprint_of(f)
            sev = f.get("severity") if f.get("severity") in RANK else "INFO"
            fid = fp if not f.get("id") or f["id"] in twice else f["id"]
            if f.get("evidence_class") in ("heuristic_inventory", "governance") or f.get("category") == "methodology":
                if RANK[sev] >= RANK["HIGH"]:
                    out.append(self.close(f, fp, fid, "rescoped", "Raised by a mechanical check or about the audit itself. "
                                          "These are leads now, not findings."))
                continue
            said = [s for key in {fid, fp} for s in status.get(key, [])]
            states = {str(s.get("status")) for s in said}
            proof = next((s for s in said if s.get("status") in ("fixed", "gone") and str(s.get("evidence") or "").strip()), None)
            accepted = baseline.is_accepted(f)
            expired = not accepted and (f.get("lifecycle") or {}).get("state") == "accepted"
            if fp in again:
                cur = again[fp]
                unchanged = same_code(f, cur["line"])
                if f.get("id") and f["id"] not in twice:  # one finding, one id, for as long as it lives
                    cur["aliases"] = sorted({*(cur.get("aliases") or []), cur["id"]} - {f["id"]})
                    cur["id"] = f["id"]
                cur["fingerprint"], cur["run_status"] = fp, "open"
                cur["first_seen_at"] = f.get("first_seen_at") or base.get("created_at")
                worsened = False
                said_now, lost = cur["severity"], f.get("protected_by") and not cur.get("protected_by")
                higher, was_checked = RANK[said_now] > RANK[sev], f.get("attacked") in ("confirmed", "partial")
                keep = accepted and unchanged  # a decision stands until its code changes
                if was_checked and not cur.get("attacked") and (keep or not lost and (not higher or same_file(base, f) and not diff)):
                    cur.update(attacked=f["attacked"], severity=sev)  # the check still holds, and so does its rating
                    if f["attacked"] == "confirmed" and cur.get("confidence") == "POSSIBLE":  # answered once is answered
                        cur["confidence"] = "LIKELY"
                    elif f.get("confidence") == "POSSIBLE" and f["attacked"] != "confirmed":
                        cur["confidence"] = "POSSIBLE"
                    if higher and not keep:  # neither side is dropped without a word
                        self.gap(f"rating of {f.get('id') or fp}", f"a reader now says {said_now}. It stays {sev}, as checked before, because "
                                 f"{cur['file']} has not changed. Look at it if a control in another file has")
                if cur.get("attacked") or keep or not (higher or lost):
                    cur.setdefault("root_cause", f.get("root_cause"))
                elif diff and higher:
                    worsened = True  # by this change, maybe from another file: the prover decides
                # otherwise it can be worse than it was: it is sorted again, by an agent that reads the code, and proved if serious
                if not cur.get("root_cause"):
                    cur.pop("root_cause", None)
                cur["severity_history"] = (f.get("severity_history") or []) + (cur.get("severity_history") or [])
                if RANK[cur["severity"]] < RANK[sev] and not any(h["run_id"] == self.run for h in cur["severity_history"]):
                    cur["severity"] = sev  # a lower rating needs a reason, and nobody gave one
                if accepted and unchanged:
                    cur["run_status"], cur["lifecycle"] = "accepted", f["lifecycle"]
                    cur["severity"] = sev if higher else cur["severity"]
                    if higher:  # reviewers differ, so this alone does not undo a decision
                        self.gap(f"accepted finding {f.get('id') or fp}",
                                 f"accepted as {sev}, but a reviewer now rates it {said_now}: decide again")
                elif accepted or expired or worsened or f.get("protected_by") and not cur.get("protected_by"):
                    # the code changed, the date passed, or the control in front of it is gone
                    cur["run_status"] = "reopened"
                continue
            if proof and not states & {"open", "accepted"}:
                fixed = proof["status"] == "fixed"
                row = self.close(f, fp, fid, "fix_commit" if fixed else "rescoped", str(proof["evidence"]))
                if fixed:
                    row["lifecycle"] = {"state": "verified" if proof.get("test") else "fixed", "fix_commit": self.head or None,
                                        "verified_by_test": proof.get("test") or None}
                out.append(row)
                continue
            row = {**f, "id": fid, "fingerprint": fp, "severity": sev}
            for k, v in (("description", f.get("title")), ("owasp_ids", []), ("sources", [{"kind": "manual", "detail": "baseline"}]),
                         ("confidence", "LIKELY"), ("evidence_class", "agent_judgement"), ("partition", "global"),
                         ("category", "config"), ("cwe", "CWE-1007"), ("line", 1)):
                row.setdefault(k, v)
            row.pop("severity_computed", None), row.pop("found_by", None)  # nobody found it this time
            row["line_hash"] = f.get("line_hash") or hash_at(f)
            line = next((s.get("line") for s in said if isinstance(s.get("line"), int) and s["line"] > 0), None)
            if line:
                row["line"], row["line_hash"] = line, hash_at(f, line)
            seen = next((s.get("evidence") for s in said if s.get("status") == "open"), None)
            if seen:
                row["notes"] = f"Still open: {seen}"[:400]
            row["run_status"] = "open"
            if row.get("protected_by") and any(s.get("unprotected") for s in said):
                del row["protected_by"]
                row["run_status"] = "reopened"
            elif accepted:
                row["run_status"] = "accepted"
                if "open" in states and fp in recheck and not same_code(f, line):
                    row["run_status"] = "reopened"
                    row["lifecycle"] = {"state": "open"}
            elif expired:  # that is not the fault of the change a diff reviews
                row["run_status"], row["lifecycle"] = "open" if diff else "reopened", {"state": "open"}
                row["notes"] = "The acceptance has expired. " + row.get("notes", "")
                row["notes"] = row["notes"][:400]
            if fp in recheck and not (proof or states & {"open", "accepted"}):
                self.due["known"].append(fp)
            if fp in recheck and not said:
                self.gap(f"known finding {fid}", "it was due for a recheck and nobody reported on it; it stays open", [])
            elif states & {"fixed", "gone"} and not proof:
                self.gap(f"known finding {fid}", "called fixed without evidence; it stays open", [])
            elif "open" in states and states & {"fixed", "gone"}:
                self.gap(f"known finding {fid}", "two agents disagree on whether it is fixed; it stays open", [])
            out.append(row)
        return out

    def decided(self, r, d):
        if d and d["state"] == "false-positive":
            r.update(attacked="refuted", dismissed_by_person=True, refutation_scope=baseline.dismissal(d))
        elif d and d["state"] != "open" and baseline.is_accepted({"lifecycle": baseline.lifecycle(d)}):
            r["run_status"], r["lifecycle"] = "accepted", baseline.lifecycle(d)

    def close(self, f, fp, fid, kind, why):
        row = {"id": fid, "fingerprint": fp, "title": f.get("title") or fid, "severity": "INFO", "confidence": f.get("confidence") or "LIKELY",
               "evidence_class": "governance", "category": f.get("category") or "config", "partition": f.get("partition") or "global",
               "file": norm_path(f.get("file")), "line": f.get("line") or 1, "cwe": f.get("cwe") or "CWE-1007",
               "owasp_ids": f.get("owasp_ids") or [], "sources": [{"kind": "manual", "detail": "recheck"}],
               "description": f"Was {f.get('severity')}. {why}"[:800], "run_status": "closed",
               "severity_history": (f.get("severity_history") or []) + [
                   {"run_id": self.run, "severity": "INFO", "reason": why[:400] or kind, "reason_kind": kind, "at": now(),
                    **({"fix_commit": self.head} if kind == "fix_commit" and self.head else {})}]}
        if f.get("first_seen_at"):
            row["first_seen_at"] = f["first_seen_at"]
        return row

    # --- what is behind them ----------------------------------------------------
    def root_causes(self, rows):
        """Every open finding belongs to one root cause. The sorting agents name and rate them, a script fills the holes."""
        def worse(*xs):
            return min((x for x in xs if x in SCALE), key=SCALE.index, default="low")

        def worst(rs, bare=True):
            """The rating of the worst one, without those a control stops today."""
            return worse(*(r["severity"].lower() for r in rs if not (bare and r.get("protected_by"))))

        by = {}
        for r in rows:
            for i in (r["id"], *(r.get("aliases") or [])):
                by.setdefault(i, r)
        base = self.base or {}
        old = {x["id"]: x for x in base.get("root_causes") or [] if x.get("id")}
        roots = {i: {**x, "order": 10 ** 6} for i, x in old.items()}
        named = {x["title"].lower(): x["id"] for x in roots.values()}
        placed, weighed = set(), {}  # what the sorting agents of this run said
        for n, x in enumerate(self.groups()):
            key = x["title"].lower()
            rid = x["id"] if x["id"] in roots else named.get(key)
            if rid is None and not key:
                continue
            rid = rid or "RC-" + hashlib.sha1(key.encode()).hexdigest()[:8]
            named.setdefault(key, rid)
            mine = [by[i] for i in [*x["ids"], *(k for kv in x["repeats"].items() for k in (kv[0], *kv[1]))] if i in by]
            got = {k: str(x.get(k) or "").lower() for k in ("today", "without_guardrail")}
            got = {k: v if v in SCALE else worst(mine, k == "today") for k, v in got.items()}
            was = roots.get(rid) or {"id": rid, "title": x["title"], "order": n}
            # known already, or named twice: sorting sees only a part of its findings, so it can raise a rating, not lower it
            roots[rid] = {**was, "order": min(n, was["order"]), **{k: worse(v, was.get(k)) for k, v in got.items()},
                          **{k: str(was.get(k) or x.get(k) or "")[:500] for k in ("attack", "fix")}}
            weighed[rid] = worse(got["today"], weighed.get(rid))
            for r in mine:
                if id(r) not in placed:
                    placed.add(id(r))
                    r["root_cause"] = rid

        sorted_as = {id(r): (r["root_cause"], roots[r["root_cause"]]["today"]) for r in rows if r.get("root_cause") in roots}
        self.join_roots(roots, weighed, rows, worse)
        # who checked its findings may correct the rating, with a reason. A big cause can have several checkers: the worst answer counts,
        # and so does every finding that none of them saw
        answers, handed, verdicts = defaultdict(list), set(), self.verdict_files()
        spoke = {(f.stem.removeprefix("verdicts-"), v["id"]) for f, entries in verdicts for v in entries}
        for f in CUR.glob("prove-in-*.json"):
            for x in read_json(f)["root_causes"]:
                if (f.stem.removeprefix("prove-in-"), x["id"]) in spoke:
                    handed |= {id(by[r["id"]]) for r in x["findings"] if r["id"] in by}
        for f, entries in verdicts:
            for v in entries:
                if (rid := self.joined.get(v["id"], v["id"])) in roots:
                    answers[rid].append((v["proposed_severity"].lower(), str(v["why"])[:300]))

        live = [r for r in rows if r["run_status"] in ("new", "open", "reopened", "accepted") and r.get("attacked") != "refuted"
                and r["category"] != "methodology"]
        for r in live:
            r.pop("own_rating", None)
            if r["id"] in self.rated or r["run_status"] != "new" and r.get("attacked") in ("confirmed", "partial"):
                r["own_rating"] = True  # checked on its own: no rating of a group overrules that
            if r.get("root_cause") not in roots:
                rid, sev = f"RC-{r['fingerprint'][:8]}", worse(r["severity"].lower())
                r["root_cause"] = rid
                roots[rid] = {"id": rid, "title": r["title"], "today": "low" if is_protected(r) else sev, "without_guardrail": sev,
                              "attack": r["description"][:500], "fix": r.get("suggested_fix") or "", "order": 10 ** 6, "auto": True}
        still = {r["fingerprint"] for r in live if r["run_status"] != "accepted"}  # moved to another cause is not gone
        for x in roots.values():
            mine = [r for r in live if r["root_cause"] == x["id"]]
            todo = [r for r in mine if r["run_status"] != "accepted"]
            if x.get("auto") or not mine:
                continue
            own = [r for r in todo if r.get("own_rating")]
            gone = [f for f in base.get("findings_carryover") or [] if self.joined.get(f.get("root_cause"), f.get("root_cause")) == x["id"] and f.get("fingerprint") not in still
                    and not baseline.is_accepted(f)]
            refuted = [r for r in rows if r.get("root_cause") == x["id"] and r.get("attacked") == "refuted" and r["id"] in self.heard]
            told = answers.get(x["id"]) or []
            if told:
                got, why = min(told, key=lambda t: SCALE.index(t[0]))
                unseen = [r for r in todo if id(r) not in handed]  # what nobody showed the checker still counts
                came = [sorted_as[id(r)] for r in unseen if id(r) in sorted_as and not r.get("protected_by")]
                got = worse(got, worst(unseen), *(today for rid, today in came if rid in self.joined))  # and so does the rating it was joined with
                if got != x["today"]:
                    x["today"], x["rerated"] = got, why
            elif gone or refuted or todo and x["id"] in weighed and len(own) == len(todo):
                left = worst(todo or mine)
                if gone and not refuted and len(own) < len(todo):  # sorting saw what is left, and can rate a combination higher
                    left = worse(left, weighed.get(x["id"]))
                if left != x["today"]:
                    x["today"], x["rerated"] = left, "Rated as the worst finding that is left: others were fixed, disproved, accepted or rated lower."
            x["today"] = worse(x["today"], worst(own))
            x["without_guardrail"] = worse(x["without_guardrail"], x["today"], worst(own, False))  # losing a control never makes it better
            for r in mine:
                limit = x["without_guardrail" if r.get("protected_by") else "today"].upper()
                if not r.get("own_rating") and r["run_status"] != "accepted" and RANK[r["severity"]] > RANK[limit]:
                    self.rerate(r, limit, "rescoped", f"Rated with its root cause {x['id']}: {x.get('rerated') or x['title']}")
        used = {r["root_cause"] for r in live}
        out = sorted((x for x in roots.values() if x["id"] in used),
                     key=lambda x: (SCALE.index(x["today"]), SCALE.index(x["without_guardrail"]), x["order"], x["id"]))
        write_json(CUR / "root-causes-idle.json", [x for i, x in old.items() if i not in used and i not in self.joined])  # the sorting agent can use them again
        write_json(CUR / "root-causes.json", [{k: v for k, v in x.items() if k != "order"} for x in out])
        return out

    def join_roots(self, roots, weighed, rows, worse):
        """Root causes that an agent found to be the same become one. Every finding stays, and so does the worst rating."""
        for f in sorted(CUR.glob("joins-*.json")):
            for x in self.said(f):
                same = x.get("same") if isinstance(x.get("same"), list) else []
                keep = self.joined.get(x.get("keep"), x.get("keep")) if isinstance(x.get("keep"), str) else None
                for i in [self.joined.get(i, i) for i in same if isinstance(i, str)]:
                    if i == keep:
                        continue
                    if i not in roots or keep not in roots:
                        print(f"note: {f.name}: {keep} / {i} not found; both stay as they are")
                        continue
                    a, b = roots[keep], roots.pop(i)
                    a.update(order=min(a["order"], b["order"]), today=worse(a["today"], b["today"]),
                             without_guardrail=worse(a["without_guardrail"], b["without_guardrail"]),
                             also=[*(a.get("also") or []), b["title"], *(b.get("also") or [])][:20])
                    a.pop("auto", None)
                    if i in weighed or keep in weighed:
                        weighed[keep] = worse(weighed.get(keep), weighed.pop(i, None))
                    self.joined.update({k: keep for k, v in self.joined.items() if v == i})
                    self.joined[i] = keep
        for r in rows:
            if r.get("root_cause") in self.joined:
                r["root_cause"] = self.joined[r["root_cause"]]

    def rerate(self, r, severity, kind, why):
        r.setdefault("severity_history", []).append({"run_id": self.run, "severity": severity, "reason": why[:400], "reason_kind": kind})
        r["severity"] = severity

    # --- leads that repeat a finding ------------------------------------------
    @staticmethod
    def annex(rows, leads):
        judged = [r for r in rows if r["evidence_class"] == "agent_judgement" and r["category"] != "methodology"
                  and r.get("attacked") != "refuted" and r["run_status"] != "closed"]
        for r in leads:
            hit = [j for j in judged if j["file"] == r["file"] and (j["line"] == r["line"] or
                   (j["cwe"] == r.get("cwe") and abs(j["line"] - r["line"]) <= 40))]
            if hit:
                r["annexed_to"] = min(hit, key=lambda j: (abs(j["line"] - r["line"]), -RANK[j["severity"]]))["id"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--final", action="store_true", help="record what is missing as gaps and go on")
    a = ap.parse_args()
    for n in ("05", "06"):
        (CUR / f"phase-{n}.done").unlink(missing_ok=True)
    m = Merge()
    m.check_outputs()
    rows, leads = m.load()
    rows = m.dedupe(rows)
    m.verdicts(rows)
    taken = set()
    for r in sorted(rows + leads, key=lambda r: (r["file"], r["line"], r["id"])):
        r["fingerprint"] = fingerprint(r, taken)
        taken.add(r["fingerprint"])
    rows = m.with_baseline(rows)
    m.verdicts([r for r in rows if r["run_status"] in ("open", "reopened") and r["id"] not in m.heard], last=True)
    roots = m.root_causes(rows)
    pairs = m.suggest(rows)
    for r in rows:
        # what was disproved or closed must not lend its effects to an attack chain
        if r.get("attacked") == "refuted" or r["run_status"] == "closed" or is_protected(r):
            r.pop("postconditions", None), r.pop("preconditions", None)
        if r["run_status"] == "new" and RANK[r["severity"]] >= RANK["HIGH"] and r["evidence_class"] == "agent_judgement" \
                and not r.get("attacked"):
            m.gap(f"{r['severity']} finding {r['id']}", "nobody independent tried to disprove it yet")
    m.annex(rows, leads)

    for doc in (read_json(CUR / "phase-04-scanners/summary.json", {}) or {}).get("coverage_gaps") or []:
        m.gap(doc["what"], doc["why"])
    if not (CUR / "phase-04-scanners/summary.json").exists():
        m.gap("scanners", "they did not run")
    for g in (read_json(CUR / "inventory-gaps.json", []) or []) + (read_json(CUR / "extra-gaps.json", []) or []):
        m.gap(g["what"], g["why"], g.get("areas") or [])
        m.areas |= set(g.get("areas") or [])
    theirs = [f for f in tracked(AUDIT) if f.lower().rsplit("/", 1)[-1] not in ("config.json", "ignore.txt", "baseline.json")]
    if theirs:
        m.gap("files committed in .claude-audit", f"that folder belongs to the audit, so nobody read them: {', '.join(theirs[:10])}")
    if why := (read_json(CUR / "github-settings.json", {}) or {}).get("not_read"):
        m.gap("live settings on GitHub", f"not read: {'; '.join(why)}. What the workflow files say may not be what is enforced"[:600])
    if stray := stray_links():
        m.gap("links that leave the project", f"not read: {', '.join(stray[:10])}")
    ch = read_json(CUR / "changes.json", {}) or {}
    if ch.get("baseline_edits") is not None:
        m.gap("the committed baseline", f"this change edits it, with {len(ch['baseline_edits'])} changes to findings or decisions "
              f"({', '.join(ch['baseline_edits'][:10]) or 'none'}). They were not used here; a person should confirm them before the merge")
    if ch.get("without_area"):
        m.gap("new source files", f"they belong to no area: {', '.join(ch['without_area'][:10])}")
    write_json(CUR / "coverage-gaps.json", {"at": baseline.exact_now(), "gaps": m.gaps, "areas": sorted(m.areas), "due": m.due})
    write_jsonl(CUR / "phase-07-findings-annexed.jsonl", rows + leads)

    live = [r for r in rows if r["run_status"] != "closed" and r.get("attacked") != "refuted" and r["category"] != "methodology"]
    print(f"{len(live)} live findings " + str({s: n for s in SEVERITIES if (n := sum(r['severity'] == s for r in live))})
          + f" | {len(roots)} root causes | {sum(r.get('attacked') == 'refuted' for r in rows)} disputed | {len(leads)} leads | {len(m.gaps)} gaps")
    if pairs:
        print(f"{len(pairs)} possible duplicate pair(s) in possible-duplicates.json; join real ones in duplicates.json")
    if m.repair:
        print("\nCould still be repaired:")
        for x in m.repair[:30]:
            print("  " + x)
        if not a.final:
            return 3
    if not (CUR / "phase-06-config.json").exists() and not any(x["stage"] == "config" for x in m.plan["agents"]):
        write_json(CUR / "phase-06-config.json", {"sections": {}, "findings": [], "note": "read by the reviewers, not by a separate agent"})
    for n in ("05", "06"):
        (CUR / f"phase-{n}.done").write_text(now() + "\n")
    r = subprocess.run([sys.executable, str(LIB / "validate-findings.py"), "--schema", str(LIB / "finding-schema.json"),
                        "--require-evidence-discipline", str(CUR / "phase-07-findings-annexed.jsonl")], capture_output=True, text=True)
    if r.returncode:
        print("warning: the joined findings do not fully validate:\n" + (r.stdout + r.stderr)[-900:])
    return 0


if __name__ == "__main__":
    sys.exit(main())
