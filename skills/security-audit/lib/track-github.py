#!/usr/bin/env python3
"""Track open findings in GitHub code scanning. Only when the user asked for it.

  track-github.py preview          what would be uploaded, and where. Sends nothing
  track-github.py upload --yes     upload the open findings
  track-github.py dismissals [--apply]
                                   read what people dismissed there, and record it

Every upload is the complete list of open findings under one tool name, so
GitHub closes the alerts of findings that are gone. Raw scanner output is never
uploaded. Needs the `gh` command, signed in.

Checked against a stand-in for GitHub only, not yet against a live repository.
"""
import argparse
import base64
import gzip
import json
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_common import CUR, LIB, die, git, load_sibling, parse_time, read_json  # noqa: E402

TOOL = "security-audit-skill"


def gh(*args, stdin=None, check=True):
    r = subprocess.run(["gh", *args], input=stdin, capture_output=True, text=True)
    if r.returncode and check:
        die(f"gh {args[0]}: {(r.stderr or r.stdout).strip()[:500]}", 1)
    return r


def repo(name=None):
    if not shutil.which("gh"):
        die("the GitHub command line tool `gh` is not installed", 1)
    return json.loads(gh("repo", "view", *([name] if name else []), "--json", "nameWithOwner,visibility,defaultBranchRef").stdout)


def load():
    plan = read_json(CUR / "agent-plan.json", {}) or {}
    if plan.get("mode") in ("diff", "fix-check") or plan.get("scope") or plan.get("only_categories"):
        die("only a full or update audit can be uploaded: a partial list would close every other alert", 1)
    if not (CUR / "phase-07.done").exists():
        die("finish-audit.py has not finished", 1)
    doc = read_json(CUR / "findings.sarif", required=True)
    if len(doc["runs"]) != 1 or doc["runs"][0]["tool"]["driver"]["name"] != TOOL:
        die("findings.sarif is not this skill's own list; refusing to upload it", 1)
    results = [r for r in doc["runs"][0]["results"] if r["properties"].get("skill_self_leak") != "true"]
    doc["runs"][0]["results"] = results
    return doc, results


def target(info):
    """Where the alerts go: the commit must exist on GitHub, on the default branch."""
    branch = info["defaultBranchRef"]["name"]
    commit = (read_json(CUR / "file-hashes.json", {}) or {}).get("git_head") or (git("rev-parse", "HEAD") or "").strip()
    on_branch = gh("api", f"repos/{info['nameWithOwner']}/compare/{commit}...{branch}", "--jq", ".status", check=False)
    if on_branch.returncode or on_branch.stdout.strip() not in ("ahead", "identical"):
        die(f"commit {commit[:12]} is not on {info['nameWithOwner']}'s {branch} branch, so the alerts would point nowhere. "
            f"Push and merge it first", 1)
    return branch, commit


def preview(info, results):
    n = Counter(r["properties"]["severity"] for r in results)
    print(f"{len(results)} findings would go to {info['nameWithOwner']} ({info['visibility'].lower()}): "
          + ", ".join(f"{v} {k}" for k, v in n.items()))
    print("Everyone who can see that repository's security alerts can read them, including how to exploit them.")
    r = gh("api", f"repos/{info['nameWithOwner']}/code-scanning/alerts?state=open&per_page=1&tool_name={TOOL}", check=False)
    if r.returncode and "no analysis found" not in (r.stdout + r.stderr).lower():
        print(f"note: code scanning may be off, or you lack permission: {(r.stderr or r.stdout).strip()[:200]}")


def upload(info, doc):
    branch, commit = target(info)
    body = {"commit_sha": commit, "ref": f"refs/heads/{branch}", "tool_name": TOOL,
            "sarif": base64.b64encode(gzip.compress(json.dumps(doc).encode())).decode()}
    path = f"repos/{info['nameWithOwner']}/code-scanning/sarifs"
    got = json.loads(gh("api", "-X", "POST", path, "--input", "-", stdin=json.dumps(body)).stdout)
    for _ in range(20):
        state = json.loads(gh("api", f"{path}/{got['id']}").stdout)
        if state.get("processing_status") == "complete":
            print(f"uploaded: https://github.com/{info['nameWithOwner']}/security/code-scanning?query=tool%3A{TOOL}")
            return
        if state.get("processing_status") == "failed":
            die(f"GitHub rejected the file: {state.get('errors')}", 1)
        time.sleep(3)
    print("uploaded; GitHub is still processing it")


def dismissals(info, apply):
    r = gh("api", "--paginate", f"repos/{info['nameWithOwner']}/code-scanning/alerts?state=dismissed&per_page=100&tool_name={TOOL}",
           "--jq", ".[] | {reason: .dismissed_reason, comment: .dismissed_comment, at: .dismissed_at, by: .dismissed_by.login, "
                   "text: .most_recent_instance.message.text}")
    log = load_sibling("baseline.py").load()["decisions"]
    decided = {x["fingerprint"]: parse_time(x["at"]) for x in log}
    today = datetime.now(timezone.utc)
    for line in filter(None, r.stdout.splitlines()):
        d = json.loads(line)
        m = re.search(r"\[SA-([a-f0-9]{12})\]", d.get("text") or "")
        if not m:
            continue
        at = parse_time(d.get("at")) or today
        if m[1] in decided and decided[m[1]] >= at:
            continue  # recorded before, or decided again here since
        until = at + timedelta(days=180)
        state = "false-positive" if d["reason"] == "false positive" else "accepted"
        cmd = ["decide", "--id", m[1], "--state", state, "--owner", d.get("by") or "unknown",
               "--reason=" + (d.get("comment") or f"dismissed on GitHub: {d['reason']}")]
        if state == "accepted":
            if until <= today:
                print(f"{m[1]}: dismissed {at:%Y-%m-%d}, over 180 days ago; it needs a new decision")
                continue
            cmd += ["--until", f"{until:%Y-%m-%d}"]
        if apply:
            x = subprocess.run([sys.executable, str(LIB / "baseline.py"), *cmd], capture_output=True, text=True)
            print((x.stdout + x.stderr).strip())
        else:
            print(f"{m[1]}: {state}, by {d.get('by')}: {d.get('comment') or d['reason']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=["preview", "upload", "dismissals"])
    ap.add_argument("--yes", action="store_true", help="the user saw the preview and agreed")
    ap.add_argument("--repo", help="owner/name, as the preview showed it; an upload needs it")
    ap.add_argument("--apply", action="store_true")
    a = ap.parse_args()
    if a.repo and not re.fullmatch(r"[\w.-]+/[\w.-]+", a.repo) or (a.repo or "").startswith("-"):
        die("--repo must be owner/name")
    info = repo(a.repo)
    if a.cmd == "dismissals":
        dismissals(info, a.apply)
        return
    doc, results = load()
    preview(info, results)
    if a.cmd == "upload":
        if not a.yes:
            die("show the preview to the user first, then add --yes", 1)
        if not a.repo:  # with a fork, `gh` may pick the parent project
            die(f"name the repository the user agreed to: --repo {info['nameWithOwner']}", 1)
        upload(info, doc)


if __name__ == "__main__":
    sys.exit(main())
