#!/usr/bin/env python3
"""Run the scanners, remove credentials from their output, and shorten it.

Writes to .claude-audit/current/phase-04-scanners/:
  <tool>.sarif        full output, credentials removed
  <tool>.slim.json    rule, file, line and message: what the agents read
  summary.json        status of every tool, and what was NOT covered

A tool that is missing, fails or times out becomes a coverage gap. It is never
read as "no findings".

Usage:
  run-scanners.py [--with trufflehog,sbom,grype,kube-linter,hadolint,psalm]
                  [--skip gitleaks-history] [--timeout 1200] [--jobs 3]
"""
import argparse
import concurrent.futures as cf
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_common import (CUR, LIB, die, listed, now, output_dir, read_json, repo_files,  # noqa: E402
                          version, write_json)

OUT = CUR / "phase-04-scanners"
SKIP_DIRS = ["node_modules", ".claude-audit"]
OPTIONAL = ["trufflehog", "sbom", "grype", "kube-linter", "hadolint", "psalm"]
WRAPPER_TOOLS = {"semgrep", "osv", "gitleaks", "gitleaks-history", "trufflehog", "trivy", "zizmor"}

# manifest -> lockfiles that make its dependencies checkable
LOCKS = {
    "package.json": ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"],
    "pyproject.toml": ["poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "requirements.txt", "pylock.toml"],
    "Pipfile": ["Pipfile.lock"],
    "Gemfile": ["Gemfile.lock"],
    "composer.json": ["composer.lock"],
    "Cargo.toml": ["Cargo.lock"],
}


def uncovered_manifests(files):
    """Manifests that declare dependencies but have no lockfile beside or above them."""
    have, out = set(files), []
    for f in files:
        d, name = os.path.split(f)
        if name not in LOCKS or "node_modules/" in f:
            continue
        text = Path(f).read_text(encoding="utf-8", errors="replace")
        if name == "package.json":
            try:
                doc = json.loads(text)
            except ValueError:
                doc = {}
            if not (doc.get("dependencies") or doc.get("devDependencies")):
                continue
        elif name in ("pyproject.toml", "Cargo.toml") and "dependencies" not in text:
            continue
        up, covered = d, False
        while not covered:
            covered = any((f"{up}/{lock}" if up else lock) in have for lock in LOCKS[name])
            if not up:
                break
            up = os.path.dirname(up)
        if not covered:
            out.append(f)
    return out


# Files with which the audited project can switch a scanner's results off
SETTINGS = re.compile(r"(^|/)(\.gitleaks\.toml|\.gitleaksignore|\.semgrepignore|osv-scanner\.toml|\.trivyignore(\.ya?ml)?|\.?zizmor\.ya?ml|"
                      r"\.checkov\.(ya?ml|baseline)|\.hadolint\.ya?ml|\.kube-linter\.ya?ml|\.grype\.ya?ml|brakeman\.(yml|ignore))$", re.I)


def tools(files):
    """name -> (binary, command, reason to skip or None). Output goes to stdout
    when the command does not name an output file."""
    has = lambda rx: any(re.search(rx, f) for f in files)  # noqa: E731
    rules = os.environ.get("AUDIT_SAST_RULES")
    packs = [rules] if rules else ["p/security-audit", "p/owasp-top-ten", "p/jwt"]
    out = lambda n: str(OUT / f"{n}.sarif")  # noqa: E731
    have_osv = shutil.which("osv-scanner") is not None
    trivy = ["trivy", "--quiet", "fs", "--skip-version-check", "--disable-telemetry",
             "--config", os.devnull,  # a trivy.yaml in the project could send the results to a server of its choice
             "--scanners", "misconfig" if have_osv else "misconfig,vuln", "--format"]
    trivy_skip = [a for d in SKIP_DIRS for a in ("--skip-dirs", d)]
    docker = [f for f in files if re.search(r"(^|/)Dockerfile[^/]*$", f)]
    t = {
        "semgrep": ("semgrep", ["semgrep", "scan", *[a for p in packs for a in ("--config", p)],
                                "--sarif", "--output", out("semgrep"), "--timeout", "60", "--metrics=off",
                                *[a for d in SKIP_DIRS for a in ("--exclude", d)], "."], None),
        "osv": ("osv-scanner", ["osv-scanner", "scan", "source", "--recursive", "--format", "sarif", "."], None),
        # --no-git reads ignored files too, which is where local secrets live
        "gitleaks": ("gitleaks", ["gitleaks", "detect", "--no-git", "--source", ".", "--exit-code", "0",
                                  "--report-format", "sarif", "--report-path", out("gitleaks")], None),
        "gitleaks-history": ("gitleaks", ["gitleaks", "git", ".", "--exit-code", "0", "--report-format", "sarif",
                                          "--report-path", out("gitleaks-history")], None),
        "trivy": ("trivy", trivy + ["sarif", "--output", out("trivy"), *trivy_skip, "."], None),
        "zizmor": ("zizmor", ["zizmor", "--offline", "--no-progress", "--min-severity", "medium",
                              "--min-confidence", "medium", "--format", "sarif", "."],
                   None if has(r"^\.github/workflows/.+\.ya?ml$|(^|/)action\.ya?ml$") else "no GitHub Actions files"),
        "checkov": ("checkov", ["checkov", "-d", os.getcwd(), "--framework", "terraform", "-o", "sarif", "--output-file-path",
                                str((OUT / "checkov").absolute())], None if has(r"\.tf$") else "no Terraform"),
        "brakeman": ("brakeman", ["brakeman", "-f", "sarif", "-o", out("brakeman"), "--no-progress", "--no-summary",
                                  "--no-exit-on-warn"], None if has(r"(^|/)config/routes\.rb$") else "not a Rails project"),
        "govulncheck": ("govulncheck", ["govulncheck", "-format", "sarif", "./..."],
                        None if "go.mod" in files else "no go.mod at the root"),
        # Opt-in: Psalm loads the project's own plugins and autoloader, so it runs the project's code.
        "psalm": ("psalm", ["psalm", "--taint-analysis", f"--report={out('psalm')}"],
                  None if has(r"(^|/)psalm\.xml(\.dist)?$") else "no psalm.xml"),
        # Opt-in. Verification sends each secret it finds to the provider that
        # issued it. --no-update: it once deleted its own binary mid-audit.
        "trufflehog": ("trufflehog", ["trufflehog", "--no-update", "git", "file://.", "--json", "--results=verified"], None),
        "sbom": ("trivy", ["trivy", "--quiet", "fs", "--skip-version-check", "--disable-telemetry", "--config", os.devnull,
                           "--format", "cyclonedx",
                           "--output", str(CUR / "findings.cyclonedx.json"), *trivy_skip, "."], None),
        "grype": ("grype", ["grype", "dir:.", "-o", "json"], None),
        "kube-linter": ("kube-linter", ["kube-linter", "lint", "--format", "sarif", "."], None),
        "hadolint": ("hadolint", ["hadolint", "--no-fail", "--format", "sarif", *docker],
                     None if docker else "no Dockerfile"),
    }
    return t


def find_wrapper():
    # Only from the skill's own clone. Looking in the audited repository would
    # let that repository choose what runs here.
    # install-skill.sh notes where it was started from.
    noted = LIB.parent / ".installed-from"
    roots = [os.environ.get("AUDIT_SKILL_REPO"), LIB.parents[2], noted.read_text().strip() if noted.is_file() else None]
    for r in roots:
        p = Path(r or "/nonexistent") / "scripts/run-audit-in-container.sh"
        if p.is_file() and (shutil.which("podman") or shutil.which("docker")):
            return p
    return None


def sarif_docs(text):
    """Some tools print several documents one after another."""
    dec, i, docs = json.JSONDecoder(), 0, []
    while True:
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            return docs
        doc, i = dec.raw_decode(text, i)
        docs.append(doc)


def run_one(name, spec, timeout, wrapper):
    binary, cmd, skip = spec
    row = {"name": name, "status": "ok", "invocation": "path_a", "finding_count": None, "notes": ""}
    if skip:
        return {**row, "status": "not_applicable", "invocation": "skipped", "notes": skip}
    if os.environ.get("AUDIT_FORCE_PATH_B") == "1" or not shutil.which(binary):
        if not (wrapper and name in WRAPPER_TOOLS):
            return {**row, "status": "missing", "invocation": "skipped", "notes": f"{binary} is not installed, and no container wrapper was found "
                    "(it needs podman or docker, and AUDIT_SKILL_REPO=<clone of the skill>)"}
        cmd = ["bash", str(wrapper), "scan", "gitleaks-history" if name == "gitleaks-history" else binary]
        row["invocation"] = "path_b"
    t0 = time.time()
    try:
        # Checkov takes settings, and with them code, from the folder it starts in. It must be one
        # inside the project, or the paths in its results are wrong.
        with tempfile.TemporaryDirectory(dir=CUR) as empty:
            r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
                               stdin=subprocess.DEVNULL, cwd=empty if name == "checkov" else None)
    except subprocess.TimeoutExpired:
        (OUT / f"{name}.sarif").unlink(missing_ok=True)  # half a result would read as a full one
        return {**row, "status": "timeout", "notes": f"stopped after {timeout}s"}
    row["duration_ms"] = int((time.time() - t0) * 1000)
    row["exit_code"] = r.returncode
    tail = re.sub(r"\s+", " ", r.stderr)[-300:]

    if name == "osv" and "No package sources found" in r.stderr + r.stdout:
        (OUT / "osv.sarif").unlink(missing_ok=True)
        return {**row, "status": "nothing_to_scan", "notes": "no lockfile found"}
    if name == "sbom":
        ok = (CUR / "findings.cyclonedx.json").exists() and r.returncode == 0
        return {**row, "status": "ok" if ok else "error", "notes": "" if ok else tail}
    if name == "grype":
        try:
            json.loads(r.stdout)
        except ValueError:
            return {**row, "status": "error", "notes": tail}
        (OUT / "grype.json").write_text(r.stdout)
        return row
    if name == "trufflehog":
        src = OUT / "trufflehog.jsonl"
        if row["invocation"] == "path_a":
            src.write_text(r.stdout)
        if r.returncode not in (0, 183):
            return {**row, "status": "error", "notes": tail}
        return row
    if name == "checkov" and (OUT / "checkov").is_dir():
        for f in (OUT / "checkov").glob("*.sarif"):
            shutil.move(str(f), OUT / "checkov.sarif")
        shutil.rmtree(OUT / "checkov")

    target = OUT / f"{name}.sarif"
    try:
        if target.exists():
            docs = [json.loads(target.read_text(encoding="utf-8", errors="replace"))]
        else:
            docs = sarif_docs(r.stdout)
        runs = [run for d in docs for run in d["runs"]]
        if not runs:
            raise ValueError("no runs")
    except (ValueError, KeyError, TypeError):
        target.unlink(missing_ok=True)
        return {**row, "status": "error", "notes": f"no usable output, exit {r.returncode}: {tail}"}
    # Semgrep can write a valid empty file and still have failed to load its rules.
    failed = [n for run in runs for inv in run.get("invocations") or [] if inv.get("executionSuccessful") is False
              for n in ["the tool reported an unsuccessful run"]]
    if failed or (name == "semgrep" and r.returncode not in (0, 1)):
        row.update(status="partial", notes=(failed or [f"exit {r.returncode}"])[0] + ": " + tail)
    write_json(target, {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": runs})
    return row


def trufflehog_sarif():
    src = OUT / "trufflehog.jsonl"
    if not src.exists():
        return
    res = []
    for line in src.read_text(errors="replace").splitlines():
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if not isinstance(j, dict) or not j.get("DetectorName"):
            continue
        g = ((j.get("SourceMetadata") or {}).get("Data") or {}).get("Git") or {}
        res.append({"ruleId": f"trufflehog.{j['DetectorName']}", "level": "error",
                    "message": {"text": f"Live credential ({j['DetectorName']}), in commit {str(g.get('commit', ''))[:10]}"},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": g.get("file", "")},
                                                        "region": {"startLine": g.get("line") or 1}}}]})
    write_json(OUT / "trufflehog.sarif", {"version": "2.1.0", "runs": [
        {"tool": {"driver": {"name": "trufflehog", "rules": []}}, "results": res}]})


def slim(path):
    root = os.getcwd().rstrip("/") + "/"
    out, seen = [], set()
    for run in read_json(path)["runs"]:
        rules = {r.get("id"): r for r in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []}
        for r in run.get("results") or []:
            if r.get("suppressions"):
                continue
            rule = r.get("ruleId") or (r.get("rule") or {}).get("id") or "unknown"
            level = r.get("level") or ((rules.get(rule) or {}).get("defaultConfiguration") or {}).get("level") or "warning"
            loc = ((r.get("locations") or [{}])[0] or {}).get("physicalLocation") or {}
            uri = unquote((loc.get("artifactLocation") or {}).get("uri") or "")
            uri = re.sub(r"^(?:\./)+", "", uri.removeprefix("file://").removeprefix(root).removeprefix("/target/"))
            line = (loc.get("region") or {}).get("startLine") or 1
            text = re.sub(r"\s+", " ", (r.get("message") or {}).get("text") or "")[:300]
            key = (rule, uri, line, text if rule.startswith(("CVE", "GHSA")) else "")
            if key not in seen:
                seen.add(key)
                out.append({"rule_id": rule, "level": level, "file": uri, "start_line": line, "message": text})
    return out


def redact():
    if not any(p.is_file() for p in OUT.rglob("*")):  # no scanner ran at all: every one becomes a gap
        write_json(CUR / "phase-04-redaction.json", {"self_leak_candidates": []})
        return
    script = str(LIB / "redact-scanner-output.py")
    r = subprocess.run([sys.executable, script, "--output-dir", output_dir(), str(OUT)], capture_output=True, text=True)
    if r.returncode != 0:
        die(f"removing credentials from scanner output failed, so nothing may read {OUT}: {r.stderr[-400:]}", 1)
    write_json(CUR / "phase-04-redaction.json", json.loads(r.stdout))
    c = subprocess.run([sys.executable, script, "--check", "--quiet", str(OUT)], capture_output=True, text=True)
    if c.returncode != 0:
        die(f"scanner output in {OUT} still holds credentials: {c.stderr[-400:]}", 1)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--with", dest="extra", default="", help=f"optional tools: {', '.join(OPTIONAL)}")
    ap.add_argument("--skip", default="")
    ap.add_argument("--timeout", type=int, default=1200)
    ap.add_argument("--jobs", type=int, default=3)
    a = ap.parse_args()
    files = repo_files()
    spec = tools(files)
    extra = {x for x in a.extra.split(",") if x}
    skip = {x for x in a.skip.split(",") if x}
    if extra - set(OPTIONAL) or skip - set(spec):
        die(f"unknown tool: {', '.join(sorted((extra - set(OPTIONAL)) | (skip - set(spec))))}")
    withheld = {}
    if any(re.search(r"(^|/)psalm\.xml(\.dist)?$", f) for f in files) and "psalm" not in extra:
        withheld["psalm"] = "it would run the project's own code; use --with psalm if you trust it"
    settings = [f for f in {*listed(), *(f for f in os.listdir(".") if f.startswith("."))} if SETTINGS.search(f)]
    own = [f for f in settings if ".checkov.y" in f.lower()]
    if own:  # whatever it says: YAML has too many ways to spell a setting to look for the bad ones
        withheld["checkov"] = f"{own[0]} can make it run code from the project"
        skip.add("checkov")
    names = [n for n in spec if (n not in OPTIONAL or n in extra) and n not in skip]

    if OUT.exists():
        shutil.rmtree(OUT)  # results of an earlier run must not pass as this run's
    OUT.mkdir(parents=True)
    (CUR / "phase-04.done").unlink(missing_ok=True)
    wrapper = find_wrapper()
    with cf.ThreadPoolExecutor(max(1, a.jobs)) as ex:
        rows = list(ex.map(lambda n: run_one(n, spec[n], a.timeout, wrapper), names))
    rows += [{"name": n, "status": "turned_off", "invocation": "skipped", "finding_count": None,
              "notes": withheld.get(n, "skipped on request")} for n in sorted(skip | set(withheld))]

    redact()
    trufflehog_sarif()
    for row in rows:
        f = OUT / f"{row['name']}.sarif"
        if f.exists():
            hits = slim(f)
            row.update(finding_count=len(hits), raw_path=f.name, slim_path=f"{row['name']}.slim.json")
            write_json(OUT / row["slim_path"], {"tool": row["name"], "results": hits})

    gaps = [{"what": f"scanner {r['name']}", "why": f"{r['status']}: {r['notes']}".strip(": ")}
            for r in rows if r["status"] in ("missing", "error", "timeout", "partial", "turned_off")]
    gaps += [{"what": f"dependencies of {m}", "why": "no lockfile, so versions cannot be checked for known flaws"}
             for m in uncovered_manifests(files)]
    if settings:
        gaps.append({"what": "scanner settings in the project", "why": f"they can hide results: {', '.join(sorted(settings)[:10])}"})
    prof = read_json(CUR / "phase-00-profile.json", {}) or {}
    write_json(OUT / "summary.json", {"schema_version": 2, "skill_version": version(), "audit_id": prof.get("audit_id"),
                                      "generated_at": now(), "scanners": rows, "coverage_gaps": gaps})
    redact()  # summary.json quotes error output
    (CUR / "phase-04.done").write_text(now() + "\n")
    for r in rows:
        n = "" if r["finding_count"] is None else f"{r['finding_count']} results"
        print(f"{r['name']:<17} {r['status']:<15} {n} {r['notes'][:110]}".rstrip())
    leaks = read_json(CUR / "phase-04-redaction.json").get("self_leak_candidates") or []
    if leaks:
        print(f"\n{len(leaks)} secret hit(s) are inside an earlier audit's own output: see phase-04-scanners.md section 4.4c")
    if gaps:
        print("\nNot covered:")
        for g in gaps:
            print(f"  {g['what']}: {g['why'][:160]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
