#!/usr/bin/env python3
"""Decide how big this audit is, and do phases 0 to 3 by script for a small project.

  prepare.py [--update]

Prints SMALL or LARGE. A small project has at most 12,000 lines of source: one
agent can read all of it, so an inventory of routes, lists and data exits has
nothing to add. Everything is one area, and steps/small-project.md is the rest.
With --update the areas are left to the baseline, and a large project gets the
profile and the routes of its last audit back.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from audit_common import (AUDIT, CUR, SMALL_LOC, count_lines, exact_now, is_risky_file, load_sibling, now, read_json, repo_files,  # noqa: E402
                          reviewable, version, write_json, write_text)

LANGS = {".py": "python", ".ts": "typescript", ".tsx": "typescript", ".js": "javascript", ".jsx": "javascript", ".java": "java",
         ".kt": "kotlin", ".go": "go", ".rb": "ruby", ".php": "php", ".cs": "csharp", ".rs": "rust", ".vue": "vue"}
LLM_RX = re.compile(r"\b(openai|anthropic|langchain|llama_index|litellm|bedrock-runtime|generativeai|ollama)\b", re.I)
AGENT_RX = re.compile(r"modelcontextprotocol|\bmcp\b.{0,20}\bserver\b|\bfastmcp\b|\btool_calls?\b", re.I)


def restore():
    """The newest profile and routes of an earlier run, for an update to correct."""
    for name, what in (("phase-00-profile.json", "the profile"), ("phase-02-surface.json", "the routes")):
        found = sorted((AUDIT / "history").glob(f"*/{name}"), key=lambda f: f.stat().st_mtime)
        if (CUR / name).exists():
            continue
        if found:
            write_text(CUR / name, found[-1].read_text(encoding="utf-8"))
            print(f"{what}: taken from {found[-1]}. Correct what changed since.")
        else:
            print(f"{what}: no earlier copy here. Write {CUR / name} as its phase says.")


def main():
    files = [f for f in repo_files() if reviewable(f)]
    if not files:
        print("No application source code found.")
        return 2
    loc = sum(count_lines(f) for f in files)
    update = "--update" in sys.argv[1:]
    if loc > SMALL_LOC:
        if update:
            restore()
        print(f"LARGE: {loc} lines in {len(files)} files. Follow workflow.md §4.")
        return 0
    text = "\n".join(Path(f).read_text(encoding="utf-8", errors="replace") for f in files)
    langs = sorted({LANGS[Path(f).suffix] for f in files if Path(f).suffix in LANGS})
    head = {"schema_version": 1, "skill_version": version(), "audit_id": f"audit-{exact_now()}", "generated_at": now()}
    write_json(CUR / "phase-00-profile.json", {
        **head, "topology": {"kind": "single"}, "size": "small", "languages": langs,
        "llm_usage": {"detected": bool(LLM_RX.search(text))}, "mcp_agentic": {"detected": bool(AGENT_RX.search(text))}})
    old_areas = update and load_sibling("baseline.py").manifest_rows(load_sibling("baseline.py").load(required=False))
    if not old_areas and not (CUR / "partitions.json").exists():
        write_json(CUR / "partitions.json", {
            **head, "schema_version": 2, "notes": ["small project: one area"], "partitions": [{
                "id": "app", "kind": "dir", "path": ".", "loc": loc, "languages": langs, "frameworks": [], "paths_included": ["**"],
                "depth": "full", "review": "front-line", "risk": {"score": 8, "exposure": 4, "sensitivity": 4, "age_complexity": 0}}],
            "deep_dive_budget": {"top_n": 1, "full_depth_count": 1, "inventory_only_count": 0}})
    write_json(CUR / "phase-01-coverage.json", {**head, "files": len(files), "unmatched": []})
    write_json(CUR / "phase-02-surface.json", {**head, "surfaces": []})
    for name in ("sinks", "credentials", "collections"):
        write_json(CUR / f"phase-02-{name}.json", {**head, name: []})
    for name in ("egress", "collections"):
        write_text(CUR / f"phase-06-{name}.jsonl", "")
    old = {k["path"]: k for k in (read_json(AUDIT / "cache/keystone-files.json", {}) or {}).get("keystone_files") or []}
    for f in files:
        if is_risky_file(f):
            old.setdefault(f, {"path": f, "partitions": ["app"], "reasons": ["access or session code, by name"]})
    write_json(AUDIT / "cache/keystone-files.json", {**head, "keystone_files": [k for p, k in old.items() if Path(p).exists()]})
    for n in range(4):
        write_text(CUR / f"phase-0{n}.done", now() + "\n")
    print(f"SMALL: {loc} lines in {len(files)} files. Phases 0 to 3 are done. Follow steps/small-project.md.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
