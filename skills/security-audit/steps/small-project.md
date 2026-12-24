# Small project (at most 12,000 lines)

`prepare.py` printed SMALL. This page replaces workflow.md §2, §3 and §4 and the
phase files. Do not read those. Two agents read all the code in different ways,
and a stronger model checks the risky parts and tries to disprove what they found.

Every command starts with `SKILL_DIR=$(cat .claude-audit/.skill-dir)` and runs
from the root of the audited repository.

1. **Rules.** Read the README and the settings, not the rest of the code. Write
   `.claude-audit/current/project-rules.md`, at most 15 lines: who the users are
   and what each may do, which data would hurt if it got out, and what the
   project's own documents accept as a risk.
2. **Scanners:** `python3 "$SKILL_DIR/lib/run-scanners.py"`, in the background.
3. **Plan:** `python3 "$SKILL_DIR/lib/baseline.py" known` if an earlier baseline
   exists, then `python3 "$SKILL_DIR/lib/plan-agents.py" plan`. Tell the user the
   number of agents and the cost, and go on.
4. **Start all planned agents at once** ([../templates/subagent-prompt.md](../templates/subagent-prompt.md)).
   Meanwhile judge the scanner hits (`phase-04-scanners/*.slim.json`). File real,
   reachable ones in `.claude-audit/current/scanner-findings.jsonl` in the format of
   `brief.md`, with `evidence_class` "external_scanner". Do not read the code again
   yourself: that is the agents' work.
5. **Join:** `python3 "$SKILL_DIR/lib/merge-findings.py"`. Exit 3 names output to
   send back to its agent, once. After that use `--final`.
6. **Same flaw twice?** Read `possible-duplicates.json`. Put pairs that are truly
   one mistake in `duplicates.json`: `[{"keep": id, "drop": [ids], "why": "..."}]`.
   Two mistakes in one function stay two findings. When unsure, leave them.
7. **Check:** `python3 "$SKILL_DIR/lib/plan-agents.py" inspect`, start those agents,
   and join again. If the second look found something serious, run `inspect` and the
   join once more.
8. **Finish:** `python3 "$SKILL_DIR/lib/finish-audit.py"`, then end as workflow.md §8
   says.
