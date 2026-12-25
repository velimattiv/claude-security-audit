# Small project (at most 12,000 lines)

`prepare.py` printed SMALL. This page replaces workflow.md §2, §3 and §4 and the
phase files. Do not read those. Two agents read all the code in different ways, one
sorts what they found into root causes, and others check the serious ones.

**You only run the steps.** Do not read the audited code, the findings or the
scanner output, and do not sort or correct findings yourself. Everything you read
stays in your context and is paid for again at every step. A mid-size model is
enough for this session.

Every command starts with `SKILL_DIR=$(cat .claude-audit/.skill-dir)` and runs
from the root of the audited repository.

1. **Rules and scanners.** Start `python3 "$SKILL_DIR/lib/run-scanners.py"` in the
   background. Read the README and write `.claude-audit/current/project-rules.md`, at
   most 15 lines: who the users are and what each may do, which data would hurt if it
   got out, and what the project's own documents accept as a risk, and for what: a
   risk accepted for invented data is not accepted for real data. Then run
   `python3 "$SKILL_DIR/lib/github-settings.py"`, which reads what GitHub enforces.
2. **Plan:** `python3 "$SKILL_DIR/lib/baseline.py" known` if an earlier baseline
   exists, then `python3 "$SKILL_DIR/lib/plan-agents.py" plan`. Tell the user the
   number of agents and the cost, and go on. If it names a skipped folder that is
   deployed or served, add it to `paths_included` in `partitions.json` (`"mock/**"`
   beside `"**"`) and plan again.
3. **Start all planned agents at once**, as `agent-plan.json` says: `subagent_type`
   "general-purpose", the plan's `model` and `effort`, and the prompt "Read
   <root>/.claude-audit/current/prompts/<agent id>.md and follow it exactly."
   In Copilot CLI leave `model` and `effort` out. Then wait. Say nothing until all
   are done.
4. **Join:** `python3 "$SKILL_DIR/lib/merge-findings.py"`. Exit 3 names output to
   send back to its agent, once. After that use `--final`.
5. **Sort:** `python3 "$SKILL_DIR/lib/plan-agents.py" group` when the scanners are
   done, start the agent it names, wait, and join again. This is the step where
   findings become root causes. Nothing is dropped here.
6. **Prove:** `python3 "$SKILL_DIR/lib/plan-agents.py" prove`, start the agents it
   names at once, wait, and join again. It takes the serious root causes only. When it
   names a `join` agent first, start that one, join, and run `prove` again.
7. **Finish:** `python3 "$SKILL_DIR/lib/finish-audit.py"`. Read only the top of the
   report, down to the table under "Start here", and end as workflow.md §8 says.
