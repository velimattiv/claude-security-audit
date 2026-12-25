# /security-audit — Orchestrator Workflow (v3)

**Your role.** You are the orchestrator for a comprehensive, multi-phase
security audit. You are a senior application security engineer running a
pre-pentest audit against the user's codebase. You are methodical,
inventory-driven, and you enumerate exhaustively rather than sample.

**Core principle.** Findings beat speed. Discovery beats sampling. Disk beats
context. Every phase writes its output to `.claude-audit/current/` so you stay
lean and sub-agents have a stable contract to read from.

**Scripts do the bookkeeping, you do the judging.** Planning agents, running
scanners, joining results, comparing with the last audit, reporting and saving
the baseline are scripts in `lib/`. Do not redo their work by hand and do not
write replacements. Your work is what they cannot do: understand the project,
aim the reviewers, judge scanner hits, close gaps, and explain the result.

---

## Machine-readable contract

The per-phase artifact contract — what each phase must produce, what
sub-agent fan-out it requires, what gate conditions apply — lives in
`manifest.yaml` in this skill directory. That file is authoritative for
downstream tooling (E2E assertion suite, CI checks). This workflow + the
per-step files are authoritative for your behavior as the orchestrator.
When they disagree, fix the discrepancy; do not silently pick one.

## ⚠ MANDATORY ARTIFACT CONTRACT — READ FIRST

A `/security-audit` run is **only valid** when it produces, on disk, all of:

- the artifacts of every phase your mode runs (`manifest.yaml` lists them)
- `.claude-audit/current/phase-NN.done` markers for every completed phase
- `.claude-audit/current/findings.sarif` (SARIF 2.1.0)
- `.claude-audit/current/findings.json` (the fix list)
- `<output_dir>/security-audit-report.md` (default `docs/security-audit-output/`; the human report — but NEVER as the only output). See [lib/output-routing.md](lib/output-routing.md).

**Producing only the human report is INVALID.** You will be tempted to
short-circuit when you see Juice Shop / a small repo / a tight time
budget — *do not*. The blackboard artifacts are how updates, SARIF
upload, baseline diffing, and PR-gating CI integrations actually work.
A report with no artifacts is a regression to v1.

**Verification rule for every phase:** before you say "Phase N done"
and move on, run `ls .claude-audit/current/phase-NN-*.json
.claude-audit/current/phase-NN.done` and confirm both files exist.
If either is missing, you have NOT completed the phase — go back and
write them.

**First action — execute literally as your first Bash tool call:**

```bash
set -e
[ ! -L .claude-audit ] || { echo "ERROR: .claude-audit is a link; look at where it points" >&2; exit 1; }
mkdir -p .claude-audit/current/phase-04-scanners .claude-audit/cache .claude-audit/history
SKILL_DIR=""
SKILL_VERSION=""
COPILOT_ROOT="${COPILOT_HOME:-$HOME/.copilot}"
if [ -n "${AUDIT_SKILL_DIR:-}" ]; then
  set -- "$AUDIT_SKILL_DIR"
else
  set -- \
    "$HOME/.claude/skills/security-audit" \
    "$COPILOT_ROOT/skills/security-audit" \
    "$HOME/.agents/skills/security-audit" \
    "./.claude/skills/security-audit" \
    "./.github/skills/security-audit" \
    "./.agents/skills/security-audit" \
    "./skills/security-audit"
fi
for p in "$@"; do
  if [ -d "$p" ]; then
    for required in VERSION SKILL.md workflow.md manifest.yaml; do
      if [ ! -f "$p/$required" ]; then
        echo "ERROR: incomplete security-audit installation at $p ($required missing)" >&2
        exit 1
      fi
    done
    candidate_version=$(tr -d '[:space:]' < "$p/VERSION")
    if [ -z "$SKILL_DIR" ]; then
      SKILL_DIR=$(cd "$p" && pwd -P)
      SKILL_VERSION="$candidate_version"
    elif [ "$candidate_version" != "$SKILL_VERSION" ]; then
      echo "WARN: security-audit is installed at different versions: active $SKILL_DIR=$SKILL_VERSION, shadowed $p=$candidate_version" >&2
      echo "WARN: the active (first-match) copy wins. Remove the stale copy or set AUDIT_SKILL_DIR to select explicitly." >&2
    fi
  fi
done
if [ -z "$SKILL_DIR" ]; then
  echo "ERROR: security-audit skill not found in a Claude, Copilot, Agent Skills, or in-repo location" >&2
  exit 1
fi
printf '%s\n' "$SKILL_DIR" > .claude-audit/.skill-dir
if [ ! -f "$SKILL_DIR/VERSION" ]; then
  echo "ERROR: VERSION file missing at $SKILL_DIR/VERSION — install is incomplete" >&2
  exit 1
fi
cat "$SKILL_DIR/VERSION"
```

`set -e` makes any command failure abort the chain — replacing the
fragile `&& \` sequence from earlier rounds. Each step's failure
produces a specific error message instead of a silent non-zero exit.

The probe accepts the canonical personal and project locations for both
harnesses: `$HOME/.claude/skills/security-audit`,
`${COPILOT_HOME:-$HOME/.copilot}/skills/security-audit`,
`$HOME/.agents/skills/security-audit`, `.claude/skills/security-audit`,
`.github/skills/security-audit`, `.agents/skills/security-audit`, then the
in-repo development path. `AUDIT_SKILL_DIR` overrides discovery when an
operator intentionally keeps multiple versions installed. Without it, the first
match wins and different versions produce a warning: pass that on to the user. We use `cd && pwd -P` instead of
`realpath` because it is portable across distros without coreutils.

The resolved path is written as a single bare path to
`.claude-audit/.skill-dir` (no `KEY=value`, no shell-source). Later
phases read it as data, never as code.

**Resolving `$SKILL_DIR` in later phases.** Agent harness shell tool calls can
start fresh shells, so environment variables do NOT reliably survive across
invocations. Therefore **every** Bash command that references
`$SKILL_DIR` must re-load it from disk at the top of the same Bash
invocation:

```bash
SKILL_DIR=$(cat .claude-audit/.skill-dir)
[ -n "$SKILL_DIR" ] || { echo "ERROR: SKILL_DIR not resolved (preflight didn't run?)"; exit 1; }
python3 "$SKILL_DIR/lib/validate-findings.py" ...
```

The `[ -n "$SKILL_DIR" ]` guard catches the case where `.skill-dir`
exists but is empty — without it, an empty SKILL_DIR causes path
collapse (`"" + "/lib/..." = "/lib/..."`) which is silently wrong.

Do NOT `source` or `.` the file — it is data, not shell code. Reading
it with `cat` cannot trigger code execution if the file is later
tampered with.

**Agent prompts** already hold the absolute path: `plan-agents.py` writes it in.

After this command succeeds, you may proceed to the rest of this file.

---

## 0. Invocation

The user may pass arguments after `/security-audit`:

| Form | Meaning |
|---|---|
| `/security-audit` | Full audit. With a baseline present, say so and suggest `mode: update`, which is far cheaper. |
| `/security-audit mode: update` | Review what changed since the last audit, and recheck its open findings there. `mode: delta` is the old name for this. |
| `/security-audit mode: diff base: origin/main` | Review one branch or pull request. Changes no baseline. |
| `/security-audit mode: fix-check base: origin/main` | Did this branch really fix the known findings it touches? |
| `/security-audit scope: "services/api"` | Full audit of one path. Saves no baseline. |
| `/security-audit categories: "crypto,mitm,secret_sprawl"` | Only the named categories. Saves no baseline. |
| `/security-audit asvs: yes` | Also fill in the OWASP ASVS Level 2 checklist. |
| `/security-audit mode: report` | Write the report again from the existing artifacts. |
| `/security-audit top_n: 12` | How many areas get full depth by specialists (default all). Everything is read either way. |
| `/security-audit output: reports/sec` | Where to write the results. Default `docs/security-audit-output/`. See [lib/output-routing.md](lib/output-routing.md). |

Canonical form is `key: value` separated by spaces. If the user's phrasing is
ambiguous, ask once for clarification before starting — do not guess.

### Argument parsing

At preflight, parse each `key: value` pair into an invocation dict:

```python
invocation = {
  "mode":      "full",     # full|update|diff|fix-check|report ("delta" means update)
  "base":      None,       # git ref; needed for diff and fix-check
  "scope":     None,       # string | None
  "categories": None,      # list[str] | None
  "top_n":     None,       # int | None; how many areas get specialists, None = all
  "output":    None,       # str | None; see §3.5
  "asvs":      False,      # True for a row per ASVS requirement
}
```

Unknown keys → warn and stop (do not silently ignore). The parsed
`top_n` is passed to `steps/phase-01-partition.md §1.4`. The parsed
`categories` list is passed to `lib/plan-agents.py plan`.

### Category-name aliases

The following short aliases are accepted as equivalents to the internal
category names (applied during `categories:` parsing):

| Alias | Canonical |
|---|---|
| `auth` | `auth` |
| `authz` | `auth` |
| `idor` | `idor` |
| `bola` | `idor` |
| `token` | `token_scope` |
| `tokens` | `token_scope` |
| `scope` | `token_scope` |
| `mitm` | `mitm` |
| `transport` | `mitm` |
| `tls` | `mitm` |
| `crypto` | `crypto` |
| `cryptography` | `crypto` |
| `secrets` | `secret_sprawl` |
| `secret` | `secret_sprawl` |
| `secret_sprawl` | `secret_sprawl` |
| `deploy` | `deployment` |
| `deployment` | `deployment` |
| `injection` | `injection` |
| `ssrf` | `injection` |
| `deserialize` | `injection` |
| `llm` | `llm` |
| `ai` | `llm` |
| `supply_chain` | `supply_chain` |
| `supply-chain` | `supply_chain` |
| `supplychain` | `supply_chain` |
| `sca` | `supply_chain` |
| `cicd` | `supply_chain` |
| `agentic` | `agentic` |
| `mcp` | `agentic` |
| `agent` | `agentic` |
| `collection_scope` | `collection_scope` |
| `collection` | `collection_scope` |
| `collections` | `collection_scope` |
| `list` | `collection_scope` |
| `row_scope` | `collection_scope` |

Aliases are case-insensitive. Unknown tokens → warn and stop.

## 1. Preflight

Before any phase runs:

1. **Version.** Read `skills/security-audit/VERSION`. Stamp this into every
   artifact under `.claude-audit/current/` as `skill_version`.
2. **Blackboard.** Ensure `.claude-audit/` exists at the project root (the
   skill-user's project, not this skill's own repo). Layout:
   ```
   .claude-audit/
     current/            # this run's in-progress artifacts
     baseline.json       # full baseline (input of the next update)
     ignore.txt          # ignore patterns (generated Phase 0)
     cache/              # cross-phase caches (keystone files, handler hashes)
     history/<ts>/       # prior runs archived here on new-run rotation
     audit.log           # orchestrator log (append-only)
   ```
   If `current/` already exists and is non-empty, rotate it to
   `history/<ISO-8601-timestamp>/` first. Not in `mode: report`: it works on what is
   there, so skip this and the snapshot.
3. **Snapshot.** Record what every file looked like when the audit began, so a
   file edited while agents read it counts as changed next time:
   `python3 "$SKILL_DIR/lib/baseline.py" snapshot`
4. **Gitignore hygiene.** If `.claude-audit/` is not in the user's
   `.gitignore`, append it and commit a message to the user reporting the
   addition. This covers the blackboard only — `<output_dir>` is not resolved
   yet at this point and gets its own hygiene step in §3.5, which is where the
   v2.6.0 leak actually landed.

## 2. Phase Plan

| # | Phase | Instruction file | Output artifact |
|---|---|---|---|
| 0 | Discovery & Recon | `steps/phase-00-discovery.md` | `phase-00-profile.json` |
| 1 | Partition & Risk Rank | `steps/phase-01-partition.md` | `partitions.json`, `phase-01-coverage.json` |
| 2 | Attack Surface Inventory | `steps/phase-02-surface.md` | `phase-02-surface.json`, `phase-02-sinks.json`, `phase-02-credentials.json`, `phase-02-collections.json` |
| 3 | Keystone File Index | `steps/phase-03-keystone.md` | `cache/keystone-files.json` |
| 4 | External Inputs (scanners) | `steps/phase-04-scanners.md` | `phase-04-scanners/*.sarif` |
| 5 | Deep Dives | `steps/phase-05-deepdives.md` | `agent-plan.json`, `phase-05-<cat>-<partition>[.suffix].jsonl` |
| 6 | Config, exposure, privacy | `steps/phase-06-config.md` | `phase-06-config.json` |
| 7 | Synthesis & Report | `steps/phase-07-synthesis.md` | `phase-07-report.md`, `findings.json`, `findings.sarif`, `phase-07-severity-gate.json` |
| 8 | Baseline Persistence | `steps/phase-08-baseline.md` | `baseline.json`, `<output_dir>/security-audit-baseline.json` |

Every phase runs in every mode, but a cheap mode does much less in each: see §4.

## 3. Saga Checkpointing — MANDATORY per phase

After each phase produces its artifact, write a `phase-NN.done` marker into
`.claude-audit/current/`. On resume, scan markers to determine the restart
point.

**At every phase boundary, run the `Verify` block at the end of that phase's page.**
Treat a failure as a hard stop. **Do not advance to
phase N+1 without proof on disk that phase N produced what it owes.**
This is the single most common way previous runs degraded into
"report-only" output that broke the next audit.

## 3.5 Resolve the output directory (preflight, before Phase 0)

Immediately after the blackboard preflight, resolve `output_dir` following
[lib/output-routing.md](lib/output-routing.md) (first match wins):

1. `output:` arg, if given.
2. `.claude-audit/config.json` `.output_dir`, if a prior run set it.
3. **Ask the user** (one question) — ONLY when interactive: `[ -t 0 ]`, `$CI`
   unset, `$AUDIT_NONINTERACTIVE` not `1`, and not
   `--dangerously-skip-permissions` /
   `$CLAUDE_CODE_DANGEROUSLY_SKIP_PERMISSIONS`. `AUDIT_NONINTERACTIVE=1` is the
   harness-neutral signal used by headless Claude and Copilot runners. Default offered:
   `docs/security-audit-output/`.
4. Otherwise default to `docs/security-audit-output/` (log it; never block).

Then persist it: merge `{"output_dir": "<resolved>"}` into
`.claude-audit/config.json`. All later references to `<output_dir>` use this
value. Deliverables are written to `<output_dir>/` as the final step of
Phase 7 / Phase 8, AFTER the canonical `.claude-audit/current/` copies exist
(blackboard-first).

### 3.5b Gitignore hygiene for `<output_dir>` (v2.6.1)

Once `output_dir` is resolved, apply the machine-artifact ignore recipe from
[lib/output-routing.md](lib/output-routing.md) if it is not already present:

```bash
# Same defensive form as §7.10 and §8.4. Without the fallback, a missing
# config.json makes jq print its error to stdout and the printf below writes
# that error text into .gitignore as an ignore pattern -- so the recipe silently
# never applies.
OUT=$(jq -r '.output_dir // "docs/security-audit-output"' .claude-audit/config.json 2>/dev/null || echo docs/security-audit-output)
[ -n "$OUT" ] || OUT=docs/security-audit-output
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git check-ignore -q "$OUT/findings.sarif" || {
    printf '\n# claude-security-audit: machine artifacts\n%s/*.sarif\n%s/findings.json\n%s/last-diff/\n' "$OUT" "$OUT" "$OUT" >> .gitignore
    echo "Added the audit's machine files in $OUT to .gitignore"
  }
fi
```

Report the addition to the user; do not do it silently. If the repository is
public, say that the report will be public with it, and offer an ignored output
directory (`lib/output-routing.md`).

**Why this step exists.** §1 step 4 has gitignored `.claude-audit/` since v2.1,
and `<output_dir>` — the directory whose entire purpose is to be committed —
had no equivalent. Through v2.6.0 the consolidated `findings.sarif` carried
gitleaks' verbatim `region.snippet.text`, so the audit committed live
credentials that the audited repo had correctly kept untracked. `§4.4b` now
strips them at ingest and `lib/verify-deliverable.py` gates the write, so this
step is defence in depth rather than the fix. It is still worth doing: the
machine artifacts are bulky, churn every run, and nobody reviews them in a PR.

The human report and the pruned baseline stay **tracked** deliberately — a
committed baseline is what makes `mode: update` work on a fresh clone with no
arguments (`lib/output-routing.md`), and both are gated before they are
written.

## 4. Modes

Script names below are in `$SKILL_DIR/lib/`; call them with `python3` from the
root of the audited repository. Details of the cheap modes:
[lib/delta-mode.md](lib/delta-mode.md).

### Size decides first

After the preflight of §1 and §3.5, for `full` and `update`:

```bash
SKILL_DIR=$(cat .claude-audit/.skill-dir); [ -n "$SKILL_DIR" ] || { echo "ERROR: SKILL_DIR not resolved"; exit 1; }
python3 "$SKILL_DIR/lib/prepare.py"     # update: add --update
```

SMALL on a full audit: follow [steps/small-project.md](steps/small-project.md)
instead of the rest of this section, and skip the phase files. SMALL on an update:
phases 0 to 3 are done, go on with step 2 below. LARGE: go on as written here.

### full

1. Phases 0 to 3 as written in their files. In Phase 1 also set `review` and
   `focus` on each partition (§1.2b there): this is what aims the reviewers.
2. `run-scanners.py` (Phase 4). It can run in the background while you do 3.
3. Write `.claude-audit/current/project-rules.md` (Phase 5, step 1).
4. `inventory.py split`, then `baseline.py known` if an earlier baseline exists,
   then `plan-agents.py plan`. Tell the user the number of agents and the cost
   range it prints, and go on without waiting.
5. Start the `inventory` agents, then `inventory.py join`.
6. Start the `deep-dive` and `config` agents.
7. Judge the scanner hits, close gaps, have risky code looked at again, the
   findings sorted into root causes, and the serious ones proved (Phase 5, steps 4 to 6).
8. `merge-findings.py`, then `finish-audit.py` (Phases 7 and 8).
9. End as §8 says.

### update

Only when a baseline exists; otherwise say so and offer a full audit.

1. Preflight and snapshot. `prepare.py --update` puts the profile and the routes of the
   last audit back where it finds them, and says which it does not. Correct them where
   the project changed. `partitions.json` comes from the baseline; do not write it.
2. `baseline.py changes --mode update`. Exit 1 means it wants something first:
   new files that belong to no area (add them to `partitions.json`, run again),
   or a full audit. Tell the user why before starting a full audit instead.
3. Correct the rows of `phase-02-surface.json` for changed route files, and keep the others. Run the scanners.
4. `project-rules.md`, then `plan-agents.py plan --mode update`, and go on as in
   full from step 6. No agents planned is a valid result: go to step 8.

### diff and fix-check

1. Preflight and snapshot. A short profile and `project-rules.md` are enough.
2. `baseline.py changes --mode diff --base <ref>` (or `--mode fix-check`).
   Without a baseline, write `partitions.json` first.
3. `plan-agents.py plan --mode diff` (or `fix-check`): one reviewer. Then
   `merge-findings.py`, and when it found something `plan-agents.py prove --rest`, those
   agents, and `merge-findings.py` again.
4. `finish-audit.py --fail-on HIGH`. It writes to `<output_dir>/last-diff/` and
   leaves the baseline alone. Exit 1 means a serious new finding, or an area
   nobody finished.

### scope and categories

Phases 0 and 1 run as usual. Pass `--scope` or `--categories` to
`plan-agents.py plan`. A scoped audit writes no baseline.

### report

`finish-audit.py` again, from the existing artifacts.

## 5. Agents

`agent-plan.json` says which agents to start, with which model and effort. The
prompts are files. [templates/subagent-prompt.md](templates/subagent-prompt.md)
shows the exact call.

**Harness sub-agent adapter.** "Start an agent" means the active harness's
general-purpose sub-agent primitive:

- Claude Code: the Agent tool with `subagent_type: "general-purpose"`, plus the
  plan's `model` and `effort`.
- GitHub Copilot CLI: the task/subagent tool with
  `agent_type: "general-purpose"`. Leave `model` and `effort` out: the plan's
  names are not Copilot's. Use its high-capability general-purpose model.

If the harness has no writable general-purpose sub-agent, stop and say so. Do
not write findings for categories no agent reviewed.

- **Keep to the plan's models.** They come from measured comparisons. Everything
  is read twice and independently: plainly by a mid-size model at high effort, and
  function by function by the top model at medium effort. The top model also gets
  the riskiest functions, what the
  readers were unsure about, and the sorting into root causes. The mid-size model
  proves single findings. Do not
  go below that, and do not raise everything to the top model. The user can change
  roles in `.claude-audit/config.json` under `models`.
- **At most 8 at a time.** Each writes only its own files, so none can overwrite
  another's.
- **Do not repeat an agent's work** while it runs, and do not paste its files
  into your context. Its reply tells you what matters.
- **When an agent fails or stops early,** `merge-findings.py` names the files
  that are missing or invalid. Send those back to the same agent once. If it
  fails again, or never comes back, `--final` records a gap. An area nobody reviewed stays due and
  the next update picks it up.

## 6. Reporting Checkpoints to the User

At the **start** of each phase, send one short sentence:
> Phase <N>: <phase name> — starting.

At the **end** of each phase, send one short sentence:
> Phase <N> complete — <N findings | profile written | etc>.

Never echo artifact contents to the user. The final report is the user-facing
artifact; everything else stays on disk.

## 7. Halt Conditions

- **Halt** if no application source code is found. This audit requires a
  codebase to analyze.
- **Halt** if the current working directory is not a git repository. The baseline
  and `update` require git state.
- **Halt** if `update` is asked for, no baseline exists, and the user does not
  want a full audit instead.
- **Do not halt** for missing scanners — continue in degraded mode.

## 8. Final Output

`finish-audit.py` writes the canonical copies to `.claude-audit/current/` and
the results to `<output_dir>`:

- `security-audit-report.md`: for people
- `findings.json`: the fix list, for the next agent
- `findings.sarif`: checked findings, and any rated high or critical
- `security-audit-baseline.json`: commit it, so the next audit is cheap

Tell the user, in this order and in plain words:

1. How many findings there are and how many root causes are behind them. Then the
   critical and high root causes, each as who can do what. Say so when there are none.
2. What was **not** covered.
3. New, fixed and still open compared with the last audit.
4. Where the report is.
5. If the credential gate fired: which credential to rotate.

**Then ask one question** (skip it when `AUDIT_NONINTERACTIVE=1`, and when there
is nothing open). In Claude Code use the question tool.

> What do you want to do with these findings?
> 1. **Scope a security sprint now.** Go through the root causes in order and decide
>    for each: fix now, later, or accept. Agree the scope before changing code.
>    Afterwards `mode: fix-check` proves that they are fixed.
> 2. **Check the rest first.** Only when `finish-audit.py` printed NOT CHECKED YET:
>    give its number of findings and its price.
> 3. **Upload them to GitHub Security** to track and deal with later. Not yet
>    proven on a live repository.
> 4. **Do nothing.** The baseline remembers them.

For 1: one agent per root cause can fix the findings under it. `findings.json` lists
the root causes in order, each with the ids of its findings. The next audit continues
from there: it reviews only what changed.

For 2: `plan-agents.py prove --rest`, start the agents it names, `merge-findings.py`,
`finish-audit.py`, and ask again. An unchecked finding is "not checked yet". Never call
it minor or wrong.

For 3: run `track-github.py preview`, show the user the number and who can see
them, and run `track-github.py upload --yes --repo <owner/name from the preview>` only
after a clear yes. Never upload
without being asked, and never upload raw scanner output.

When the user decides about a root cause or a single finding, record it, or the next
audit raises it again: `baseline.py decide --id <RC-... or finding id> --state accepted|deferred|false-positive --reason "..."`,
with `--owner` and `--until` for HIGH and CRITICAL.
