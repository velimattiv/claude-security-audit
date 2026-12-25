# Incremental modes

A full audit reads everything. These read what changed. Until v3 this was one
mode called `delta`; `mode: delta` now means `mode: update`.

| Mode | Question | Agents | Saves a baseline |
|---|---|---|---|
| `update` | What changed since the last audit, and are the open findings there still open? | one per changed area, a plain reader for the changed files, a second look at the risky ones, then sorting and proving | yes |
| `diff` | Does this branch make anything worse? | one, plus one to prove what is new and serious | no |
| `fix-check` | Does this branch really fix the findings it touches? | one | no |

Run `update` often: weekly, or before a release. `diff` fits a pull request.

## What an update reviews

`baseline.py changes` compares file hashes with the last audit and writes
`changes.json` and `known-findings.json`. From them `plan-agents.py` plans:

- **changed areas**, with the changed files as the starting point;
- **areas nobody finished last time**;
- **areas with a finding to recheck**: one whose file changed, or whose acceptance
  ran out;
- **shared controls**: when a file that many areas rely on changed (Phase 3's
  keystone files), one agent compares what it guaranteed before and now, and checks
  its callers. A change in a login helper matters most where nothing else changed;
- **configuration**, when configuration or deployment files changed.

Nothing changed means no agents, and the scanners still run: new flaws in old
dependencies are news.

## What happens to known findings

| An agent says | Result |
|---|---|
| fixed, and names the control that stops it now | closed |
| fixed, without evidence | stays open, and a gap |
| still open | stays open, keeps its age |
| nothing, although it was due | stays open, and a gap |
| not due, because nothing near it changed | stays open |

A reader can find a known flaw again and rate it higher:

| | Its file did not change | Its file changed |
|---|---|---|
| checked before | keeps its rating, and the disagreement is a gap | sorted again, and proved if serious |
| never checked | sorted again, and proved if serious | sorted again, and proved if serious |
| accepted | stays accepted, and a gap | the same, or open again if its own line changed |

**Silence never closes a finding.** Accepted ones stay accepted until their date,
unless the flagged line changed. When a reviewer now rates one higher, it stays
accepted and the report asks for a new decision. False positives stay dismissed as
long as the flagged line stays the same. All of this follows a renamed file.

Work that was due and not finished (a recheck, a shared control, configuration, an
area) stays due and is planned again next time.

**Decisions** are a log in the baseline, and the last one counts. Yours and a
teammate's are combined when the committed baseline arrives through git. In a
`diff`, decisions are read from the commit the branch started from: a pull request
cannot dismiss its own findings. If the branch changes anything in `.claude-audit/`, the
script stops: do not work around that, tell the user. Changes to the committed baseline
are listed as a gap for a person to confirm.

## When a full audit is due

`baseline.py changes` refuses to go on when more than 40% of the source files
changed, or when an old baseline cannot be compared. It advises a full audit when
the last one is over 90 days old. An update never reads old code with fresh eyes,
so do not skip that forever.

## Limits

- A change can break something in an area that did not change and shares no
  keystone file. A reviewer follows callers from the changed files, but only so far.
- A baseline from v2 has no file hashes. The first update then uses git, and needs
  the old commit in the local clone.
- `diff` reviews against the point where the branch left its base, including files
  that are not committed yet.
