# Phase 8 — Baseline

`finish-audit.py` does this at the end of every full audit and every update. To
run it alone: `python3 "$SKILL_DIR/lib/baseline.py" write`.

**Writes**

- `.claude-audit/baseline.json`: everything, not in git.
- `<output_dir>/security-audit-baseline.json`: the short form. **Commit it.** It
  makes the next audit cheap on any clone. It holds titles, places, ratings and
  decisions, without descriptions or steps to exploit.
- `.claude-audit/current/phase-08.done`

Both pass the credential gate (`lib/verify-deliverable.py`) first. If it removes
something, say so in the summary: see `phase-07-synthesis.md §7.10a`.

## What it remembers

- **A hash of every file** as it was when the audit started. The next update
  compares contents, so squash merges and rebases do not confuse it.
- **Open findings** with the date they were first seen and every change of rating.
  Both are carried over and never reset.
- **Decisions**: accepted, deferred, false positive (`baseline.py decide`).
- **Closed and disproved findings**, so that they are not raised again as new.
- **`not_reviewed`**: areas nobody finished. The next update reviews them even if
  nothing in them changed.

## When no baseline is written

- After a `diff`, a `fix-check`, or an audit of one path or some categories: they
  saw only a part.
- When a serious finding was lowered or vanished with no recorded reason (R4). If
  such a run could save itself, the next one would have nothing to compare with
  and the mistake would become the truth. Record the reason, do not just run
  again. The old baseline stays.

Overdue findings and acceptances without an owner or date (L1 to L3) do not block
the baseline, because it carries them unchanged. They keep the audit gate red
until someone decides.

## Verify before exit (MANDATORY)

```bash
test -f .claude-audit/baseline.json && test -f .claude-audit/current/phase-08.done && echo "phase-08 verified"
```
