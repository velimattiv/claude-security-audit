# Phase 4 — External Inputs (Scanner Orchestration)

## Run it

```bash
SKILL_DIR=$(cat .claude-audit/.skill-dir); [ -n "$SKILL_DIR" ] || { echo "ERROR: SKILL_DIR not resolved"; exit 1; }
python3 "$SKILL_DIR/lib/run-scanners.py"   # run it in the background: a scanner may take up to 20 minutes
```

That one command replaces everything this phase used to ask you to do by hand:
it runs the scanners in parallel, removes credentials from their output, writes
the short files the agents read, and names what was not covered.

**Writes** `.claude-audit/current/phase-04-scanners/` (`<tool>.sarif`,
`<tool>.slim.json`, `summary.json`), `phase-04-redaction.json` and `phase-04.done`.

| Scanner | Looks for | Runs |
|---|---|---|
| semgrep | code patterns | always |
| osv-scanner | known flaws in dependencies | when there is a lockfile |
| gitleaks | secrets, in files and in git history | always |
| trivy | infrastructure misconfiguration | always |
| zizmor | GitHub Actions flaws | when there are workflows |
| trufflehog, sbom, grype, kube-linter, hadolint, psalm | see `lib/scanner-bundle.md` | with `--with <name>` |

- A scanner that is missing, fails or times out is a **gap**, never "no
  findings". Do not stop for it. Tell the user once that
  `scripts/install-scanners.sh` installs what is missing.
- **psalm** loads the project's plugins and autoloader, so it runs the project's
  code. Use it only on code the user trusts.
- **trufflehog** sends each secret it finds to the service it belongs to, to
  see whether it works. Use it only when the user agrees to that.
- Scanner hits are hints. Agents read them, and you judge the rest in Phase 5,
  step 4. In the best measured run 5 of about 180 hits were worth reporting.
- `AUDIT_SAST_RULES` points semgrep at local rules for offline use.
- Without a scanner on the machine, the script uses
  `scripts/run-audit-in-container.sh` when it finds it. Set `AUDIT_SKILL_REPO`
  to a clone of the skill's repository.

If the output names `self_leak_candidates`, §4.4c below is yours to do.

The sections below explain what the script does and why. Read them when it fails.

## 4.4b — Redact scanner output at ingest (MANDATORY, blocking)

⛔ **Run this before §4.5, before §4.6, and before any sub-agent, phase, or
`cp` reads `phase-04-scanners/`. It is not an optional hardening step; skipping
it reintroduces CVE-class behaviour in the skill itself.**

```bash
SKILL_DIR=$(cat .claude-audit/.skill-dir)
[ -n "$SKILL_DIR" ] || { echo "ERROR: SKILL_DIR not resolved"; exit 1; }
OUT=$(jq -r '.output_dir // "docs/security-audit-output"' .claude-audit/config.json 2>/dev/null || echo docs/security-audit-output)
# Write to a temp file and move it into place only on success. A bare `>`
# redirect truncates the target BEFORE the command runs, so a failed redaction
# left an empty phase-04-redaction.json that satisfied the manifest's existence
# check while §4.4c had nothing to read.
python3 "$SKILL_DIR/lib/redact-scanner-output.py" --output-dir "$OUT" \
    .claude-audit/current/phase-04-scanners/ \
    > .claude-audit/current/phase-04-redaction.json.tmp \
  && mv .claude-audit/current/phase-04-redaction.json.tmp \
        .claude-audit/current/phase-04-redaction.json \
  || { echo "FATAL: scanner redaction failed; see stderr above" >&2
       rm -f .claude-audit/current/phase-04-redaction.json.tmp
       exit 1; }
```

Then confirm it held — the check must exit 0:

```bash
SKILL_DIR=$(cat .claude-audit/.skill-dir)
[ -n "$SKILL_DIR" ] || { echo "ERROR: SKILL_DIR not resolved"; exit 1; }
python3 "$SKILL_DIR/lib/redact-scanner-output.py" --check --quiet \
    .claude-audit/current/phase-04-scanners/ || {
      echo "FATAL: scanner output still carries credential material" >&2; exit 1; }
```

`phase-04-redaction.json` is a required Phase 4 artifact (`manifest.yaml`). It
carries the redaction counts and the `self_leak_candidates[]` list that §4.4c
consumes.

It covers **every** declared output of this phase, not only the JSON formats:
any prose *about* the secrets that were found is scrubbed by the pattern pass
rather than the structural strip.

### Why this exists

Through v2.6.0 the skill wrote live credentials into the repository it was
auditing. Four links, each working as specified:

1. `gitleaks detect --no-git` ignores `.gitignore` — correctly, because that is
   where uncommitted secrets live — and its SARIF carries the match verbatim in
   `region.snippet.text`.
2. `phase-07-synthesis.md §7.8.1` assembles `findings.sarif` as one run per
   scanner plus one synthetic run, and instructs that per-scanner runs be
   "copied through *verbatim*".
3. `§7.10` copies that document to `<output_dir>`.
4. `lib/output-routing.md` defaults `<output_dir>` to
   `docs/security-audit-output/` and calls it "tracked".

A token that the audited project had correctly kept **out** of git was read
from a gitignored path and committed — by the audit. Meanwhile `workflow.md §1`
gitignored `.claude-audit/` and never `<output_dir>`: the protection sat on the
working directory, not the one that gets committed.

### What the redactor does, and what it costs

It removes SARIF `snippet` / `contents` / `insertedContent` from **every**
scanner run unconditionally — not just the secret scanners, and not by matching
credential patterns. Nothing downstream reads those fields: `lib/sarif-postprocess.md`
discards them when slimming, Phases 5-7 read only the slim form, and
`tests/e2e/assertions.py:_sarif_result_to_finding` keys on `ruleId`,
`properties.cwe`, `properties.cwes` and `tags`. Removing a field no consumer
reads cannot lose coverage, and needs no detector list to stay complete.

Each result keeps `ruleId`, `level`, `message`, file and line, and gains
`properties.secret_fingerprint` — stable across runs for the same secret, so
Phase 7 still dedupes and Phase 8 still carries the finding forward in the
baseline. What triage loses is the ability to eyeball the matched string. That
is the trade, and it is the right one: no triage step in this skill requires
reading a live credential.

A pattern pass (`lib/secret-detectors.py`) then covers the free text the
structural strip cannot reach — scanner `message.text`, invocation command
lines, trufflehog `ExtraData`.

## 4.4c — Hits inside a previous audit's own artifacts are NOT noise

Scanners run over the whole working tree, which includes `<output_dir>/` and
`.claude-audit/history/` from earlier runs. Pre-v2.6.1 artifacts can contain
real credentials.

⛔ **Do not add the audit's own output to an ignore list and move on.** That
triage is how this defect survived two separate runs that detected it: the hits
were dismissed as prior-artifact noise, and the reasoning was self-confirming —
of course the audit's own output has secret hits, it is a security report.

`redact-scanner-output.py --output-dir "$OUT"` computes this list for you:
read `self_leak_candidates[]` from `phase-04-redaction.json`. It is an artifact
rather than a judgement call precisely because the judgement call has been made
wrongly twice, each time with a plausible story attached.

For every row in `self_leak_candidates[]` (equivalently: any secret-scanner hit
under `<output_dir>/`, `.claude-audit/`, or a legacy `docs/security-audit-*`
path):

- Emit it as **CRITICAL** / CWE-538 / `category: secret_sprawl`, titled to name
  the cause — *"prior audit run wrote credential material into the repository"*.
- Set the finding's `skill_self_leak` field to `"true"` (see
  `lib/finding-schema.json`). Phase 7 carries it to the SARIF result as
  `properties.skill_self_leak`. It exists so these rows never aggregate with
  findings about the user's own code, and so the triage call is greppable
  rather than implicit.
- **State the matched length before claiming the credential leaked.** Every
  redaction marker carries `len<N>`, and `self_leak_candidates[]` rows come from
  a scanner match, not from a full-value comparison. A short match is often a
  *prefix* that a document quotes deliberately (`gho_` plus seven characters in
  a planning note is a reference, not a credential). Write "an 11-character
  prefix of a GitHub OAuth token" when that is what the evidence supports, and
  "the full 40-character token" only when the length says so. Getting this
  backwards turns a tidy-up into a rotation emergency, and it happened on the
  very incident that motivated v2.6.1.
- The `suggested_fix` must be the two-step one, in this order:
  1. **Rotate the credential.** It is live until rotated, and everything below
     is irrelevant until it is done.
  2. **Then purge it from history** (`git filter-repo` / BFG), force-push, and
     tell every collaborator to re-clone.
- The fix text must state explicitly that **untracking is not purging**. A
  `git rm --cached` plus a `.gitignore` line removes the file from `HEAD` and
  leaves the blob and the live credential reachable in history. That exact
  half-fix has been applied to this defect before and read as resolved.

If the *current* run's own gate fires instead, that is a different finding —
see `phase-07-synthesis.md §7.10a`.

## Verify before exit (MANDATORY)

```bash
test -f .claude-audit/current/phase-04-scanners/summary.json \
  && test -f .claude-audit/current/phase-04-redaction.json \
  && test -f .claude-audit/current/phase-04.done && echo "phase-04 verified"
```
