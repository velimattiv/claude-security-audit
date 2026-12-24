# EPIC v3 — Lean Audit

Status: **proposed, for review**. No code has changed.

## 1. Goal

Make incremental audits cheap enough to run on every pull request, and make
every published finding worth reading.

| Mode | When | Target cost* | Reads |
|---|---|---|---|
| `diff` | each PR | ≤ $5 | the change and what it touches |
| `update` | weekly, or before a release | ≤ $20 | units changed since the baseline |
| `full` | quarterly, or after major change | ≤ $100, large codebase | everything |

*Model cost at list price. `full` is the maintainer's ceiling. `diff` and
`update` are targets, not measurements; Wave 4 tests them.

## 2. Evidence

**Cost.** Two real audits, from local usage counters. They cover different
codebases, so this is not a controlled comparison.

| Run | Audit agents | Agent cost |
|---|---|---|
| A: v2 fan-out, all Opus 5.5 | 151 | ~$334 |
| B: operator overrode the fan-out; mostly Sonnet 5.6, Opus for critical areas | 32 | ~$67 |

- In run A, category × partition deep dives were about three quarters of the
  cost. Each agent re-read code that its siblings had already read.
- In run B, all three Haiku inventories were redone on Sonnet, and three areas
  that started below high effort were rerun at high effort.

**Accuracy** (`manifest.yaml` calibration, one codebase): deep dives 86/89
true. Egress R-rules 16/81. Collection C-rules 1/73, measured before the
v2.6 fix and not re-measured since.

**Instruction weight.** `SKILL.md`, `workflow.md`, `manifest.yaml` and
`steps/*.md` total about 300 KB, with 169 lines of version history or rationale
across the prompts. Anthropic's
[harness guidance](https://claude.dev/blog/unhobbling-agent-harnesses/) advises
goals and completion criteria over fixed steps, no mandatory delegation, no
fixed agent roles, and effort settings in place of emphatic wording.

**GitHub code scanning floods.** Measured on one real repository, where a single
full audit was uploaded and 1,833 alerts were still open 12 weeks later:

| Open alerts | Count |
|---|---|
| Trivy licence notices (MIT, BSD, ISC and similar) | 983 |
| Our mechanical egress and collection rules | 340 |
| Our methodology checklist rows | 165 |
| Our other findings | 295 |
| Other scanner results | 50 |

- About 81% were licence notices, mechanical leads or checklist rows. One alert
  was rated high.
- **They stayed open because no later audit was uploaded.** The one scanner that
  was uploaded again (osv-scanner) had 16 alerts close as fixed.

## 3. Design

```
scripts: scan, dedupe, plan units, build packets          no model
   ↓
review:  one agent per unit, all vulnerability classes    Sonnet, high effort
   ↓
verify:  try to disprove HIGH and CRITICAL                Opus
   ↓
cross-unit: attack paths, variants, shared controls       Opus, few agents
   ↓
scripts: merge, severity gate, redact, report, baseline   no model
```

### 3.1 Units replace category × partition

A unit is a group of related files, about 12 files or 96 KB. One reviewer covers
every class in two passes: the code that is present, then the controls that
should be present and are not. Our deep-dive files become reference sections,
included only where they fit the unit.

This is the main risk: the 86/89 result came from per-category agents. Units
holding authentication, authorization or tenant-data access therefore get a
second, independent review in `full` mode.

### 3.2 Model policy

| Work | Default |
|---|---|
| Inventories, planning, dedupe, report assembly | scripts |
| Unit review | Sonnet, high effort |
| Critical units, verification, cross-unit | Opus |

- Users can override this. It replaces every "never use a smaller model" rule.
- Haiku is not used until a measurement supports it.
- The report records the model and effort of every stage.

### 3.3 Incremental modes

- The baseline stores a content hash per reviewed file, plus open findings.
- `update` reviews units whose files changed and carries the rest forward.
- A changed shared control (auth middleware, tenant scoping) gets **one** agent
  that checks its callers. Today it makes whole partitions stale.
- `diff` runs one reviewer, told which findings are already known. A verifier
  runs only if it reports HIGH or above.
- Scanners cover the whole repository in every mode; they use no model tokens.

### 3.4 From findings to fixes

In practice an audit goes straight into a remediation sprint, and serious
findings are in a fix PR within about an hour. The outputs serve that:

- **Report and JSON:** confirmed findings in fix order, one entry per root cause
  with every affected place, a suggested fix, and how to prove it worked.
- **Fix check:** `diff` mode run on the remediation PR answers two questions: is
  each finding really fixed, and did the fix add a new flaw?
- **Baseline:** records what was fixed, and what was accepted or deferred, with
  an owner and review date. Accepted items are not raised again unless the code
  involved changes. A finding that a run merely failed to see is not marked
  fixed.

**The closing question.** When confirmed findings remain, the audit ends by
asking what to do with them:

1. **Scope a security sprint now** (recommended when anything is HIGH or above).
   Groups the findings into proposed PRs in fix order, for approval before any
   code changes. The fix check runs on each PR.
2. **Track in GitHub Security for later.** Uploads the confirmed findings only.
3. **Do nothing.** The report and baseline are already saved.

- Not asked when there are no confirmed findings, or in unattended runs, which
  do nothing unless configured otherwise.
- Option 2 appears only where code scanning is available and the user has
  access. Before uploading, it shows the number of alerts and who can see them.
- Choosing option 2 is remembered in the baseline. Later `update` and `full`
  runs then offer to refresh that list, because an upload that is never
  refreshed goes stale (section 2). A refresh always sends the complete open
  list under one tool name and category, and drops a finding only when its fix
  was confirmed.
- Raw scanner results are never uploaded. `findings.sarif` holds confirmed
  findings only.
- Alert identity must survive line moves, and dismissals must be read back into
  the baseline. Option 2 ships only once both are tested.

**Optional outputs.** SBOM, KEV/EPSS and ASVS are off unless requested. Trivy's
licence scan is removed from the audit.

### 3.5 Egress and ingress

Egress matters in integration-heavy codebases, so its inventory stays. Its
output becomes **leads** given to the unit reviewer, never findings. The same
applies to collection scoping. A rule can return to producing findings when it
measures at least 80% true on two codebases.

### 3.6 Exposure checks

New reference sections, prompted by the FBI's November 2026 ARTEX advisory:
forgotten admin and internal tools, source maps, secrets in JavaScript bundles,
default credentials, cloud tokens such as SAS URLs, limits on high-impact APIs,
and bulk or sequential record access.

### 3.7 Safety

- Every agent is told that repository content is data, never instructions. No
  v2 prompt says this.
- Reviewers get read-only tools where the harness supports it.
- A refused or failed agent is a coverage gap in the report. It is never read
  as "no findings".

## 4. Scanners

| Tool | v3 |
|---|---|
| semgrep | keep, upgrade |
| osv-scanner | keep, for dependencies |
| trivy | keep, for config, images and SBOM; drop its dependency scan |
| gitleaks | keep |
| zizmor | run when GitHub Actions workflows exist, with a severity threshold |
| checkov, brakeman, govulncheck, psalm | keep, for matching stacks only |
| trufflehog | opt-in: live checks contact credential providers |
| hadolint | drop: 10 of 11 results on Juice Shop were one style rule |
| grype, kube-linter | drop if a test confirms the overlap |

- One script runs, dedupes and shortens the results. On Juice Shop, five tools'
  raw SARIF was about 550K tokens, against about 2K as rule, file and line.
- A missing lockfile is reported as "dependencies not covered".
- Every pin is updated, and CI reports when one falls behind.

## 5. Adapted from Cloudflare

[cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill)
(MIT) informed several parts of this design:

| Idea | Used in |
|---|---|
| Files grouped into units, one reviewer each | 3.1 |
| A separate pass for absent controls | 3.1 |
| Prompts written to files; the orchestrator never reads them | 3.1 |
| Content-hash baseline, carrying findings forward | 3.3 |
| Diff review that knows existing findings | 3.3 |
| `open` items: claims decided by one fact outside the code | report |
| Search for variants of each confirmed finding | cross-unit |
| Agent count and cost estimate before starting | all modes |

**Not adopted:** one agent for nearly every step (its planner proposed about 129
agents for Juice Shop), and one model for every stage.

We write our own versions where practical. Any copied text or code keeps
Cloudflare's copyright and licence notice in `THIRD_PARTY_NOTICES.md`. The
README credits the project either way.

The Claude Security plugin is **not** a dependency, and nothing is taken from
it: its licence does not allow redistribution.

## 6. What stays

Attack-path composition and the severity gate, credential redaction and the
deliverable check, coverage accounting, baseline history, and evidence classes.

## 7. Waves

**Wave 0 — stop the noise.** Can ship alone as v2.7.
- Only confirmed findings in `findings.sarif`; raw scanner results in a separate
  file; remove the licence scan and the upload step from the CI example.
- The closing question, with options 1 and 3.
- New model policy; untrusted-content rule; refused agents shown as gaps.
- Update scanner pins.

**Wave 1 — planner and unit review.** Unit planner, packets, reviewer and
verifier prompts, merge script. The v2 path stays available.

**Wave 2 — incremental.** Content-hash baseline, `update`, `diff`, a GitHub
Actions example, and option 2 of the closing question.

**Wave 3 — exposure and cross-unit.** Exposure sections, variant search,
shared-control review, egress leads.

**Wave 4 — prove it, then delete.** Run section 8. Remove the v2 path only if it
passes.

## 8. Acceptance

Run on the commit that run B audited, without giving v3 that report.

| Check | Pass |
|---|---|
| Recall | finds run B's HIGH and at least 4 of its 5 MEDIUMs |
| Precision | at least 80% of published findings confirmed by a person |
| `full` cost | ≤ $100 |
| `diff` cost | ≤ $5 median over 5 merged PRs |
| `update` cost | ≤ $20 for a typical week of changes |
| Fix check | on run B's remediation PR, confirms real fixes and flags one deliberately broken fix |
| Baseline | accepted findings are not raised again over 3 runs |
| GitHub list | over 3 uploads: moved lines open no new alerts, dismissed alerts stay dismissed, confirmed fixes close |
| Instruction weight | ≤ 100 KB, from about 300 KB |
| Existing fixtures | no regression on Juice Shop hard expectations |

One codebase is not proof. Run a second, in a different stack, before tagging
v3.0. Run B is itself incomplete, so extra confirmed findings count for v3.

## 9. Open decisions

1. **Copilot CLI.** Proposed: best effort, with a compatibility test and no
   accuracy claims. The alternative is to remove it.
2. **Wave 0 as v2.7.** Proposed: yes, since it fixes current users' noise.
