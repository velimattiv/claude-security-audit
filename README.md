# /security-audit — Agent Skill

[![ci](https://github.com/velimattiv/claude-security-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/velimattiv/claude-security-audit/actions/workflows/ci.yml)
[![codeql](https://github.com/velimattiv/claude-security-audit/actions/workflows/codeql.yml/badge.svg)](https://github.com/velimattiv/claude-security-audit/actions/workflows/codeql.yml)
[![license: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A security audit skill for [Claude Code](https://code.claude.com). It reads your
whole codebase once, then only what changes.

- **Agents read the code, in 12 categories**: access control, record ownership,
  lists that return too much, injection, tokens, secrets, cryptography,
  deployment, supply chain, AI features and agents, and more.
- **You get root causes, agents get findings.** Everything found is sorted under the
  root cause behind it. The first page holds the serious ones, in order, each with
  the attack and the fix. Nothing is left out: the rest follows below it.
- **Rated twice:** how bad it is today, and how bad once the control that stops it now
  falls away. So a flaw behind a guardrail stays visible.
- **Other agents check the serious findings** against the code. What they disprove is
  listed as disputed, with what they examined. The rest says "not checked yet", and the
  audit tells you what checking it would cost.
- **It says what it did not cover.** A missing scanner, a failed agent or an unread
  area is listed in the report.
- **It remembers.** Open, fixed, accepted and dismissed findings carry over, so the
  next run is cheaper and does not repeat itself.

It is MIT licensed, runs locally, and uploads nothing unless you ask.

> **How good is it?** On five small benchmark applications a development version found 8%
> more labelled flaws than the same model with a plain prompt, at seven times the cost and
> with a much longer list. v3.0.0, on one more application, found 32 of 33 flaws where
> the plain prompt found 28, for $4.74 against $0.61. [docs/BENCHMARKS.md](docs/BENCHMARKS.md) has the numbers, good and bad. For one
> small application, once, a plain prompt may be all you need.

**GitHub Copilot CLI** is supported on a best-effort basis: the installer and
instructions are tested, the quality of its audits is not.

## Version

- **v3.0.1** (current) — **What a first large audit taught.** Checked ratings must be backed
  by what limits the attack, folders are no longer skipped when an area names them, the
  report is short with the details in a second file, and the project's `.gitignore` is left
  alone. See the [CHANGELOG](CHANGELOG.md#301--2026-12-25).
- **v3.0.0** — **Root causes first, and cheap enough to run often.** New
  `update`, `diff` and `fix-check` modes. Scripts now plan, merge, compare and
  report. Models are chosen per role. Raw scanner output no longer reaches
  the SARIF file. See the [CHANGELOG](CHANGELOG.md#300--2026-12-25) and the
  [plan](docs/EPIC-v3-lean-audit.md).
- **v2.6.1** — **Credential containment.** Through v2.6.0 the audit
  copied gitleaks' verbatim `region.snippet.text` into `findings.sarif` and then
  into a tracked `<output_dir>`, committing live secrets that the audited repo
  had correctly kept out of git. Two enforcers now stand between a scanner and a
  deliverable: a structural strip at Phase 4 ingest that removes SARIF snippets
  from every scanner run and scrubs the markdown review artifacts alongside
  them, and a fail-closed gate before every write that catches values pasted
  into analyst prose. See [lib/secret-redaction.md](skills/security-audit/lib/secret-redaction.md).
- **v2.6.0** — **Calibrated severity.** The first release measured
  against ground truth: eight security engineers triaged all 263 HIGH-or-above
  findings from a v2.5.0 full-mode run against the real code (255 verdicts), and
  recorded 34 defects the audit missed. The headline result was that the audit's
  own confidence marker was **anti-correlated with truth** — `CONFIRMED` findings
  were 9.6% true, unlabelled ones 92.1% — because only one phase ever set the
  label, so it recorded *which phase emitted the row* rather than trustworthiness.
  - *Evidence is typed.* `confidence` is split into `evidence_class`,
    `attacked` and `fix_confidence`. Only an external scanner earns a severity
    promotion; this skill's own reconcilers declare `sources[].kind = "heuristic"`
    and can no longer inherit the "scanners are mechanical ground truth" rule.
  - *Mechanical rules enumerate, they do not conclude.* The R/C families were 60%
    of HIGH+ findings and 15% of the true ones, and surfaced no unique CRITICAL —
    but they did enumerate one defect class's nine legs at exact line
    granularity. They are now **annexed** to the judgement finding they restate,
    carrying its fix surface and no severity of their own.
  - *The composer stops escalating blind.* R3 chain escalation stays uncapped —
    that is the point of v2.5 — but is suppressed when a load-bearing member is
    `structurally_unreachable` **with a cited line**, and every suppression is
    printed rather than silently applied.
  - *Findings must enumerate their siblings.* The majority of the 34 misses were
    the second, third and fourth site of a defect found once. `sibling_sites: []`
    is now a claim backed by the pattern that was run, not a silent omission.
  - Plus the precision repairs behind those numbers: tagged-template-aware
    predicate scoring, layer-typed egress joins, and three shipped
    silent-corruption bugs whose combined effect was 64 phantom coverage failures
    masking 136 real gaps. See [docs/EPIC-v2.6-calibrated-severity.md](docs/EPIC-v2.6-calibrated-severity.md).
- **v2.5.0** — **Sufficiency & severity arithmetic.** Two gaps, both
  from a real audit that returned a clean bill for an endpoint disclosing every
  user's private data to any authenticated caller:
  - *Gate presence ≠ gate sufficiency.* A new **collection-scoping** category
    (cat-12) + `phase-02-collections.json` inventory + deterministic
    reconciliation (`lib/validate-collection-scoping.py`, rules C1–C5, fail-closed
    coverage) catch BOLA at the **list** level — including the
    "authorization by decoration" antipattern and tests that pin the insecure
    behaviour. Rules C5/C2b re-check the inventory's own claims against the
    source at the cited `file:line` — a scoping predicate that is not actually
    there, or a denied decoration the handler plainly performs, is refused. That
    closes the two claims most likely to be wrong; it is not a general proof that
    an inventory is honest (see `docs/KNOWN-GAPS.md` #12). Phase 1 now
    **asserts** partition coverage (an unmatched handler directory fails the
    phase instead of vanishing into a catch-all), and Phase 2 promotes partitions
    into the deep-dive budget on surface evidence rather than a-priori rank.
  - *Severity was asserted, not computed.* Findings declare
    `preconditions`/`postconditions`; `lib/compose-attack-paths.py` composes them
    into attack paths and re-rates — **R1** undischarged mitigations, **R2**
    prose that says "combined with X", **R3** unprivileged path to a crown jewel
    ⇒ CRITICAL, **R4** no silent downgrade across runs. **L1–L3** force action: a
    CONFIRMED HIGH+ open past 30 days with no fix and no owned, unexpired
    acceptance fails the run, and Phase 8 refuses to write a baseline while
    governance failures stand — a downgrade cannot launder itself by re-running.
  - *Also fixed:* `$SKILL_DIR/scripts/validate-egress.py` never existed in a real
    install (installation copies only `skills/security-audit/`), so v2.4's
    flagship control could not run. All audit-time validators now live in
    `lib/`, with a CI check that every `$SKILL_DIR` reference resolves inside the
    shipped directory. See `docs/EPIC-v2.5-sufficiency-severity.md` + CHANGELOG.
- **v2.4.0** — **Authorized-Egress detection**: catches the
  control-with-no-enforcer / confused-deputy / capability-URL class (a credential
  minted at one layer but never enforced on the byte-serving path). A
  path-sensitive egress-sink inventory + credential mint/consume ledger feed a
  deterministic reconciliation (`lib/validate-egress.py`, rules R1–R5) with a
  **fail-closed coverage gate** so a silently-omitted sink breaks the run. Design
  was adversarially reviewed before build. Honest scope: reliably catches the
  class + raises recall — a clean run is **not** a proof of absence. See
  `docs/EPIC-v2.4-authorized-egress.md` + CHANGELOG.
- **v2.3.0** — kept Semgrep (evaluated and declined Opengrep: its
  only free ruleset is archived/frozen at Dec-2024, and free-OSS invoke-only
  use of Semgrep is unrestricted); added an `AUDIT_SAST_RULES` offline /
  BYO-rules override. See CHANGELOG.
- **v2.2.0** — CyberGym-E2E-derived quality round: sub-agent
  repo-navigation discipline + explicit source→sink taint tracing,
  semantic-correctness scorecard check (`--semantic-floor`), patched-commit
  decoy method, and a CWE↔OWASP tag-pair validator. See CHANGELOG +
  `docs/EPIC-v2.2-cybergym.md`.
- **v2.1.0** — capability refresh: supply-chain (cat-10) + MCP/agentic
  (cat-11) deep-dives, methodology spine (OWASP Top 10:2025, CWE Top 25,
  Agentic 2026), unified configurable output dir (de-BMAD), grype EPSS/KEV,
  precision/recall scorecard. See CHANGELOG + `docs/EPIC-v2.1-refresh.md`.
- **v2.0.6** — DinD probe `:ro,z` SELinux fix in the
  Path B smoke test (probe was misclassifying SELinux confinement
  as DinD blockage, pushing every Fedora / RHEL / CentOS contributor
  to a misleading PASS-WITH-LIMITATIONS exit).
- **v2.0.5** — Phase 4 ↔ Path B wrapper integration.
  The skill now actually uses the container wrapper when host
  scanners aren't on PATH (or when `$AUDIT_FORCE_PATH_B=1`).
  Closes the gap that made Path B half-implemented in v2.0.2-2.0.4.
  Plus wrapper hardening (`$AUDIT_CONTAINER_RUNTIME` override,
  `docker build --load`, `--build` exits after build) and
  `run-e2e-test.sh --path-b` flag.
- **v2.0.4** — case-insensitive checksum match in
  `install-scanners.sh` (fixes silent hadolint install failure
  caused by the hadolint vendor publishing its `.sha256` file body
  in lowercase while the asset URL uses capital-L `Linux`).
- **v2.0.3** — Path B Containerfile fix (PEP 668) + regression gate
  (`tests/e2e/test-path-b-build.sh`).
- **v2.0.2** — in-skill artifact mandate (no external
  `--append-system-prompt`); E2E PASS against juice-shop@v19.2.1
  with 12/12 fixtures matched, 474 findings, 60 unique CWEs.
  See `docs/test-runs/e2e-full-run-v2.0.2-2026-04-25T0250Z.md`.
- **v2.0.0** — full polyglot audit, 9 deep-dive categories, 6
  required + 6 conditional scanners, SARIF + SBOM + delta-mode baseline.
  See `docs/V2-SCOPE.md` for the design spec.
- **v2.1 candidates** — listed in `docs/ROADMAP.md`.

## What it does

| Step | Who does it |
|---|---|
| Profile the project, split it into areas, list every route and other entry point | the lead session |
| Run the scanners and clean credentials out of their output | script |
| Decide which agents read what, and estimate the cost | script |
| Read all the code with a plain prompt | Sonnet agents, high effort |
| Read all the code again, function by function | Opus agents |
| Read across areas for access control, ownership, injection and lists (large projects) | Sonnet agents, high effort |
| Read the riskiest functions again, and settle what was unclear (large projects) | Opus agents |
| Check scanner hits and close gaps | the lead session |
| Sort every finding under its root cause, and rate the causes | an Opus agent; several, and one that joins doubles, above 400 findings |
| Prove or disprove the findings of serious root causes, and the rest on request | Sonnet agents, high effort |
| Merge, compare with the last audit, rate, report, save the baseline | script |

**Cost of a full audit,** very roughly, without tests in the line count:

| Project | Lines of code | Cost at list price | Time |
|---|---|---|---|
| Small | up to 12,000 | $3 to $10 | 10 to 20 minutes |
| Middle | about 40,000 | $30 to $80 | about half an hour |
| Large | 100,000 to 250,000 | $60 to $200 | about an hour |

The middle row is an estimate, the others come from a few runs. The skill prints its own
estimate before it starts. An update reviews only
changed areas and `diff` uses one or two agents, so they should cost far less. That is not
measured yet.

## Install

Clone a tagged release, then install the complete bundle for your harness:

```bash
git clone --depth 1 --branch v3.0.1 \
  https://github.com/velimattiv/claude-security-audit.git ~/Code/claude-security-audit
bash ~/Code/claude-security-audit/scripts/install-skill.sh --harness claude
# or:
bash ~/Code/claude-security-audit/scripts/install-skill.sh --harness copilot
```

For a project-local install, add `--scope project --project-root <repo>`.
Claude installs to `.claude/skills/security-audit`; Copilot installs to
`.github/skills/security-audit`. Personal Copilot installs honor
`COPILOT_HOME` and otherwise use `~/.copilot/skills/security-audit`.

```bash
git clone --depth 1 --branch v3.0.1 \
  https://github.com/velimattiv/claude-security-audit.git /tmp/csa
bash /tmp/csa/scripts/install-skill.sh --harness copilot --scope project \
  --project-root "$PWD"
```

For a step-by-step install (with backup of any existing
`security-audit` skill, smoke-test, full-E2E validation, troubleshooting,
and uninstall), see **[`docs/INSTALL.md`](docs/INSTALL.md)**.

## Scanner prerequisites

The skill uses five scanners (semgrep, osv-scanner, gitleaks, trivy, zizmor)
plus their rule databases. **The
recommended deployment shape is to run the entire audit — Claude
Code, the skill, the scanners, and the project clone — inside an
isolated container.** That keeps your daily-driver host clean and
matches CI/production isolation.

### Recommended — isolated container (everything inside)

Use any container shape that gives you a clean working environment
with `git`, Node 20+, Python 3.11+, plus a supported agent harness. Common
patterns:

- **VS Code Dev Container / GitHub Codespaces** — declare
  `git`, `python3`, and `claude` or `copilot` in `.devcontainer/devcontainer.json`,
  open the project, run the scanner installer + audit inside.
- **`cw` launcher / similar tmux-based container launchers** — boot
  a fresh container per audit, install everything inside, throw
  the container away after.
- **Plain Docker / Podman** — `docker run --rm -it` a base image,
  install dependencies, mount the project read-only.

Inside the isolated container:

```bash
# Clone the audit target inside the container
git clone <your-target-repo> /workspace/target

# Install Claude Code or Copilot CLI and authenticate in this container only
copilot login

# Install the skill at user-level inside the container
git clone --depth 1 --branch v3.0.1 \
  https://github.com/velimattiv/claude-security-audit.git ~/Code/csa
bash ~/Code/csa/scripts/install-skill.sh --harness copilot

# Install the scanner bundle (Path A — direct install). This is the
# right install model for an isolated container: scanners are part
# of the container's purpose, host pollution is a non-concern.
bash ~/Code/csa/scripts/install-scanners.sh

# Run the audit
cd /workspace/target
copilot
> Use /security-audit to audit this repository.
```

When the audit's done, the entire container is disposable —
including the auth, the scanner binaries, and any cached rule
databases. Nothing leaks to your host.

### Acceptable — Path B (scanners-only-in-container, Claude on host)

If you really want the agent harness on your daily-driver host (e.g. you
already have Claude Code or Copilot CLI installed and authenticated, and the
audit is one-off), Path B isolates only the scanner bundle:

```bash
scripts/run-audit-in-container.sh --build      # one-time
scripts/run-audit-in-container.sh preflight    # verify
scripts/run-audit-in-container.sh scan semgrep # per-scanner runs
```

An audit does this by itself: the installed skill remembers its clone, and runs every
scanner that is not on your `PATH` in the container. If you move the clone, set
`AUDIT_SKILL_REPO`.

The wrapper uses Podman (preferred, rootless) or Docker. Container
hardening: `--cap-drop=ALL`, `--security-opt=no-new-privileges`,
`--read-only` rootfs, non-root `audit` user. Target repo bind-mounted
read-only; only `.claude-audit/` is writable.

This still leaves the agent harness on your host. The skill orchestrator
runs there and is the larger trust boundary.

### Strongly discouraged — Path A on your daily-driver host

```bash
scripts/install-scanners.sh    # only if you really mean it
```

Five security tools on your laptop is invasive host state for a tool
that may run once a week. The scanners auto-update their detection
databases — that's continuous host churn from a security tool you
installed *to look at security*. Use the isolated-container pattern
above unless you genuinely have no option.

If you do go this route: don't half-install. A partial host install
(some scanners present, some missing) is worse than no install —
you lose coverage, although the report does name what is missing. Run `scripts/install-scanners.sh --check` to verify
they all landed; if any failed, fully fix the failure and re-run.

Supported hosts: macOS (Homebrew), Debian/Ubuntu (apt), Fedora (dnf),
Arch (pacman). Windows is **not** supported — use WSL or the isolated
container pattern.

**What Path B does NOT isolate.** The skill's orchestrator
(`workflow.md`), deep-dive sub-agents (Phase 5) and synthesis (Phase 7) all run in whatever runtime Claude Code uses.
Treat Path B as "sandboxed scanners," not "sandboxed audit."

### Scanners

- **semgrep**: code patterns. **osv-scanner**: known flaws in dependencies.
  **gitleaks**: secrets, also in git history. **trivy**: infrastructure files.
  **zizmor**: GitHub Actions.
- When the project matches and the tool is installed: checkov (Terraform),
  brakeman (Rails), govulncheck (Go).
- On request: trufflehog (it contacts the provider of each secret it finds), psalm
  (it runs the project's own code), hadolint, grype, kube-linter, and an SBOM.

If a scanner is missing, the audit goes on and the report lists the gap. **Never hard-fails** for a missing
scanner.

## Use

In Claude Code, invoke directly. In Copilot CLI, prefix the same form with
`Use`, for example `Use /security-audit mode: update`.

```
/security-audit                                   # full audit
/security-audit mode: update                      # what changed since the last audit
/security-audit mode: diff base: origin/main      # review one branch
/security-audit mode: fix-check base: origin/main # did this branch fix the findings?
/security-audit scope: "services/api"             # narrow to a path
/security-audit categories: "crypto,mitm,secrets" # run only named deep-dives
/security-audit mode: report                      # re-emit from artifacts
/security-audit top_n: 12                         # specialists for the 12 riskiest areas only
```

After a Copilot install, run `/skills reload` in an existing session and
`/skills info security-audit` to verify discovery. The first audit will request
permission for shell tools unless you deliberately configure broader
permissions; use the isolated-container deployment for unattended runs.

Deliverables land in the output directory (default
`docs/security-audit-output/`): the short `security-audit-report.md`,
`security-audit-details.md` with every finding,
`findings.json`, `findings.sarif`, and the pruned
`security-audit-baseline.json`. On first run the skill asks where to write
them (or pass `output: <dir>`); the choice is remembered for later runs. See `skills/security-audit/lib/output-routing.md`.

## CI integration

`docs/ci-examples/github-actions/security-audit.yml` is an example for Claude Code:
`diff` on pull requests, failing on a new HIGH or CRITICAL finding, and a weekly
`update`. It uploads nothing to GitHub Security. It has not run on a live repository
yet. There is no example for Copilot.

## Runtime state

The skill writes its working state under `.claude-audit/` at the project
root. It has git ignore that folder through `.git/info/exclude`, on your computer only,
and does not touch the project's `.gitignore`. The baseline is stored in
two places: the pruned `docs/security-audit-output/security-audit-baseline.json`
(checked in) and the full `.claude-audit/baseline.json` (not in git).

## Troubleshooting

See `docs/TROUBLESHOOTING.md` for common issues (scanner install,
network-blocked vuln DB, semgrep auto-vs-explicit rulesets, incremental
modes, SARIF upload rejection).

## Licensing & attribution

Several ideas in v3 come from
[Cloudflare's security-audit-skill](https://github.com/cloudflare/security-audit-skill)
(MIT): prompts written to files that the lead never reads, a baseline of content
hashes, a diff review that knows the open findings, open questions as their own
category, and a cost estimate up front. The text and code here are our own.

- This skill: MIT (see `LICENSE`).
- The adversarial review prompt under
  `skills/security-audit/vendored/adversarial-review/` is vendored
  unmodified from [bmad-method](https://github.com/bmad-code-org/BMAD-METHOD)
  by BMad Code, LLC, under MIT.
- `skills/security-audit/lib/cwe-map.json` reproduces CWE IDs and names
  from MITRE's Common Weakness Enumeration under CC BY 4.0.
- `skills/security-audit/lib/asvs-l2.md` references OWASP ASVS 4.0.3
  category topics (canonical text at https://github.com/OWASP/ASVS).
- See `NOTICE.md` for full per-file attribution and scanner bundle
  license transparency.
- CodeQL is **excluded by default** because its CLI is license-restricted to
  OSI-approved OSS repositories. Users on eligible repos can enable it
  manually; see `NOTICE.md` and the conditional-scanner docs.
