# Phase 5 — Parallel Deep Dives (12 categories)

## Run it

**1. Write `.claude-audit/current/project-rules.md`.** Half a page, read by every
agent. It decides what counts as a finding here, so take it from the project's
own documents and check it against the code:

- who the actors are and what each may already do ("an admin can read every
  invoice by design");
- which data would hurt, and whom, if it got out;
- who is trusted, and what is outside the project's control;
- what the project already accepted, with the document that says so. **Accepted for
  what, and does that hold where the real data is?** A risk accepted for a sandbox with
  invented data is not accepted for production. Write down which one it was;
- any claim in the documents that the code does not keep. That is a lead.

Then run `github-settings.py`. It reads the branch rules, environments and workflow
permissions that GitHub enforces today, with your own `gh` sign-in and without changing
anything, and adds them to every agent's brief. A workflow file alone does not say whether
its danger is real. What it cannot read becomes a gap. Elsewhere than on GitHub it does nothing.

**2. Plan.** `plan-agents.py plan` writes `agent-plan.json`, `brief.md` and the
prompts. Look at its table: is any large or exposed area guessed wrong? Fix
`review` or `focus` in `partitions.json` and plan again. It also names the folders
nobody reads because of their names (`mock/`, `fixtures/`, `build/`). Find out whether
one of them is deployed or served. If so, give it a full-depth area that names it
(`mock/**`), and plan again.

**3. Start the agents** as `workflow.md §5` says (Claude Code's Agent tool, or
GitHub Copilot CLI's task tool), `inventory` stage first.

**4. Judge the scanner hits yourself** while the agents work, from the
`.slim.json` files. File only real, reachable ones in
`.claude-audit/current/scanner-findings.jsonl`, in the brief's format, with
`evidence_class` "external_scanner" and `sources` naming the tool. One row per
flaw, not per hit. For a vulnerable dependency, first check that the project
calls the flawed part.

**5. Close gaps.** When the agents are done, run `merge-findings.py`. Then look
for what fell between them: areas or flows an agent named as uncovered, a control
that one agent relied on and none checked, a combination of two findings. Give
these to one or two agents:

```bash
SKILL_DIR=$(cat .claude-audit/.skill-dir); [ -n "$SKILL_DIR" ] || { echo "ERROR: SKILL_DIR not resolved"; exit 1; }
python3 "$SKILL_DIR/lib/plan-agents.py" add --id gap-1 --areas web-api,jobs --categories auth,idor --task /path/to/task.md
```

What stays open goes into `extra-gaps.json`: `[{"what","why","areas"}]`. List in
`areas` only those that must be reviewed again next time.

**6. The second look, then sort, then prove.** Each time: run the command, start the
agents it names, run `merge-findings.py`.

1. `plan-agents.py inspect`: the riskiest functions and open questions.
2. `plan-agents.py group`: every finding goes under a root cause, rated twice: how bad
   it is today, and how bad once the control that stops it falls away.
3. `plan-agents.py prove`: the findings of critical and high root causes, one by one.
   When several agents sorted, it first names a `join` agent for root causes that are
   there twice. Start that one, merge, and run `prove` again.
   The rest is offered to the user at the end (`prove --rest`, workflow.md §8).

Do not sort, rate or dismiss findings yourself: a finding is never dropped or called
wrong by the session that manages the audit.

**Which agents, and why these.** In a measured comparison on a small application, a
plain "find every flaw" prompt found more than a dozen specialised agents, at a
twentieth of the price. So that is the core:

| Agents | Read | Model |
|---|---|---|
| `read-<n>` | a chunk of up to 12,000 lines, with a plain prompt (`templates/reader.md`) | Sonnet, high |
| `sweep-<n>` | the same chunk, function by function (`deepdive/lens-weakness.md`) | Opus, medium |
| `front<n>-*`, `back<n>-*` | access control, record ownership, injection and lists, across chunks | Sonnet, high |
| `inspect-<n>` | large projects: the riskiest functions, open questions, combinations of findings | Opus, medium |
| `group-<n>` | every finding: which root cause is behind it, and how bad is that? | Opus, medium |
| `join-<n>` | only after several sorting agents: which root causes are the same? | Opus, medium |
| `prove-<n>` | up to 40 findings: is each one true? | Sonnet, high |

Sonnet did the `sweep` pass twice as a test: it cost as much as Opus and added two
flaws to the plain reading where Opus added four. One application, so weak evidence.

The specialists and `inspect` run on large projects only. On a small one they added
nothing; that they help on a large one is an assumption, not a measurement.

**Why not ask what is worth fixing?** An earlier version did, and moved what an agent
called minor to an appendix. Real flaws got lost there. Of 40 reports that a benchmark
counted as false alarms, about 38 were true when read by hand. So nothing is left out
now. Being hard to do, or only open to an admin, lowers a rating and never removes a finding.

**Why prove only the serious ones?** Checking 856 findings disproved 23. It was the most
expensive step, and it pays where a wrong answer costs most.

**A rating must be earned.** A checker that is asked only "is it true?" gets the mechanism
right and the rating wrong: it leaves out what the attacker needs first, a limit in the
settings, or a control in another file. So for every rating of medium or above it lists
what limits the attack, with file, line and quote, or says where it looked. A script
checks the quotes and sends back what is missing. This changes ratings only. It never
removes a finding.

**A reader cannot pass on what it did not notice.** That is why a script, not a
reader, chooses the risky functions. It looks for signs such as sign-in,
permissions, payments, uploads, commands and raw queries, and prints how many did
not fit. `merge-findings.py` checks that every function and every question got an
answer, and names the agent to send back when one did not.

**Joining reports.** Join two only when they are one mistake. The script refuses to
join different kinds of flaw in different places, and keeps the other CWEs in
`also_cwe` when they meet at one place.

**Unsafe code behind a control** (`protected_by`) is never dropped. It has its own
section in the details, stays in the baseline, is not uploaded, and is checked
again when the control's file changes. The lead does not move a finding there: a
reviewer or the proving agent does.

- `phase-05-<category>-<partition>[.suffix].jsonl` plus `.done` for every planned
  pair, and `phase-05-skipped.json`, must exist. `merge-findings.py` checks it.
- **Do not review a category yourself to save an agent.** One mind covering
  everything in one pass missed accepted unsigned tokens, second-factor gaps, zip
  extraction and file inclusion in measured runs.

---

## 5.1 — Categories

Each deep-dive category lives in its own file under
`steps/deepdive/cat-<NN>-<slug>.md`. All non-gated categories are required for a
full audit unless the user passes `categories: "<subset>"`.

| # | Category | File | Fan-out gate |
|---|---|---|---|
| 1 | Auth & Authz | `cat-01-auth-authz.md` | always |
| 2 | IDOR / BOLA | `cat-02-idor-bola.md` | always |
| 3 | Token / API Key Scope | `cat-03-token-scope.md` | always (gated further inside the category if no token system exists) |
| 4 | MITM / Transport | `cat-04-mitm.md` | always |
| 5 | Cryptography | `cat-05-crypto.md` | always |
| 6 | Secret Sprawl | `cat-06-secret-sprawl.md` | always |
| 7 | Deployment Posture | `cat-07-deployment.md` | always |
| 8 | Injection / SSRF / Deserialization / Prototype-Pollution | `cat-08-injection-ssrf.md` | always |
| 9 | LLM-specific | `cat-09-llm.md` | only if `profile.llm_usage.detected == true` and `kind != "internal"` |
| 10 | Supply Chain & CI/CD Integrity | `cat-10-supply-chain.md` | always |
| 11 | MCP / Agentic | `cat-11-mcp-agentic.md` | only if `profile.mcp_agentic.detected == true` |
| 12 | Collection Scoping (BOLA at list level) | `cat-12-collection-scoping.md` | always |

**12 categories total** (10 always on; `llm` and `agentic` depend on the
profile).

> **Why 12 and not "fold it into cat-02".** cat-02's candidate filter requires an
> id-shaped parameter, so a collection route with no params never becomes a
> candidate — its own "list endpoints must filter by scope" invariant was
> unreachable in practice, and an unscoped list endpoint passed a full v2.4 audit
> as a result. A separate category guarantees the attention and makes the
> coverage countable in the Phase-7 matrix, so the next miss is visible rather
> than inferred.

**Cross-cutting lenses.** Files under `steps/deepdive/` named `lens-*.md` are
**not** categories and do not get their own fan-out. They describe a defect
shape that cuts across several categories, and the categories that must apply
them carry an explicit pointer:

| Lens | File | Applied in |
|---|---|---|
| Availability / integrity with no confidentiality component | `lens-availability-integrity.md` | cat-01, cat-02, cat-08, cat-12 |
| Every function, one by one | `lens-weakness.md` | the `sweep` and `inspect` agents, updates and diffs |
| What is reachable that should not be | `lens-exposure.md` | areas with web traffic or deployment files, and the config agent |

A lens is not a 13th category because its findings are not a new kind of
access-control failure — they are the *consequence* half of chains whose
first half the existing categories already look for. See §5.14.

## 5.2 — Checks on every returned file

`merge-findings.py` runs this for you on every file. Agents run it themselves
before they reply:

```bash
SKILL_DIR=$(cat .claude-audit/.skill-dir)
[ -n "$SKILL_DIR" ] || { echo "ERROR: SKILL_DIR not resolved"; exit 1; }
python3 "$SKILL_DIR/lib/validate-findings.py" \
    --schema "$SKILL_DIR/lib/finding-schema.json" \
    --require-capabilities auth,idor,token_scope,collection_scope \
    --require-evidence-discipline <file>
```

`--require-evidence-discipline` refuses: a HIGH+ row with no `sibling_sites`, or
with `sibling_sites` and no `sibling_pattern` (an empty array is a claim and is
fine; a missing pattern is an omission); a `refuted` row with no
`refutation_scope`; a `suggested_fix` with no `fix_confidence`, or a `verified`
one with no cited `file:line`; and a non-`reachable` `deployment_reachability`
with no cite. `tests/test-evidence-discipline.sh` covers it.

## 5.3 — Finding schema (enforced on every sub-agent)

Each `.jsonl` line conforms to `lib/finding-schema.json`. Sub-agents MUST
populate:
- `id`, `severity`, `confidence`, `category`, `partition`, `file`, `line`
- `evidence_class` — for a Phase-5 sub-agent this is **always**
  `agent_judgement`. Cross-referencing a Phase-4 SARIF row adds a `scanner`
  entry to `sources[]`; it does **not** make the row `external_scanner`.
- `cwe` — the most specific one, listed in `lib/cwe-map.json` or not; `CWE-1007` only if
  absolutely no better mapping exists
- `owasp_ids[]` — see §5.4 below
- `title` (≤120 chars), `description` (≤800 chars)
- `sources[]` — at least one source (grep, scanner, manual, or subagent)

Conditionally required (enforced by the §5.2 checks, not by the schema):
- `sibling_pattern` + `sibling_sites[]` on every **HIGH+** row (§5.9)
- `refutation_scope` on every row with `attacked: "refuted"` (§5.10)
- `fix_confidence` on every row carrying a `suggested_fix` (§5.11)

Strongly encouraged: `suggested_fix`, `attack_scenario`, `surface_id`,
`remediation_effort`, `fingerprint` (stable across title drift; see
`phase-07-synthesis.md §7.2`).

**Capability tagging — REQUIRED for `auth`, `idor`, `token_scope`, and
`collection_scope`** (v2.5). Every finding in those categories must carry
`preconditions[]` and a **non-empty** `postconditions[]` in the
[`lib/capability-lexicon.md`](../lib/capability-lexicon.md) grammar. Validate
with `--require-capabilities auth,idor,token_scope,collection_scope`.

This is not bookkeeping. `preconditions` is where the prose mitigation goes: if
you are about to write *"only exploitable if the attacker knows the UUID"*, write
`preconditions: ["knows:any_<entity>_id"]` instead. The Phase-7 gate then checks
whether another finding in this same report **supplies** that capability — and if
it does, the mitigation is undischarged and cannot lower the severity. That
exact sentence, left in prose, cost 96 days of exposure on a CONFIRMED finding.

**Enforcement.** Every sub-agent MUST run the schema validator before
emitting its RETURN SHAPE.

The command is in §5.2 and in the brief. Exit 0 is required.

## 5.4 — OWASP tagging

Every finding gets at least one OWASP identifier:
- **ASVS 4.0.3** category id, e.g., `ASVS-V6.2.1` (the edition
  `lib/asvs-l2.md` enumerates; 5.0.0 renumbered every chapter, so mixing
  editions produces tags that resolve to the wrong control)
- **API Top 10 (2023)**: `API1:2023` … `API10:2023`
- **LLM Top 10 (2025)**: `LLM01:2025` … `LLM10:2025`
- **Web Top 10 (2025)**: `A01:2025` … `A10:2025` (cat-08/10 and the §6.16 roll-up)
- **Agentic Apps (2026)**: `ASI01:2026` … `ASI10:2026` (cat-11 and the §6.17 lens)

All five forms are accepted by `lib/finding-schema.json`. Category-specific
mapping guidance lives inside each `cat-<NN>` file.

## 5.5 — Confidence calibration

`confidence` answers *how likely is this true*. It is **not** a provenance
marker and **not** a verification marker — those are `evidence_class` and
`attacked`, and conflating the three is the defect v2.6 exists to fix.
Measured over a calibrated run of v2.5.0: rows labelled `CONFIRMED` were
**9.6%** true and rows carrying no label at all were **92.1%** true, because
only phase-06 ever set the field, so it silently recorded *which phase
emitted the row*. Do not re-create that.

- **CONFIRMED** — finding verified by ≥2 independent sources (e.g., a
  grep pattern AND a scanner rule, or surface-row flag AND handler-body
  inspection).
- **LIKELY** — one strong source (scanner with high specificity, or a
  textually unambiguous grep match).
- **POSSIBLE** — single grep hit with ambiguity (e.g., `eval()` that might
  be on user-controlled input or might not — needs Phase 7 cross-reference).

**Refutations calibrate one rung lower** — see §5.10. A negative claim over
a surface is not established by the same evidence that establishes a
positive claim about one line.

## 5.6 — Cross-referencing scanner findings

When a sub-agent's own grep hits overlap with a Phase 4 slim-SARIF finding
(same file + similar line), the finding receives BOTH a `grep` source and a
`scanner` source. Confidence automatically becomes `CONFIRMED`. Slim SARIF
files to consult: `phase-04-scanners/*.slim.json`.

**`evidence_class` does not move.** A Phase-5 row stays `agent_judgement`
even when a scanner agrees with it — the scanner's agreement is recorded in
`sources[]`, which is what §7.4 reads. Promoting the row's evidence class
because a second source appeared is the exact category error that let the
19.8%- and 1.4%-true rule families call themselves mechanical ground truth.

## 5.7 — Areas that are too large

`plan-agents.py` warns when an area is larger than one agent reads well. Split
it by concern and plan again. An agent that still cannot finish names what it did
not read, and that becomes a gap.

## 5.9 — The sibling sweep (MANDATORY on every HIGH+ finding)

**The tool finds instances. The report needs classes.** This section is the
single highest-value obligation in v2.6 and it is one grep per finding.

Every finding that survives to HIGH or CRITICAL derives its defect's shape as
a mechanical pattern, runs that pattern repo-wide, and reports the full site
list — **or states explicitly that the cited site is the only one.**

**Procedure** (the sub-agent runs it; `templates/brief.md` carries
the operative wording):

1. **Reduce the defect to a shape.** Not the sentence describing it — the
   literal text that distinguishes it. `postgres(` with no adjacent `ssl`
   option. `'admin'` inside a policy `USING` clause. `uses: owner/action@v4`.
   `? 'https' : 'http'`. If you cannot write the shape, you have not
   understood the defect well enough to file it HIGH.
2. **Self-check the pattern against your own finding.** If it does not match
   the `file:line` you are filing, the pattern is wrong. This single check
   catches most bad sweeps before they produce a bad site list.
3. **Run it repo-wide**, honouring `.claude-audit/ignore.txt`. The partition
   boundary bounds *analysis*, not *enumeration* — a defect class does not
   stop at a partition edge. The sub-agent prompt carries the explicit
   carve-out from the SCOPE rule.
4. **Record `sibling_pattern` verbatim and every other hit in
   `sibling_sites[]`.** Confirm each hit is the same defect and not merely
   the same string; a hit you dismiss gets a `note` saying why. It does not
   get deleted.
5. **Truncate loudly.** Over 50 sites: record the first 50 and put the true
   total in `notes`.

`"sibling_sites": []` is a **positive claim** — *"the cited site is the only
one in the repository"* — admissible only with `sibling_pattern` present. An
empty array with no pattern is an omission wearing a claim's clothes, and the
§5.2 check rejects it.

> **The incident.** Of 34 defects the triage found and the audit missed, the
> majority were the second, third and fourth site of a defect the audit had
> correctly found **once**:
>
> | Defect class | Audit filed | Actual surface |
> |---|---:|---:|
> | Region-root placement writers | 2 | 4 |
> | `postgres()` with no `ssl` option | 4 ("all four call sites") | 10 |
> | Mutable GitHub Action tags | 4 | 10 of 12 |
> | `'admin'` in the RLS region bypass | 1 policy (and misnamed) | **25 clauses across 10 migrations** |
> | Plain-HTTP downgrade (`? https : http`) | 1 | 7 |
>
> Each of those counts is a one-line grep. A mechanical sweep does not get
> bored at nine. Both the tool and eight security engineers did.

**Honest scope.** The sweep is grep-shaped: it catches classes expressible as
a pattern. A defect whose siblings differ *structurally* — the same bug
written three different ways — remains an agent-diligence problem and this
rule does not solve it. It solves the case that actually happened.

## 5.10 — Scope every refutation

**A false positive is self-correcting. A wrong refutation is not.** A false
positive costs a triager minutes and dies when they read the code. A wrong
refutation files a real defect under a heading the reader is told to trust,
*stops* them reading the code, and nothing downstream reopens it. This is the
most dangerous class the calibration found.

"A control elsewhere stops it" is not a refutation: that is `protected_by` (see the
brief).

A **refutation** is any claim that an alleged defect does NOT hold: a
candidate dismissed, a control asserted sufficient, a severity lowered
because "X already handles it", or anything destined for the report's
**"What is sound"** table.

**Channel.** A refutation is filed as a finding row with:

```jsonc
{
  "severity": "INFO",
  "category": "methodology",          // NOT the host category — see below
  "evidence_class": "agent_judgement",
  "attacked": "refuted",
  "refutation_scope": "<the boundary, and the command that established it>",
  "notes": "refutes: <what was alleged>; host category: <auth|idor|…>"
  // postconditions deliberately absent — a refutation grants nothing
}
```

That is the only channel. A refutation left in prose reaches the report
unbounded — which is precisely how the incident below happened.

> **Why `methodology` and not the host category.** `--require-capabilities`
> demands a **non-empty** `postconditions` on every `auth` / `idor` /
> `token_scope` / `collection_scope` row, on the correct principle that *a
> finding that grants the attacker nothing is not a finding*. A refutation
> grants nothing by definition. Tagging it with the capability the alleged
> defect *would* have granted would feed a **disproven** capability into the
> composition graph and escalate its neighbours — the exact failure mode v2.6
> exists to remove. So the row carries `methodology` and names its host
> category in `notes`, and the report groups the "What is sound" table by that
> note.

**`refutation_scope`** states the boundary of what was actually examined: the
module, the file set, the call-graph depth, and the command that established
it. **The refutation may not assert one inch beyond that boundary.** A row
whose scope is a single module may not make a system-level assertion.

Distrust your own sentence when it contains *never*, *only*, *no caller*, or
*always*. Those quantify over a call graph, and a call graph is enumerated,
not intuited.

**The mechanical check — not optional.** When a finding alleges *credential X
reaches sink Y*, and an analyst refutes it by reading **X's producer** (the
accessor, getter, factory or provider that returns X), the refutation is not
accepted until a **caller enumeration of the accessor** has been run, with
the command and the caller count recorded in `refutation_scope`. Reading the
producer establishes what it *returns*. It establishes nothing about where
the return value *goes*.

**Confidence.** A refutation is filed one rung below what the same evidence
would earn as a finding, and never `CONFIRMED` off a single-module read.

> **The incident (E1).** A refutation true of ONE module — *"the key never
> leaves the module"* — was generalised to a system property and printed in
> the "What is sound" table. Two call sites hand a GitHub App signing key to
> a function that sets `Authorization: Bearer ${pat}`. That real HIGH was
> buried under the one heading in the report the reader is told to trust.

## 5.11 — `fix_confidence` — the fix is what gets executed

The finding and the fix are two claims and they get two ratings. Today the
fix inherits the finding's credibility for free, and the calibration shows
that is not warranted.

Every finding carrying a `suggested_fix` carries `fix_confidence`:

| value | bar |
|---|---|
| `verified` | You opened the **actual dependency / driver / API being asserted about** and can cite `path:line` in it — the installed source under `node_modules/`, `vendor/`, `site-packages/`, or the pinned version's published source. Put the cite **in** the `suggested_fix` text. |
| `inferred` | The fix follows from documentation or from how the rest of the repo does it, but the implementation was not read. |
| `untested` | A change whose behaviour has not been established at all. |

A recollection of a library is not a cite. If it was not opened, it is
`inferred`.

**Prefer the smallest fix the cite proves**, and do not merge two candidate
fixes for one defect into one paragraph. If two are in play, file the one
that can be cited and name the alternative in `notes`.

> **The incident (E2).** Six findings on ONE Postgres-TLS defect. The
> **finding was right on all six.** The **fix was wrong on five** — they
> prescribed a nine-site `ssl: { rejectUnauthorized … }` change plus a
> CA-bundling exercise that was unnecessary. The sixth prescribed a one-word
> `?sslmode=verify-full` substitution and cited the driver source proving it
> (`cjs/src/connection.js:283-285`). The correct fix was in the minority and
> the report merged the wrong text into its priority list.

**Synthesis-side companion.** Two findings on the same defect with the same
CWE whose `suggested_fix` texts disagree are flagged for reconciliation
rather than shipped as two items — see `phase-07-synthesis.md`.

## 5.12 — A subsystem-wide fix is a claim about every member

`"Add X across path/**"` — or across a directory, a route group, a middleware
chain, or "all handlers that …" — is a claim about **every member of that
set** and carries a finding's evidence bar.

It is not emittable without an **enumerated member list**: each member named,
and for each one the specific thing the fix would clamp. A member whose clamp
cannot be named is a member the fix does not apply to — say so and exclude it
explicitly. Put the enumeration in `sibling_sites[]` (§5.9 already made you
run the sweep; this is the same list, read as a remediation surface).

> **The incident (E3).** The report advised *"add `requireRegionScope` across
> `admin/reconciliation/**`"*. **11 of 16 handlers had nothing to clamp** —
> the pivotal table has no region column — so the change would either no-op
> or deny every region admin. Separately, the exemption list had one
> backwards: an unclamped cross-region hard `DELETE` on a table that *does*
> carry the column.

## 5.13 — Design-record deference

An **asymmetry finding** is shaped *"path A is clamped and path B is not"*,
*"this validates and that does not"*, *"the check is here but not there"*.
Before filing one, read `design_records[]` in `phase-00-profile.json` (§0.15)
and look for a ratified decision covering it.

**When a decision record ratifies the asymmetry and names a compensating
control, the burden shifts.** To file the asymmetry itself you must **rebut
the record**: locate the named control, show that it does not exist, does not
hold, or does not cover this path, cite it at `file:line`, and put the
rebuttal in the description with the record's path in `notes`.

Without a rebuttal you may still file the **narrow defect you can evidence**.
You may not file the asymmetry as the finding.

Then check the other direction: **would the fix even fire?** If the arm you
propose to add is already a tautology at that site, or is unreachable, the
remediation is a no-op and the finding is not what you think it is.

> **The incident (E4).** The report filed a deliberate, documented asymmetry
> as its Theme 4, writing *"The asymmetry **is** the finding"* — while the
> project's own ratified decision record named the compensating control, and
> an independent review confirmed the clamps were real and one policy arm was
> a tautology that could never deny. A narrow defect survived triage. The
> theme as filed did not, and acting on its remediation would have added a
> call that cannot fire, against the design record.

**The sentence *"the asymmetry is the finding"* is precisely the one to be
suspicious of when a decision record exists.** If you catch yourself writing
it, go and read the record.

## 5.14 — Availability / integrity attack paths (cross-cutting lens)

Every category above is oriented toward **confidentiality** — who can read
what. A whole class of attack path has no confidentiality component at all
and therefore matches nothing in the catalogue. It is not a 13th category; it
is a lens applied inside the categories that already run.

Read [`deepdive/lens-availability-integrity.md`](deepdive/lens-availability-integrity.md)
and apply it in **cat-01 (auth/authz)**, **cat-02 (IDOR/BOLA)**,
**cat-08 (injection/SSRF)** and **cat-12 (collection scoping)**. Those four
files each carry a pointer to it.

> **The incident.** The calibrated run missed a HIGH in which an uncapped
> provisioning call lets a *developer* mint more than 500 empty instances,
> displacing every real one from a downstream **fixed-size 500-row scan** —
> producing an estate-wide **silent attribution stop**. Nothing is disclosed.
> Nothing errors. The data simply stops being correct, and no rule in the set
> looks for that shape.

## 5.15 — Report to user

After all (category, partition) combinations finish:

> Phase 5 complete — <total> findings across <N> partitions × <11 - gated>
> categories. Breakdown: <count> CRITICAL, <count> HIGH, ... Sibling sweeps
> run: <count>/<HIGH+ count>. Refutations filed: <count>. Proceeding to
> Phase 6 (Config + Methodology Spine).

Never echo finding contents to the user in the phase report. Full content
is in the JSONL files; Phase 7 synthesis is the user-facing consolidation.

---

## Verify before exit (MANDATORY)

Before declaring this phase complete and proceeding, run:

```bash
ls .claude-audit/current/phase-05-*.jsonl >/dev/null \
  && test -f .claude-audit/current/phase-05.done \
  && echo "phase-05 verified" \
  || { echo "phase-05 INCOMPLETE — re-write artifact + .done marker before proceeding" >&2; exit 1; }
```

Do not advance to the next phase until this check prints "phase-05 verified". Producing only a downstream artifact (e.g. the final report) without the per-phase artifact + marker is an INVALID run.
