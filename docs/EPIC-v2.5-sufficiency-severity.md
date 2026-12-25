# EPIC v2.5 — Sufficiency & Severity Arithmetic

**Status:** shipped
**Trigger:** an enhancement request filed after a full v2.4.0 run on a large web
application, with all six scanners present and **no degraded mode**.

**One-line summary of the trigger:** the tool checked that a gate was present, not that
it was sufficient, and it let severity be asserted instead of computed.

---

## 1. What actually failed

### 1.1 The class it could not see

An invented example:

```ts
// GET /albums
export default handler(async (request) => {
  const session = await requireRole(request, 'member')      // the gate EXISTS
  const rows = await db.select().from(albums)
    .where(eq(albums.kind, 'private'))                      // no owner_id predicate
  return rows.map(r => ({ ...r, canEdit: r.owner_id === session.memberId }))
})                                                          // decorates, never filters
```

Any signed-in member receives every other member's private albums. The `WHERE` clause
says *which kind* of rows, not *whose*. The permission is computed for each row and
attached to it, but nothing is left out. **The audit machinery had no rule that could
rate such a handler.**

### 1.2 Four root causes, not two

The request identified three. Reading the skill's code found a fourth, and it is the
sharpest one.

| # | Mechanism | Why it passed |
|---|---|---|
| A1 | **cat-02 candidate filter** | The filter requires a path/query param matching `^(id\|[a-z]+Id\|[a-z]+_id)$`. A collection route such as `/albums` has **no id param**, so it never became a candidate — and cat-02's own invariant #2 ("list endpoints filter the result set by the authenticated scope") and its "Search / list endpoints" detection pattern were **structurally unreachable in practice**. The rule was on the page and could never fire. *(Found while implementing; not in the request.)* |
| A2 | **Phase 2 surface inventory** | For such a handler it records `auth_required: true`, a required role and no flags. Every field records gate **presence**. No field could express *authentication was used where per-row authorization was required*. Negation-aware conservative ranking does not help — it fires on absent/ambiguous gates, and such a gate is neither. |
| A3 | **Phase 1 partition → Phase 5 fan-out** | A folder that matched **no** partition path-glob fell into a catch-all silently, and a partition ranked just below the default `top_n: 8` got no deep dive. Whether such code was read closely depended on a person noticing and promoting it by hand. |
| A4 | **Phase 6 §6.19 egress reconciliation** | The sink inventory admitted only **byte-emitting** sinks. A handler that returns JSON never entered `phase-02-sinks.json`. v2.4's flagship control targets "capability minted at layer A, never consumed at layer B"; this is a different shape — **the gate IS consumed, at the wrong granularity**. |

### 1.3 The second gap: severity was asserted, not computed

Findings were rated one by one. For example, one finding says *"files can be read by
anyone who knows the album id"* and is filed MEDIUM, because ids are hard to guess.
Another finding in the same report says that a list returns every album id. Together
they are far worse than either alone, and the first finding's text may even say so.

Nothing in the methodology gave that sentence power over the rating. Severity was
assigned by category and instinct. A later run could also lower the rating without a
reason, and nothing noticed how long a finding had been open.

**Finding the chain is not the hard part.** A reader can write it down in prose, in the
finding's own description, and the rating still ignores it.

### 1.4 A fifth defect, found during implementation

`phase-06-config.md §6.19` invoked `$SKILL_DIR/scripts/validate-egress.py`.
Installation copies **only** `skills/security-audit/` to
`~/.claude/skills/security-audit`; the repo-root `scripts/` directory is not
part of it. **v2.4's flagship deterministic control could not execute from any
real install.** A control with no enforcer — the exact bug class it was written
to detect, in the skill itself.

`validate-findings.py` also existed as two byte-divergent copies, only one of
which shipped.

---

## 2. What v2.5 does about it

Three deterministic gates plus one new category, following the v2.4
`validate-egress.py` pattern: a script, a fail-closed coverage gate, fixtures,
and CI.

### 2.1 Gap A — sufficiency

| Change | File |
|---|---|
| Collection row-scoping inventory (new Phase-2 artifact) | `lib/collection-schema.json`, `steps/phase-02-surface.md §2.12` |
| Deterministic reconciliation, rules C1–C5 + fail-closed coverage | `lib/validate-collection-scoping.py`, `steps/phase-06-config.md §6.20` |
| New deep-dive category 12 (`collection_scope`) | `steps/deepdive/cat-12-collection-scoping.md` |
| cat-02 scope boundary made explicit + cross-reference | `steps/deepdive/cat-02-idor-bola.md` |
| Partition coverage **asserted**, unmatched files fail Phase 1 | `lib/validate-partition-coverage.py`, `steps/phase-01-partition.md §1.6b` |
| Evidence-based partition promotion (surface evidence outranks a-priori rank, uncapped by `top_n`) | `steps/phase-02-surface.md §2.13` |
| New surface flags `RETURNS_OTHER_PRINCIPALS_ROWS`, `PERMISSION_DECORATION`; data breadth vetoes the dev-zone demotion | `steps/phase-02-surface.md §2.7`, `steps/phase-07-synthesis.md §7.4` |
| Egress sink kinds widened past bytes (`json_collection`, `json_metadata`, `identifier_list`) | `lib/sink-schema.json`, `lib/egress-detection.md` |

**The rules.**

- **C1** — a collection of a sensitive entity with no caller-bound predicate, no
  filtering visibility helper, and no `public_resources` entry (CWE-1220).
  `role_restricted` counts as unscoped unless the role is admin-tier.
- **C2** — authorization by decoration: a per-row permission computed and
  attached rather than applied (CWE-863). Write-permission decoration on a
  collection that was never read-filtered is a finding **by construction**.
- **C3** — `coverage: incomplete|caveat` surfaced as an open question, not a pass.
- **C4** — a sibling **test** asserting another principal's row is *present*
  (rather than absent/404). High-signal because someone wrote it deliberately:
  the insecure behaviour is the expected behaviour, so a correct fix looks like a
  broken test.
- **C5** — a `caller_bound` claim whose evidence predicate references no
  session/user/tenant/org value is rewritten to `unscoped`, and C1 then fires.
  **The whole design depends on an agent populating the inventory honestly, so
  the reconciliation does not take the claim on trust.**

### 2.2 Gap B — severity arithmetic and finding lifecycle

| Change | File |
|---|---|
| Capability grammar, personas, crown jewels | `lib/capability-lexicon.md`, `steps/phase-00-discovery.md §0.14` |
| `preconditions` / `postconditions` / `severity_asserted` / `severity_computed` / `severity_history` / `lifecycle` / `first_seen_at` | `lib/finding-schema.json` |
| The gate itself (R1–R4, L1–L3) | `lib/compose-attack-paths.py`, `steps/phase-07-synthesis.md §7.15` |
| Capability tagging enforced for access-control categories | `lib/validate-findings.py --require-capabilities`, `templates/subagent-prompt.md` |
| Lifecycle carried forward, never reset; **no baseline while governance fails** | `steps/phase-08-baseline.md §8.1/§8.4`, `lib/baseline-schema.json` |

**Two deliberate improvements over the reference implementation** that came with
the request (`compose-attack-paths.py`, ~150 lines):

1. **Backward slice for R3.** The reference escalated *every* finding reachable
   by a persona to chain severity. That over-escalates bystanders. v2.5 walks
   back from the crown jewel through unmet preconditions and escalates only the
   findings that actually **contribute**. The `chain` fixture asserts a LOW
   crypto finding reachable by the same persona survives untouched.
2. **Project-agnostic personas, jewels, and id resolution.** The reference
   hard-coded one project's personas, crown jewels and finding-id format. v2.5
   derives them from the profile (Phase 0 §0.14), falls back to capability
   *patterns* so R3 still works when Phase 0 fails to emit a lexicon, and resolves
   R2 references against the ids actually present in the corpus plus declared
   aliases.

**Plus an honesty feature the reference lacks:** the gate prints
**ORPHAN CAPABILITIES** — preconditions nothing supplies, postconditions nothing
consumes. A chain that should have composed and did not is now visible. An empty
orphan list is evidence the arithmetic ran; a long one means the gate is quietly
inert.

### 2.3 The install-path fix

All audit-time validators moved to `skills/security-audit/lib/` (the directory
that ships). Repo-root `scripts/` keeps thin shims so existing invocations, CI,
and docs keep working while divergence becomes structurally impossible. A CI
step now asserts **every** `$SKILL_DIR/<path>` referenced anywhere in the skill
resolves inside the shipped directory.

---

## 3. Acceptance tests

The request proposed four. All four ship, plus a negative control for each gate
— because a gate that fires on everything gets disabled, and a disabled gate
catches nothing.

| # | Acceptance test | Where |
|---|---|---|
| 1 | The §1.1 shape emits a finding **with no operator hint** about traversal, sharing, or enumeration | `tests/test-collection-scoping.sh`, motivating case |
| 2 | `A(post=[knows:ids])` HIGH + `B(pre=[knows:ids], post=[reads:content])` MEDIUM ⇒ B escalates to CRITICAL, exit non-zero | `tests/fixtures/attack-paths/chain/` |
| 3 | Prose-only fixture ("Combined with H1, …") with **zero** capability tags still escalates | `tests/fixtures/attack-paths/prose/` |
| 4 | MEDIUM→LOW with no reason fails the run | `tests/fixtures/attack-paths/ratchet/` |
| + | Zero false positives on a correctly-scoped collection and a genuinely public catalogue | same fixture, two correct handlers |
| + | A downgrade **with** a recorded `fix_commit` reason passes | `ratchet/` (`app:auth:0002`) |
| + | An owned, unexpired risk acceptance is respected by L1 | `lifecycle/` (`app:auth:0002`) |
| + | Real-but-unchained findings exit 0 | `attack-paths/clean/` |
| + | A complete partition manifest passes | `test-collection-scoping.sh` |

Run: `bash tests/test-collection-scoping.sh && bash tests/test-attack-paths.sh`.
Both are wired into `.github/workflows/ci.yml`.

---

## 4. Honest scope — what v2.5 does NOT claim

- **A clean C1–C5 run is not a proof of absence.** A scope applied by an
  un-modelled mechanism (a base scope, a tenant-injecting repository, database
  RLS) is missed in the *conservative* direction — the reconciliation over-flags
  and the §6.20 adversarial pass retires the false positive by naming the
  file:line of the predicate. A query assembled entirely at runtime is recorded
  as `coverage: caveat`.
- **The composer can only compose what was tagged.** A capability nobody wrote
  down joins nothing. R2 backstops untagged chains named in prose; the orphan
  list backstops R2. Neither makes chain analysis complete.
- **Both reconciliations operate on an agent-populated inventory.** C5 and the
  coverage gates make dishonest or absent inventory *loud*, not impossible.
- **L1's 30-day threshold is a policy default,** not a derived constant. Tune it
  with `--max-age-days`; the point is that *some* threshold exists and is
  enforced mechanically.

## 5. Framing correction carried from the request

It is tempting to answer a missed flaw with better **detection** only. But a flaw can
also be found, written down correctly, and then lost in triage because its rating was
too low or because nobody owned it.

That is why roughly half of v2.5 is not detection at all. R4, L1–L3, the
lifecycle state machine, and Phase 8's refusal to write a baseline while
governance failures stand are aimed squarely at the gap between **found** and
**fixed** — the gap that a better scanner cannot close.
