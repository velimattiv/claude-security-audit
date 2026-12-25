# How good is this skill?

**Honest answer: on small applications it finds somewhat more than the same model
with a plain prompt, costs several times as much, and lists far more, sorted by root
cause. On large ones it runs, but nobody has measured what it misses.** What follows
is what was measured, good and bad.

## What was measured

December 2026, [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark), its own
matcher, one run each. "Extra" is everything that matches no label. F3 punishes extras.

**Five applications nobody had looked at before, 174 labelled flaws.** The pass mark was
written down first: at least 10% more flaws than the plain prompt, and an F3 that is not
lower. **The skill missed both.**

| | Found | Extra | F3 | Cost at list price |
|---|---|---|---|---|
| Sonnet 5.6 (high), the benchmark's plain prompt | 120 | 226 | 62.8 | $4.89 |
| A development version of v3, main list | 130 | 664 | 55.1 | $34.98 |
| The same with its appendix | 142 | 886 | 54.7 | same |
| Only v3's two reading passes, unsorted | 146 | 1225 | 49.7 | about $16 |

**Most extras are not false.** Of 40 drawn at random and read against the code, 24 were
real and worth fixing, 14 real but minor, 1 wrong and 1 could not be settled. The same
person who wrote the skill read them. So the labels are incomplete, and F3 mostly
measures how much a tool reports.

**What changed because of it.** v3.0.0 no longer decides what is worth reporting. It sorts
all findings into root causes, rates those, and has the serious ones proved:

- Sorting was tried on the saved findings of one of the five applications, after they had
  been proved: 183 findings became 60 root causes, 17 of them critical or high, for about
  $1. 32 of the 33 labelled flaws found before could still be traced; proving had dropped
  the other one.
- Proving, on 24 claims of which 12 were false: Sonnet 5.6 (high) got all 24 right in
  three runs out of three. On 856 real reports it disproved 23, among them some labelled flaws in
  code that no request can reach today. Those now stay, marked as blocked.

**v3.0.0 on one fresh application.** The five applications helped to design it, so they
cannot test it any more. A sixth was drawn by a fixed random rule and audited once: a
lending service in Python and React, 33 labelled flaws, about 3,000 lines of Python.

| | Found | Extra | F3 | Cost at list price |
|---|---|---|---|---|
| Sonnet 5.6 (high), the benchmark's plain prompt | 28 | 26 | 79.8 | $0.61 |
| v3.0.0, everything it lists | 32 | 159 | 65.6 | $4.74 |
| Of that, only what its critical and high root causes hold | 22 | 77 | 55.6 | same |

It found four more flaws, and the one it missed, the plain prompt missed too. Sorting and
proving lost none that the reading passes had found. F3 is lower again, because of the
longer list. A person starts with 31 root causes, 8 of them critical or high today, instead of
the whole list. The run took ten minutes. The scripts that write the report got small
fixes after it, so its saved answers went through them again before scoring, with the
same root causes. One application, one run: it shows that the design works, not by how
much it is better.

**v3.0.1 finds as much as v3.0.0.** Both ran on that application again, each twice in all,
to see whether the changes cost any findings:

| | Found of 33 | Extra | F3 | Cost at list price |
|---|---|---|---|---|
| v3.0.0, first and second run | 32 and 30 | 159 and 140 | 65.6 and 64.2 | $4.74 and $4.24 |
| v3.0.1, first and second run | 31 and 31 | 142 and 156 | 66.0 and 64.0 | $4.80 and $4.27 |

The first run of v3.0.1 listed 30. One more was in its report as an open question, although
the checking agent had confirmed it. That fault, which v3.0.0 has too, was fixed, and the
saved answers of both v3.0.1 runs went through the fixed scripts. So one or two flaws up or
down between runs is chance, and the 32 above was a good run. One flaw was never found.

**Claude Code's `/security-review`,** on one of the five (37 labelled flaws, matched by
hand for everyone): 20 and 21 flaws in short lists of 22 and 26, for $5.14 and $4.37. The
plain prompt had 34 in 75 rows for $1.11, v3's reading passes 36. It is made for
reviewing a change, not a whole application, and reports only what it is sure of.

## What else is known

- One audit of one large web application. Its reviewers' findings
  were later checked by engineers: 86 of 89 serious ones were real. That was v2.5,
  with other models.
- An early v3 setup ran once on one large application, at about
  a fifth of what an earlier all-Opus audit of another codebase cost. Nobody knows what
  it missed.
- What a full audit costs, very roughly and at list price: a small project (up to 12,000
  lines) $3 to $10 in 10 to 20 minutes, a middle one (about 40,000) $30 to $80 in about
  half an hour, a large one (100,000 to 250,000) $60 to $200 in about an hour. The middle
  one is an estimate.
- **Its ratings were too high.** When an independent reader checked serious findings of
  v3.0.0 by hand, the mechanisms held, but ratings often left out something that limits
  the attack. v3.0.1 makes the checker list those. How much that helps is not measured yet.
- The example application tests in `tests/e2e/` use Juice Shop, DVWA and crAPI.
  Their flaws are described all over the internet, so a model may recognise them
  instead of finding them. They show that the skill runs, not that it is good.

**When a plain prompt is enough:** one small application, once. The skill is meant for
what a prompt does not do: code that does not fit one session, decisions that are
remembered, cheap updates, and a list that can be worked through.

## The comparison that matters

**The same model, with a plain prompt and no skill.** If the skill does not
clearly beat that, it is not worth its cost. Other tools come second.

## Which benchmark

| | Fits | Watch out |
|---|---|---|
| [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark) (Apache-2.0) | **Use this.** 203 public repositories in Python, TypeScript/JavaScript and Java. Scores file, line and CWE, and counts false alarms. Holds published results of other tools. | Made by a company whose own product leads it. Many small demo applications. Labels are not complete, so a real finding can count as a false alarm. |
| [VulnGym](https://github.com/Tencent/VulnGym) (CC-BY-4.0) | Good second test: real advisories, 71% business logic. | Its scorer does not punish false alarms. |
| [CyberPlayground](https://github.com/cyberplayground-bench/cyberplayground) (Apache-2.0) | Newly made flaws, so memory helps less. | Wants a working exploit for each finding, and this skill does not run code. |
| [XBOW](https://github.com/xbow-engineering/validation-benchmarks) | No. | Its own README calls it outdated: tools score about 100%. |

## The bar, from RealVuln's published results

Scored on 2026-12-25 with the benchmark's own matcher, version 3.1.1, on the first
run of each tool. F3 weighs finding flaws nine times as much as avoiding false
alarms. "Access control" is how many of the labelled flaws of that kind were found.

40 Python applications written by AI models:

| Tool | Found | Correct | F3 | Access control |
|---|---|---|---|---|
| Kolega DevSec Max (the benchmark's maker) | 89% | 69% | 86.3 | 49 of 94 |
| TraceHunt Lite | 87% | 39% | 77.7 | 67 of 94 |
| **Claude Code, Opus 5, plain** | 68% | 63% | 67.4 | 46 of 94 |
| **Claude Code, Sonnet 5, plain** | 54% | 69% | 54.9 | 17 of 94 |
| Codex CLI, GPT-6 Astra | 46% | 54% | 46.6 | 48 of 94 |
| Semgrep | 12% | 34% | 12.8 | 0 of 94 |

So a plain prompt is already a serious competitor, scanners find no access control
flaws at all, and access control is where everyone has the most room.

**This skill is not in this table:** its runs used other applications.

## Running it

1. **Choose the repositories before seeing any result,** and write the list down.
   Prefer the `vc-*` ones: they are newer and less likely to be in a model's
   training data. Mix languages, and include some with many access control flaws.
   Do not tune the skill on them; keep others for that.
2. **Keep the answers away.** Clone each target at its pinned commit into an empty
   directory outside the benchmark's clone. An agent that can read
   `ground-truth/` is taking an open-book exam.
3. **Run two audits per repository:** this skill, and the same top model with one
   plain prompt that asks for the same output. The published plain results used
   older models, so they are not a fair baseline by themselves.
4. **Convert and score:**

   ```bash
   scripts/to-realvuln.py docs/security-audit-output/findings.json \
     > <benchmark>/scan-results/<repo>/security-audit-skill/results.json
   cd <benchmark> && python3 score.py --repo <repo> --scanner security-audit-skill
   ```
5. **Repeat a few repositories three times.** Results differ between runs. A
   difference smaller than that spread means nothing.
6. **Read the misses and the "false alarms" by hand.** Some will be label errors,
   and the misses say what to improve.
7. **Publish what comes out, good or bad,** with cost, models and versions.

What a good score would still not show: that the skill finds what matters in a
large real application, or that its severities are right. RealVuln's applications
are small, and this skill's plan was measured on a large one. That needs a second
test: run it on a release of a real project from before a set of known fixes, and
count how many it finds.
