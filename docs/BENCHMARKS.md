# How good is this skill?

**Honest answer: we do not know yet.** What follows is what we have, what it is
worth, and how to find out.

## What is known

- One audit of one 235,000-line TypeScript application. Its reviewers' findings
  were later checked by engineers: 86 of 89 serious ones were real. That was v2.5,
  with other models.
- The agent setup v3 uses as its default ran once, on one large application. It
  found serious flaws, at about a fifth of what an earlier all-Opus audit of another
  codebase cost. Nobody knows what it missed.
- The example application tests in `tests/e2e/` use Juice Shop, DVWA and crAPI.
  Their flaws are described all over the internet, so a model may recognise them
  instead of finding them. They show that the skill runs, not that it is good.

None of this compares the skill with another tool, or with no tool at all.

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

**This skill has no score yet.** It would be dishonest to put it in this table
before it has one.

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
