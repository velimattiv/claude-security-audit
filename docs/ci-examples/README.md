# CI Integration Examples

Reference workflows for running `/security-audit` in CI. The current GitHub
Actions example is Claude Code-specific; dual-client support currently covers
local Claude/Copilot installs and E2E execution, not a validated Copilot-hosted
runner.

## GitHub Actions

See `github-actions/security-audit.yml`.

- **Pull request:** `mode: diff`. Fails on a new HIGH or CRITICAL finding, or when the
  review did not finish.
- **Weekly:** `mode: update`. Commit the new baseline from its artifact, or run the
  update locally, which is simpler.
- It uploads nothing to GitHub Security. If you want findings tracked there, run
  `lib/track-github.py` yourself after looking at them.

Needs the secret `ANTHROPIC_API_KEY` and a committed baseline. Not tested on a live
repository yet.

For Copilot, use `scripts/run-e2e-test.sh --harness copilot` locally. Do not
translate this workflow by simply replacing the token: hosted-runner Copilot
authentication, token scope, and billing still need an explicit design and full
E2E validation.

## GitLab CI, Buildkite, CircleCI

Not provided as first-party examples. The workflow is mechanically
equivalent to the GitHub Actions one:

1. Full-history checkout.
2. Run `scripts/install-scanners.sh`.
3. Invoke the chosen supported harness with `/security-audit mode: <mode>`.
4. Run `lib/finish-audit.py --fail-on HIGH` and use its exit code.

PRs welcome if you adapt the GitHub example to another CI system.
