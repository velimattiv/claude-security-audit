#!/usr/bin/env bash
# scripts/run-audit-in-container.sh — isolate the SCANNER PHASE of
# /security-audit inside an ephemeral OCI container.
#
# SCOPE (read this before trusting the container):
#   - INSIDE the container: the scanner binaries (semgrep,
#     osv-scanner, gitleaks, trivy, zizmor), Python
#     jsonschema for validators, and the skill's instruction files
#     (read-only copy for reference).
#   - OUTSIDE the container (on the host): Claude Code, the skill's
#     orchestrator LLM, and every deep-dive sub-agent. This wrapper
#     is NOT a full-audit sandbox.
#
# If you want full isolation of the LLM + orchestrator as well, that's
# a different architecture (e.g., Claude Code itself running in a
# container). This wrapper doesn't do that.
#
# Rationale: users can accept the scanner binaries' attack surface on
# an ephemeral container but prefer not to install them globally. The
# Claude Code harness is itself already installed for normal use; the
# scanners are the additional dependency the skill introduces.
#
# Usage:
#   run-audit-in-container.sh [--build] [--image TAG]
#   run-audit-in-container.sh scan semgrep           # run one scanner
#   run-audit-in-container.sh preflight              # just run --check
#   run-audit-in-container.sh shell                  # drop into container shell
#
# Runtime: Docker or Podman. Prefers rootless Podman.

set -eu

# The tag is the skill's version, so that an upgrade builds a new image with the
# scanner versions and permissions this wrapper expects. --image overrides it.
VERSION_FILE="$(cd "$(dirname "$0")/.." && pwd)/skills/security-audit/VERSION"
IMAGE_DEFAULT="localhost/claude-security-audit:$(tr -d '[:space:]' < "$VERSION_FILE" 2>/dev/null || echo latest)"
IMAGE="$IMAGE_DEFAULT"
BUILD=0

while [ $# -gt 0 ]; do
  case "$1" in
    --build)  BUILD=1; shift ;;
    --image)  IMAGE="$2"; shift 2 ;;
    --help|-h) sed -n '2,25p' "$0"; exit 0 ;;
    *) break ;;
  esac
done

# Subcommand (scan / preflight / shell). Default: preflight.
# Track whether the user gave one explicitly — `--build` alone (no
# subcommand) should exit after the build, NOT proceed to default
# preflight (which needs bind mounts and fails in CI/DinD).
if [ -n "${1:-}" ]; then
  EXPLICIT_CMD=1
  CMD="$1"
  shift
else
  EXPLICIT_CMD=0
  CMD="preflight"
fi

# Detect container runtime. Order: explicit override → podman →
# docker. The override matters for users on systems where rootless
# podman is misconfigured (e.g. XDG_RUNTIME_DIR pointing at a world-
# writable /tmp inside a container) but docker works.
if [ -n "${AUDIT_CONTAINER_RUNTIME:-}" ]; then
  RUNTIME="$AUDIT_CONTAINER_RUNTIME"
  if ! command -v "$RUNTIME" >/dev/null 2>&1; then
    echo "ERROR: AUDIT_CONTAINER_RUNTIME=$RUNTIME but '$RUNTIME' not on PATH." >&2
    exit 1
  fi
elif command -v podman >/dev/null 2>&1; then
  RUNTIME=podman
elif command -v docker >/dev/null 2>&1; then
  RUNTIME=docker
else
  echo "ERROR: no container runtime found (tried podman, docker)." >&2
  echo "Install podman (recommended, rootless) or docker and retry."  >&2
  echo "Alternatively, run scanners directly on the host with"        >&2
  echo "scripts/install-scanners.sh."                                  >&2
  exit 1
fi

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
ARTIFACT_DIR="$REPO_ROOT/.claude-audit"
mkdir -p "$ARTIFACT_DIR"

# Build on first run or on explicit --build.
if [ "$BUILD" -eq 1 ] || ! "$RUNTIME" image inspect "$IMAGE" >/dev/null 2>&1; then
  echo "Building image $IMAGE (first-time or --build)..."
  SKILL_REPO="${SKILL_REPO:-$(cd "$(dirname "$0")/.." && pwd)}"
  # docker's modern default builder is buildx with the docker-container
  # driver, which caches build output rather than loading it into the
  # local daemon. We need --load so the image is actually runnable.
  # podman has no equivalent — its build directly populates the local
  # image store.
  BUILD_FLAGS=""
  if [ "$RUNTIME" = "docker" ]; then
    BUILD_FLAGS="--load"
  fi
  (cd "$SKILL_REPO" && "$RUNTIME" build $BUILD_FLAGS -t "$IMAGE" -f scripts/Dockerfile.audit .)
  # If --build was the explicit user intent (no subcommand given on the
  # command line), exit after the build. Otherwise the script falls
  # through to the default `preflight` subcommand, which needs bind
  # mounts and will fail in CI / DinD setups where the user just
  # wanted to validate the build.
  if [ "$BUILD" -eq 1 ] && [ "$EXPLICIT_CMD" -eq 0 ]; then
    echo "Build complete. Run preflight / scan / shell as separate subcommands."
    exit 0
  fi
fi

# Compose the inner command based on the subcommand.
# Extra args after the subcommand are passed through to the inner
# scanner command. Example:
#   run-audit-in-container.sh scan semgrep --config p/python
EXTRA_ARGS=("$@")

# Optional offline / air-gapped SAST rules. When AUDIT_SAST_RULES points at a
# local rules dir, semgrep scans against it instead of fetching p/... registry
# packs (fully offline). The dir is bind-mounted read-only at the SAME path
# inside the container so the --config path resolves. Empty => default packs.
RULES_MOUNT=""

# Shell-quote each extra arg for safe passthrough into the inner
# /bin/bash -lc "<string>" invocation.
EXTRA_JOINED=""
for a in "${EXTRA_ARGS[@]}"; do
  # printf %q isn't POSIX-portable but bash is our floor.
  EXTRA_JOINED+=" $(printf '%q' "$a")"
done

case "$CMD" in
  preflight)
    INNER="install-scanners.sh --check$EXTRA_JOINED"
    ;;
  shell)
    INNER="bash$EXTRA_JOINED"
    ;;
  scan)
    # Usage: scan <scanner> [extra scanner args...]
    SCANNER="${EXTRA_ARGS[0]:-}"
    # Shift out scanner name; join remaining args.
    EXTRA_JOINED=""
    for a in "${EXTRA_ARGS[@]:1}"; do
      EXTRA_JOINED+=" $(printf '%q' "$a")"
    done
    case "$SCANNER" in
      semgrep)
        if [ -n "${AUDIT_SAST_RULES:-}" ]; then
          # The mount + --config are word-split into the run/INNER commands, so
          # a path with whitespace would break them. Fail loud rather than
          # silently mis-mount (host path quotes it; here we require no spaces).
          case "$AUDIT_SAST_RULES" in
            *[[:space:]]*) echo "ERROR: AUDIT_SAST_RULES must be a path without spaces (container path)." >&2; exit 2 ;;
          esac
          SAST_CFG="--config ${AUDIT_SAST_RULES}"
          RULES_MOUNT="-v ${AUDIT_SAST_RULES}:${AUDIT_SAST_RULES}:ro,Z"
        else
          SAST_CFG="--config p/security-audit --config p/owasp-top-ten --config p/jwt"
        fi
        INNER="semgrep scan ${SAST_CFG} --sarif -o /target/.claude-audit/current/phase-04-scanners/semgrep.sarif --metrics=off --timeout 600$EXTRA_JOINED /target" ;;
      osv-scanner) INNER="osv-scanner scan --recursive --format sarif --output /target/.claude-audit/current/phase-04-scanners/osv.sarif$EXTRA_JOINED /target" ;;
      gitleaks)   INNER="gitleaks detect --no-git --source /target --exit-code 0 --report-format sarif --report-path /target/.claude-audit/current/phase-04-scanners/gitleaks.sarif$EXTRA_JOINED" ;;
      gitleaks-history) INNER="GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0=/target gitleaks git /target --exit-code 0 --report-format sarif --report-path /target/.claude-audit/current/phase-04-scanners/gitleaks-history.sarif$EXTRA_JOINED" ;;
      zizmor)     INNER="zizmor --offline --no-progress --min-severity medium --min-confidence medium --format sarif$EXTRA_JOINED /target > /target/.claude-audit/current/phase-04-scanners/zizmor.sarif" ;;
      trufflehog) INNER="trufflehog --no-update git file:///target --json --results=verified$EXTRA_JOINED > /target/.claude-audit/current/phase-04-scanners/trufflehog.jsonl" ;;
      trivy)      INNER="trivy fs --config /dev/null --scanners misconfig --format sarif --output /target/.claude-audit/current/phase-04-scanners/trivy.sarif$EXTRA_JOINED /target" ;;
      hadolint)   INNER="find /target -name Dockerfile -not -path '*/node_modules/*' | xargs -I {} hadolint --format sarif$EXTRA_JOINED {}" ;;
      "")
        echo "ERROR: 'scan' needs a scanner name: semgrep | osv-scanner | gitleaks | gitleaks-history | trivy | zizmor | trufflehog | hadolint" >&2
        exit 1 ;;
      *)
        echo "ERROR: unknown scanner '$SCANNER'" >&2
        exit 1 ;;
    esac
    ;;
  *)
    echo "ERROR: unknown subcommand '$CMD'. Valid: preflight | scan | shell." >&2
    exit 1 ;;
esac

echo "Running: $RUNTIME / $IMAGE / $CMD ${SCANNER:-}"
echo "Target:     $REPO_ROOT (read-only)"
echo "Artifacts:  $ARTIFACT_DIR (read-write)"
echo

mkdir -p "$ARTIFACT_DIR/current/phase-04-scanners"

# The scanners must write as the owner of .claude-audit. Rootless runtimes map
# the image's own user to an id that may not, so say who it is.
WHO=""
if [ "$(id -u)" -ne 0 ]; then
  if [ "$(basename "$RUNTIME")" = "podman" ]; then
    WHO="--userns=keep-id --user $(id -u):$(id -g)"
  elif "$RUNTIME" info 2>/dev/null | grep -q '^ *rootless$'; then
    WHO="--user 0:0"   # root in there is you out here, without any capability
  else
    WHO="--user $(id -u):$(id -g)"
  fi
fi

"$RUNTIME" run \
  --rm \
  --security-opt=no-new-privileges \
  --cap-drop=ALL \
  --read-only \
  --tmpfs /tmp:rw,size=512m,mode=1777 \
  --tmpfs /home/audit/.cache:rw,size=512m,mode=1777 \
  --tmpfs /home/audit/.semgrep:rw,size=64m,mode=1777 \
  -v "$REPO_ROOT":/target:ro,Z \
  -v "$ARTIFACT_DIR":/target/.claude-audit:rw,Z \
  $RULES_MOUNT \
  $WHO -e HOME=/home/audit \
  "$IMAGE" \
  /bin/bash -lc "$INNER"

echo
echo "Exit OK. Artifacts: $ARTIFACT_DIR/current/phase-04-scanners/"
