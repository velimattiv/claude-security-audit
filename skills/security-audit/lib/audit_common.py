"""Helpers shared by the v3 audit scripts. Standard library only.

Every script runs from the root of the repository being audited.
"""
import functools
import fnmatch
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

LIB = Path(__file__).resolve().parent
SKILL = LIB.parent
AUDIT = Path(".claude-audit")
CUR = AUDIT / "current"
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
RANK = {s: len(SEVERITIES) - i for i, s in enumerate(SEVERITIES)}
VERDICTS = {"confirmed": 3, "partial": 2, "unsure": 1, "refuted": 0}  # the strongest wins
SCALE = [s.lower() for s in SEVERITIES[:4]]  # ratings of a root cause
SERIOUS = {"critical", "high"}


def die(message, code=2):
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(code)


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value):
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def version():
    return (SKILL / "VERSION").read_text().strip()


def load_sibling(filename):
    """Import a script whose name has a dash in it."""
    name = filename.replace("-", "_").removesuffix(".py")
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, LIB / filename)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def from_json(text):
    """Like json.loads, without half characters: an agent can write one as an escape, and no file can hold it."""
    def whole(x):
        if isinstance(x, str):
            return x.encode("utf-8", "replace").decode("utf-8")
        if isinstance(x, list):
            return [whole(y) for y in x]
        return {whole(k): whole(v) for k, v in x.items()} if isinstance(x, dict) else x

    got = json.loads(text)
    return whole(got) if re.search(r"\\u[dD][89a-fA-F]", text) else got


def read_json(path, default=None, required=False):
    path = Path(path)
    if not path.exists():
        if required:
            die(f"{path} is missing")
        return default
    try:
        return from_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return die(f"cannot read {path}: {e}")


def read_loose(path, kind=list):
    """A file an agent wrote: (its content, what is wrong with it). It never stops the script."""
    try:
        got = from_json(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return kind(), None
    except (OSError, ValueError, RecursionError) as e:
        return kind(), f"not valid JSON: {str(e)[:120]}"
    if not isinstance(got, kind):
        return kind(), f"it must be a JSON {'list' if kind is list else 'object'}"
    if kind is list:
        good = [x for x in got if isinstance(x, dict)]
        return good, f"{len(got) - len(good)} entries are not objects" if len(good) < len(got) else None
    return got, None


def write_text(path, text):
    """Write through a temporary file, so a crash never leaves half a file."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.unlink(missing_ok=True)
    with open(tmp, "x", encoding="utf-8", errors="replace") as h:  # "x" never writes through a link somebody planted
        h.write(text)
    os.replace(tmp, path)


def write_json(path, doc):
    write_text(path, json.dumps(doc, indent=1, ensure_ascii=False) + "\n")


def write_jsonl(path, rows):
    write_text(path, "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows))


def read_jsonl(path):
    """-> (rows, problems). A bad line is reported, never dropped silently."""
    rows, problems = [], []
    for n, line in enumerate(Path(path).read_text(encoding="utf-8", errors="replace").split("\n"), 1):  # not splitlines: a text can hold U+2028
        if not line.strip():
            continue
        try:
            row = from_json(line)
        except (ValueError, RecursionError) as e:
            problems.append(f"line {n}: not JSON ({e})")
            continue
        if isinstance(row, dict):
            rows.append(row)
        else:
            problems.append(f"line {n}: not an object")
    return rows, problems


def norm_path(p):
    return re.sub(r"^(?:\./)+", "", str(p or ""))


def git(*args):
    # a file in another encoding must not stop the audit
    r = subprocess.run(["git", *args], capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout if r.returncode == 0 else None


RESULTS = ("security-audit-report.md", "security-audit-details.md", "security-audit-baseline.json", "findings.json", "findings.sarif", "findings.cyclonedx.json")


def own_output(path):
    """Is this one of the audit's own results? Reviewing those would feed the last report back in.

    Only the known names: anything else in that folder is somebody's file and gets reviewed.
    """
    if path.startswith(str(AUDIT) + "/"):
        return True
    folder, name = os.path.split(path)
    out = output_dir()
    return name in RESULTS and os.path.normpath(folder or ".") in (out, os.path.normpath(os.path.join(out, "last-diff")), "docs")


def listed():
    """Every path git tracks or would offer to add."""
    out = git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if out is None:
        die("not a git repository")
    return sorted({f for f in out.split("\0") if f})


def repo_files():
    """Tracked files plus untracked files git does not ignore, without the audit's own.

    A link is left out: its target is in the list itself, or it is not part of the project.
    """
    return [f for f in listed() if os.path.isfile(f) and not os.path.islink(f) and not own_output(f)]


def stray_links():
    """Links to something that is not part of the project. Nobody may read those as source code."""
    paths = listed()
    links = [f for f in paths if os.path.islink(f) and os.path.exists(f)]
    if not links:
        return []
    root = os.path.realpath(".")
    files = {os.path.join(root, f) for f in paths if not os.path.islink(f) and not f.startswith(f"{AUDIT}/")}
    inside = lambda f: any(x == f or x.startswith(f + os.sep) for x in files)  # noqa: E731
    return [f for f in links if not inside(os.path.realpath(f))]


def file_hash(path):
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()[:16]
    except OSError:
        return None


def tracked(path):
    """What git tracks at or below a path, in any spelling a file system may treat as the same."""
    return [f for f in (git("ls-files", "-z", "--", f":(icase){path}") or "").split("\0") if f]


@functools.lru_cache(maxsize=None)
def output_dir():
    """Where the results go. The audited repository must not send them out of itself."""
    out = config().get("output_dir") or "docs/security-audit-output"
    if not isinstance(out, str) or re.search(r"[\x00-\x1f\x7f]", out):  # a line break would become a rule of its own in git's exclude file
        die("output_dir in .claude-audit/config.json must be a path")
    root, out = os.getcwd(), os.path.normpath(out)
    full = os.path.normpath(os.path.join(root, out))
    if full != root and not full.startswith(root + os.sep):
        if tracked(AUDIT / "config.json"):
            die(f"the committed .claude-audit/config.json sends the results to {out}, outside this repository. If you want that, "
                f"take the file out of git: git rm --cached .claude-audit/config.json")
        return out
    return no_links(os.path.relpath(full, root))


def keep_out_of_git():
    """Have git ignore the audit's working files on this computer only.

    .git/info/exclude is never committed. A line in the project's own .gitignore would be a change to the
    project, and would turn a pull request with nothing but the report into a code change.
    """
    where, inside = git("rev-parse", "--git-path", "info/exclude"), (git("rev-parse", "--show-prefix") or "").strip()
    if where is None:
        return []
    if re.search(r"[\x00-\x1f\x7f]", inside):  # each part would become a rule of its own
        print("WARNING: the name of this folder holds a line break or the like, so git was not told to ignore the working files. Do not commit .claude-audit")
        return []
    want = [("", f"{AUDIT}/", f"{AUDIT}/x")]
    out = output_dir()
    if not os.path.isabs(out) and not out.startswith(".."):
        out = "" if out == "." else out + "/"
        want += [(out, name, f"{out}{sample}") for name, sample in
                 (("*.sarif", "findings.sarif"), ("findings.json", "findings.json"), ("last-diff/", "last-diff/x"))]
    new = ["/" + re.sub(r"([\\\[\]*?! #])", r"\\\1", inside + folder) + name for folder, name, sample in want
           if subprocess.run(["git", "check-ignore", "-q", "--no-index", sample], capture_output=True).returncode == 1]
    if not new:
        return []
    path = Path(where.strip())
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        old = path.read_text(encoding="utf-8", errors="surrogateescape") if path.exists() else ""
        new = [x for x in new if x not in old.splitlines()]  # the project's own rules can overrule ours
        if not new:
            return []
        with open(path, "a", encoding="utf-8") as h:
            h.write(("\n" if old and not old.endswith("\n") else "") + "# security audit: working files, on this computer only\n" + "\n".join(new) + "\n")
    except OSError as e:
        print(f"note: cannot write {path} ({e.strerror}); do not commit {', '.join(new)}")
        return []
    if still := [s for f, _, s in want if subprocess.run(["git", "check-ignore", "-q", "--no-index", s], capture_output=True).returncode == 1]:
        print(f"WARNING: the project's own ignore rules overrule this one: git still sees {plain(', '.join(still))}. Do not commit them")
    print(f"added to {path}, on this computer only: {', '.join(new)}. The project's .gitignore is not touched")
    return new


def no_links(path):
    """The real folder behind a path. Stop when a link on the way leads out of the project, or into git's or our own files."""
    at, root = "", os.path.realpath(".")
    for part in Path(path).parts:
        at = os.path.join(at, part)
        if os.path.islink(at):
            real = os.path.relpath(os.path.realpath(at), root)
            if real.split(os.sep)[0].lower() in ("..", ".git", str(AUDIT)):
                die(f"{at} is a link that leads out of the project. The audit does not write there; pass another folder with `output:`")
    return os.path.relpath(os.path.realpath(path), root)


def guard():
    """Everything in .claude-audit counts as the audit's own work, so nothing there may come from the audited repository."""
    links = [str(AUDIT)] if AUDIT.is_symlink() else [
        os.path.join(d, n) for d, dirs, files in os.walk(AUDIT) for n in dirs + files if os.path.islink(os.path.join(d, n))]
    if links:
        die(f"{links[0]} is a link. The audit does not work through links. Look at where it points, then remove it")
    if AUDIT.exists():
        mine = [f for f in tracked(AUDIT) if f.lower().rstrip("/") == str(AUDIT) or f.lower().startswith(str(CUR))]
        if mine:
            die(f"{mine[0]} is committed, so it could pass as the result of this audit. Take it out of git: git rm -r --cached {mine[0]}")


def plain(s):
    """One line without control characters, for a terminal or a log that acts on line starts."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+", " ", str(s if s is not None else "")).strip()


def config():
    return read_json(AUDIT / "config.json", {}) or {}


class Partitions:
    """partitions.json, with path matching."""

    def __init__(self, path=CUR / "partitions.json", rows=None):
        self.rows = rows if rows is not None else read_json(path, required=True)["partitions"]
        glob = load_sibling("validate-partition-coverage.py").glob_to_re
        self._rx = [(p, [glob(g) for g in p.get("paths_included") or []],
                     [glob(g) for g in p.get("paths_excluded") or []]) for p in self.rows]

    def of(self, path):
        """The partition holding this file: the riskiest one when several match."""
        path = norm_path(path)
        hits = [p for p, inc, exc in self._rx
                if any(r.match(path) for r in inc) and not any(r.match(path) for r in exc)]
        return max(hits, key=risk_score) if hits else None

    def named(self, path):
        """Does a full-depth area name the very folder that is otherwise skipped, as `mock/**` or `apps/*/mock/**` do? `src/**` does not name src/mock."""
        path = norm_path(path)
        if "node_modules/" in path:
            return False
        *folders, file = path.split("/")
        for p, inc, exc in self._rx:
            if p.get("depth") == "inventory-only" or any(r.match(path) for r in exc):
                continue
            for glob, rx in zip(p.get("paths_included") or [], inc):
                if not rx.match(path):
                    continue
                said = norm_path(str(glob).strip()).split("/")
                # a part with a wildcard names a folder only when the rest of it does: `mock*` does, `*` does not
                own = [x for x in said if not re.search(r"[*?\[]", x) or NOT_SWEPT.search(re.sub(r"[*?]", "", x) + "/")]
                if (all(any(fnmatch.fnmatchcase(d, x) for x in own) for d in folders if NOT_SWEPT.search(d + "/"))
                        and (file in own or not NOT_SWEPT.search(file))):
                    return True
        return False

    def reviewable(self, path):
        """What the readers get. An area that names a folder wins over the list of folders to skip."""
        return reviewable(path) or bool(NOT_SWEPT.search(path)) and is_code(path) and self.named(path)

    def left_out(self, path):
        """Somebody decided that this file is not part of any area."""
        path = norm_path(path)
        return any(r.match(path) for _, _, exc in self._rx for r in exc)

    def ids(self):
        return [p["id"] for p in self.rows]


def risk_score(p):
    if isinstance(p.get("risk"), dict):
        return p["risk"].get("score", 0)
    return p.get("risk_score", 0) or 0


def severity(row):
    return row.get("severity_computed") or row.get("severity") or "INFO"


def is_protected(row):
    """Unsafe code that a control elsewhere stops today. A serious one is never set apart."""
    return bool(row.get("protected_by")) and RANK[severity(row)] < RANK["HIGH"]


def line_text(line):
    return re.sub(r"\s+", " ", line).strip()


def identity(row, text, n=0):
    base = f"{norm_path(row.get('file'))}|{row.get('cwe')}|{row.get('category')}|{text or 'title:' + str(row.get('title'))}"
    return hashlib.sha1((base + (f"|{n}" if n else "")).encode()).hexdigest()[:12]


def file_lines(path):
    """The lines of a file, tidied, or none when it cannot be read."""
    try:
        return [line_text(x) for x in Path(norm_path(path)).read_text(encoding="utf-8", errors="replace").splitlines()]
    except (OSError, ValueError):  # a path from an agent can hold anything
        return []


def line_hash(text):
    return hashlib.sha1(text.encode()).hexdigest()[:12] if text else None


def fingerprint(row, taken=()):
    """Identity that survives line moves: the flagged line's text, not its number.

    `taken` holds identities already used in this run, so two identical lines
    in one file still get different ones.
    """
    text = ""
    try:
        lines = Path(norm_path(row.get("file"))).read_text(encoding="utf-8", errors="replace").splitlines()
        text = line_text(lines[int(row["line"]) - 1])
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        pass  # no such line any more: identity() falls back to the title
    n = 0
    while (fp := identity(row, text, n)) in taken:
        n += 1
    return fp


# --- which files a reader gets -------------------------------------------------
SMALL_LOC = 12000  # what one agent reads carefully
NOT_SWEPT = re.compile(r"(^|/)(tests?|__tests__|specs?|fixtures|mocks?|node_modules|vendor|dist|build|generated)/|"
                       r"(^|/)(test_[^/]*|tests|conftest)\.py$|[._-](test|spec)\.\w+$|\.(min|generated|pb|d)\.\w+$|Test\.(java|kt|cs)$", re.I)
# Not source code, but flaws live there: templates, containers, settings, pipelines.
ALSO_READ = re.compile(r"\.(html?|ejs|hbs|pug|jinja2?|j2|erb|haml|twig|ftlh?|jsp|cshtml|razor|tf|bicep|sh)$|(^|/)(Dockerfile|Containerfile)[^/]*$|"
                       r"(^|/)(docker-)?compose[^/]*\.ya?ml$|^\.github/workflows/|(^|/)(application|settings|config|appsettings)[^/]*\."
                       r"(ya?ml|json|toml|properties|ini|conf)$|(^|/)(nginx|caddy|apache|httpd)[^/]*$|(^|/)\.env[^/]*(example|sample)$", re.I)
RISKY_FILE = re.compile(r"auth|session|permission|polic(y|ies)|guard|middleware|access|security|jwt|token|login|rbac|acl", re.I)


def is_code(path):
    ext = load_sibling("validate-partition-coverage.py")._SOURCE_EXT
    return Path(path).suffix in ext or bool(ALSO_READ.search(path))


def reviewable(path):
    return not NOT_SWEPT.search(path) and is_code(path)


def skipped_by_name(P):
    """{folder: lines} of the code nobody reads because of its folder's name. Single test files elsewhere are not listed."""
    out = {}
    for f in repo_files():
        m = NOT_SWEPT.search(f)
        if m and m[2] and is_code(f) and not P.named(f) and not P.left_out(f):
            folder = f[:m.end(2) + 1]
            out[folder] = out.get(folder, 0) + count_lines(f)
    return dict(sorted(out.items(), key=lambda x: -x[1]))


def is_risky_file(path):
    """Code that other code relies on for its protection, judged by name."""
    ext = load_sibling("validate-partition-coverage.py")._SOURCE_EXT
    return Path(path).suffix in ext and bool(RISKY_FILE.search(path)) and not NOT_SWEPT.search(path)


def count_lines(path):
    try:
        with open(path, "rb") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def exact_now():
    return datetime.now(timezone.utc).isoformat()


guard()  # on import, so that no script can forget it
