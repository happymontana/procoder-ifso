#!/usr/bin/env python3
"""gatekeep — the two hook mechanics worth keeping from procoder, without the binary.

Three entry points, one file, no dependencies beyond Python 3.8 and whatever
formatters your project already pins:

    gatekeep.py post-write     PostToolUse (Write|Edit) — hand the agent the
                               formatted result; never touch the file
    gatekeep.py pre-bash       PreToolUse (Bash) — intercept `git commit`,
                               run the gate, deny with the findings
    gatekeep.py check [paths]  the same checks as a CLI, for .git/hooks and
                               for humans

The one rule the whole thing is built on: a check that could not run is
reported as NOT CHECKED, never silently skipped and never counted as clean.
Whether that blocks is policy (`missing_tool` below); whether you hear about
it is not.

Derived from procoder (github.com/azrtydxb/procoder), Apache-2.0 — the
formatter table, the junk list and the hook contracts are its curation. The
implementation here is independent and deliberately smaller.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Iterable, NamedTuple, Optional, Sequence

# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

DEFAULTS = {
    # Files larger than this block the gate. Big artifacts belong in releases
    # or LFS, not in history.
    "max_file_mb": 5,
    # What a missing or broken tool does. "warn" reports it loudly and lets
    # the commit through; "block" refuses until the tool is installed.
    #
    # The default differs from procoder's on purpose. Fail-closed means a
    # fresh machine has every commit denied by "gitleaks is not installed",
    # which teaches people to disable the gate. Reporting loudly keeps the
    # honesty without the ambush — you always know a check did not run.
    "missing_tool": "warn",
    # "block" refuses a commit with blocking findings, "report" prints them
    # and lets it through, "off" skips the interception entirely.
    "commit_gate": "block",
    # Prefer <repo>/node_modules/.bin over PATH. This is what every JS
    # toolchain does and it is why a project's pinned prettier wins over
    # whatever is on your machine. It also means a repository you cloned can
    # put a binary on that path — set false if you work in untrusted trees.
    "local_bin_first": True,
    # Paths the gate never looks at, as glob patterns against the
    # repo-relative path.
    "skip_paths": ["vendor/*", "third_party/*", "*.min.js", "*.min.css"],
    # Formatted output larger than this is described rather than inlined: a
    # giant paste displaces the work the agent was doing.
    "max_inline_bytes": 48 * 1024,
    # Seconds any single tool invocation gets before it is killed.
    "tool_timeout": 30,
}

CONFIG_NAME = ".claude/gatekeep.json"


def load_config(root: Path) -> dict:
    """Read .claude/gatekeep.json over the defaults. A malformed file is a
    real state the user must hear about, not a silent fallback to defaults."""
    cfg = dict(DEFAULTS)
    path = root / CONFIG_NAME
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError:
        return cfg
    try:
        loaded = json.loads(raw)
    except json.JSONDecodeError as exc:
        warn(f"{CONFIG_NAME} is not valid JSON ({exc}) — using defaults")
        return cfg
    unknown = set(loaded) - set(DEFAULTS)
    if unknown:
        warn(f"{CONFIG_NAME}: ignoring unknown key(s) {', '.join(sorted(unknown))}")
    cfg.update({k: v for k, v in loaded.items() if k in DEFAULTS})
    return cfg


# ---------------------------------------------------------------------------
# The formatter table
# ---------------------------------------------------------------------------
#
# One canonical formatter per language, and the project's own config always
# wins because every invocation below runs with the file's real path in its
# directory — so .prettierrc, .clang-format, rustfmt.toml and friends are
# discovered the way the tool normally discovers them.
#
# mode "stdin":       argv reads the source on stdin, writes formatted to stdout
# mode "file_stdout": argv takes the path, writes formatted to stdout
#
# {file} is substituted with the absolute path. Nothing here is ever passed
# through a shell.


class Formatter(NamedTuple):
    name: str  # the executable, as it is spelled on PATH
    mode: str  # "stdin" | "file_stdout"
    argv: Sequence[str]
    install: str  # what a human runs to get it


GOFMT = Formatter(
    "gofmt", "file_stdout", ["gofmt", "{file}"], "ships with Go: https://go.dev/dl"
)
RUFF = Formatter(
    "ruff",
    "stdin",
    ["ruff", "format", "--stdin-filename", "{file}", "-"],
    "pipx install ruff  (or: brew install ruff)",
)
PRETTIER = Formatter(
    "prettier",
    "stdin",
    ["prettier", "--stdin-filepath", "{file}"],
    "npm i -D prettier  (or: brew install prettier)",
)
RUSTFMT = Formatter(
    # rustfmt on stdin does not see Cargo.toml, so it formats at the default
    # edition. Projects on an older edition should set edition in
    # rustfmt.toml, which stdin mode does read.
    "rustfmt",
    "stdin",
    ["rustfmt", "--emit", "stdout", "--quiet"],
    "rustup component add rustfmt",
)
CLANG_FORMAT = Formatter(
    "clang-format",
    "stdin",
    ["clang-format", "--assume-filename={file}"],
    "brew install clang-format  (or: apt install clang-format)",
)
SHFMT = Formatter(
    "shfmt",
    "stdin",
    ["shfmt", "--filename", "{file}"],
    "brew install shfmt",
)
GOOGLE_JAVA_FORMAT = Formatter(
    "google-java-format",
    "file_stdout",
    ["google-java-format", "{file}"],
    "brew install google-java-format",
)
KTFMT = Formatter(
    "ktfmt",
    "stdin",
    ["ktfmt", "--stdin-name={file}", "-"],
    "brew install ktfmt",
)
SWIFTFORMAT = Formatter(
    "swiftformat",
    "stdin",
    ["swiftformat", "stdin", "--stdinpath", "{file}", "--quiet"],
    "brew install swiftformat",
)
DART = Formatter(
    "dart",
    "file_stdout",
    ["dart", "format", "--output", "show", "{file}"],
    "brew install dart-sdk  (or: https://dart.dev/get-dart)",
)
CSHARPIER = Formatter(
    "csharpier",
    "stdin",
    ["csharpier", "format", "--write-stdout"],
    "dotnet tool install -g csharpier",
)

BY_EXTENSION = {
    ".go": GOFMT,
    ".py": RUFF,
    ".pyi": RUFF,
    ".js": PRETTIER,
    ".jsx": PRETTIER,
    ".mjs": PRETTIER,
    ".cjs": PRETTIER,
    ".ts": PRETTIER,
    ".tsx": PRETTIER,
    ".mts": PRETTIER,
    ".cts": PRETTIER,
    ".json": PRETTIER,
    ".jsonc": PRETTIER,
    ".css": PRETTIER,
    ".scss": PRETTIER,
    ".less": PRETTIER,
    ".md": PRETTIER,
    ".markdown": PRETTIER,
    ".yaml": PRETTIER,
    ".yml": PRETTIER,
    ".html": PRETTIER,
    ".vue": PRETTIER,
    ".rs": RUSTFMT,
    ".c": CLANG_FORMAT,
    ".h": CLANG_FORMAT,
    ".cpp": CLANG_FORMAT,
    ".cc": CLANG_FORMAT,
    ".cxx": CLANG_FORMAT,
    ".hpp": CLANG_FORMAT,
    ".hh": CLANG_FORMAT,
    ".sh": SHFMT,
    ".bash": SHFMT,
    ".java": GOOGLE_JAVA_FORMAT,
    ".kt": KTFMT,
    ".kts": KTFMT,
    ".swift": SWIFTFORMAT,
    ".dart": DART,
    ".cs": CSHARPIER,
}

# Ruby is a deliberate gap: rubocop has no clean source-to-stdout mode, and a
# half-wired formatter that silently does nothing is worse than a named hole.
# Wire it here if you need it.
UNWIRED = {".rb": "rubocop has no clean stdout mode — not wired"}


# ---------------------------------------------------------------------------
# Git hygiene tables
# ---------------------------------------------------------------------------

JUNK_NAMES = {
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    ".Spotlight-V100",
    ".Trashes",
    "npm-debug.log",
    "yarn-error.log",
    ".env.local",
}
JUNK_EXTS = {".pyc", ".pyo", ".class", ".o", ".obj", ".swp", ".swo", ".orig", ".rej"}
JUNK_DIRS = {
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".gradle",
    ".idea",
    ".vscode",
    "dist",
    "build",
    "target",
    ".terraform",
}

CONFLICT = re.compile(rb"^(<{7}|={7}|>{7})(\s|$)")


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


class Finding(NamedTuple):
    path: str  # repo-relative, or "" for a repo-wide finding
    line: int  # 0 when the finding is about the file as a whole
    message: str
    blocking: bool

    def render(self) -> str:
        tag = "BLOCKING" if self.blocking else "note    "
        where = self.path if self.path else "(repo)"
        if self.line:
            where = f"{where}:{self.line}"
        return f"{tag}  {where}  {self.message}"


def warn(message: str) -> None:
    print(f"gatekeep: {message}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Repository plumbing
# ---------------------------------------------------------------------------


def run(
    argv: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    stdin: Optional[bytes] = None,
    timeout: int = 30,
) -> subprocess.CompletedProcess:
    """One subprocess, no shell, always bounded. Every tool call goes through
    here so there is exactly one place a shell could have crept in."""
    return subprocess.run(
        list(argv),
        cwd=str(cwd) if cwd else None,
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )


def repo_root(start: Path) -> Path:
    """Walk up to the directory holding .git. Returns start unchanged when
    there is none — every caller degrades rather than raising."""
    cur = start if start.is_dir() else start.parent
    for candidate in [cur, *cur.parents]:
        if (candidate / ".git").exists():
            return candidate
    return cur


def resolve_tool(name: str, root: Path, local_first: bool) -> Optional[str]:
    """Find the executable. A project's node_modules/.bin comes first when
    local_first is on: the prettier a project pinned is the one its config
    was written against."""
    if local_first:
        for suffix in ("", ".cmd", ".exe"):
            local = root / "node_modules" / ".bin" / (name + suffix)
            if local.is_file():
                return str(local)
    from shutil import which

    return which(name)


def is_binary(data: bytes) -> bool:
    return b"\0" in data[:8192]


def skipped(rel: str, patterns: Iterable[str]) -> bool:
    return any(
        fnmatch.fnmatch(rel, pat) or rel.startswith(pat.rstrip("*")) for pat in patterns
    )


def staged_files(root: Path) -> list[str]:
    """Repo-relative paths staged for commit. Deletions are excluded: there is
    nothing left to check."""
    proc = run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"], cwd=root
    )
    if proc.returncode != 0:
        return []
    return [
        line for line in proc.stdout.decode("utf-8", "replace").splitlines() if line
    ]


def changed_files(root: Path) -> list[str]:
    """Everything modified against HEAD plus everything untracked — what
    `check` looks at when nobody named paths."""
    out: list[str] = []
    for argv in (
        ["git", "diff", "--name-only", "--diff-filter=ACMR", "HEAD"],
        ["git", "ls-files", "--others", "--exclude-standard"],
    ):
        proc = run(argv, cwd=root)
        if proc.returncode == 0:
            out.extend(
                line
                for line in proc.stdout.decode("utf-8", "replace").splitlines()
                if line
            )
    return sorted(set(out))


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------


class FormatResult(NamedTuple):
    verdict: str  # "clean" | "unformatted" | "unchecked" | "out-of-scope"
    tool: str
    formatted: str  # the formatted source, when we have it
    reason: str  # why it could not be checked


def check_format(path: Path, root: Path, cfg: dict) -> FormatResult:
    """Compute the formatted form of one file and compare. The file itself is
    never written to — that is the whole point of the mechanism."""
    ext = path.suffix.lower()
    if ext in UNWIRED:
        return FormatResult("unchecked", ext, "", UNWIRED[ext])
    fmt = BY_EXTENSION.get(ext)
    if fmt is None:
        return FormatResult("out-of-scope", "", "", "")

    binary = resolve_tool(fmt.name, root, cfg["local_bin_first"])
    if binary is None:
        return FormatResult(
            "unchecked", fmt.name, "", f"{fmt.name} is not installed — {fmt.install}"
        )

    try:
        source = path.read_bytes()
    except OSError as exc:
        return FormatResult(
            "unchecked", fmt.name, "", f"could not read the file: {exc}"
        )

    argv = [
        binary if i == 0 else a.replace("{file}", str(path))
        for i, a in enumerate(fmt.argv)
    ]
    try:
        if fmt.mode == "stdin":
            proc = run(argv, cwd=path.parent, stdin=source, timeout=cfg["tool_timeout"])
        else:
            proc = run(argv, cwd=path.parent, timeout=cfg["tool_timeout"])
    except subprocess.TimeoutExpired:
        return FormatResult(
            "unchecked",
            fmt.name,
            "",
            f"{fmt.name} gave no answer in {cfg['tool_timeout']}s and was killed",
        )
    except OSError as exc:
        return FormatResult(
            "unchecked", fmt.name, "", f"{fmt.name} could not run: {exc}"
        )

    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        first = detail[0] if detail else f"exit {proc.returncode}"
        return FormatResult("unchecked", fmt.name, "", f"{fmt.name} failed: {first}")

    if proc.stdout == source:
        return FormatResult("clean", fmt.name, "", "")
    return FormatResult(
        "unformatted", fmt.name, proc.stdout.decode("utf-8", "replace"), ""
    )


def check_hygiene(paths: Sequence[str], root: Path, cfg: dict) -> list[Finding]:
    """Conflict markers, junk, oversized files. Cheap, language-agnostic, and
    the three things that most often reach a commit by accident."""
    findings: list[Finding] = []
    limit = int(cfg["max_file_mb"]) * 1024 * 1024

    for rel in paths:
        abs_path = root / rel
        base = os.path.basename(rel)
        parts = Path(rel).parts[:-1]

        if (
            base in JUNK_NAMES
            or Path(base).suffix in JUNK_EXTS
            or any(p in JUNK_DIRS for p in parts)
        ):
            findings.append(
                Finding(
                    rel,
                    0,
                    "junk file staged — caches and garbage never belong in a commit",
                    True,
                )
            )
            continue

        try:
            size = abs_path.stat().st_size
        except OSError:
            continue
        if size > limit:
            findings.append(
                Finding(
                    rel,
                    0,
                    f"{size / 1024 / 1024:.1f} MB exceeds the {cfg['max_file_mb']} MB limit — "
                    "large artifacts belong in releases or LFS",
                    True,
                )
            )
            continue

        try:
            data = abs_path.read_bytes()
        except OSError:
            continue
        if is_binary(data):
            continue
        for n, line in enumerate(data.splitlines(), start=1):
            if CONFLICT.match(line):
                findings.append(
                    Finding(rel, n, "merge conflict marker left in the file", True)
                )

    return findings


def check_secrets(paths: Sequence[str], root: Path, cfg: dict) -> list[Finding]:
    """Delegate to gitleaks when it is there. When it is not, say so — an
    absent scanner is not a clean tree, and this is the finding that proves
    the principle is real rather than decorative.

    The verdict comes from the JSON report, never from the exit code alone.
    gitleaks exits non-zero both when it finds a secret and when it fails to
    run, and reporting "possible secret" because a flag was wrong would be
    exactly the false confidence this whole file exists to avoid."""
    if not paths:
        return []
    unchecked_blocks = cfg["missing_tool"] == "block"
    binary = resolve_tool("gitleaks", root, local_first=False)
    if binary is None:
        return [
            Finding(
                "",
                0,
                "secrets NOT CHECKED — gitleaks is not installed (brew install gitleaks)",
                unchecked_blocks,
            )
        ]

    def unchecked(why: str) -> list[Finding]:
        return [Finding("", 0, f"secrets NOT CHECKED — {why}", unchecked_blocks)]

    with tempfile.TemporaryDirectory(prefix="gatekeep-") as tmp:
        report = Path(tmp) / "leaks.json"
        # `git --staged` is the modern spelling; `protect --staged` is what
        # gitleaks before 8.19 understands. Trying both is cheaper than
        # parsing a version string, and a tool we cannot drive is reported
        # as unchecked rather than guessed at.
        last = ""
        for sub in (["git", "--staged"], ["protect", "--staged"]):
            argv = [
                binary,
                *sub,
                "--no-banner",
                "--redact",
                "--report-format",
                "json",
                "--report-path",
                str(report),
            ]
            try:
                proc = run(argv, cwd=root, timeout=cfg["tool_timeout"] * 2)
            except subprocess.TimeoutExpired:
                return unchecked(
                    f"gitleaks gave no answer in {cfg['tool_timeout'] * 2}s and was killed"
                )
            except OSError as exc:
                return unchecked(f"gitleaks could not run: {exc}")

            stderr = proc.stderr.decode("utf-8", "replace")
            if "unknown command" in stderr or "unknown flag" in stderr:
                last = (
                    stderr.strip().splitlines()[0]
                    if stderr.strip()
                    else "unsupported invocation"
                )
                continue

            if not report.exists():
                return unchecked(
                    f"gitleaks wrote no report ({stderr.strip().splitlines()[0] if stderr.strip() else 'exit ' + str(proc.returncode)})"
                )
            try:
                leaks = json.loads(report.read_text(encoding="utf-8") or "[]")
            except (OSError, json.JSONDecodeError) as exc:
                return unchecked(f"gitleaks' report could not be read: {exc}")
            if not isinstance(leaks, list):
                return unchecked("gitleaks' report was not the list this expects")
            return [
                Finding(
                    str(leak.get("File", "")),
                    int(leak.get("StartLine", 0) or 0),
                    f"possible secret: {leak.get('Description', 'match')}",
                    True,
                )
                for leak in leaks
                if isinstance(leak, dict)
            ]

    return unchecked(
        f"this gitleaks understands neither `git --staged` nor `protect --staged` ({last})"
    )


# ---------------------------------------------------------------------------
# The gate
# ---------------------------------------------------------------------------


class Gate(NamedTuple):
    findings: list[Finding]
    clean: int
    unformatted: int
    unchecked: int
    out_of_scope: int

    @property
    def blocking(self) -> list[Finding]:
        return [f for f in self.findings if f.blocking]

    def summary(self) -> str:
        return (
            f"gatekeep: {self.clean} clean, {self.unformatted} unformatted, "
            f"{self.unchecked} NOT checked, {self.out_of_scope} out of scope, "
            f"{len(self.findings)} finding(s) ({len(self.blocking)} blocking)"
        )


def gate(paths: Sequence[str], root: Path, cfg: dict, *, with_secrets: bool) -> Gate:
    in_scope = [p for p in paths if not skipped(p, cfg["skip_paths"])]
    findings: list[Finding] = []
    clean = unformatted = unchecked = out_of_scope = 0
    block_unchecked = cfg["missing_tool"] == "block"

    for rel in in_scope:
        abs_path = root / rel
        if not abs_path.is_file():
            continue
        res = check_format(abs_path, root, cfg)
        if res.verdict == "clean":
            clean += 1
        elif res.verdict == "out-of-scope":
            out_of_scope += 1
        elif res.verdict == "unformatted":
            unformatted += 1
            findings.append(
                Finding(rel, 0, f"not formatted — run `{res.tool}` on it", True)
            )
        else:
            unchecked += 1
            findings.append(
                Finding(rel, 0, f"NOT checked — {res.reason}", block_unchecked)
            )

    findings.extend(check_hygiene(in_scope, root, cfg))
    if with_secrets:
        findings.extend(check_secrets(in_scope, root, cfg))
    return Gate(findings, clean, unformatted, unchecked, out_of_scope)


# ---------------------------------------------------------------------------
# Entry point: post-write (PostToolUse on Write|Edit)
# ---------------------------------------------------------------------------


def emit_context(text: str) -> None:
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "additionalContext": text,
                }
            }
        )
    )


def cmd_post_write(payload: dict) -> int:
    """Hand the agent the formatted result and the findings for the file it
    just wrote. Returns 0 on every path: a broken hook must not break the
    session."""
    file_path = (payload.get("tool_input") or {}).get("file_path") or ""
    if not file_path:
        return 0
    path = Path(file_path)
    if not path.is_file():
        return 0

    root = repo_root(path)
    cfg = load_config(root)
    try:
        rel = str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        rel = path.name
    if skipped(rel, cfg["skip_paths"]):
        return 0

    parts: list[str] = []
    hygiene = check_hygiene([rel], root, cfg)
    # A formatter fed a file that still contains conflict markers produces
    # confident garbage — prettier renders `>>>>>>> x` as `> > > > > > > x`
    # and offering that as "the formatted result" invites the agent to write
    # it. The markers are the finding; formatting is a question for after
    # they are gone.
    conflicted = any("conflict marker" in f.message for f in hygiene)

    res = check_format(path, root, cfg)
    if conflicted and res.verdict == "unformatted":
        parts.append(
            f"gatekeep [format]: {rel} is not formatted, but it still contains conflict markers — "
            f"resolve those first. {res.tool}'s output on a conflicted file is not a fix and is "
            "deliberately not shown."
        )
    elif res.verdict == "unformatted":
        if len(res.formatted) > cfg["max_inline_bytes"]:
            parts.append(
                f"gatekeep [format]: {rel} is not formatted ({res.tool}). The formatted result is "
                f"{len(res.formatted)} bytes — too large to inline. Run `{res.tool}` on it yourself, "
                "then write the result."
            )
        else:
            parts.append(
                f"gatekeep [format]: {rel} is not formatted. Below is the output of {res.tool} for "
                "this file — review it and write it to the file (the file itself was NOT modified):\n\n"
                + res.formatted
            )
    elif res.verdict == "unchecked":
        # Never let "could not check" read as clean.
        parts.append(f"gatekeep [format]: {rel} was NOT checked — {res.reason}")

    if hygiene:
        parts.append(
            "gatekeep [hygiene]: findings in the file you just wrote:\n"
            + "\n".join("  " + f.render() for f in hygiene)
        )

    if parts:
        emit_context("\n\n".join(parts))
    return 0


# ---------------------------------------------------------------------------
# Entry point: pre-bash (PreToolUse on Bash)
# ---------------------------------------------------------------------------

# `git commit` carries the word as its own argument. `git log --oneline` and
# `git commit-graph write` are not commits by any reading, and matching them
# would make the gate cost something on every shell call an agent makes.
#
# This is tokenised rather than pattern-matched because git's global options
# can carry a separate value — `git -C /repo commit` puts two tokens between
# the program and the subcommand, and a regex that assumed one missed every
# commit an agent makes from outside the repo root.

# The global options that consume the token after them.
GIT_VALUE_OPTS = {
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--exec-path",
    "--config-env",
    "--super-prefix",
}

# Only used when the command cannot be tokenised (unbalanced quotes). Loose on
# purpose: running the gate on something that was not a commit costs a second,
# and skipping it on something that was costs the whole point.
COMMIT_FALLBACK_RE = re.compile(r"\bgit\b.*\bcommit\b")


def _tokens(command: str) -> Optional[list[str]]:
    import shlex

    try:
        return shlex.split(command)
    except ValueError:
        return None


def is_git_commit(command: str) -> bool:
    """True when this shell command runs `git commit`."""
    tokens = _tokens(command)
    if tokens is None:
        return bool(COMMIT_FALLBACK_RE.search(command))
    for i, token in enumerate(tokens):
        if os.path.basename(token) != "git":
            continue
        j = i + 1
        while j < len(tokens):
            arg = tokens[j]
            if arg in GIT_VALUE_OPTS:
                j += 2
                continue
            if arg.startswith("-"):
                j += 1
                continue
            break
        if j < len(tokens) and tokens[j] == "commit":
            return True
    return False


def has_no_verify(command: str) -> bool:
    """True when the commit was told to skip verification deliberately."""
    tokens = _tokens(command)
    if tokens is None:
        return "--no-verify" in command
    return any(t in ("--no-verify", "-n") for t in tokens)


def decide(decision: str, reason: str) -> None:
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision,
                    "permissionDecisionReason": reason,
                }
            }
        )
    )


def cmd_pre_bash(payload: dict) -> int:
    """Intercept a `git commit` and hold it against the gate. Everything else
    passes without a word. Exit is always 0 — the decision lives in the
    payload, and a hook that failed the host would break the session rather
    than gate it."""
    if payload.get("tool_name") != "Bash":
        return 0
    command = (payload.get("tool_input") or {}).get("command") or ""
    if not command or not is_git_commit(command):
        return 0

    cwd = Path(payload.get("cwd") or os.getcwd())
    root = repo_root(cwd)
    cfg = load_config(root)
    if cfg["commit_gate"] == "off":
        return 0
    if not (root / ".git").exists():
        return 0
    if has_no_verify(command):
        decide(
            "allow",
            "gatekeep: --no-verify — the gate was bypassed deliberately. "
            "Nothing was checked; this commit is unverified.",
        )
        return 0

    paths = staged_files(root)
    if not paths:
        return 0
    result = gate(paths, root, cfg, with_secrets=True)
    if not result.blocking:
        return 0

    reason = (
        f"gatekeep: {len(result.blocking)} blocking finding(s) — fix these before committing:\n"
        + "\n".join("  " + f.render() for f in result.blocking)
    )
    if cfg["commit_gate"] == "report":
        decide("allow", reason + '\n\n(commit_gate = "report": the commit proceeds.)')
        return 0
    decide("deny", reason)
    return 0


# ---------------------------------------------------------------------------
# Entry point: check (CLI, and .git/hooks/pre-commit)
# ---------------------------------------------------------------------------


def cmd_check(argv: Sequence[str]) -> int:
    use_staged = "--staged" in argv
    named = [a for a in argv if not a.startswith("--")]
    root = repo_root(Path.cwd())
    cfg = load_config(root)

    if named:
        paths = []
        for a in named:
            try:
                paths.append(str(Path(a).resolve().relative_to(root.resolve())))
            except ValueError:
                paths.append(a)
    elif use_staged:
        paths = staged_files(root)
    else:
        paths = changed_files(root)

    if not paths:
        print("gatekeep: nothing to check")
        return 0

    result = gate(paths, root, cfg, with_secrets=use_staged)
    for finding in result.findings:
        print(finding.render())
    print(result.summary())
    return 1 if result.blocking else 0


# ---------------------------------------------------------------------------


def read_payload() -> dict:
    """Hosts write the payload and close the pipe. A malformed or absent
    payload is not something to crash the session over."""
    try:
        raw = sys.stdin.read()
    except (OSError, ValueError):
        return {}
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


USAGE = """usage: gatekeep.py <mode>

  post-write        PostToolUse hook (Write|Edit): reads the payload on stdin,
                    prints the formatted result as additionalContext
  pre-bash          PreToolUse hook (Bash): reads the payload on stdin,
                    prints a permission decision for `git commit`
  check [--staged] [paths...]
                    run the gate as a CLI; exit 1 on blocking findings
"""


def main(argv: Sequence[str]) -> int:
    if len(argv) < 2:
        sys.stderr.write(USAGE)
        return 2
    mode = argv[1]
    if mode == "post-write":
        return cmd_post_write(read_payload())
    if mode == "pre-bash":
        return cmd_pre_bash(read_payload())
    if mode == "check":
        return cmd_check(argv[2:])
    sys.stderr.write(USAGE)
    return 2


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        sys.exit(130)
