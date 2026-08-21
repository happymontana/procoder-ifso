#!/usr/bin/env python3
"""Tests for gatekeep. Stdlib unittest, no dependencies:

    python3 -m unittest discover -s gatekeep -v

The checks that matter here are the ones whose failure would be silent — a
gate that passes a dirty tree, a hook that edits a file it promised not to
touch, a missing tool counted as clean.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gatekeep  # noqa: E402

SCRIPT = str(Path(__file__).resolve().parent / "gatekeep.py")


def git(root: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=root,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


class RepoCase(unittest.TestCase):
    """A throwaway git repository per test."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gatekeep-test-")
        self.root = Path(self._tmp.name)
        git(self.root, "init", "-q")
        git(self.root, "config", "user.email", "test@example.invalid")
        git(self.root, "config", "user.name", "test")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, rel: str, body: str) -> Path:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        return path

    def hook(self, mode: str, payload: dict) -> str:
        proc = subprocess.run(
            [sys.executable, SCRIPT, mode],
            input=json.dumps(payload).encode(),
            cwd=self.root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"a hook must never fail the host (stderr: {proc.stderr.decode()})",
        )
        return proc.stdout.decode()


class TestHygiene(RepoCase):
    def test_conflict_marker_blocks_with_its_line(self) -> None:
        self.write("notes.md", "# notes\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> other\n")
        findings = gatekeep.check_hygiene(["notes.md"], self.root, gatekeep.DEFAULTS)
        lines = sorted(f.line for f in findings if "conflict" in f.message)
        self.assertEqual(lines, [2, 4, 6])
        self.assertTrue(all(f.blocking for f in findings))

    def test_a_table_row_is_not_a_conflict_marker(self) -> None:
        # ======= inside prose or a table separator must not be a finding;
        # the marker is anchored and needs whitespace or end-of-line after it.
        self.write("doc.md", "title\n=========================\n")
        findings = gatekeep.check_hygiene(["doc.md"], self.root, gatekeep.DEFAULTS)
        self.assertEqual([f for f in findings if "conflict" in f.message], [])

    def test_junk_by_name_ext_and_directory(self) -> None:
        for rel in (".DS_Store", "mod.pyc", "node_modules/x/index.js"):
            self.write(rel, "x")
        findings = gatekeep.check_hygiene(
            [".DS_Store", "mod.pyc", "node_modules/x/index.js"],
            self.root,
            gatekeep.DEFAULTS,
        )
        self.assertEqual(len(findings), 3)
        self.assertTrue(all(f.blocking and "junk" in f.message for f in findings))

    def test_oversized_blocks_and_names_the_limit(self) -> None:
        self.write("big.txt", "x" * (2 * 1024 * 1024))
        cfg = dict(gatekeep.DEFAULTS, max_file_mb=1)
        findings = gatekeep.check_hygiene(["big.txt"], self.root, cfg)
        self.assertEqual(len(findings), 1)
        self.assertIn("1 MB limit", findings[0].message)

    def test_binary_files_are_not_scanned_for_markers(self) -> None:
        (self.root / "blob.bin").write_bytes(b"\x00\x01<<<<<<< HEAD\n")
        self.assertEqual(
            gatekeep.check_hygiene(["blob.bin"], self.root, gatekeep.DEFAULTS), []
        )


class TestFormat(RepoCase):
    def test_unformatted_go_yields_the_formatted_source(self) -> None:
        if gatekeep.resolve_tool("gofmt", self.root, False) is None:
            self.skipTest("gofmt is not installed")
        path = self.write(
            "main.go", 'package main\nimport "fmt"\nfunc main(){fmt.Println( "hi" )}\n'
        )
        before = path.read_bytes()
        res = gatekeep.check_format(path, self.root, gatekeep.DEFAULTS)
        self.assertEqual(res.verdict, "unformatted")
        self.assertIn("func main() {", res.formatted)
        self.assertEqual(
            path.read_bytes(), before, "check_format must never write to the file"
        )

    def test_formatted_go_is_clean(self) -> None:
        if gatekeep.resolve_tool("gofmt", self.root, False) is None:
            self.skipTest("gofmt is not installed")
        path = self.write("ok.go", "package main\n\nfunc main() {}\n")
        self.assertEqual(
            gatekeep.check_format(path, self.root, gatekeep.DEFAULTS).verdict, "clean"
        )

    def test_crlf_formatted_file_is_a_line_ending_finding_not_a_format_one(
        self,
    ) -> None:
        # Every wired formatter emits LF, so on a CRLF checkout every file of a
        # wired language differs from its formatted form. Reporting that as
        # "not formatted — run gofmt on it" is advice that changes the line
        # endings and not the code.
        if gatekeep.resolve_tool("gofmt", self.root, False) is None:
            self.skipTest("gofmt is not installed")
        path = self.root / "crlf.go"
        path.write_bytes(b"package main\r\n\r\nfunc main() {}\r\n")
        res = gatekeep.check_format(path, self.root, gatekeep.DEFAULTS)
        self.assertEqual(res.verdict, "crlf")
        self.assertIn("CRLF", res.reason)
        self.assertEqual(
            res.formatted, "", "no fix is offered for a line-ending mismatch"
        )

    def test_a_crlf_file_that_is_also_unformatted_still_blocks(self) -> None:
        # The CRLF path must not become a way for real formatting problems to
        # escape: only a file whose content is already formatted takes it.
        if gatekeep.resolve_tool("gofmt", self.root, False) is None:
            self.skipTest("gofmt is not installed")
        path = self.root / "bad.go"
        path.write_bytes(b"package main\r\nfunc main(){}\r\n")
        self.assertEqual(
            gatekeep.check_format(path, self.root, gatekeep.DEFAULTS).verdict,
            "unformatted",
        )

    def test_crlf_is_reported_but_does_not_block_the_gate(self) -> None:
        if gatekeep.resolve_tool("gofmt", self.root, False) is None:
            self.skipTest("gofmt is not installed")
        (self.root / "crlf.go").write_bytes(b"package main\r\n\r\nfunc main() {}\r\n")
        result = gatekeep.gate(
            ["crlf.go"], self.root, gatekeep.DEFAULTS, with_secrets=False
        )
        self.assertEqual(result.crlf, 1)
        self.assertEqual(result.blocking, [])
        self.assertEqual(len(result.findings), 1)

    def test_unknown_extension_is_out_of_scope_not_clean(self) -> None:
        path = self.write("notes.xyz", "whatever")
        self.assertEqual(
            gatekeep.check_format(path, self.root, gatekeep.DEFAULTS).verdict,
            "out-of-scope",
        )

    def test_a_missing_tool_is_unchecked_never_clean(self) -> None:
        # The central principle, pinned: point the table at a binary that
        # cannot exist and the verdict must not be "clean".
        missing = gatekeep.Formatter(
            "gatekeep-no-such-tool", "stdin", ["gatekeep-no-such-tool"], "nowhere"
        )
        path = self.write("x.zz", "body")
        original = gatekeep.BY_EXTENSION.get(".zz")
        gatekeep.BY_EXTENSION[".zz"] = missing
        try:
            res = gatekeep.check_format(path, self.root, gatekeep.DEFAULTS)
        finally:
            if original is None:
                del gatekeep.BY_EXTENSION[".zz"]
            else:
                gatekeep.BY_EXTENSION[".zz"] = original
        self.assertEqual(res.verdict, "unchecked")
        self.assertIn("not installed", res.reason)


class TestCommitMatching(unittest.TestCase):
    def test_commits_are_matched(self) -> None:
        for cmd in (
            "git commit -m x",
            "git commit",
            "cd /tmp && git commit --amend",
            "git commit -am 'wip'",
            # global options that carry a separate value put two
            # tokens between the program and the subcommand
            "git -C /repo commit -m x",
            "git -c user.name=x commit -m y",
            "git --git-dir /r/.git --work-tree /r commit",
            "/usr/bin/git commit -m x",
        ):
            self.assertTrue(gatekeep.is_git_commit(cmd), f"{cmd!r} is a commit")

    def test_ordinary_git_calls_are_not(self) -> None:
        for cmd in (
            "git log --oneline",
            "git commit-graph write",
            "git status",
            "git show HEAD",
            "echo git commitment",
            "git rev-list --count HEAD",
            "grep -r commit .",
            "git -C /repo log",
        ):
            self.assertFalse(gatekeep.is_git_commit(cmd), f"{cmd!r} is not a commit")

    def test_an_untokenisable_command_fails_towards_running_the_gate(self) -> None:
        # Unbalanced quotes: skipping the gate would be the expensive mistake,
        # so the loose fallback runs it.
        self.assertTrue(gatekeep.is_git_commit('git commit -m "unclosed'))

    def test_no_verify_is_recognised(self) -> None:
        self.assertTrue(gatekeep.has_no_verify("git commit --no-verify -m x"))
        self.assertTrue(gatekeep.has_no_verify("git commit -n"))
        self.assertFalse(gatekeep.has_no_verify("git commit -m x"))


class TestCommitBypassScoping(RepoCase):
    """The gate-bypass class of bug: a flag belonging to some OTHER command on
    the line being read as this commit's --no-verify. The gate then skips a
    dirty tree entirely AND reports the bypass as deliberate."""

    def stage_dirty(self) -> None:
        self.write("notes.md", "# x\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> y\n")
        git(self.root, "add", "notes.md")

    def test_an_unrelated_dash_n_does_not_bypass_the_gate(self) -> None:
        # `git log -n 5 && git commit -m x` supplies a -n that belongs to log.
        self.assertFalse(gatekeep.has_no_verify("git log -n 5 && git commit -m x"))
        self.stage_dirty()
        decision = json.loads(
            self.hook(
                "pre-bash",
                {
                    "tool_name": "Bash",
                    "cwd": str(self.root),
                    "tool_input": {"command": "git log -n 5 && git commit -m x"},
                },
            )
        )["hookSpecificOutput"]
        self.assertEqual(decision["permissionDecision"], "deny")
        self.assertIn("conflict marker", decision["permissionDecisionReason"])

    def test_no_verify_on_the_commit_itself_still_bypasses(self) -> None:
        self.assertTrue(
            gatekeep.has_no_verify("git log -n 5 && git commit --no-verify -m x")
        )
        self.assertTrue(gatekeep.has_no_verify("git commit -n -m x"))

    def test_a_flag_after_a_later_command_is_not_this_commits(self) -> None:
        self.assertFalse(gatekeep.has_no_verify("git commit -m x && git log -n 3"))


class TestCommitDetectionEdges(unittest.TestCase):
    def test_subshell_and_exe_spellings_are_still_commits(self) -> None:
        # Each of these previously produced NO decision at all — the gate was
        # silently absent rather than permissive.
        for cmd in (
            "(git commit -m x)",
            "git.exe commit -m x",
            "sudo git commit -m x",
            "env GIT_AUTHOR_NAME=x git commit -m y",
            "FOO=bar git commit -m x",
        ):
            self.assertTrue(gatekeep.is_git_commit(cmd), f"{cmd!r} is a commit")

    def test_git_as_an_argument_to_something_else_is_not_a_commit(self) -> None:
        # docker's git is not this repository's git.
        for cmd in (
            "docker run myimage git commit -m x",
            "kubectl exec pod -- git commit -m x",
            "echo run: git commit -m x to save",
            "ssh host git commit -m x",
        ):
            self.assertFalse(gatekeep.is_git_commit(cmd), f"{cmd!r} is not a commit")


class TestBadInputNeverCrashesAHook(RepoCase):
    """Both hooks must exit 0 whatever they are handed. A hook that fails the
    host breaks the session instead of gating it."""

    def raw(self, mode: str, payload: bytes) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, SCRIPT, mode],
            input=payload,
            cwd=self.root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )

    def test_wrong_typed_payload_fields(self) -> None:
        cases = [
            ("post-write", {"tool_input": {"file_path": 12345}}),
            ("post-write", {"tool_input": {"file_path": None}}),
            ("post-write", {"tool_input": ["not", "a", "dict"]}),
            ("post-write", {"tool_input": None}),
            ("pre-bash", {"tool_name": "Bash", "tool_input": {"command": 123}}),
            (
                "pre-bash",
                {
                    "tool_name": "Bash",
                    "cwd": 12345,
                    "tool_input": {"command": "git commit"},
                },
            ),
            (
                "pre-bash",
                {"tool_name": "Bash", "tool_input": {"command": ["git", "commit"]}},
            ),
        ]
        for mode, payload in cases:
            with self.subTest(mode=mode, payload=payload):
                proc = self.raw(mode, json.dumps(payload).encode())
                self.assertEqual(proc.returncode, 0, proc.stderr.decode())
                self.assertNotIn("Traceback", proc.stderr.decode())

    def test_non_dict_and_empty_payloads(self) -> None:
        for mode in ("post-write", "pre-bash"):
            for raw in (b"", b"   ", b"null", b"[1,2,3]", b'"a string"', b"not json"):
                with self.subTest(mode=mode, raw=raw):
                    proc = self.raw(mode, raw)
                    self.assertEqual(proc.returncode, 0, proc.stderr.decode())
                    self.assertNotIn("Traceback", proc.stderr.decode())

    def test_a_mistyped_config_value_does_not_crash_either_hook(self) -> None:
        # `{"max_file_mb": null}` reached int(None) inside the gate.
        (self.root / ".claude").mkdir(exist_ok=True)
        for bad in (
            {"max_file_mb": None},
            {"max_file_mb": "5"},
            {"max_file_mb": -1},
            {"skip_paths": "vendor"},
            {"missing_tool": "nonsense"},
            {"commit_gate": "BLOCK"},
            {"local_bin_first": "false"},
            {"tool_timeout": 0},
        ):
            with self.subTest(bad=bad):
                (self.root / ".claude" / "gatekeep.json").write_text(
                    json.dumps(bad), encoding="utf-8"
                )
                self.write("notes.md", "# x\n")
                git(self.root, "add", "notes.md")
                proc = self.raw(
                    "pre-bash",
                    json.dumps(
                        {
                            "tool_name": "Bash",
                            "cwd": str(self.root),
                            "tool_input": {"command": "git commit -m x"},
                        }
                    ).encode(),
                )
                self.assertEqual(proc.returncode, 0, proc.stderr.decode())
                self.assertNotIn("Traceback", proc.stderr.decode())
                cfg = gatekeep.load_config(self.root)
                key = next(iter(bad))
                self.assertEqual(
                    cfg[key],
                    gatekeep.DEFAULTS[key],
                    f"{key}={bad[key]!r} must be rejected, not accepted",
                )

    def test_a_rejected_config_value_says_so_on_stderr(self) -> None:
        (self.root / ".claude").mkdir(exist_ok=True)
        (self.root / ".claude" / "gatekeep.json").write_text(
            json.dumps({"local_bin_first": "false"}), encoding="utf-8"
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                f"import sys; sys.path.insert(0, {str(Path(SCRIPT).parent)!r}); "
                f"import gatekeep, pathlib; gatekeep.load_config(pathlib.Path({str(self.root)!r}))",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )
        self.assertIn("local_bin_first", proc.stderr.decode())
        self.assertIn("true or false", proc.stderr.decode())


class TestSecrets(RepoCase):
    """The secrets path had no test at all, and it is the one place a wrong
    answer is worst in both directions: a missed secret, or a "possible secret"
    reported because the scanner merely failed to run."""

    def fake_gitleaks(self, script: str) -> dict:
        """Put a stub gitleaks on PATH and run the secrets check against it."""
        bindir = self.root / "fakebin"
        bindir.mkdir(exist_ok=True)
        stub = bindir / "gitleaks"
        stub.write_text(script, encoding="utf-8")
        stub.chmod(0o755)
        env_path = f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}"
        old = os.environ["PATH"]
        os.environ["PATH"] = env_path
        try:
            findings = gatekeep.check_secrets(
                ["a.txt"], self.root, dict(gatekeep.DEFAULTS, tool_timeout=3)
            )
        finally:
            os.environ["PATH"] = old
        return {"findings": findings}

    def test_a_real_leak_in_the_report_blocks(self) -> None:
        report = json.dumps(
            [{"File": "a.txt", "StartLine": 3, "Description": "AWS Access Key"}]
        )
        out = self.fake_gitleaks(
            "#!/bin/sh\n"
            'for a in "$@"; do case $prev in --report-path) p=$a;; esac; prev=$a; done\n'
            f"cat > \"$p\" <<'EOF'\n{report}\nEOF\n"
            "exit 1\n"
        )
        findings = out["findings"]
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].blocking)
        self.assertIn("AWS Access Key", findings[0].message)
        self.assertEqual(findings[0].line, 3)

    def test_a_clean_report_is_silent(self) -> None:
        out = self.fake_gitleaks(
            "#!/bin/sh\n"
            'for a in "$@"; do case $prev in --report-path) p=$a;; esac; prev=$a; done\n'
            'printf "[]" > "$p"\nexit 0\n'
        )
        self.assertEqual(out["findings"], [])

    def test_a_scanner_that_fails_is_NOT_a_possible_secret(self) -> None:
        # The critical direction: a broken scanner must never be reported as a
        # finding about the code.
        for script in (
            "#!/bin/sh\nexit 2\n",  # dies, writes nothing
            "#!/bin/sh\nexit 1\n",  # non-zero, no report
            "#!/bin/sh\nsleep 30\n",  # hangs past the timeout
        ):
            with self.subTest(script=script.splitlines()[-1]):
                findings = self.fake_gitleaks(script)["findings"]
                self.assertEqual(len(findings), 1)
                self.assertIn("NOT CHECKED", findings[0].message)
                self.assertNotIn("possible secret", findings[0].message)
                self.assertFalse(findings[0].blocking, "warn is the default")

    def test_a_malformed_report_is_unchecked_not_a_finding(self) -> None:
        for body in ("{not json", '{"a": 1}', "null"):
            with self.subTest(body=body):
                out = self.fake_gitleaks(
                    "#!/bin/sh\n"
                    'for a in "$@"; do case $prev in --report-path) p=$a;; esac; prev=$a; done\n'
                    f"printf '%s' '{body}' > \"$p\"\nexit 1\n"
                )
                findings = out["findings"]
                self.assertEqual(len(findings), 1)
                self.assertIn("NOT CHECKED", findings[0].message)

    def test_an_older_gitleaks_that_only_knows_protect_still_works(self) -> None:
        # `git --staged` is the modern spelling; pre-8.19 wants `protect`.
        out = self.fake_gitleaks(
            "#!/bin/sh\n"
            'if [ "$1" = "git" ]; then echo "unknown command "git"" >&2; exit 1; fi\n'
            'for a in "$@"; do case $prev in --report-path) p=$a;; esac; prev=$a; done\n'
            'printf "[]" > "$p"\nexit 0\n'
        )
        self.assertEqual(out["findings"], [])

    def test_a_gitleaks_that_knows_neither_spelling_is_unchecked(self) -> None:
        out = self.fake_gitleaks('#!/bin/sh\necho "unknown command" >&2\nexit 1\n')
        findings = out["findings"]
        self.assertEqual(len(findings), 1)
        self.assertIn("NOT CHECKED", findings[0].message)

    def test_missing_gitleaks_blocks_only_under_missing_tool_block(self) -> None:
        cfg = dict(gatekeep.DEFAULTS, missing_tool="block")
        findings = gatekeep.check_secrets(["a.txt"], self.root, cfg)
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].blocking)
        self.assertIn("NOT CHECKED", findings[0].message)


class TestSkipPaths(RepoCase):
    def test_a_directory_pattern_matches_with_or_without_the_glob(self) -> None:
        for pat in ("vendor", "vendor/", "vendor/*"):
            self.assertTrue(gatekeep.skipped("vendor/dep/x.md", [pat]), pat)
        self.assertFalse(gatekeep.skipped("vendored/x.md", ["vendor"]))

    def test_a_glob_pattern_does_not_also_mean_starts_with(self) -> None:
        # `*.min.js` previously ALSO meant "starts with .min.js".
        self.assertTrue(gatekeep.skipped("a/b.min.js", ["*.min.js"]))
        self.assertFalse(gatekeep.skipped(".min.jsonnet", ["*.min.js"]))

    def test_nothing_is_skipped_by_an_empty_pattern(self) -> None:
        self.assertFalse(gatekeep.skipped("anything.go", [""]))


class TestCheckIsConfinedToTheRepo(RepoCase):
    def test_a_path_outside_the_repo_is_refused_not_scanned(self) -> None:
        outside = Path(self._tmp.name).parent / "gatekeep-outside-probe.md"
        outside.write_text("# x\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> y\n")
        try:
            proc = subprocess.run(
                [sys.executable, SCRIPT, "check", str(outside)],
                cwd=self.root,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=60,
            )
            self.assertNotIn("conflict marker", proc.stdout.decode())
            self.assertIn("not inside", proc.stderr.decode())
            self.assertEqual(proc.returncode, 2)
        finally:
            outside.unlink(missing_ok=True)


class TestConflictStyles(RepoCase):
    def test_the_diff3_ancestor_marker_is_a_conflict_marker(self) -> None:
        self.write(
            "notes.md",
            "# x\n<<<<<<< HEAD\na\n||||||| base\nb\n=======\nc\n>>>>>>> y\n",
        )
        findings = gatekeep.check_hygiene(["notes.md"], self.root, gatekeep.DEFAULTS)
        lines = sorted(f.line for f in findings if "conflict" in f.message)
        self.assertEqual(lines, [2, 4, 6, 8])


class TestPostWriteHook(RepoCase):
    def test_it_returns_context_and_leaves_the_file_alone(self) -> None:
        if gatekeep.resolve_tool("gofmt", self.root, False) is None:
            self.skipTest("gofmt is not installed")
        path = self.write("main.go", "package main\nfunc main(){}\n")
        before = path.read_bytes()
        out = self.hook(
            "post-write", {"tool_name": "Write", "tool_input": {"file_path": str(path)}}
        )
        payload = json.loads(out)
        self.assertEqual(payload["hookSpecificOutput"]["hookEventName"], "PostToolUse")
        self.assertIn(
            "not formatted", payload["hookSpecificOutput"]["additionalContext"]
        )
        self.assertEqual(
            path.read_bytes(), before, "the hook must never modify the file"
        )

    def test_a_clean_file_says_nothing(self) -> None:
        if gatekeep.resolve_tool("gofmt", self.root, False) is None:
            self.skipTest("gofmt is not installed")
        path = self.write("ok.go", "package main\n\nfunc main() {}\n")
        self.assertEqual(
            self.hook(
                "post-write",
                {"tool_name": "Write", "tool_input": {"file_path": str(path)}},
            ).strip(),
            "",
        )

    def test_a_conflicted_file_is_not_offered_a_formatted_result(self) -> None:
        # prettier renders `>>>>>>> x` as `> > > > > > > x`. Offering that as
        # the fix would have the agent write mangled markers over real ones.
        if gatekeep.resolve_tool("prettier", self.root, False) is None:
            self.skipTest("prettier is not installed")
        path = self.write(
            "notes.md", "# notes\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> x\n"
        )
        context = json.loads(
            self.hook(
                "post-write",
                {
                    "tool_name": "Write",
                    "tool_input": {"file_path": str(path)},
                },
            )
        )["hookSpecificOutput"]["additionalContext"]
        self.assertIn("resolve those first", context)
        self.assertIn("conflict marker", context)
        self.assertNotIn("> > > > > > >", context)

    def test_a_garbage_payload_is_survived_silently(self) -> None:
        proc = subprocess.run(
            [sys.executable, SCRIPT, "post-write"],
            input=b"not json",
            cwd=self.root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.decode().strip(), "")


class TestPreBashHook(RepoCase):
    def stage(self, rel: str, body: str) -> None:
        self.write(rel, body)
        git(self.root, "add", rel)

    def test_a_dirty_commit_is_denied_with_reasons(self) -> None:
        self.stage("notes.md", "# x\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> y\n")
        out = self.hook(
            "pre-bash",
            {
                "tool_name": "Bash",
                "cwd": str(self.root),
                "tool_input": {"command": "git commit -m wip"},
            },
        )
        decision = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(decision["permissionDecision"], "deny")
        self.assertIn("conflict marker", decision["permissionDecisionReason"])

    def test_a_non_commit_passes_through_silently(self) -> None:
        self.stage("notes.md", "# x\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> y\n")
        self.assertEqual(
            self.hook(
                "pre-bash",
                {
                    "tool_name": "Bash",
                    "cwd": str(self.root),
                    "tool_input": {"command": "ls -la"},
                },
            ).strip(),
            "",
        )

    def test_report_mode_allows_but_still_says_it(self) -> None:
        (self.root / ".claude").mkdir(exist_ok=True)
        (self.root / ".claude" / "gatekeep.json").write_text(
            json.dumps({"commit_gate": "report"}), encoding="utf-8"
        )
        self.stage("notes.md", "# x\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> y\n")
        decision = json.loads(
            self.hook(
                "pre-bash",
                {
                    "tool_name": "Bash",
                    "cwd": str(self.root),
                    "tool_input": {"command": "git commit -m wip"},
                },
            )
        )["hookSpecificOutput"]
        self.assertEqual(decision["permissionDecision"], "allow")
        self.assertIn("conflict marker", decision["permissionDecisionReason"])

    def test_off_says_nothing_at_all(self) -> None:
        (self.root / ".claude").mkdir(exist_ok=True)
        (self.root / ".claude" / "gatekeep.json").write_text(
            json.dumps({"commit_gate": "off"}), encoding="utf-8"
        )
        self.stage("notes.md", "# x\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> y\n")
        self.assertEqual(
            self.hook(
                "pre-bash",
                {
                    "tool_name": "Bash",
                    "cwd": str(self.root),
                    "tool_input": {"command": "git commit -m wip"},
                },
            ).strip(),
            "",
        )

    def test_no_verify_is_allowed_and_named_as_unverified(self) -> None:
        self.stage("notes.md", "# x\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> y\n")
        decision = json.loads(
            self.hook(
                "pre-bash",
                {
                    "tool_name": "Bash",
                    "cwd": str(self.root),
                    "tool_input": {"command": "git commit --no-verify -m wip"},
                },
            )
        )["hookSpecificOutput"]
        self.assertEqual(decision["permissionDecision"], "allow")
        self.assertIn("unverified", decision["permissionDecisionReason"])


class TestCheckCLI(RepoCase):
    def run_check(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, SCRIPT, "check", *args],
            cwd=self.root,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=120,
        )

    def test_exit_1_and_a_summary_on_a_dirty_tree(self) -> None:
        self.write("notes.md", "# x\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> y\n")
        proc = self.run_check("notes.md")
        self.assertEqual(proc.returncode, 1)
        out = proc.stdout.decode()
        self.assertIn("conflict marker", out)
        self.assertIn("blocking", out)

    def test_exit_0_on_a_clean_tree(self) -> None:
        self.write("plain.txt", "nothing interesting\n")
        self.assertEqual(self.run_check("plain.txt").returncode, 0)

    def test_skip_paths_are_not_checked(self) -> None:
        self.write("vendor/dep/x.md", "# x\n<<<<<<< HEAD\na\n=======\nb\n>>>>>>> y\n")
        self.assertEqual(self.run_check("vendor/dep/x.md").returncode, 0)


class TestConfig(RepoCase):
    def test_defaults_when_absent(self) -> None:
        self.assertEqual(gatekeep.load_config(self.root), gatekeep.DEFAULTS)

    def test_a_broken_config_falls_back_loudly(self) -> None:
        (self.root / ".claude").mkdir()
        (self.root / ".claude" / "gatekeep.json").write_text(
            "{not json", encoding="utf-8"
        )
        self.assertEqual(gatekeep.load_config(self.root), gatekeep.DEFAULTS)

    def test_known_keys_override_and_unknown_ones_do_not(self) -> None:
        (self.root / ".claude").mkdir()
        (self.root / ".claude" / "gatekeep.json").write_text(
            json.dumps({"max_file_mb": 99, "nonsense": True}), encoding="utf-8"
        )
        cfg = gatekeep.load_config(self.root)
        self.assertEqual(cfg["max_file_mb"], 99)
        self.assertNotIn("nonsense", cfg)


class TestTable(unittest.TestCase):
    def test_every_formatter_substitutes_or_does_not_need_the_file(self) -> None:
        # A stdin formatter that never sees the filename cannot find the
        # project's config for it; a file_stdout one that lacks {file} would
        # format nothing at all.
        for ext, fmt in gatekeep.BY_EXTENSION.items():
            with self.subTest(ext=ext):
                self.assertIn(fmt.mode, ("stdin", "file_stdout"))
                if fmt.mode == "file_stdout":
                    self.assertTrue(
                        any("{file}" in a for a in fmt.argv),
                        f"{fmt.name} takes a path but names no {{file}}",
                    )
                self.assertEqual(
                    fmt.argv[0],
                    fmt.name,
                    "argv[0] must be the tool name so resolve_tool can replace it",
                )
                self.assertTrue(fmt.install, f"{fmt.name} has no install hint")

    def test_every_installed_formatter_leaves_its_file_alone(self) -> None:
        # The declarative check below proves argv shape, not safety. This runs
        # each formatter that exists on this machine against a real file and
        # asserts the bytes on disk are untouched — the guarantee the whole
        # design rests on, and previously exercised for gofmt alone.
        samples = {
            ".go": b'package main\nimport "fmt"\nfunc main(){fmt.Println( 1 )}\n',
            ".py": b"x  =  1\n",
            ".js": b"const  x =  1\n",
            ".ts": b"const  x :number =  1\n",
            ".json": b'{"a" :1}\n',
            ".md": b"#  Title\n\n\ntext\n",
            ".css": b"a{color:red}\n",
            ".yaml": b"a:   1\n",
            ".sh": b"if true;then echo hi;fi\n",
            ".rs": b"fn main(){let x=1;}\n",
            ".c": b"int main(){return 0;}\n",
            ".java": b"class A{void m(){}}\n",
            ".kt": b"fun main(){val x=1}\n",
            ".swift": b"let  x =  1\n",
            ".cs": b"class A{void M(){}}\n",
        }
        tmp = Path(tempfile.mkdtemp(prefix="gatekeep-fmt-"))
        ran = []
        for ext, body in samples.items():
            fmt = gatekeep.BY_EXTENSION.get(ext)
            if fmt is None or gatekeep.resolve_tool(fmt.name, tmp, False) is None:
                continue
            path = tmp / f"sample{ext}"
            path.write_bytes(body)
            before = path.read_bytes()
            gatekeep.check_format(path, tmp, gatekeep.DEFAULTS)
            self.assertEqual(
                path.read_bytes(), before, f"{fmt.name} wrote to {path.name}"
            )
            ran.append(fmt.name)
        self.assertTrue(ran, "no formatter was installed, so nothing was proven")

    def test_the_formatted_result_never_ends_in_a_non_source_line(self) -> None:
        # dart's summary line is why .dart is unwired. Any formatter whose
        # stdout carries a status line would corrupt the file the agent is told
        # to write, so check the shape of what we hand back.
        noise = ("Formatted ", "Processed ", " files in ", "warning:", "error:")
        tmp = Path(tempfile.mkdtemp(prefix="gatekeep-noise-"))
        for ext, body in (
            (".go", b"package main\nfunc main(){}\n"),
            (".py", b"x  =  1\n"),
        ):
            fmt = gatekeep.BY_EXTENSION.get(ext)
            if fmt is None or gatekeep.resolve_tool(fmt.name, tmp, False) is None:
                continue
            path = tmp / f"s{ext}"
            path.write_bytes(body)
            res = gatekeep.check_format(path, tmp, gatekeep.DEFAULTS)
            if res.verdict != "unformatted":
                continue
            for marker in noise:
                self.assertNotIn(
                    marker, res.formatted, f"{fmt.name} stdout carries status text"
                )

    def test_no_extension_is_both_wired_and_unwired(self) -> None:
        self.assertEqual(set(gatekeep.BY_EXTENSION) & set(gatekeep.UNWIRED), set())


if __name__ == "__main__":
    unittest.main()
