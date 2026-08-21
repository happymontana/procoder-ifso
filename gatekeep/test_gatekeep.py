#!/usr/bin/env python3
"""Tests for gatekeep. Stdlib unittest, no dependencies:

    python3 -m unittest discover -s gatekeep -v

The checks that matter here are the ones whose failure would be silent — a
gate that passes a dirty tree, a hook that edits a file it promised not to
touch, a missing tool counted as clean.
"""

from __future__ import annotations

import json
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

    def test_no_extension_is_both_wired_and_unwired(self) -> None:
        self.assertEqual(set(gatekeep.BY_EXTENSION) & set(gatekeep.UNWIRED), set())


if __name__ == "__main__":
    unittest.main()
