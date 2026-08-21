# Adoption prompt

Paste the block below into Claude Code **in the target repository**, after
replacing the two bracketed lines. It is written to be run by an agent with
Bash access, and it deliberately makes the agent inventory the project before
it copies anything — the tables in `gatekeep.py` are opinionated, and several
of the defaults are wrong for a repository that commits build output or uses
a formatter other than the one wired.

---

You are installing `gatekeep` into this repository. It is a single
dependency-free Python file that gives an AI coding agent two hooks: one that
hands back a formatted file instead of editing it, and one that holds
`git commit` against a set of hygiene checks.

Source: `[PATH OR URL TO gatekeep/]`
This repository: `[ONE LINE: what it is, what languages, who commits to it]`

Read `gatekeep/README.md` first. Then work the phases below **in order**, and
do not skip phase 1 — the defaults are wrong for some repositories in ways
that are cheap to detect now and expensive to discover after the gate is
blocking commits.

## Phase 1 — Inventory before you touch anything

Answer each of these from the repository itself, with the command you ran and
its output. Do not guess, and do not install anything yet.

1. **Which formatters does this project actually use?** Look for
   `.prettierrc*`, `prettier` / `biome` / `dprint` in `package.json`,
   `[tool.ruff]` / `[tool.black]` in `pyproject.toml`, `.clang-format`,
   `rustfmt.toml`, `.editorconfig`, and any `fmt` / `format` / `lint` script
   or Makefile target. Name the formatter per language, and its version.
2. **Does `gatekeep.py`'s table agree?** The table wires exactly one tool per
   language: `gofmt`, `ruff format`, `prettier`, `rustfmt`, `clang-format`,
   `shfmt`, `google-java-format`, `ktfmt`, `swiftformat`, `csharpier`. Any
   disagreement is a bug waiting to happen — a project on **black** or
   **biome** will have every Python or JS file reported unformatted forever.
   Ruby and Dart are deliberately unwired (see `UNWIRED`); everything else
   not in the table is silently `out of scope`. List every disagreement, and
   say which of this project's languages get no formatting check at all.
3. **Does this repository commit anything that `JUNK_DIRS` would flag?** This
   is the most likely source of a broken install. Run:

   ```sh
   git ls-files | grep -E '(^|/)(node_modules|__pycache__|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.tox|\.gradle|\.idea|\.vscode|dist|build|target|\.terraform)/'
   ```

   A project that legitimately commits `dist/`, `build/`, `target/`, or a
   shared `.vscode/` will have every one of those files called junk and every
   commit blocked. If this prints anything, you must trim `JUNK_DIRS` before
   enabling the gate — say which entries you are removing and why.

4. **Are any tracked files over the 5 MB default?**
   `git ls-files -z | xargs -0 -I{} du -k {} 2>/dev/null | sort -rn | head`
   Then: **is git LFS in use?** (`git lfs ls-files | head`, or a
   `filter=lfs` line in `.gitattributes`). The size check reads the file on
   disk, so an LFS pointer stub is a few hundred bytes and a multi-gigabyte
   asset sails past the limit unflagged. Say whether that applies here.
5. **What line endings does this repository use?** Check `.gitattributes`
   for `text`/`eol=` rules and `git config core.autocrlf`, then:

   ```sh
   git ls-files -z --eol | tr '\0' '\n' | grep -c 'w/crlf' || true
   ```

   Every formatter in the table emits LF. gatekeep reports a formatted-but-
   CRLF file as its own non-blocking finding rather than as "unformatted",
   so this will not block commits — but on a CRLF checkout it fires for
   every file of every wired language at once, which is a lot of noise.
   If that count is non-zero, say what you propose: fix the checkout, or
   add `skip_paths` entries, or accept the noise.

6. **Is `.git` a directory here?** `ls -ld .git`. In a linked worktree or a
   submodule it is a _file_ pointing elsewhere, and the literal path
   `.git/hooks` does not exist — the hook install in phase 2 must use
   `git rev-parse --git-path hooks` instead. Report which case this is.
7. **Is this a monorepo with per-package `node_modules`?** `resolve_tool`
   looks only at `<repo-root>/node_modules/.bin`. If the prettier this project
   uses lives in `packages/*/node_modules/.bin`, local resolution will miss it
   and fall through to `PATH` — which may be a different version, or absent.
   Say which it is here.
8. **What Python 3 is available, and how is it spelled?** The hook command in
   `settings.snippet.json` is literally `python3`. On Windows via Git Bash
   that is often `python` or `py`. Report `python3 --version` and adjust the
   command if needed.
9. **Is there already a `.claude/settings.json` with a `hooks` block, and is
   there already a `pre-commit` hook?** husky, lefthook and the
   `pre-commit` framework all own that path. You must merge, never replace.
10. **Does the project already auto-format on commit** (lint-staged, husky +
    `prettier --write`, `pre-commit` with a formatter hook)? If so, gatekeep's
    read-only "this is unformatted" verdict and that tool's write-in-place
    behaviour will fight each other on every commit. Recommend one or the
    other; do not run both.
11. **What does CI pin?** If CI installs prettier 3.9 and this machine has
    3.8, the gate and CI will disagree about the same file. Note the versions
    and whether they match.

Stop and report phase 1 as a table before continuing. If anything in items
2, 3, 5, or 10 came back positive, say what you propose to change and wait
for me to agree.

## Phase 2 — Install, adapted

1. Copy `gatekeep.py` and `pre-commit` into `.claude/hooks/` **with `cp`**,
   then `chmod +x` both. Do not materialise them by writing file contents —
   git silently skips a `pre-commit` hook that is not executable, so a hook
   created without the mode bit looks installed and never runs. Show
   `ls -l .claude/hooks/` afterwards.
2. Merge `settings.snippet.json` into `.claude/settings.json`. The shape is
   `hooks.PostToolUse` / `hooks.PreToolUse`, each an **array of
   `{matcher, hooks}` groups** — `matcher` itself is a string, not a list.
   So: if no group for that event exists, append the whole group; if a group
   with an equivalent matcher already exists, append to that group's inner
   `hooks` array. Never replace an existing array. Show me the before and
   after of the whole file.
3. Apply the table changes phase 1 identified. Edit `BY_EXTENSION`,
   `JUNK_DIRS`, and the `Formatter` entries to match what this project
   actually uses. Every change gets a comment saying why, in the style of the
   file's existing comments.
4. Write `.claude/gatekeep.json` with the policy for _this_ repository:
   - `missing_tool` — start at `"warn"`. Only `"block"` once every formatter
     in the adapted table resolves on this machine.
   - `commit_gate` — start at `"report"` for the first week so nobody is
     ambushed, then `"block"`.
   - `max_file_mb` — from phase 1 item 4, above the largest legitimate file.
   - `skip_paths` — add this project's generated, vendored and fixture
     directories.
   - `local_bin_first` — `false` if anyone here works in clones they did not
     write; `true` otherwise.
5. Only if phase 1 item 9 found no existing pre-commit hook:

   ```sh
   ln -sf "$(pwd)/.claude/hooks/pre-commit" \
     "$(git rev-parse --git-path hooks)/pre-commit"
   ```

   Use `git rev-parse --git-path`, not a literal `.git/hooks` — that path
   does not exist in a worktree or submodule. If a hook already exists,
   propose chaining and show me the chained script; do not install it
   unilaterally.

6. Add the `CLAUDE.snippet.md` block to `CLAUDE.md`, adjusted to this
   project's language and existing conventions. Do not duplicate a rule the
   file already states.
7. Propose — do not add without asking — a CI step running
   `python3 .claude/hooks/gatekeep.py check $(git ls-files)`. Neither hook
   covers a `--no-verify` commit, a commit made outside an agent session, or
   a push from another machine; CI is the only place the gate holds for
   everyone.

## Phase 3 — Prove it, don't assert it

Run every one of these and paste the actual output. A step you describe
without running is a step that did not happen.

1. The real baseline: `python3 .claude/hooks/gatekeep.py check $(git ls-files)`
   over the whole tracked tree. Expected: exit 0, no blocking findings.

   Do **not** substitute bare `check` here. Bare `check` looks at what
   changed against HEAD, so on an untouched clone it prints "nothing to
   check" and exits 0 having judged nothing — a green light that proves
   nothing at all. If the full-tree run blocks, phase 1 missed something:
   go back and fix the table or the config, do not weaken this step.
   (On a very large repo, scope it: `check $(git ls-files 'src/**')`.)

2. The write hook returns the fix and does not touch the file. Take a real
   source file, copy it to a scratch path, mangle its formatting, record
   `sha256sum`, pipe a `PostToolUse` payload naming it into `post-write`, and
   show the digest unchanged afterwards.
3. The gate denies a dirty commit. Stage a file with a conflict marker in a
   scratch clone (**not** this working tree) and show
   `permissionDecision: deny` with the marker in the reason.
4. A non-commit passes through silently: pipe a `PreToolUse` payload whose
   command is `ls -la` into `pre-bash`, and show that stdout is empty.
5. A clean commit still goes through. In the scratch clone, commit something
   trivial and well-formatted, and show exit 0.
6. The **installed git hook** actually fires — this is a different mechanism
   from step 3, which tested the Claude Code hook. In the scratch clone,
   install the hook the same way phase 2 did, stage a file with a conflict
   marker, run a real `git commit`, and show it refused with gatekeep's
   output. Then confirm `git commit --no-verify` gets through, so everyone
   knows the bypass exists.
7. Time it. `time python3 .claude/hooks/gatekeep.py check --staged` on a
   realistically sized change set — 20+ files. The gate runs on every
   `git commit`, so if this takes more than a couple of seconds, say so and
   propose what to cut.
8. `python3 -m unittest discover -s .claude/hooks -t .claude/hooks` if you
   copied the tests too.

## Things to weigh, and say out loud

- **This runs on every write.** Two hooks × every `Write`/`Edit` is real
  latency in the loop. If it is annoying, the write hook is the half to drop
  first — the commit gate catches the same problems later.
- **The write hook prefers repo-local binaries.** With `local_bin_first` on,
  a repository that ships `node_modules/.bin/prettier` gets that executable
  run by a hook, without anyone typing a command. Correct for a trusted
  monorepo, wrong for a clone off the internet.
- **A missing tool is reported, never silently skipped** — that is the whole
  design. If that reporting is noisy in this repository, the fix is to
  install the tool or narrow `skip_paths`, not to silence the message.
- **Formatter version drift is unfixed.** The gate uses whatever is on this
  machine. If CI pins versions, pin the same ones locally or expect
  disagreements that look like bugs.
- **Nothing here checks AI-attribution trailers.** Procoder blocks
  `Co-Authored-By` lines; gatekeep deliberately does not. If you want that,
  it is a few lines against the commit message — but note it collides with
  Claude Code on the web, which appends that trailer by design.
- **Ruby has no formatter wired**, on purpose. If this is a Ruby project, that
  gap is yours to fill or to accept as a named hole.
- **Only ten languages are wired at all.** Everything else is reported
  `out of scope` and genuinely unchecked — the summary line counts it, so
  read that number rather than assuming coverage.
- **The size check reads the working file**, so a git LFS pointer passes it
  whatever the real asset weighs.

## Do not

- Do not modify any source file in this repository to make a check pass. The
  point of the write hook is that _you_ write the fix and it shows up in a
  diff.
- Do not weaken a check because it fired. If a finding is wrong, fix the
  table or the config and say which; do not add an exception for one file.
- Do not enable `commit_gate: "block"` in the same change that installs it.
- Do not run destructive git commands in this working tree. Every gate test
  happens in a scratch clone.

## Deliver

1. The phase 1 inventory table.
2. A diff of everything you changed, including the table edits with reasons.
3. The phase 3 output, verbatim.
4. A short list of what is now enforced, what is reported but not enforced,
   and what is not checked at all in this repository.
5. The rollback: the exact commands that remove gatekeep and restore the
   previous `.claude/settings.json` and `.git/hooks/pre-commit`.
