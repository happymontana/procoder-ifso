# gatekeep

The two hook mechanics worth keeping from [procoder](https://github.com/azrtydxb/procoder),
without the binary, the marketplace plugin, or the 14 tools it wants installed.

One Python file, no dependencies beyond a Python 3 interpreter. It drives
whatever formatters your project already pins and adds nothing to your
runtime. Tested on Python 3.11; nothing in it uses syntax or stdlib newer
than 3.8, though no 3.8 interpreter was available to prove that by running.

## What it does

**On every `Write` or `Edit`**, it formats the file you just wrote _in
memory_, and if the result differs it hands the agent the formatted source as
context — along with any conflict markers, junk or oversized-file findings.
The file itself is never modified. The agent sees the problem and the fix in
the same turn it made the mistake, and does the write itself, so there is
always a diff.

**On every `git commit`**, it runs the same checks over the staged files and
returns `deny` with the findings as the reason. Everything that is not a
commit passes through untouched, so the gate costs nothing on the hundred
other shell calls an agent makes.

**As a CLI**, `gatekeep.py check` runs the identical code path — which is the
point: the hook, the git hook and CI can never disagree about what "clean"
means.

## The principle it is built on

> A check that could not run is reported as NOT CHECKED — never silently
> skipped, and never counted as clean.

A missing formatter, a linter that crashed, a scanner that timed out: each is
a real state you need to hear about. What it does _not_ do is block you by
default. procoder's gate is fail-closed, which means a fresh machine has
every commit denied by `gitleaks is not installed` — honest, but it teaches
people to turn the gate off. Here the default is `missing_tool: "warn"`: you
always hear it, you are never ambushed by it. Set it to `"block"` once your
toolchain is actually installed.

## Install

Into any project, from this directory:

```sh
mkdir -p /path/to/project/.claude/hooks
cp gatekeep.py pre-commit /path/to/project/.claude/hooks/
chmod +x /path/to/project/.claude/hooks/gatekeep.py \
  /path/to/project/.claude/hooks/pre-commit
```

The `chmod` matters: git silently skips a `pre-commit` hook that is not
executable, so a hook installed by anything that does not preserve the mode
looks present and never runs.

Merge `settings.snippet.json` into the project's `.claude/settings.json`
(create it if absent — if you already have a `hooks` block, merge the arrays
rather than replacing them).

Optionally, so the gate also holds when no agent is involved:

```sh
cd /path/to/project
ln -sf "$(pwd)/.claude/hooks/pre-commit" \
  "$(git rev-parse --git-path hooks)/pre-commit"
```

`git rev-parse --git-path` rather than a literal `.git/hooks`: in a linked
worktree or a submodule, `.git` is a _file_ pointing elsewhere, and the
literal path does not exist.

And paste `CLAUDE.snippet.md` into the project's `CLAUDE.md`.

Verify:

```sh
python3 .claude/hooks/gatekeep.py check
```

## Configure

Optional, at `.claude/gatekeep.json`. Every key is shown with its default:

```json
{
  "max_file_mb": 5,
  "missing_tool": "warn",
  "commit_gate": "block",
  "local_bin_first": true,
  "skip_paths": ["vendor/*", "third_party/*", "*.min.js", "*.min.css"],
  "max_inline_bytes": 49152,
  "tool_timeout": 30
}
```

- `missing_tool` — `"warn"` reports an unrunnable check and lets the commit
  through; `"block"` refuses.
- `commit_gate` — `"block"` denies a dirty commit, `"report"` prints the
  findings and allows it, `"off"` disables the interception.
- `local_bin_first` — prefer `node_modules/.bin/<tool>` over `PATH`. On by
  default because a project's pinned prettier is the one its config was
  written against. **Turn it off if you work in untrusted clones**: it means
  a repository can put an executable on a path a hook will run.

An unparseable config falls back to the defaults and says so on stderr.

## The formatter table

One canonical formatter per language, project config always wins:

| Languages                                          | Tool                 |
| -------------------------------------------------- | -------------------- |
| Go                                                 | `gofmt`              |
| Python                                             | `ruff format`        |
| JS, TS, JSON, CSS, SCSS, Markdown, YAML, HTML, Vue | `prettier`           |
| Rust                                               | `rustfmt`            |
| C, C++                                             | `clang-format`       |
| Shell                                              | `shfmt`              |
| Java                                               | `google-java-format` |
| Kotlin                                             | `ktfmt`              |
| Swift                                              | `swiftformat`        |
| C#                                                 | `csharpier`          |

Those ten tools are the whole of the formatting coverage. Anything not in the
table is reported `out of scope` and counted in the summary — PHP, Lua, Elixir,
Zig and the rest simply fall through, unchecked and not pretending otherwise.

Four named gaps, because a half-wired formatter that silently does nothing is
worse than a hole you can see:

- **Ruby** — `rubocop` has no clean source-to-stdout mode. Not wired, and
  listed in `UNWIRED` so it reports rather than falling through in silence.
- **Dart** — `dart format --output show` appends `Formatted 1 file …` to
  stdout after the source, so no `.dart` file can ever compare equal and the
  "formatted result" handed back ends in a line that is not code. Unwired
  until someone verifies a clean invocation.
- **Rust** — `rustfmt` on stdin does not read `Cargo.toml`, so it formats at
  the default edition. Set `edition` in `rustfmt.toml`, which it does read.
- **CRLF checkouts** — every wired formatter emits LF, so a file with CRLF
  endings differs from its formatted form even when the code is fine. That is
  reported as its own non-blocking finding naming the checkout as the fix,
  never as "unformatted" — otherwise a Windows clone sees every file of every
  wired language flagged forever.

Secrets are delegated to `gitleaks` when it is on `PATH`, and reported as NOT
CHECKED when it is not. The verdict comes from its JSON report, never from
its exit code — gitleaks exits non-zero both when it finds a secret and when
it fails to run, and reporting "possible secret" because a flag was wrong is
exactly the false confidence this is meant to avoid.

## The half the hooks cannot cover

`git commit --no-verify` skips the git hook by design, the PreToolUse hook
only fires for commits an agent makes through its own Bash tool, and neither
sees a commit pushed from another machine. If the gate is meant to hold for
everyone, run it in CI too, against the tracked tree rather than the diff:

```sh
python3 .claude/hooks/gatekeep.py check $(git ls-files)
```

That is also the only invocation that judges the whole repository. Bare
`check` looks at what changed against HEAD, so on a freshly cloned, untouched
tree it correctly reports "nothing to check" — which is not the same as
"everything is clean".

## Tests

```sh
python3 -m unittest discover -s gatekeep -t gatekeep -v
```

56 tests, stdlib only. Tests that need a formatter skip cleanly when it is
absent. The ones that matter are the silent-failure cases: a gate that passes
a dirty tree, a hook that writes to a file it promised not to touch, a
missing tool counted as clean.

## What this deliberately leaves behind

procoder is ~14,700 lines of non-test, non-comment Go (~18,900 counting
comments). This is the ~10% that carries the value for a project that already
has formatters and CI. Not taken:

- the spec → plan → backlog → epic → story → sprint → retro chain (1,634
  lines on the same measure — a project-management system in markdown, in
  your repo)
- the code index (needs ctags + scip + scip-go + gopls to approximate what
  Grep and your LSP already do)
- doc-drift, mermaid rendering and link checking (belongs in CI, needs `mmdc`
  and `lychee`)
- `copilot-leak`, `deps`, `envsync`, `bench`, `adr`, `lessons`, self-upgrade

If you later want any of those, the upstream project is a good place to get
them — see `../AUDIT.md` for the security review of it.

## Attribution

Derived from [procoder](https://github.com/azrtydxb/procoder) by Pascal
Watteel, Apache-2.0. The formatter table, the junk-file list and the two hook
contracts are its curation; the implementation here is independent and much
smaller. Same licence applies.
