# Fork audit — procoder @ 1.1.0 (d410b7f)

**Audited:** 2026-08-21 · **Tree:** `happymontana/procoder-ifso`, fork of
`azrtydxb/procoder` · **Verdict:** safe to run, with four caveats worth
knowing before you wire it into every session.

This is an independent review of the fork as it stands. It records what was
verified by execution rather than by reading the README, so that the next
person to sync this fork has a baseline to diff against.

## 1. Supply chain

The repository commits 38 MB of prebuilt binaries under `dist/` — five
platforms — and the plugin executes one of them on every session start,
every `Bash` call and every `Write`. That is the whole trust question, so
it was answered by rebuilding rather than by inspection.

```
CGO_ENABLED=0 GOOS=… GOARCH=… go build -trimpath -buildvcs=false \
  -ldflags "-s -w -X main.version=1.1.0" ./cmd/procoder
```

All five committed binaries reproduce **byte-for-byte** from the source in
this tree under Go 1.26.7 (the toolchain pinned in `go.mod`):

| asset                        | sha256               | rebuilt |
| ---------------------------- | -------------------- | ------- |
| `procoder-darwin-amd64`      | `1c8830ca…30ca3`     | match   |
| `procoder-darwin-arm64`      | `0f64999e…0edada`    | match   |
| `procoder-linux-amd64`       | `e3601c12…2bfe332c`  | match   |
| `procoder-linux-arm64`       | `d7e82729…fb4153af`  | match   |
| `procoder-windows-amd64.exe` | `afbab690…079bfe957` | match   |

The binaries contain nothing the source does not. CI enforces the same
comparison on every commit (`.github/workflows/ci.yml`, "the committed
binaries rebuild from this source").

Supporting facts:

- **Zero third-party Go dependencies.** No `go.sum`; `go list -m all`
  returns only the module itself. The entire binary is Go stdlib.
- **No install hooks.** `package.json` has no `postinstall`; the JS shims
  for OpenCode/Kilo/pi are thin context injectors.
- **Every GitHub Action is pinned to a full commit SHA.** No
  `pull_request_target`. No secrets beyond `github.token`.
- **No secrets in the tree.** Regex sweep for GitHub/AWS/Slack/OpenAI/PEM
  patterns returns only the tool's own detection rules and test fixtures.

## 2. What it does at runtime

Verified by executing the hooks against a scratch repository.

**It does not modify your repository's files.** Every write path in the
codebase was enumerated (`os.WriteFile`, `os.Create`, `os.OpenFile`): they
target `.procoder/**` or an `os.MkdirTemp` scratch dir. The one write outside
that is `self-upgrade`, which renames a verified download over the running
binary's own install path (`internal/releases/upgrade.go:341`) — its own
file, never yours, and only after an interactive yes. The PostToolUse hook
was run against an unformatted `main.go` and returned the gofmt output as
agent context with the file's digest unchanged.

**The commit gate works as advertised.** `hook pre-tool-use` inspects only
`git commit`; a plain `ls -la` passes through with no output at all. A
commit against a tree with a conflict marker and a staged `.DS_Store`
returned `permissionDecision: deny` with the findings as the reason.

**Network egress is one endpoint.** `net/http` appears in exactly two
non-test files, both in `internal/releases`:

- Every SessionStart fires an unauthenticated `GET
https://api.github.com/repos/azrtydxb/procoder/releases/latest`, 1 s
  timeout, no token, no payload, no identifiers beyond a `procoder/<ver>`
  User-Agent. Opt out with `[version] check = "off"` in
  `.procoder/config.toml`.
- `self-upgrade` downloads a release asset. It requires an interactive
  `y` on a real TTY (`/dev/null` is explicitly rejected as a terminal),
  refuses `http://`, pins the host to `github.com` /
  `objects.githubusercontent.com` on the initial request _and on every
  redirect hop_, fetches `SHA256SUMS` first, refuses outright if the
  release publishes none, verifies sha256 before `chmod`, and installs by
  atomic rename with rollback. It also steps aside from
  package-manager-owned paths.

  Its one acknowledged limit is stated in the source: `SHA256SUMS` ships in
  the same release as the binary and is unsigned, so it proves integrity,
  not provenance. A compromised release account defeats it.

**Outbound data.** `procoder copilot-leak` can file GitHub issues via your
`gh` credentials. It sanitises the findings, requires an interactive `y`,
and answers "no" without asking whenever stdin is not a terminal.

**No arbitrary command execution from repository config.**
`.procoder/config.toml` is parsed by a hand-rolled TOML subset into a
fixed struct of booleans, ints and one string list. No field names a
command, a path or a URL. A hostile repository cannot make procoder run
something by shipping a config file.

## 3. Findings

### F1 — `SECURITY.md` does not describe the shipped software (medium)

The security policy is stale and materially wrong in five places. It
describes a JavaScript implementation that no longer exists:

| `SECURITY.md` claims                                         | Actual                                                                                 |
| ------------------------------------------------------------ | -------------------------------------------------------------------------------------- |
| checks run from `hooks/checks/resolve.js` via `execFileSync` | that file does not exist; the implementation is Go                                     |
| update check is "once a day" to `raw.githubusercontent.com`  | every session start, to `api.github.com`                                               |
| `PROCODER_NO_UPDATE_CHECK=1` disables it                     | **no such variable exists in the code** — the real switch is `[version] check = "off"` |
| `PROCODER_NO_HOOK=1` disables every hook                     | **no such variable exists**                                                            |
| "does not download or install anything"                      | `init --yes` installs tools; `self-upgrade` downloads binaries                         |
| "This project is pre-1.0"                                    | it is 1.1.0                                                                            |

Nothing here is malicious — the document simply predates the rewrite. The
consequence is real though: a user who sets the documented opt-out
variables gets no opt-out and no error, and still phones home. The
shipped behaviour is _more_ careful than the document, not less.

### F2 — repo-local `node_modules/.bin` is preferred over `PATH` (low)

`tools.Resolve` (`internal/tools/tools.go:243`) resolves a formatter to
`<repoRoot>/node_modules/.bin/<name>` before consulting `PATH`. This is
the conventional behaviour of every JS toolchain and it is the right
default — a project's pinned prettier is the one its config was written
against. But combined with the PostToolUse hook it means: clone an
untrusted repository that commits a `node_modules/.bin/prettier`, edit any
Markdown file, and that binary executes with no further action from you.
Same risk class as opening the repo in an editor with a prettier
extension; worth knowing that procoder is one of the things that triggers
it.

### F3 — the gate is fail-closed on missing tools (low, high friction)

"Unchecked is never clean" is a design principle, and it means a missing
tool is a _blocking_ finding (`internal/security/security.go:73`). On a fresh
machine, `gitleaks is not installed` alone denies every commit — that part is
machine-independent, and it is the finding. The count is not: `procoder
doctor` reported 14 of 17 tools missing on the container this audit ran on,
and a differently provisioned machine reports a different number, so read the
ratio as an illustration rather than a measurement. Adoption requires either
`procoder init` up front or a deliberate `commit_gate = "report"` while you
install.

### F4 — Windows ARM64 resolves to a binary that is not shipped (low)

`hooks/launcher.cmd` sets `arch=arm64` when `PROCESSOR_ARCHITECTURE` is
`ARM64` and looks for `dist\windows-arm64\procoder.exe`; `launcher.sh`
does the same under Git Bash. `scripts/build-dist.sh` builds only
`windows-amd64`, so the plugin fails on ARM64 Windows with "no binary for
windows/arm64" — where falling back to the amd64 build (which runs under
emulation) would work.

### F5 — four tests fail as root (informational)

`internal/adr` and `internal/backlog` fail under uid 0 because their
"unreadable file" fixtures `chmod 0o000` a file and root reads it anyway.
Re-run as an unprivileged user, both pass. The full suite is green
non-root. Relevant only if you run CI in a container as root.

### F6 — the gate's verdict depends on your local tool versions (informational)

`procoder audit` reports 8 Markdown files unformatted in this tree. CI
pins `PRETTIER=3.9.6` in `.github/tool-versions.env`; the machine here has
3.8.1. The tree is almost certainly fine and the disagreement is
formatter drift — which is the point: the pinning exists for CI, and
nothing pins your laptop.

## 4. Provenance

- Upstream `azrtydxb/procoder`: Apache-2.0, not archived, 5 forks, ~393
  commits. Its star count read 71 early on the audit date and 95 later the
  same day — every popularity figure here is a snapshot of one fast-moving
  week rather than a measurement, and none of them was load-bearing for the
  verdict.
- **Single maintainer.** 49 of the 50 commits in this clone are by
  Pascal Watteel; one is by a drive-by contributor.
- **The project is four days old.** `CHANGELOG.md` runs from 0.1.0 on
  2026-08-17 to 1.1.0 on 2026-08-21 — 50 releases across five calendar
  days. The 1.x version number reflects a completed feature scope, not
  field time.

The engineering is unusually careful for its age: honest failure modes
throughout, "could not check" never rendered as "clean", consent before
every irreversible act, and comments that explain trade-offs rather than
restate the code. None of that is a substitute for a track record.

## 5. Recommendation

Safe to run. Track it from this fork rather than from upstream `main`:
the plugin auto-executes a committed binary on every session start, the
upstream cadence is roughly a dozen releases a day, and a fork is what
turns "whatever was pushed" into "the commit I reviewed".

Suggested adoption:

1. Pin: keep this fork, and add the marketplace from it, not from
   upstream.
2. Set `[version] check = "off"` in `.procoder/config.toml` on any repo
   where the session-start GitHub call is unwanted.
3. Run `procoder init` before enabling the gate, or start with
   `commit_gate = "report"` for a week.
4. Sync upstream deliberately: `git remote add upstream https://github.com/azrtydxb/procoder`, then `git fetch upstream && git log
--oneline HEAD..upstream/main`, re-run the dist rebuild check, then
   merge.

The dist rebuild check is the one thing to re-run on every sync:

```
before=$(cat dist/SHA256SUMS)
./scripts/build-dist.sh >/dev/null
diff <(echo "$before") dist/SHA256SUMS && echo "binaries match source"
```

## 6. Method

Verified by execution, not by reading: five cross-platform reproducible
builds compared against `dist/SHA256SUMS`; the full Go suite as root and
as an unprivileged user (via `setpriv`, which is what separates the four
root-only failures in F5 from real defects); `doctor`, `audit`, `check`, `version`, and both
hook entry points run against a scratch repository with a planted
conflict marker, junk file and secret; enumeration of every `net/http`
call site, every `exec.Command` site, every file-write site and every
`os.Getenv` read; a regex sweep for credentials; and a review of both
workflows for trigger, permission and pinning hygiene.
