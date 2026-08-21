<!-- Paste into your project's CLAUDE.md. Three principles, no tooling
     required — they are worth having even if you never install the hooks. -->

## Working agreement

- **A check that could not run is never "clean."** If a formatter, linter or
  scanner is missing, failed, or timed out, say so in those words. "I could
  not verify X" and "X is fine" are different claims and must never be
  reported as the same one.
- **Compute, then act — never both at once.** Tools report findings; the
  agent decides and writes. Nothing edits a file as a side effect of
  checking it, so there is always a diff to review.
- **"Tests not run" is not "tests pass."** Before saying something works,
  run the suite and give the command and the result. A suite that was not
  run, could not run, or ran red is reported as such, with the failing test
  named.

Related, and cheap to hold:

- Before calling work finished, run `python3 .claude/hooks/gatekeep.py check`
  and fix what blocks.
- Deliberate corner-cuts carry a comment saying what the ceiling is and what
  would justify revisiting: `# debt: <ceiling> — revisit when <condition>`.
