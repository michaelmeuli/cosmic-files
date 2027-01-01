# just doc-stale lists the pages whose code moved since they were read

Status: ready-for-agent
Priority: normal
Type: task
Blocked by: 14

## Problem

An audited page records the commit it was read at, but nothing says when the code under it has
moved since. The docs checker must never fail on an old date ([04](04-audit-procedure.md) §4), so
the signal has to be a report that does not fail. Without it, a re-audit
([docs/agents/doc-audit.md](../../../docs/agents/doc-audit.md) §5) happens only when someone
happens to notice.

## Done when

- [ ] `scripts/doc_stale.rs`, built and run like `scripts/board.rs` (`rustc --edition 2024`, no
      crate access), with `just doc-stale`
- [ ] For each audited page (`docs/*.md` and `CLAUDE.md`; not generated pages or historical
      records), it reads the head line and the repository files the page links to, and runs
      `git log <commit>..HEAD -- <those files>`
- [ ] One line per page: up to date; not yet audited; or audited at `<commit>`, `<n>` commits
      since, in `<files>` — stale pages first
- [ ] A page linking no code file is reported as such, not as up to date
- [ ] Exit status 0 whatever it finds; a head line it cannot parse, or a commit git does not know,
      is reported and does not stop the run
- [ ] `just doc-stale-test` covers the parsing and the link extraction, as `just board-test` does
      for the board
- [ ] [docs/JUSTFILE.md](../../../docs/JUSTFILE.md) lists the recipe
