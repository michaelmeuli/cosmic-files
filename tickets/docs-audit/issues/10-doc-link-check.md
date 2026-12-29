# scripts/doc_links.rs: no broken internal link or anchor

Status: ready-for-agent
Priority: normal
Type: task
Blocked by: 03

## Problem

This effort has broken internal links twice while renaming headings, once inside the write-up of
[02](02-verification-document.md) itself. The class is cheap to check and unambiguous.
[03](03-pinned-claims.md) §5 settled it as a doc-wide check outside the crates, since it reads
`tickets/`, `CLAUDE.md` and `GLOSSARY.md`, which no `include_str!` from `tb-sequencing` can reach.

It needs its own CI step, because it is not in `just test` — and `just board`, `just board-test` and
`just sop-check` are all absent from `ci.yml` today, which is the trap to avoid.

## Done when

- [ ] `scripts/doc_links.rs`, a standalone `rustc --edition 2024` build beside `board.rs` and
      `sop_check.rs`, checks every tracked markdown file (`docs/`, `tickets/`, `CLAUDE.md`,
      `GLOSSARY.md`, `README.md`) for internal file links that resolve and `](FILE.md#heading)`
      anchors that exist
- [ ] `docs/PAPERS.md -> papers/nash-2009-erm41.pdf` is an explicitly listed allowed target, not
      silenced by a pattern: PDFs are deliberately out of git
- [ ] `just doc-links` reports, `just doc-links-test` fails on a problem
- [ ] Reports in the house style: one summary line, then `  <file>:<line>: <what is wrong>` per
      problem, `process::exit` on a non-empty list
- [ ] A CI step in `ci.yml` runs it
