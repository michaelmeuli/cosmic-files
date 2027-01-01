# Every document's head line says what is true of it

Status: ready-for-agent
Priority: normal
Type: task

## Problem

[09](09-docs-check-module.md) gave all 30 documents `<!-- read against the code: 2026-12-29 -->` on
the day the checker landed, though none had been read against the code. Each page now claims a check
nobody made — the thing the map's standing preference rules out. The two historical records
(`TB_REFS_PLAN.md`, `PREVIEW_REVIEW.md`) are in the checker's `AUDITED` list and would be held to the
code like the rest.

[04](04-audit-procedure.md) §4 and §5 settled the replacement.

## Done when

- [ ] The head line is visible, one line under the title, in one of two forms, and `dated_line`
      parses both (and no longer the HTML comment):
      `_Read against the code: not yet._` and
      `_Read against the code: YYYY-MM-DD, at commit abc1234._` (a short hash, 7 to 12 hex digits)
- [ ] Every audited document, `CLAUDE.md` included, carries `_Read against the code: not yet._`;
      no `read against the code` comment is left
- [ ] `TB_REFS_PLAN.md` and `PREVIEW_REVIEW.md` move from `AUDITED` into a `HISTORICAL` list, held
      only to `_Historical record of <what>, <date>; not kept in step with the code._` in their head;
      `every_markdown_document_is_classified` accepts the three kinds
- [ ] `docs/README.md` "How these pages are checked" shows the new forms, names the three kinds and
      points to [docs/agents/doc-audit.md](../../../docs/agents/doc-audit.md)
- [ ] `TESTING.md`'s inherited half carries a section note saying it describes upstream cosmic-files
      and is not checked for this fork
- [ ] The checker still never checks that a date is recent
- [ ] `just test` passes
