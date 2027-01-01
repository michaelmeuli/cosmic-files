# Auditing a document

How one audited document (`GLOSSARY.md`, *Documentation*) is read against the code. Each audit
ticket under [tickets/docs-audit/](../../tickets/docs-audit/map.md) names a document, or a section of
one, and says only "follow docs/agents/doc-audit.md". Why the procedure is what it is:
[docs-audit/04](../../tickets/docs-audit/issues/04-audit-procedure.md).

## 1. Before reading

1. Claim the ticket (`Status: in-progress`, see [issue-tracker.md](issue-tracker.md)).
2. Note the commit you start from (`git rev-parse --short HEAD`). It goes into the head line.

## 2. What to check

A **claim** is a statement a reader could prove false from the repository: code, tests, data or
generated output. Check every claim in the document or section, one by one, against the code, not
against another document. Rationale is a claim when it names something the repository can confirm
("because the forward read ends at `c.560`").

Not claims, left as they stand:

- statements resting on a paper, an SOP, lab practice or WHO policy (the SOPs belong to
  [sop-sync](../../tickets/sop-sync/map.md));
- anything `docs_check.rs` already pins (marked constants, counts and complete lists). Its checks
  pass or `cargo test` would fail; read the prose around them.

Where to look first: the history on `ANALYSIS_VERSION` in `tb-sequencing/src/batch.rs` names every
change that moved the calls, with the version it came in, for example the end trimming removed in
95. It shows which claims are likely stale; each is still checked against the code itself.

A rule stated for every gene, or for a list of them, is checked gene by gene. An overview sentence
that holds for most genes and not for all is wrong: name the exceptions, or narrow the sentence to
the genes it holds for.

Read linked documents for context, but check only the one in hand. A wrong claim seen in another
document goes as a dated comment on that document's audit ticket.

## 3. What to do with each finding

| Finding | Action |
|---|---|
| The prose is wrong, the code is right | Rewrite the sentence to match the code |
| The prose describes something the code no longer does | Delete it |
| The code is inconsistent but changes no output (a dead branch, a guard another one already makes) | Do not fix it. Open a `low` ticket in `tickets/misc/` and go on; the document describes the output |
| The code looks wrong | Do **not** fix it. Open a ticket on the epic that owns the code (`tickets/misc/` if none; `high` if it is a wrong call), describe in the document what the code does today, and link the ticket |
| The document looks like two documents, or overlaps another | Do not split or merge. Add one line under the map's "Not yet specified" and go on |
| A Rust doc comment makes the same wrong claim | Fix it too, in the same commit |

Keep corrections in the document's own style. Don't rewrite prose that is true.

## 4. Finishing

1. When the ticket covers the whole document, or is the last of its sections, replace its head line
   with

   ```markdown
   _Read against the code: YYYY-MM-DD, at commit abc1234._
   ```

   (today's date, the commit from §1). A section ticket that is not the last leaves the line alone.
2. `cargo test -p tb-sequencing docs_check` passes, and `just doc-links` too once
   [docs-audit/10](../../tickets/docs-audit/issues/10-doc-link-check.md) has built it.
3. Under the ticket's `## Answer`: the number of claims checked, each correction or deletion in one
   line, and links to any tickets opened. Set `Status: done`, add a line to the map's "Decisions so
   far" only if the audit changed the procedure or the map, and run `just board`.
4. Commit with `Ticket: docs-audit/NN`.

## 5. Re-auditing a page

An audited page goes stale as the code moves under it. The head line's commit is where the last
reading stopped, so a re-audit reads only what changed since.

1. `just doc-stale` lists the audited pages whose linked code has commits since their audit commit
   ([docs-audit/46](../../tickets/docs-audit/issues/46-doc-stale.md)). It reports and never fails:
   run it when you like, for example before a release tag.
2. A stale page gets a ticket in `tickets/misc/issues/`, "Re-read X against the code since
   abc1234" (the docs-audit map is finished once every page has been read once; re-reading is
   upkeep, not an epic).
3. The re-audit runs `git diff abc1234 -- <the code files the page links>` and checks only the
   sentences that touch that diff. The rest was read at `abc1234` and has not moved under it.
4. §3 applies to what it finds, and §4 finishes it: new date and commit in the head line. An empty
   diff is a re-audit too — only the head line changes.
