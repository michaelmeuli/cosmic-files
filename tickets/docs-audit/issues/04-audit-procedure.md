# How a document is audited, and in what order

Status: done
Priority: normal
Type: grilling

## Question

What does auditing one document consist of, and which documents go first?

The destination is that every claim in the fork's own documentation is checked against the code. For
that to be finishable rather than endless, "checked" needs a definition an agent can apply without
asking, and the 24 in-scope files need an order.

Open points:

- **What counts as a claim.** A sentence naming a function, constant, file or threshold is checkable.
  A sentence explaining why a rule exists is not, but may still be wrong. Where is the line?
- **What the audit does to a document.** Correct it in place; split anything that turns out to be two
  documents; delete what the code no longer does. Does an audited file carry a marker — the commit it
  was checked against, a date — or does the ticket record that instead?
- **Order.** Candidates for first: `SEQUENCING_TESTING.md` (ticket 01 rewrites it anyway),
  `RESISTANCE.md` (the biggest and most load-bearing), `SEQUENCING_INTERNALS.md` (the index the
  others hang off), or the smallest file (to settle the procedure cheaply before the big ones).
- **Size of a slice.** One document per session, or one area across several documents? `RESISTANCE.md`
  alone is 460 lines and cross-references five others, so per-file may not be the natural unit.
- **What to do with what the audit finds.** A wrong claim may mean the *code* is wrong, not the prose
  — today's session found the Rv0678 start-codon bug that way. Does such a find become a ticket on
  this map, a ticket on another epic, or a fix in place?

The inherited file-manager documents are out of scope (see the map); this ticket decides the wording
of the one-line note they carry.

## Answer

Settled by the grilling of 2027-01-01. The procedure itself is
[docs/agents/doc-audit.md](../../../docs/agents/doc-audit.md); this answer records why it is what it
is.

### 1. What counts as a claim

A **claim** is a statement a reader could prove false from the repository: its code, tests, data or
generated output. Most rationale is a claim too — "because the forward read ends at `c.560`" can be
checked. A statement that rests on something outside the repository (a paper, an SOP, lab practice,
WHO policy) is not a claim for this audit and is left as it stands; the SOPs are
[sop-sync](../../sop-sync/map.md)'s. The line is drawn by *where* a statement could be checked, not
by whether it is phrased as a fact or as a reason.

### 2. What the audit does to a document

Corrects in place, or deletes what the code no longer does. **No splits or merges**: whether the
documents are the right ones is still under the map's "Not yet specified", and judging it needs
several finished audits. An auditor who thinks a document is two writes one line there and moves on.

### 3. What the audit does with what it finds

Wrong prose is fixed in place. Code that looks wrong is **not** fixed in the audit: it becomes a
ticket on the epic that owns the code (`misc` if none), `high` if it is a wrong call, and the
document describes what the code does today and links that ticket. A fix slipped into an audit
session skips review, and the Rv0678 start-codon bug of 2026-12-27 is the case that shows such
finds are real.

### 4. The head line

One visible line under the title, parsed by `docs_check.rs`, in one of two forms:

- `_Read against the code: not yet._`
- `_Read against the code: 2027-01-03, at commit abc1234._`

It replaces the `<!-- read against the code: … -->` comment rather than sitting beside it, so there
is one line to keep. It is visible so the laboratory reader sees how fresh a page is, and it names
the commit the audit started from so `git diff <commit> -- <the code it describes>` shows what has
changed since. The checker still never checks that the date is recent.

**Finding:** [09](09-docs-check-module.md) stamped all 30 documents `read against the code:
2026-12-29` on the day the checker landed, when none had been read. That is the unsupported claim
the map's standing preference rules out; every stamp becomes `not yet`
([14](14-honest-head-lines.md)).

### 5. Kinds of document

A document is **generated**, **audited** or a **historical record** (new in `GLOSSARY.md`).
`TB_REFS_PLAN.md` and `PREVIEW_REVIEW.md` are historical records: they are kept as written and carry
`_Historical record of <what>, <date>; not kept in step with the code._`.

**Finding:** the map listed `CONFIGURATION.md`, `LOGGING.md`, `RELEASE.md` and `MAINTENANCE.md` as
inherited from upstream and out of scope. All four are the fork's own writing (`TBConfig`,
`tb-explorer.exe`, `ANALYSIS_VERSION`; `MAINTENANCE.md` holds two `CdsGene` lists) and are audited
like the rest. Only `TESTING.md` has an upstream half, and it is outside the checker's scope already;
a section note is all it needs, so no "inherited document" term was added.

### 6. Slice and order

One document per ticket; files over about 400 lines are split by section, and the head line changes
when the last section is done. The auditor reads linked documents for context and checks only the
one in hand; a wrong claim seen elsewhere goes as a comment on that document's ticket.

Order, by what a wrong claim costs:

1. Pilot `SEQUENCING.md` (101 lines, touches every area), `ready-for-human`; the procedure is
   amended once after it. Blocked by [14](14-honest-head-lines.md).
2. `CLAUDE.md`, which every agent acts on unchecked.
3. The resistance documents: `RESISTANCE.md`, `AB1_REPORT_CALLS.md`, `SUSCEPTIBILITY_REPORT.md`,
   `REPORTS.md`.
4. Identification and references: `SHORT_REFERENCES.md`, `REFERENCES.md`, `NCBI.md`, `PRIMERS.md`,
   `FILENAME_PARSING.md`.
5. The rest, smallest first.

Every audit after the pilot is `ready-for-agent`: under §1 and §3 an auditor decides nothing that is
the user's. Tickets [15](15-audit-sequencing.md) to [45](45-audit-release.md).

### 7. Areas still changing, and re-reading

Added the same day. An audit of an area another epic is still changing waits on that epic's
tickets, by `Blocked by:` (the resistance pages on mtbc-assays 19 and 20, the 16S, reference and
constants pages on read-trimming, the logging page on misc); `CLAUDE.md` does not wait, since it
describes every area. Waiting for the whole codebase to settle instead was rejected: the fork has
no such point, and an audit finds code bugs that are worth finding early.

A page is re-read from the commit in its head line: `git diff <commit> -- <the code it links>`,
and only the sentences that touch the diff are checked
([docs/agents/doc-audit.md](../../../docs/agents/doc-audit.md) §5). `just doc-stale`
([46](46-doc-stale.md)) reports which pages have code commits since their reading and never fails;
re-reading tickets go to `tickets/misc/`, since the map ends when every page has been read once.
