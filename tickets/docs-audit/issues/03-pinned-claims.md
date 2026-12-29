# Which documentation claims a test should pin

Status: done
Priority: normal
Type: grilling
Blocked by: 01

## Question

Which classes of claim in the documentation are worth pinning with a test, and how?

A one-time audit fixes today's drift and starts rotting tomorrow. The session of 2026-12-26 found a
glossary that did not exist, start-codon percentages written from memory (`GTG` was given as 35 %,
it is 33.8 %), and a `p.Met1?` claim the parser had silently contradicted for as long as the rows
existed. Some of that a test could have caught; some of it no test ever will.

Candidate classes, to accept or reject:

- **Numbers quoted from constants** — thresholds, flank sizes, the WHO rank cut-off. A test could
  read the markdown and compare, as `SEQUENCING_CONSTANTS.md` already lists them in a table.
- **Numbers counted from data** — the start-codon shares, catalogue row counts per gene, reference
  entry counts. `references.lock` already pins the reference files this way.
- **Lists that must stay complete** — the catalogue genes, the MTBC resistance assays, the primer
  and protocol tables, the `summary-flag-*` and `call-*` Fluent keys named in prose.
- **Links** — internal document links and anchors, which this session broke twice while renaming a
  heading.
- **Prose, rationale, worked examples** — not pinnable, and should not be.

For each class accepted: where the test lives (a doc test in `tb-sequencing`, a script in
`scripts/` beside `board.rs`, or CI), how it reports a mismatch, and whether it is in `just test` or
a separate recipe. Decide also what happens to a claim that cannot be pinned — whether it carries a
marker saying when it was last checked by hand, or nothing at all.

## Answer

Settled by the grilling of 2026-12-29. Four of the five candidate classes are pinned, one rejected.

### 1. What the checks are for

Each class is judged by **drift cost × drift likelihood**, not by drift found today. The 2026-12-29
sweep found the documentation almost clean: of 124 named constants every one still exists and every
value matches; the catalogue counts (48,332 `WHO catalogue v2` rows + 996 `tbdb`, 461 `Rv0678`, 9
`mmpR5`) are exact; all four Fluent keys written out in prose exist; of 106 tracked markdown files
exactly one carries a broken link, and no anchor is broken. A checker built to fix present drift
would have almost nothing to do.

It is built as a **regression guard** instead. The evidence is what happened on 2026-12-27:
`gyra.rs`, `rpsl.rs` and `tlya.rs` landed in one day, 17 documents were kept in sync by care alone,
and the one place care missed — the doc comment at the head of `catalogue_cds.rs`, still naming five
genes and "the other four" — is the one place a test would not have looked. The documents are
right because somebody was careful three times in a month; the next careful pass is the one that
will be short.

### 2. Class 1 — numbers quoted from constants: pinned, keyed on (file, name)

`SEQUENCING_CONSTANTS.md` lists 133 backticked rows naming 124 distinct constants, each with a
"Defined in" link. All 124 exist in `tb-sequencing/src`, `src` or `tb-refs/src`.

The check must key on **(file from the "Defined in" link, constant name)**, not on the name alone.
A naive by-name checker reported three mismatches, all false: `LINE_H` (doc 3.0, "code" 3.6),
`LABEL_CHARS` (36 against 44) and `UPSTREAM_FLANK` (1,000 against 200). The names exist in several
modules at once — `draw.rs`, `kansasii_align_pdf.rs` and `sample_summary.rs` each define their own
`LINE_H`, and `UPSTREAM_FLANK`/`CDS_LEN` exist per gene module. The three doc rows sit under the
*M. kansasii* heading and match `kansasii_align_pdf.rs` exactly. A by-name check would ship three
false failures on day one and teach the next reader to ignore it.

Rows whose value is prose — `+1 / −1`, `Phred 20`, `match / mismatch` — are **out of scope**. They
are not parseable as a value and inventing a grammar for them buys nothing.

### 3. Class 2 — numbers counted from data: pinned, or deleted where they restate a list

Accepted only for counts over data **inside the repository** (catalogue rows, Fluent keys of a
family, reference entries, test counts). A count over something external — the 3,906 RefSeq CDS, an
NCBI record total — cannot be pinned without network access and stays unpinned.

A count written as approximate is respected as written and skipped. "About 48,300 rows" reads as
drift against 48,332 until the previous line is read, where the word "About" sits. **No tolerance is
invented**: a number written exact is checked exact, a number hedged is not checked at all.

The class then splits by what the count is for:

- A count that merely **summarises a list printed nearby** is **deleted**, and the list marked
  complete instead (§4). Two claims go first: `SEQUENCING_TESTING.md:43` "Seven tests are ignored by
  default", where there are 11, and §6's "Three tests are `#[ignore]`d because they contact real
  servers", where there are five. Ticket 01 corrected the first to nine on 2026-12-27; two more
  landed within two days and it is wrong again. A number beside the list it counts is a second copy
  of the list, and the second copy is the one that rots.
- A count the reader needs for **magnitude**, that no nearby list duplicates — the catalogue's
  49,328 rows, a gene's row count, a Fluent family's size — is **pinned**.

### 4. Class 3 — lists that must stay complete: the priority class

Ranked first of the four. A stale threshold misleads; a gene missing from a list of eleven is
invisible, and the list reads complete either way. This is also the class that has actually drifted:
`CdsGene` grew from eight to eleven on 2026-12-27, and ticket 01's survey was three genes stale
within hours of being written.

**Keyed on a marked list, not on a document.** Partial enumerations are legitimate and must stay
legal: `SEQUENCING_TESTING.md:56` names seven genes on purpose, `NCBI.md:128` names ten, omitting
pncA for a reason it gives. A document-level check would fail on both and the only cure would be to
pad honest prose. So completeness is claimed per list, with an HTML comment on the line before:

```markdown
<!-- complete: CdsGene -->
```

**Matched on the identifier**, as a whole word, case-insensitively. Each catalogue gene is written
exactly three ways across the documents — the variant (`PncA`, 4×), the gene (`pncA`, 129×), the
module (`pnca`, 34×) — and one case-insensitive whole-word match on the variant name covers all
three, for all eleven, with no spelling table to maintain.

The consequence is accepted: a list written in **prose labels cannot carry a marker**.
`AB1_REPORT_CALLS.md`'s gene column says "16S 3'-End", which no rule keyed on `Rrs3End` will see.
The `Ab1Gene` family is spelled `rrs3end` (29×), `RRS3END` (10×), `Rrs3End` (5×) and, in prose,
"16S 3' end" (6×), "16S 3'-End" (4×) and "16S 3'-end" (2×) — three apostrophe and hyphen forms, one
of them `′` against `'`. The alternatives were a per-variant spelling table, which drifts itself and
has to carry that distinction, or rewriting the most reader-facing table in the documentation to
contain Rust identifiers. Neither is worth buying before the mechanism has proved itself.

So the **first pass marks `CdsGene` only** — the family that grew three times in a month and is
therefore where a pin pays first. The candidates are 32 lines across 12 files naming nine or more of
the eleven (`CLAUDE.md` 7, `RESISTANCE.md` 5, `AB1_REPORT_CALLS.md` 5, `CACHE.md` 3, `REPORTS.md` 3,
`SEQUENCING_CONSTANTS.md` 2, `PREVIEWS.md` 2, and one each in `SUSCEPTIBILITY_REPORT.md`,
`SEQUENCING_TESTING.md`, `PRIMERS.md`, `NCBI.md`, `MAINTENANCE.md`), less the deliberately partial
ones. `Ab1Gene`, `LofKind`, `RpoBRegion`, `is_mtbc_resistance_assay` and the Fluent families wait
for a follow-up that can judge the spelling problem against a working checker — and `call-*` (81
members) and `alnpdf-*` (118) are probably never marker families at all, since no document should
enumerate them.

**Every** complete list is marked, not a representative few. Marking one list per family makes a
twelfth gene fail the build, but the author then still hunts the other 31 by hand: an alarm, not a
work list. Marking them all makes the failure output *be* the work list, which is the whole reason
§8 reports everything at once.

### 5. Class 4 — links and anchors: pinned, doc-wide

Internal file links and `](FILE.md#heading)` anchors, across every tracked markdown file including
`tickets/`, `CLAUDE.md` and `GLOSSARY.md`. Cheap, unambiguous, and the class this effort has broken
twice while renaming headings — once within the write-up of ticket 02, whose ADR shipped a link to a
file ticket 05 has not written yet.

One known exception stays: `docs/PAPERS.md -> papers/nash-2009-erm41.pdf` is deliberately absent,
PDFs not being in git. It is listed as an allowed target rather than silenced by a pattern.

### 6. Class 5 — prose: rejected, with a dated line instead

Rejected, as the ticket proposed. No test can judge whether a rationale is still true, and a check
that approximates it would pass on prose that has quietly stopped describing the code.

Each audited document instead carries, in its head, **one dated line saying when its prose was last
read against the code**. No document carries such a marker today; three carry a bare date with no
statement of what was checked (`FILENAME_PARSING.md` 2026-11-19, `PREVIEW_REVIEW.md` 2026-11-24,
`TB_REFS_PLAN.md` 2026-12-14).

The division of labour is deliberate: [04](04-audit-procedure.md)'s procedure **writes and updates**
the line, and the checker only verifies that the line **exists and parses**. It must never check
that the date is recent. A check that fails because nobody has read a document in three months is a
check that gets silenced, and silencing it costs the classes that do work.

### 7. Where the checks live

Two homes, chosen by what each needs to read.

**Classes 1–3: `tb-sequencing/src/docs_check.rs`**, reading the documents through
`include_str!("../../docs/…")` — the way `references_lock_is_current` reads
`res/sequences/references.lock`. This is not a convenience: it puts the checks in `just test` and in
all four of CI's `cargo test` invocations (`--no-default-features`, default, `--all-features`,
`-p tb-sequencing`) **by construction**, with no CI edit and nothing to forget. A markdown omission
then fails `cargo test`. It also gives the checks the crate's own constants, `Ab1Gene`, `CdsGene`,
`GeneSpec` and the parsed `Catalogue` directly, which a `scripts/` binary cannot have: `board.rs`
and `sop_check.rs` are standalone `rustc --edition 2024` builds with no crate access at all.

**Class 4: `scripts/doc_links.rs`**, with `just doc-links`, `just doc-links-test` and a CI step,
beside `board.rs` and `sop_check.rs`. It reads `tickets/`, `CLAUDE.md` and `GLOSSARY.md`, which sit
outside any crate, so `include_str!` is the wrong tool; and it needs no crate knowledge, only a
filesystem. It needs the explicit CI step precisely because it is not in `just test` — `just board`,
`just board-test` and `just sop-check` are all absent from `ci.yml` today, which is the trap this
step avoids falling into.

### 8. How they report

The house style, both places: collect every problem into a `Vec<String>`, one summary line, then one
line per problem as `  <file>:<line>: <what is wrong>`. For the script, `process::exit` on a
non-empty list, as `board.rs` and `sop_check.rs` do; in the crate, one `panic!` carrying the whole
list, as `references_lock_is_current` does.

**Every mismatch at once, never the first.** This is what makes the completeness class useful: the
failure of a twelfth catalogue gene should print all 25-odd files and lines that need an edit, so
the output is the work list rather than a prompt to re-run the test 25 times.

### 9. Scope

`CLAUDE.md` is **in scope** for both `docs_check` and the dated line. It is 152 lines and 7,728
words of dense checkable fact, carries 7 of the 32 candidate `CdsGene` lists, and is read by every
agent that touches this repository — and acted on without being verified, which no file under
`docs/` can say. `docs/TB_REFS_PLAN.md` already treats it as a document its checklists keep in sync.

Generated documents are **out of scope** for both: see §10.

### 10. Vocabulary

Two terms, into `GLOSSARY.md` under a new **Documentation** heading:

- A **generated document** is written by a recipe from the code and has no hand-written facts to
  check. `tickets/BOARD.md` is one; `docs/EVIDENCE.md` will be. Its own generator is its check, and
  it carries a `written by just <recipe>; do not edit` line in its head.
- An **audited document** is hand-written, carries the checks of classes 1–4 and the dated line of
  §6, and is corrected in place.

A document is one or the other, never both. Without the distinction the dated line would end up in
`BOARD.md`, where it means nothing, and `docs_check` would check generated prose against the code
that generated it.

### 11. Two findings recorded, not fixed here

- `SEQUENCING_TESTING.md:43` and §6's server-test count are both wrong today, by four and by two.
  They are **deleted** under §3 rather than corrected, because correcting them is what was done on
  2026-12-27 and they drifted again within two days.
- `catalogue_cds.rs:1-18` still says the engine is "shared by `pnca`, `inha`, `katg`, `rv0678` and
  `atpe`" and speaks of "the other four". The same claims rot in Rust doc comments, which
  `docs_check` does not reach and `cargo doc` will not catch. Out of scope here, ticket of its own.

### 12. What this does not cover

Nothing in these four classes judges whether a document says the *right* things, only whether what
it says is still literally true. A document can pass every check and still describe a design the
code abandoned, which is exactly why class 5 was rejected rather than approximated, and why
[04](04-audit-procedure.md) exists.

Building it: [09](09-docs-check-module.md) (classes 1–3, the `CdsGene` marker pass and the two
deletions), [10](10-doc-link-check.md) (class 4), [11](11-mark-remaining-families.md) (the other
families) and [12](12-stale-rust-doc-comments.md) (the Rust doc comments).
