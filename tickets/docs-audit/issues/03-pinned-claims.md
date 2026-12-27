# Which documentation claims a test should pin

Status: ready-for-human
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
