# Carry pncA's site coverage into the CSV and the PDF, not just the pane

Status: ready-for-agent
Priority: normal

## Problem

`mtbc-assays/14` relaxed the pncA verdict to the catalogue's graded sites and names the listed sites
a susceptible read missed (`PncaSusceptibilityCalls::ungraded_sites_missed`). Both the count
("Catalogue sites read: 189 of 191") and the names are shown in the **pncA pane only**
(`src/item/sequencing.rs`). The per-read CSV and the PDF report show `susceptible` with no trace of
the two sites the read did not reach.

Whoever reads a printed result therefore sees less than whoever opens the pane, for the one gene
whose verdict can say "susceptible" without full coverage. The graded sites a read stopped short of
do reach the report (`read-trimming/06`: the `READ STOPPED SHORT` warning and the `cut_sites`
column); the ungraded ones do not.

`sites_read` is already in the record for pncA and the other ten catalogue genes
(`PncaSusceptibilityCalls::sites_read`, `CdsSusceptibilityCalls::sites_read`), so the data is
there — nothing new has to be computed.

## Scope

A report surface only. The verdict, the pane and the warning stay as `mtbc-assays/14` left them.

## The question to settle first

Whether this is one column or two, and whether it is pncA only:

- the count (`189 of 191`) applies to all eleven catalogue genes and is a coverage figure a reader
  can scan;
- the named ungraded sites are only ever interesting under a susceptible verdict, which only pncA
  can give, so that part is pncA's alone.

Adding a column changes the CSV's shape, which `docs/REPORTS.md` documents and the lab's own
spreadsheets consume, so settle it before writing.

## Done when

- [ ] The question above is settled and recorded here.
- [ ] A reader of the CSV and of the PDF can see, for a pncA read called susceptible, that it did
      not reach every listed site, and which sites those were.
- [ ] `docs/REPORTS.md` documents the new cells or lines.
- [ ] `ANALYSIS_VERSION` is **not** bumped unless a call changes (a report-only change doesn't
      invalidate the cache), and `golden_calls` is regenerated if a CSV column moves.

## Comments

2026-12-29: Opened from the spec review of `mtbc-assays/14`, which found the pane/report gap while
checking that ticket's own claim that "a reader sees the verdict, the coverage and exactly which two
sites it left out" — true in the pane, not in the report.
