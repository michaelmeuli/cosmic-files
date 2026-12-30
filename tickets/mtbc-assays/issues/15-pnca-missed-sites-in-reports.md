# Carry pncA's site coverage into the CSV and the PDF, not just the pane

Status: done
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

## Decision

**One column, the named sites, pncA's by construction.** Settled 2026-12-29.

- **One, not two.** The names carry both facts the "Done when" asks for: that the read did not
  reach every listed site, and which ones. `189 of 191` adds a figure nobody acts on — a reader who
  wants coverage opens the pane, which keeps it — and the names give the count anyway. A CSV the
  lab's spreadsheets consume is worth keeping narrow.
- **The named sites, not the count.** Of the two, only the names answer "what did this verdict pass
  over"; a bare count would make the reader ask which, with nothing in the report to answer it.
- **pncA only, but by the rule, not by a gene check.** The cell holds the listed sites a
  *susceptible* verdict passed over. The other ten catalogue genes are resistant-or-undetermined,
  so their cell is empty for the same reason their verdict is: there is no susceptible verdict to
  have passed anything over. Nothing names pncA in the condition.
- **Nothing new is stored.** `ungraded_cut_sites` is derived from the record's own pncA calls,
  which already hold every site, covered or not. No new field, no cache invalidation, no
  `ANALYSIS_VERSION` bump.
- **`ungraded_cut_sites` as the name**, the sibling of `cut_sites`: both answer "which catalogue
  sites did this read not reach", split by whether the grade could have changed the verdict. The
  two conditions differ and the docs say how.

The column documentation lives in `docs/SUSCEPTIBILITY_REPORT.md` §5, not `docs/REPORTS.md` §1,
which only links to it; both are updated.

Two notes against the Scope line ("a report surface only. The verdict, the pane and the warning
stay as `mtbc-assays/14` left them"):

- The pane and `pnca.rs` **were** touched, without changing behaviour: the `Some(true)` gate that
  `mtbc-assays/14` wrote into the pane is now `ungraded_sites_missed_under_verdict`, which the
  pane, the CSV and the PDF all call. Three surfaces showing the same sites by three copies of one
  `match` was the drift this ticket exists to stop in the first place, so the rule moved to the
  calls. The verdict and the warning are untouched.
- The PDF note is deliberately short ("Not reached, no resistance-associated allele listed
  there: …"). It sits inside the Calls cell, which wraps at 60 characters, and some 72 rows of the
  lab set carry it; a full explanation there would make every one of those rows three lines tall.
  The reasoning lives in `docs/RESISTANCE.md`.

## Done when

- [x] The question above is settled and recorded here.
- [x] A reader of the CSV and of the PDF can see, for a pncA read called susceptible, that it did
      not reach every listed site, and which sites those were.
- [x] `docs/REPORTS.md` documents the new cells or lines.
- [x] `ANALYSIS_VERSION` is **not** bumped unless a call changes (a report-only change doesn't
      invalidate the cache), and `golden_calls` is regenerated if a CSV column moves.

## Comments

2026-12-29: Opened from the spec review of `mtbc-assays/14`, which found the pane/report gap while
checking that ticket's own claim that "a reader sees the verdict, the coverage and exactly which two
sites it left out" — true in the pane, not in the report.

2026-12-30: Reverted by `mtbc-assays/18`. The sites this ticket carried into the CSV and the PDF are
ungraded, so no verdict can rest on them: they cannot change susceptible versus resistant, and the
sites that could are reported as the `READ STOPPED SHORT` warning with its own column. The pane's
site count stays. The pane/report gap this ticket closed is closed the other way round now: neither
shows them.
