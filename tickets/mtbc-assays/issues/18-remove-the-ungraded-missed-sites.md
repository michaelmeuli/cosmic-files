# Drop the ungraded sites a susceptible verdict passed over

Status: ready-for-agent
Priority: normal

## Problem

`mtbc-assays/15` carried the listed catalogue sites a **susceptible** verdict passed over — the ones
a read resolved no allele at whose alleles no grade could have made it resistant — into the CSV
column `ungraded_cut_sites`, a note after the calls in the report PDF and a list under the pncA
pane's site count.

No decision rests on them. The verdict is judged on the **graded** sites alone
(`mtbc-assays/14`), so an ungraded site a read missed cannot change susceptible versus resistant,
and the sites a read *could* have been judged on are already reported as the `READ STOPPED SHORT`
warning with its own `cut_sites` column. What is left is a column, a note and a pane list that a
reader learns to skip, in three places that have to agree.

## Done when

- [ ] `CdsSusceptibilityCalls::ungraded_sites_missed`, its builder and
      `ungraded_sites_missed_under_verdict` are gone, as are
      `SampleSusceptibilityRecord::ungraded_cut_sites` and its note.
- [ ] The CSV column `ungraded_cut_sites`, the PDF note (and `pdf_calls_with_notes`, which exists
      only for it) and the pncA pane's list are gone; the pane keeps "Catalogue sites read: n of m".
- [ ] The `READ STOPPED SHORT` warning, `cut_sites` and `cut_graded_sites` are untouched.
- [ ] The Fluent entries `call-ungraded-cut-sites-note` and `seq-catalogue-sites-ungraded-missed`
      are removed in every language.
- [ ] `CLAUDE.md`, `docs/RESISTANCE.md`, `docs/REPORTS.md` and `docs/SUSCEPTIBILITY_REPORT.md` no
      longer describe them, and `docs/EVIDENCE.md` is regenerated.
- [ ] `ANALYSIS_VERSION` is bumped, the record having lost a field.
- [ ] `mtbc-assays/15` carries a dated comment saying its deliverable was removed and why.

## Comments

2026-12-30: Opened from the verdict-scope grilling of `mtbc-assays/16`: the sites are not needed for
susceptible versus resistant.
