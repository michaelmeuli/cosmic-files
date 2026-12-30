# Collapse the per-read CSV to one set of gene columns

Status: ready-for-agent
Priority: normal
Blocked by: 17, 18, 19

## Problem

The per-read CSV carries one group of columns per assay — erm(41), rrl, rrs, the 16S 3'-end, rpoB,
the Mtb rrs and rrl, and the eleven catalogue genes — about 57 cells of which a row fills the one
group its gene has. A reader scrolls past 70 columns to reach the one that is filled, and every new
gene has added three more. `overall_susceptible` repeats whichever of them holds the read's verdict.

The row already names its assay in the `gene` column, and a read is dispatched to exactly one gene
by its file name, so the groups can become one set of columns without losing anything: which assay a
cell belongs to is what `gene` says.

## Done when

- [ ] The CSV is `gene` plus `snp_calls`, `susceptible`, `species_validated` and `position_call`
      (the erm(41) 28, rrl 2058/2059 and 16S 3'-end 1248 calls, never two in one read), with the
      per-read columns otherwise unchanged.
- [ ] `species_validated` reads `n/a` for an assay that has no species check, rather than blank,
      which would read as "not validated".
- [ ] `overall_susceptible` is gone, `susceptible` being the read's verdict.
- [ ] `docs/SUSCEPTIBILITY_REPORT.md` lists the new columns, and anything else naming a
      `<gene>_susceptible` column is updated.
- [ ] `golden_calls` is regenerated and the diff is column movement only: no cell's value changes.

## Comments

2026-12-30: Opened from the verdict-scope grilling of `mtbc-assays/16`. The invariant the collapse
rests on — one read fills at most one gene's calls — is pinned by a test in `mtbc-assays/19`.
