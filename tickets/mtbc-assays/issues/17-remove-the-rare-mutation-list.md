# Stop writing the rare-mutation list

Status: done
Priority: normal

## Problem

`rare_mutations.csv` (and `_2` for the second scan directory) is a second per-read CSV holding the
subset of reads with a rare or *M. tuberculosis* complex resistance mutation: the leading columns of
the main report plus `rrl_susceptible_rare`, `rrs_susceptible_rare` and `rrs3end_susceptible_rare`.
Those verdicts answer a narrower question than the ordinary ones — for rrl, resistance at a
catalogue site *while* 2058/2059 are wild type, the case not explained by the routine anchor; for
rrs, where there is no anchor position, the rule is literally the ordinary verdict under another
name.

Nothing is lost by dropping the file. The finding itself already appears in the main report: such a
read is resistant in `rrl_susceptible` with its site and drug in `rrl_snp_calls`, and the preview
pane says "2058/2059 are wild type, but …" from the position call and the ordinary verdict, not from
the `_rare` field. What goes is a second file that repeats rows of the first, is never emailed or
pushed ([NOTIFICATIONS.md](../../../docs/NOTIFICATIONS.md)), and has to be kept in step with the
main report's leading columns whenever those change.

## Done when

- [x] No `rare_mutations*.csv` is written, and `write_rare_mutations_csv` with its header and filter
      is gone, including both call sites and their log lines.
- [x] `is_susceptible_rare` is gone from the rrl, rrs and 16S 3'-end calls, with the three
      `*_by_snp_calls_rare*` functions and their tests.
- [x] The preview pane's rrl wording is unchanged: a resistance SNP away from 2058/2059 still reads
      as such.
- [x] `docs/REPORTS.md` (§2 and the output table), `docs/SUSCEPTIBILITY_REPORT.md`,
      `docs/SCAN_SCHEDULING.md` (the diagram and the output table), `docs/NOTIFICATIONS.md` and
      `docs/README.md` no longer describe the list.
- [x] `ANALYSIS_VERSION` is bumped, the record having lost three fields, and `docs/EVIDENCE.md` is
      regenerated.

## Comments

2026-12-30: Opened from the verdict-scope grilling of `mtbc-assays/16`. Existing
`rare_mutations*.csv` files in the output folders are removed by hand; no deletion code is kept.

2026-12-31: Done. `ANALYSIS_VERSION` is 102. `docs/REPORTS.md` lost its §2, so its later sections
are renumbered (sample summary is now §6) and the links to them were followed through the docs.
