# Analyse embB

Status: done
Priority: normal

## Problem

Reads of this assay (protocol 32.43603, ethambutol) get the standard file preview only. Primers: embB-1f_mod2 / embB-1r, embB-2f / embB-2r. The amplicon
files are already in `res/sequences/references/`.

WHO catalogue rows for the gene in `tbprofiler/mutations.csv`: 1,297, of which 13 graded as associated with resistance.

The lab-comparison set has 11 files with embB in the name.

## Done when

- [x] Every step of [Add a gene or assay](../../../docs/MAINTENANCE.md#add-a-gene-or-assay) is done.
- [x] Calls come from `catalogue_cds.rs`, resistant or undetermined only, and the read names no
      species, like the other MTBC resistance assays.
- [x] `just golden-calls` has a wild-type and a resistant case for it, and `just test` passes.
- [x] The gene has left the "not (yet) used" table in PRIMERS.md.

## Comments

2026-12-27: the reference is the H37Rv CDS alone: the catalogue lists no promoter row for embB and
both products lie inside the gene. A test pins that, since with no upstream flank a promoter row
added by a later catalogue update would be skipped silently. embB is essential, so the catalogue
grades no loss-of-function class for it, unlike pncA, katG, Rv0678, ethA and ddn: a frameshift or a
premature stop is a finding without a verdict.
