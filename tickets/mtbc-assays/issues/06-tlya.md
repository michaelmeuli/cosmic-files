# Analyse tlyA

Status: ready-for-agent
Priority: normal

## Problem

Reads of this assay (protocol 32.43621, capreomycin) get the standard file preview only. Primers: tlyAF3 / tlyAR3 and the Mtb_tlyA pairs. The amplicon
files are already in `res/sequences/references/`.

WHO catalogue rows for the gene in `tbprofiler/mutations.csv`: 230, of which 71 graded as associated with resistance.

The lab-comparison set has 4 files.

## Done when

- [ ] Every step of [Add a gene or assay](../../../docs/MAINTENANCE.md#add-a-gene-or-assay) is done.
- [ ] Calls come from `catalogue_cds.rs`, resistant or undetermined only, and the read names no
      species, like the other MTBC resistance assays.
- [ ] `just golden-calls` has a wild-type and a resistant case for it, and `just test` passes.
- [ ] The gene has left the "not (yet) used" table in PRIMERS.md.
