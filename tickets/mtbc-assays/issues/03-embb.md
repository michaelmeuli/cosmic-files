# Analyse embB

Status: ready-for-agent
Priority: normal

## Problem

Reads of this assay (protocol 32.43603, ethambutol) get the standard file preview only. Primers: embB-1f_mod2 / embB-1r, embB-2f / embB-2r. The amplicon
files are already in `res/sequences/references/`.

WHO catalogue rows for the gene in `tbprofiler/mutations.csv`: 1,297, of which 13 graded as associated with resistance.

The lab-comparison set has 11 files with embB in the name.

## Done when

- [ ] Every step of [Add a gene or assay](../../../docs/MAINTENANCE.md#add-a-gene-or-assay) is done.
- [ ] Calls come from `catalogue_cds.rs`, resistant or undetermined only, and the read names no
      species, like the other MTBC resistance assays.
- [ ] `just golden-calls` has a wild-type and a resistant case for it, and `just test` passes.
- [ ] The gene has left the "not (yet) used" table in PRIMERS.md.
