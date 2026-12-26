# Analyse rpsL

Status: ready-for-agent
Priority: normal

## Problem

Reads of this assay (protocol 32.43615, streptomycin) get the standard file preview only. Primers: S13 / S16. The amplicon
files are already in `res/sequences/references/`.

WHO catalogue rows for the gene in `tbprofiler/mutations.csv`: 160, of which 4 graded as associated with resistance.

The primer names `S13` and `S16` are short; check that the file name rule does not match other
reads. The lab-comparison set has 2 files.

## Done when

- [ ] Every step of [Add a gene or assay](../../../docs/MAINTENANCE.md#add-a-gene-or-assay) is done.
- [ ] Calls come from `catalogue_cds.rs`, resistant or undetermined only, and the read names no
      species, like the other MTBC resistance assays.
- [ ] `just golden-calls` has a wild-type and a resistant case for it, and `just test` passes.
- [ ] The gene has left the "not (yet) used" table in PRIMERS.md.
