# Analyse gyrA of the M. tuberculosis complex

Status: ready-for-agent
Priority: normal

## Problem

Reads of this assay (protocol 32.43611, fluoroquinolones) get the standard file preview only. Primers: gyrA 174-f1 / gyrA 72-r2. The amplicon
files are already in `res/sequences/references/`.

WHO catalogue rows for the gene in `tbprofiler/mutations.csv`: 1,607, of which 20 graded as associated with resistance.

**File names:** of the 177 files in the lab-comparison set with gyrA in the name, most are
*Helicobacter pylori* (`Hp1gyrAf`, `HpgyrA-f`), and some are named `MG-gyrA-F`. A rule on `gyrA` alone
would align them to H37Rv. The rule must accept only the MTBC assay, with tests for both kinds. The
NTM gyrA assays (NZM 3, 15, 16) are not part of this ticket either.

## Done when

- [ ] Every step of [Add a gene or assay](../../../docs/MAINTENANCE.md#add-a-gene-or-assay) is done.
- [ ] Calls come from `catalogue_cds.rs`, resistant or undetermined only, and the read names no
      species, like the other MTBC resistance assays.
- [ ] `just golden-calls` has a wild-type and a resistant case for it, and `just test` passes.
- [ ] The gene has left the "not (yet) used" table in PRIMERS.md.
