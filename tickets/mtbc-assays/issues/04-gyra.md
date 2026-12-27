# Analyse gyrA of the M. tuberculosis complex

Status: done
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

- [x] Every step of [Add a gene or assay](../../../docs/MAINTENANCE.md#add-a-gene-or-assay) is done.
- [x] Calls come from `catalogue_cds.rs`, resistant or undetermined only, and the read names no
      species, like the other MTBC resistance assays.
- [x] `just golden-calls` has a wild-type and a resistant case for it, and `just test` passes.
- [x] The gene has left the "not (yet) used" table in PRIMERS.md.

## Comments

2026-12-27: Done in [gyra.rs](../../../tb-sequencing/src/gyra.rs). Two findings worth recording.

**The reference needs a 400 bp flank, the widest of these genes.** The product does not lie inside
the gene as embB's do: it spans `c.-308 .. c.787`, beginning 308 bases upstream of the start codon,
inside *gyrB*. A 200 bp flank was fetched first and left the forward primer outside the reference;
the span was then measured by locating the committed `gyrA_174f1_72r2` amplicon in the fetched
sequence, and the flank widened. `locate_amplicon_finds_both_primers_on_each_reference` now pins
that the flank holds both primers. The product reads codons 1–262 of 838, which covers all five
graded codons (88, 89, 90, 91, 94).

**The file name rule is the only one that needs more than the gene name.** Of the 177 gyrA names in
the lab-comparison set only 2 are this assay; the rest are *H. pylori* and *M. genitalium*, and a
good many of those carry the bare gene name with no organism in it, so `gyrA` alone would align them
to H37Rv. A read therefore counts only with `174-f1` or `72-r2` as well. The read names are in the
private notes; the tests use invented lab numbers with the same shapes.

Like embB, gyrA is essential and the catalogue grades no loss-of-function class for it, so a
frameshift or a premature stop is a finding without a verdict. All 20 graded rows are missense in
the QRDR, each listed for both levofloxacin and moxifloxacin.

Not closed by this ticket: no gyrA read has been checked against a known result, as for every other
resistance gene (docs-audit map, "Out of scope").
