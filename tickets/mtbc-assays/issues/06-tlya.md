# Analyse tlyA

Status: done
Priority: normal

## Problem

Reads of this assay (protocol 32.43621, capreomycin) get the standard file preview only. Primers: tlyAF3 / tlyAR3 and the Mtb_tlyA pairs. The amplicon
files are already in `res/sequences/references/`.

WHO catalogue rows for the gene in `tbprofiler/mutations.csv`: 230, of which 71 graded as associated with resistance.

The lab-comparison set has 4 files.

## Done when

- [x] Every step of [Add a gene or assay](../../../docs/MAINTENANCE.md#add-a-gene-or-assay) is done.
- [x] Calls come from `catalogue_cds.rs`, resistant or undetermined only, and the read names no
      species, like the other MTBC resistance assays.
- [x] `just golden-calls` has a wild-type and a resistant case for it, and `just test` passes.
- [x] The gene has left the "not (yet) used" table in PRIMERS.md.

## Comments

### 2026-12-27

Done. Four things worth recording.

**The 71 graded rows are not what a gene list suggests.** They are almost entirely loss of
function: 53 frameshifts and 10 premature stops at named codons, the three loss-of-function
classes, two gene-ablation rows (left out, as always), the lost start `p.Met1?`, and exactly two
graded missense alleles — `p.Asn236Lys` ("Assoc w R") and `p.Gly232Asp` (interim). I first wrote
the module doc and a test around "one graded missense" and both were wrong; the measurement, not
the guess, is now in the test (`the_graded_rows_are_almost_all_loss_of_function`, asserting the
53 and the 10).

All three classes are graded "Assoc w R", so tlyA joins pncA, katG, Rv0678 and ethA: an unlisted
frameshift or premature stop is resistant. That is the first of the three loss-of-function
patterns again, after rpsL introduced the third one — worth noting in review, since three genes in
a row (embB, gyrA, rpsL) had carried no verdict for a frameshift and it is easy to read that as
the rule.

**The rpsL-shaped frame assertion does not generalise.** For rpsL I ended up asserting
`CATALOGUE.aa.len() == graded_codons_in_catalogue()`. Here that fails, 90 against 126, and
correctly so: tlyA's graded rows are mostly `p.XxxNfs` and `p.XxxN*`, so the amino-acid map holds
codons no substitution row names. A probe confirmed that every codon the CSV names does reach the
map (`missing=[]`), so the frame is right and only the assertion was wrong. It is now
`every_substitution_row_is_placed`, which checks the wild-type and alternative residue of each
substitution row against the reference and asserts it checked more than 100 of them. That is the
shape to reuse for the next gene, not the rpsL one.

A trap in writing it: `substitution_row` parses `p.<Xxx><N><alt>`, and `del`, `dup`, `ins`, `ext`
and `fs` are also three letters, so `p.Ser156del` and `p.Leu209dup` would have been read as
substitutions to a residue named "del". They are named and skipped explicitly.

**The flanks are set by the alternative primer pairs.** 300 bp each way, and neither end is the
routine product's: `tlyA_1fmod_1r` starts at `c.-237` and `tlyA_2fmod_2rmod` runs to `c.1008`,
past the 807 bp gene's stop codon. The catalogue's deepest promoter row, `c.-234`, happens to sit
just inside the upstream flank, so for once the catalogue and the primers agree on the number.
All five amplicons were located by exact substring match against the reference before the flanks
were chosen, and `alignment_pdf/site_tests.rs` now pins that both primers of each bind inside it.

**The CDS begins with GTG**, like katG and Rv0678, which `catalogue_cds::START_CODONS` already
covers; codon 1 is judged by bases, not by the translated residue, so nothing needed changing.

The lab-comparison reads and the measured parse count are in the private notes
(`mtbc-assays-06.md`). Only the routine pair occurs there; the four alternative pairs are wired in
from the primer table and are untested against a real read.

`ANALYSIS_VERSION` 92 → 93, CSV 64 → 67 columns.
