# Analyse rpsL

Status: done
Priority: normal

## Problem

Reads of this assay (protocol 32.43615, streptomycin) get the standard file preview only. Primers: S13 / S16. The amplicon
files are already in `res/sequences/references/`.

WHO catalogue rows for the gene in `tbprofiler/mutations.csv`: 160, of which 4 graded as associated with resistance.

The primer names `S13` and `S16` are short; check that the file name rule does not match other
reads. The lab-comparison set has 2 files.

## Done when

- [x] Every step of [Add a gene or assay](../../../docs/MAINTENANCE.md#add-a-gene-or-assay) is done.
- [x] Calls come from `catalogue_cds.rs`, resistant or undetermined only, and the read names no
      species, like the other MTBC resistance assays.
- [x] `just golden-calls` has a wild-type and a resistant case for it, and `just test` passes.
- [x] The gene has left the "not (yet) used" table in PRIMERS.md.

## Comments

### 2026-12-27

Done. Three things the ticket could not know:

**The flank is set by the catalogue, not by the product.** Every other catalogue gene's upstream
flank is sized to hold its amplicon; rpsL's is sized to hold the catalogue. The S13/S16 product
starts at `c.-46`, but the catalogue lists 65 promoter rows reaching `c.-233` (the deepest is the
indel `c.-233delG`; the deepest substitution is `c.-223`), and a row outside the reference is
skipped with nothing but a log warning. Hence 300 bp. The product is also longer than the gene —
504 bp against 375 — so it overruns the stop codon by 83 bases and the reference needs a 200 bp
**downstream** flank as well, which only inhA, ethA and ddn have. Both ends were measured against
the fetched reference by exact substring match, not assumed; `locate_amplicon_finds_both_primers_on_each_reference`
now pins the result.

**rpsL is a third kind of loss-of-function gene.** pncA, katG, Rv0678 and ethA have the classes
graded "Assoc w R" (and ddn "Interim"); embB and gyrA, being essential, have no class at all.
rpsL has all three classes listed — `frameshift_variant`, `stop_gained`, `start_lost` — but each
graded "Uncertain significance", which is rank 2 and so does not reach `RESISTANT_RANK_BELOW`.
Because `parse_catalogue` fills `Catalogue::lof` regardless of grade, a frameshift in an rpsL read
*is* reported, with that grade in its tag, and still carries no verdict. The frame test asserts
exactly that rather than `lof.is_empty()`, which would have been wrong, and
`a_frameshift_is_reported_without_a_verdict` checks it through a read.

**The file name rule is the mirror image of gyrA's.** gyrA needed a primer because the bare gene
name belongs to other organisms' assays far more often. rpsL needs the opposite: the gene name is
unambiguous (of 10,305 corpus names, the only two holding `rps` are this pair), while `S13` and
`S16` are two letters and a number — too generic to dispatch, and as a *substring* `s16` would
even match inside a `rrs16S` spelling. So a token starting with `rpsl` settles the read, and the
two primers are resolved only as a token of their own, in the early branch `known_primer` already
uses for `#289`/`#261`. Read names and the corpus counts are in the private notes.

One limit of the primer side, left as it is: the token-only branch returns early, so a read
carrying a bare `S13`/`S16` token *and* another assay's primer would be headed with S13/S16. That
is the behaviour `#289`/`#261` have always had — the branch they share — and no such name exists
in the corpus, so changing it would mean changing the rrs Mtb primers' semantics for a case that
does not occur. What the ticket asked about is now pinned instead: `rrs16S_Bak11w` keeps Bak11w,
`16S_Mbak14` keeps Mbak14 and `S18_FungiQuant F` keeps FungiQuant F.

Also worth recording: the frame test's first two assertions were guessed from gyrA (`nt > 300`,
`aa > 100`) and both were wrong — rpsL's maps hold 80 and 34. The 7 codons missing against the
CSV's 41 are exactly those appearing only in tbdb's own ungraded `drug_resistance` rows, which
reach no map; nothing is dropped for a frame mismatch. The test now counts the graded codons from
the catalogue itself instead of hard-coding a bound.
