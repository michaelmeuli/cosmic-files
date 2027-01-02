# One verdict rule for every catalogue gene

Status: done
Priority: high
Blocked by: 18

## Problem

Two verdict rules exist, and which one a gene answers by is a clinical judgement rather than a
technical one. pncA says susceptible when every **graded** catalogue site was read as wild type; the
other ten say resistant or nothing, because their read covers less than their drug's resistance
rests on. Since `ANALYSIS_VERSION` 101 each gene's `GeneSpec` names its rule
(`catalogue_cds::Verdict`), which made the split visible but did not settle it.

Decided 2026-12-30 (`mtbc-assays/16`): **the verdict is a statement about the gene the read covers,
not a prediction about the drug, it is given per read and never per sample, and all eleven genes
answer by the same rule.** Susceptible then means: every site the pinned WHO catalogue grades as able
to confer resistance was read as wild type in this gene. It says nothing about genes the assay did
not read, which is why the wording has to change with the rule.

Six genes can then answer susceptible — Rv0678, atpE, ddn, gyrA, rpsL and tlyA, whose graded sites a
single PCR product covers — while inhA, katG, ethA and embB still cannot, their graded sites lying
across more than one product or outside every product. That set is a property of the **catalogue**,
not of the code, so it moves when the tbdb pin moves and must be pinned by a test.

## Done when

- [x] Every catalogue gene answers by the graded-sites rule; `Verdict`, its `FindingsOnly` variant
      and the findings-only verdict function are gone, one rule being left.
- [x] Every surface words a susceptible verdict as a statement about the gene, naming the drug only
      as what was looked for: the ten genes gain such a sentence and pncA's drug prediction is
      reworded the same way, in every language.
- [x] `CLAUDE.md`, `docs/RESISTANCE.md`, `docs/AB1_REPORT_CALLS.md` (the "never `S`" paragraph),
      `docs/SUSCEPTIBILITY_REPORT.md` and `GLOSSARY.md` say what a verdict asserts, and that its
      scope follows the pinned catalogue, so a WHO regrade changes which genes can answer and
      arrives only through a deliberate `just tbdb-pin`.
- [x] A test states, per gene, whether one PCR product covers all its graded sites, so a pin that
      brings another gene into range fails with that gene named instead of changing a report.
- [x] A test states that one read fills at most one gene's calls, the invariant `mtbc-assays/20`
      rests on.
- [x] `docs/adr/0004-a-verdict-is-about-the-gene.md` records the decision beside ADR-0002 and
      ADR-0003, with the laboratory handbook's own wording named as the open question.
- [x] `ANALYSIS_VERSION` is bumped, `golden_calls` regenerated, and the lab set measured for all
      eleven genes: pncA's counts unchanged, and the six new ones reported here.

## Comments

2026-12-30: Opened from `mtbc-assays/16`, which holds the decision and the measurements it rests on.

2027-01-02: Done at `ANALYSIS_VERSION` 107. The rule is `catalogue_cds::graded_sites_verdict` for all
eleven genes; `Verdict` and `is_susceptible` are gone, and `GeneSpec` no longer carries a rule.
A susceptible verdict now says what it asserts on every surface: `wild_type_statement_in` heads the
pane (`call-cds-wild-type`, en/de; pncA's `seq-pza-susceptible` deleted, the pane using the shared
sentence), `wild_type_note_in` replaces the bare word in the alignment PDF and sits in the "Calls"
cell beside the `S` of the report PDF and the phone text (`call-cds-wild-type-note`), since the
column heading names no gene.

The two tests the ticket asked for are
`catalogue_cds::tests::one_product_holds_every_graded_site_of_seven_genes` (the measurement, which
fails naming the gene if a pin moves it) and
`batch::tests::a_read_fills_at_most_one_catalogue_gene_s_calls`, which rests on the new seam
`SusceptibilityCalls::cds_calls` — the iterator that reads a read's gene off its calls, and what
`cds_wild_type_note_in` and `mtbc-assays/20` use. `CdsGene::ALL` and `CdsGene::name` replaced the
three hand-kept copies of the eleven-gene list (`AMPLICON_SPANS`, `docs_check::CDS_GENES`, the test
module's own).

`golden_calls` changed in exactly the predicted places: the wild-type product read of Rv0678, atpE,
ddn, gyrA, rpsL and tlyA gained `susceptible`, and no other cell moved — pncA, inhA, katG, ethA and
embB unchanged.

The lab-set measurement is no longer pncA-only: `report_pnca_verdicts_on_the_lab_set` became
`report_catalogue_verdicts_on_the_lab_set` (`just catalogue-verdict-count`), which tallies every
catalogue gene's reads per gene and still asserts that no pncA read is silent. Its counts are in the
next comment.

2027-01-02: `just catalogue-verdict-count` at `ANALYSIS_VERSION` 107, over the 456 catalogue-gene
reads of the lab set:

```
gene     reads  poor  usable   S    R   cut  finding  silent
pncA      253    16     237   146   47   28      16      0
inhA       64     3      61     0    6    2      21     32
ddn        36     8      28     4   17    1       6      0
katG       28     4      24     0    6   18       0      0
Rv0678     22     0      22     5   10    7       0      0
ethA       20     3      17     0    2   13       1      1
atpE       14     0      14     2    0    8       4      0
embB       11     6       5     0    2    1       0      2
tlyA        4     0       4     1    3    0       0      0
gyrA        2     0       2     1    0    0       1      0
rpsL        2     0       2     2    0    0       0      0
```

**pncA is unchanged**, cell for cell, from the measurement in `mtbc-assays/14` at
`ANALYSIS_VERSION` 98: 253 reads (16 poor, 237 usable), susceptible 146, resistant 47, 28 cut short,
16 with a finding, 0 silent. The rule it answers by did not move; only its name did.

**The six genes that newly answer susceptible** do so on 15 reads: Rv0678 5 of 22, ddn 4 of 28,
atpE 2 of 14, rpsL 2 of 2, gyrA 1 of 2, tlyA 1 of 4. None of them became resistant, as for pncA: a
relaxed verdict can only turn `None` into `Some(true)`. The four that cannot answer — inhA, katG,
ethA and embB — report 0 susceptible, as the rule requires.

**The measurement surfaced a gap of its own, outside this ticket.** 35 reads are *silent*: no
verdict, no cut-site warning, no finding — 32 inhA, 2 embB, 1 ethA, and no pncA. They are the four
split genes, and the cause is structural rather than new: `cut_graded_sites` can only name graded
sites **inside the read's own PCR product**, so inhA's one graded site outside both products, and
ethA's and embB's graded sites lying in the *other* of their two products, can never be named. These
reads therefore fall between the verdict's scope and the cut-site warning's and say nothing, which is
exactly the gap `mtbc-assays/14` closed for pncA. Opened as `mtbc-assays/22`; the lab-set
measurement asserts silence only for pncA until it is closed.
