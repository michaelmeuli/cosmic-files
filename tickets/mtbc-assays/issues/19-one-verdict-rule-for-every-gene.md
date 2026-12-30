# One verdict rule for every catalogue gene

Status: ready-for-agent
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

- [ ] Every catalogue gene answers by the graded-sites rule; `Verdict`, its `FindingsOnly` variant
      and the findings-only verdict function are gone, one rule being left.
- [ ] Every surface words a susceptible verdict as a statement about the gene, naming the drug only
      as what was looked for: the ten genes gain such a sentence and pncA's drug prediction is
      reworded the same way, in every language.
- [ ] `CLAUDE.md`, `docs/RESISTANCE.md`, `docs/AB1_REPORT_CALLS.md` (the "never `S`" paragraph),
      `docs/SUSCEPTIBILITY_REPORT.md` and `GLOSSARY.md` say what a verdict asserts, and that its
      scope follows the pinned catalogue, so a WHO regrade changes which genes can answer and
      arrives only through a deliberate `just tbdb-pin`.
- [ ] A test states, per gene, whether one PCR product covers all its graded sites, so a pin that
      brings another gene into range fails with that gene named instead of changing a report.
- [ ] A test states that one read fills at most one gene's calls, the invariant `mtbc-assays/20`
      rests on.
- [ ] `docs/adr/0004-a-verdict-is-about-the-gene.md` records the decision beside ADR-0002 and
      ADR-0003, with the laboratory handbook's own wording named as the open question.
- [ ] `ANALYSIS_VERSION` is bumped, `golden_calls` regenerated, and the lab set measured for all
      eleven genes: pncA's counts unchanged, and the six new ones reported here.

## Comments

2026-12-30: Opened from `mtbc-assays/16`, which holds the decision and the measurements it rests on.
