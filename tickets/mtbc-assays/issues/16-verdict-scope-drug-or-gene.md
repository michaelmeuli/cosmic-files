# Decide the verdict's scope: a drug prediction or a gene statement

Status: ready-for-human
Priority: normal

## Problem

Two verdict rules live side by side, and which one a gene uses is a clinical decision that the code
states nowhere in one place.

- **pncA**: susceptible when every *graded* catalogue site the read resolved is wild type
  (`mtbc-assays/14`). Sites whose alleles no grade could make resistant are passed over and named
  (`mtbc-assays/15`).
- **The other ten catalogue genes**: resistant or no verdict, never susceptible
  (`catalogue_cds::is_susceptible`).

The split is right for what the verdict currently *says*. A verdict is worded as a prediction about
the **drug**, not about the gene: the pane heads it "Predicted pyrazinamide susceptible"
(`seq-pza-susceptible`), the CSV writes `susceptible` in `<gene>_susceptible`, and the report PDF
prints `S`. pncA can carry that claim because pyrazinamide resistance rests essentially only on
pncA, so "every graded pncA site is wild type" and "predicted pyrazinamide susceptible" are the same
statement. For every other gene they are not, and `docs/AB1_REPORT_CALLS.md` states the consequence:
"**Never `S`**, even when every site the read covers is wild type: none of these assays reads
everything its drug's resistance rests on."

## The decision

Recorded 2026-12-30: **verdicts stay per read, and all genes should follow pncA's rule.** The
verdict is then a statement about the gene the read covers, not a prediction about the drug, and
every gene can answer it.

The price is the wording, not the code. The code change is one enum value per gene: since
`ANALYSIS_VERSION` 101 each gene's `GeneSpec` names the rule it answers by
(`catalogue_cds::Verdict`), and `pncA` is the only `GradedSitesWildType` today. Adopting the rule
for a gene is one line in that gene's module.

## What the rule would newly allow, measured

The rule withholds on any unresolved graded site, so it is self-limiting: a gene whose graded sites
no single PCR product covers can never answer susceptible. Measured at `ANALYSIS_VERSION` 100, per
gene, as graded sites and whether one product holds all of them:

| Gene | Graded sites | One product holds all | Would newly answer susceptible |
|---|---|---|---|
| pncA | 111 | yes (611 bp) | already does |
| Rv0678 | 23 | yes (all three products) | yes |
| atpE | 4 | yes (244 bp) | yes |
| ddn | 4 | yes (846 bp) | yes |
| gyrA | 5 | yes (1,095 bp) | yes |
| rpsL | 2 | yes (504 bp) | yes |
| tlyA | 12 | yes (981 bp) | yes |
| inhA | 6 | no (1 of 6 outside every product) | no |
| katG | 31 | no (19 of 31 outside the product) | no |
| ethA | 73 | no (split over two products) | no |
| embB | 6 | no (split over two products) | no |

So six drugs would gain a susceptible verdict from a single gene: bedaquiline (Rv0678, atpE),
delamanid and pretomanid (ddn), the fluoroquinolones (gyrA), streptomycin (rpsL) and capreomycin
(tlyA).

## What has to be reworded first

Under today's wording those verdicts read as drug predictions that the assays do not support —
"Predicted capreomycin susceptible" from a tlyA read while *rrs* went unexamined. Each of these has
to say what the read establishes about the gene instead:

- the pane headings `seq-pza-susceptible` / `seq-pza-resistant` and the per-gene equivalents, in
  `i18n/en/cosmic_files.ftl` and `i18n/de/cosmic_files.ftl` (plus `de-CH`);
- the CSV's `<gene>_susceptible` columns, whose values are the words `susceptible` / `resistant`
  (`batch::fmt_susceptible`), and their description in `docs/SUSCEPTIBILITY_REPORT.md`;
- the report PDF's `S` / `R` cell (`pdf_sus`) and the alignment PDF's `alnpdf-susceptible`;
- `docs/AB1_REPORT_CALLS.md`, which states the "never `S`" rule and the per-gene reasons, and
  `docs/RESISTANCE.md`.

## Why this needs a person

`docs/adr/0002-withheld-identification-beats-a-wrong-one.md` records the asymmetry this weighs: a
withheld call costs a repeat, a wrong call can misdirect treatment. Widening the rule does not
overturn that ADR — a gene statement is not a wrong drug call — but whether a report may print a
susceptible verdict for a drug whose other mechanisms were not examined, and in what words, is a
question for whoever signs the method off against the accredited handbook. The handbook's own
wording for these assays (32.43600 ff.) should settle the replacement texts.

## Done when

- [ ] The method owner has decided whether the verdict is a drug prediction or a gene statement.
- [ ] If a gene statement: the texts above are reworded, each gene's `GeneSpec` names
      `Verdict::GradedSitesWildType`, and `docs/AB1_REPORT_CALLS.md` no longer says "never `S`".
- [ ] If a drug prediction: this ticket is closed `wontfix` with that reason, so the next review
      does not re-suggest it.
- [ ] `ANALYSIS_VERSION` is bumped and `golden_calls` regenerated, since verdicts change.

## Comments

2026-12-30: Opened from the architecture review that made the rule a `GeneSpec` property. The
measurements above were taken against the embedded catalogue and the amplicon spans at that commit.
