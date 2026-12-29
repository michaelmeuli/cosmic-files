# What outcomes the verdict comparison distinguishes

Status: ready-for-human
Priority: normal
Type: grilling
Blocked by: 01

## Question

`lab_comparison.rs` names eleven outcomes for identification, of which five count as concordant and
two — `mtbc_not_differentiated` and `resistance_only` — exist to keep a legitimate non-answer out of
the failure count. What is the equivalent set for a verdict comparison, and which of them count?

The hard case is the app's **none**. Most of these genes can only ever be resistant or none
([GLOSSARY.md](../../../GLOSSARY.md), *Verdict*), because the amplicon covers less than the drug's
resistance rests on: a wild-type pncA read is resistant-or-nothing, never susceptible. If the
laboratory's sequencing verdict does say "susceptible" or "wild type" for the same read, then app
`none` against lab `susceptible` is the single most common row in the report and is not a defect.
What it is called, and whether it sits inside or outside the denominator, decides whether the
report's headline number means anything.

What has to be settled:

- The outcome names, and which are concordant, on the model of `Outcome::is_concordant`.
- Where app `none` against a lab verdict of susceptible or wild type belongs.
- Whether a read that stopped short of the graded sites (`READ STOPPED SHORT`) is its own outcome,
  since the app already knows it did not see the sites the verdict would rest on.
- Whether a poor read, or one the contamination check flagged `NotMtbc`, is excluded or reported.
- What the headline figure is: one concordance percentage, or a figure per drug, given that four of
  the five drugs have single-digit counts on at least one side.

## Comments

2026-12-29: Opened while charting. Blocked: which outcomes are even possible depends on the
vocabulary of the laboratory's own verdict, which 01 establishes.
