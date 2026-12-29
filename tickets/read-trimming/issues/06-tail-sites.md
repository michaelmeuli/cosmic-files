# Say when a catalogue site was cut off, instead of dropping the verdict silently

Status: done
Priority: high

## Problem

Ticket 01 shortened the usable extent, and 36 reads changed verdict as a result: 29 lost a resistant
verdict, 6 lost a susceptible one, 1 gained a resistant one. None reversed, and the lost evidence sat
a median of 21 bases from the old 3' end, in the stretch the new trim exists to distrust — so losing
the verdicts is the change working, and it is accepted (ticket 01).

What is not accepted is **how** they were lost. Only 2 of the 36 reads became poor reads; the other
34 stayed perfectly usable and their gene simply reports no verdict, with nothing to distinguish
"this read covers the sites and they are wild type" from "this read no longer reaches the sites".
The laboratory can repeat a read it knows was cut. It cannot repeat one that reported nothing.

## Decided

- **The narrow form**: the site stays uncalled. It is *not* called from the untrimmed read even when
  its trace looks clean. `mixed_trace` already refuses to examine the last `SKIP_END` (50) bases of
  the usable extent on the grounds that every read gets noisier there, and a bedaquiline or
  pyrazinamide call is the last place to contradict that.
- **The precedent to follow is `alignment_pdf::Model::outside_note`**, which already lists the region
  a pncA read does not judge. Not `indel_trace`: that judges peak spacing, which answers a different
  question ("is there room for a base the caller missed") and does not transfer to a substitution.
- **It fires on: the gene has no verdict *and* a graded site lies outside the usable extent but
  inside the amplicon.** Not on any site in the tail — 64 % of catalogue-gene reads lose at least one
  site (mean 5.4), and 32 % of pncA reads do, so that would be noise. The condition needs no allele
  from the cut region: the catalogue says which positions are graded whatever the read holds there.
- **Both surfaces.** A warning beside `NotMtbc` and `MixedTrace` (PDF `(!)`, CSV `warning` column,
  sample-summary flag, preview), *and* a per-gene note in the per-read report and the alignment PDF
  naming the sites. The warning is what reaches the person reading a result; the note is what tells
  them which sites to look at.
- **pncA gains `sites_read`.** The other ten catalogue genes record it through
  `CdsSusceptibilityCalls`; pncA's calls predate that engine and hold `snp_calls` alone, so the gene
  carrying 16 of the 36 lost verdicts is the one that cannot currently produce the note.

## Done when

- [x] pncA records the sites it read, in the shape the other ten catalogue genes use.
- [x] A gene with no verdict and a graded catalogue site outside the usable extent but inside the
      amplicon carries the new warning, and only then. A gene that still has a verdict does not, and
      neither does a read whose cut sites are ungraded.
- [x] The warning appears in `warnings_in` after `NotMtbc` and `MixedTrace`, in the CSV `warning`
      column, as a sample-summary flag, and in the preview under the gene's heading.
- [x] The per-gene note names the sites, in the per-read report and in the alignment PDF.
- [x] The texts are Fluent entries (`call-*` / `summary-*`), and the CSV keeps English
      (`Lang::english()`), as the other warnings do.
- [x] `ANALYSIS_VERSION` bumped: the warning and pncA's `sites_read` are both stored in the record.
- [x] Counted on the lab set: how many reads carry the warning, and whether the 29 reads that lost a
      resistant verdict are among them.

## Comments

2026-12-28: Opened from the grilling of ticket 01, after its before/after measurement. Deliberately
**not** blocked by ticket 02: the usable extent is what 02 leaves alone — 02 removes alignment
trimming, which is reference-side — so this work does not wait on it, unlike tickets 03, 04 and 05.
How many sites fall in the tail will change when 02 lands; whether the note is correct will not.

Priority high rather than normal because a resistance verdict that disappears without a reason is a
worse failure than the span bookkeeping of 03 and 04, which costs species specificity on reads
nobody is treating a patient from.

2026-12-28: Implemented, `ANALYSIS_VERSION` 96. Where the design had to be settled beyond what the
grilling decided:

- **"Inside the amplicon" needed a source of truth.** The products are located in each gene's own
  reference once (`catalogue_cds::amplicon_spans`), from the `REF_AMPLICON_*` bundles the crate
  already embeds: for all ten flank+CDS references the H37Rv product is an exact substring, and for
  pncA, whose reference is the narrower called region `c.-50..c.561`, the containment runs the other
  way and the whole reference is inside the product. So no new input and **no `REF_FINGERPRINT`
  change** — `tables/primers.tsv` and `tables/amplicons.tsv` stay drawing-only, which they would not
  have if the primers had been used to bound the product. A codon counts only with all three bases
  inside the product, which the all-genes test caught on ethA's `p.Trp256`, straddling the end of
  ethA-f1/r1.
- **The gene comes from the file name, not from the calls.** This was a real bug, caught by
  `golden_calls`: `susceptibility_from_hits` computes *every* gene's calls from the same hit, so a
  first attempt that stored the sites per gene gave an hsp65 read cut-site warnings from seven
  catalogue genes at once, each read in the wrong coordinate frame. The warning therefore lives on
  the record, beside `not_mtbc` and `mixed_trace` — which is also what "a warning beside `NotMtbc`
  and `MixedTrace`" says — and `cut_catalogue_sites` takes the gene. Regression test:
  `only_the_read_s_own_gene_contributes_cut_sites`.
- **pncA needed no new derivation, only the field.** The ticket's reason ("cannot currently produce
  the note") was wrong: pncA emits a call for *every* catalogue site, covered or not, with
  `query_base: None`, so it was always the richest of the eleven — it is the other ten that keep no
  record of what they missed, only the `(read, listed)` count. `sites_read` was added for the shape
  the ticket asked for; the note is computed the same way for all eleven, from the alignment.
- **The per-read report's note is the CSV column `cut_sites`.** The PDF report's row carries the
  warning (with the count) through `warnings_in`; naming up to 74 sites in a table row would not
  fit, so the list goes in the CSV and in the alignment PDF.

Also fixed here, both pre-existing and both mine: the app test
`read_ab1_parses_lengths_and_chromatogram` still asserted the pre-Mott trimmed length (56 of 60,
mean 30.0) and has failed since ticket 01 — it now expects 40 and 40.0, which is exactly the junk
end that ticket removed — and ticket 02's test deletions left three unused imports in `lib.rs`.
Both would have failed CI.

Review (`/code-review high`) raised seven findings; five were real and are fixed here:

- **A poor read kept its `cut_sites`.** `cut_catalogue_sites` ran before the poor-read branch,
  which clears the calls, species and `not_mtbc` but carried the sites through `..record`. The
  warning list hid it, but the CSV column, the sample-summary flag and the preview all read the
  field, so a read with no calls at all would have shown `READ STOPPED SHORT`. Test:
  `a_poor_read_carries_no_cut_sites`.
- **A spanned but deleted site counted as cut.** "Not covered" was tested with
  `base_at_ref_pos(...).is_some()`, which is `None` both outside the alignment and at a position
  the read spans with a gap, so an unlisted in-frame deletion, or a one-base gap `check_gap_traces`
  rejects, was reported as the read having ended in front of the site. It now asks whether the
  read *reaches* the position, which is the question.
- **The wording promised a verdict that ten of the eleven genes cannot give.** Caught as "the
  no-verdict guard is near-vacuous": `catalogue_cds::is_susceptible` returns only `Some(false)` or
  `None`, so for every gene but pncA "has a verdict" means "is resistant", and the old text
  ("no verdict, because … repeat the read to judge the gene") claimed a susceptible verdict was
  obtainable where the protocol says it never is. The condition itself is right for those genes —
  a resistant finding is exactly what a cut end can lose, and katG and ethA lost 6 and 5 of the 36
  — so the text now says a resistance mutation there would not have been seen, and asks for a
  repeat to *cover* the sites rather than to judge the gene.
- **The sample-summary flag listed every site** (~900 characters for the golden half-length pncA
  read). It carries the count now, as `summary-flag-mixed-trace` does.
- Two broken intra-doc links and a stray blank line.

How widely it fires, by share of each gene's widest product covered
(`report_cut_site_counts_by_read_length`, an `#[ignore]`d measurement so a reference change shows
as output, not a failure):

| gene | 100 % | 95 % | 90 % | 80 % | 60 % |
|---|---|---|---|---|---|
| pncA (611 bp) | 0 | 4 | 10 | 18 | 47 |
| ethA (839 bp) | 0 | 4 | 7 | 13 | 18 |
| Rv0678 (560 bp) | 0 | 1 | 3 | 8 | 13 |
| katG (697 bp) | 0 | 0 | 1 | 2 | 3 |
| atpE, embB, tlyA | 0 | 0 | 0 | 1 | 3–4 |
| ddn, rpsL | 0 | 0 | 0 | 0 | 1 |
| inhA, gyrA | 0 | 0 | 0 | 0 | 0 |

So it is quiet on good reads — at 95 % coverage 8 of the 11 genes report nothing, and inhA and
gyrA never fire at all, their graded rows all sitting at the 5′ end — and concentrates on the
three genes whose graded sites are spread across the product. That is a long way from the "64 % of
catalogue-gene reads lose at least one site" the ticket rejected, which counted every site,
ungraded included.

2026-12-29: **Decided — the warning stays on all eleven genes**, not pncA's alone. The question was
whether the ten resistant-or-undetermined genes should carry it, since no read of them is ever
called susceptible and the "no verdict" clause is therefore near-vacuous for them. They keep it: a
cut end loses a *resistant* finding just as readily, which is what 29 of the 36 lost verdicts were,
and katG and ethA account for 11 of them. The reworded text promises only that a resistance
mutation at the cut sites would not have been seen, which holds for every one of the eleven.

Two findings were left, both narrowing rather than over-reporting, both noted in the code:
`amplicon_of` prefers the shortest product holding the read, so for tlyA, whose `1fmod_1r` and
`2fmod_2rmod` halves nest inside the F3/R3 whole-gene product, a short F3/R3 read is attributed to
the half it falls inside and the sites beyond it are not counted (the alignment PDF resolves this
with the sequencing primer from the file name, which this helper is not given); and the alignment
PDF re-derives the list from the same hits instead of reading the record's, since the PDF builder
has no record — it runs `susceptibility_from_hits` a second time per PDF.

Still open: the lab-set count. The version-95 run that ticket 02 is waiting on died of an
out-of-memory abort (`STATUS_STACK_BUFFER_OVERRUN` after `memory allocation of 2360862 bytes
failed`) while this work's builds and test runs competed with it for memory, so 02's measurement
and 06's have to be run again, one at a time and with nothing else building.

2026-12-29: **Measured on the lab set.** Version 94 -> 96, 10,305 AB1 files in 29,627 s; the
version-94 cache was snapshotted first, so the comparison is against a complete baseline. Per-read
detail is in the private notes (`read-trimming-06.md`); the caches and per-sample reports are
kept under `D:\cosmic-myc\baselines\read-trimming\`.

**78 of the 10,305 reads carry the warning (0.76 %), 17 % of the 456 catalogue-gene reads:**

| gene | reads | warned | share | sites named (min/median/max) |
|---|---|---|---|---|
| pncA | 253 | 28 | 11 % | 1 / 9 / 84 |
| katG | 28 | 18 | 64 % | 1 / 1 / 5 |
| ethA | 20 | 13 | 65 % | 1 / 7 / 38 |
| atpE | 14 | 8 | 57 % | 1 / 2 / 3 |
| Rv0678 | 22 | 7 | 32 % | 4 / 4 / 5 |
| inhA | 64 | 2 | 3 % | 1 / 2 / 4 |
| ddn | 36 | 1 | 3 % | 3 / 3 / 3 |
| embB | 11 | 1 | 9 % | 1 / 1 / 1 |
| gyrA, rpsL, tlyA | 8 | 0 | 0 % | - |

The synthetic measurement above predicted the shape but not the rate: katG, ethA and atpE fire on
well over half their reads, because a single Sanger read is one direction of a product that the
protocol reads from both ends, so the far end of a 697 bp katG or 839 bp ethA product is routinely
beyond one read. Mostly it is **one site** (katG's median is 1), which is the honest signal - the
read did stop in front of a graded site - but it is a per-read statement, not a per-sample one: a
sample whose partner read covers the site is reported as covered by that read. Naming the gap at
sample level would be a different feature; the warning is attached to the read the lab repeats.

At sample level the flag reaches **35 of the 1,841 compared samples (1.9 %)**, and 30 of those 35
are `resistance_only` - samples whose only reads are MTBC resistance assays, identified outside
sequencing. That is where a dropped verdict matters and nothing else in the report speaks, so the
flag lands where it was aimed.

**Of the 29 reads that lost a resistant verdict in ticket 01, 11 now carry the warning.** Only 22
of the 29 were ever eligible: 7 are of genes the warning does not cover (erm(41) x3, rrl x2,
rrs Mtb x1, rpoB RRDR x1), none of which is a WHO-catalogue CDS gene. So **11 of 22 eligible reads
(50 %) now say why they went silent**, and the split is by gene: katG 6 of 6 and ethA 3 of 5 are
explained, pncA only 2 of 9.

The other 11 are silent for a reason the warning is right not to give, and the pncA class is worth
recording because it is a finding of its own. Seven of them sit at exactly `sites_read = (189, 191)`
- and so do 72 pncA reads in all, 55 of which have no verdict and no warning. They are all reads
whose alignment covers reference 0..596 of pncA's 611-base called region, two listed sites short:
`c.546` (codon 183) and `c.560`. Neither carries a resistance grade - the catalogue lists
`p.Val183Leu` as "Uncertain significance" and `c.560G>A` as "Not assoc w R - Interim" - so the
warning correctly says nothing. What produces the silence is that **`is_susceptible_pnca` requires
all 191 listed sites, while the warning names only the graded ones**: a pncA read can be two
clinically meaningless sites short of a susceptible verdict and have nothing to report. No
resistance mutation is being missed on those 55 reads; they simply give no verdict where they could
give "susceptible". That is a follow-up (relax the pncA verdict to the graded sites), not a defect
in this work, and it is the single largest remaining source of silent catalogue-gene reads: 157 of
the 456 have no verdict, no warning and are not poor reads.
