# Say when a catalogue site was cut off, instead of dropping the verdict silently

Status: ready-for-agent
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

- [ ] pncA records the sites it read, in the shape the other ten catalogue genes use.
- [ ] A gene with no verdict and a graded catalogue site outside the usable extent but inside the
      amplicon carries the new warning, and only then. A gene that still has a verdict does not, and
      neither does a read whose cut sites are ungraded.
- [ ] The warning appears in `warnings_in` after `NotMtbc` and `MixedTrace`, in the CSV `warning`
      column, as a sample-summary flag, and in the preview under the gene's heading.
- [ ] The per-gene note names the sites, in the per-read report and in the alignment PDF.
- [ ] The texts are Fluent entries (`call-*` / `summary-*`), and the CSV keeps English
      (`Lang::english()`), as the other warnings do.
- [ ] `ANALYSIS_VERSION` bumped: the warning and pncA's `sites_read` are both stored in the record.
- [ ] Counted on the lab set: how many reads carry the warning, and whether the 29 reads that lost a
      resistant verdict are among them.

## Comments

2026-12-28: Opened from the grilling of ticket 01, after its before/after measurement. Deliberately
**not** blocked by ticket 02: the usable extent is what 02 leaves alone — 02 removes alignment
trimming, which is reference-side — so this work does not wait on it, unlike tickets 03, 04 and 05.
How many sites fall in the tail will change when 02 lands; whether the note is correct will not.

Priority high rather than normal because a resistance verdict that disappears without a reason is a
worse failure than the span bookkeeping of 03 and 04, which costs species specificity on reads
nobody is treating a patient from.
