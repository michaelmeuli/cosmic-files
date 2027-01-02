# A refining read identifies only within the group its gene refines

Status: ready-for-agent
Priority: high

## Problem

`sample_summary::is_refining` is a property of the **gene**, not of the group the gene refines. Any
NTM rpoB, hsp65, erm(41) or 16S 3'-end read in a culture unit therefore does two things regardless
of what the unit's 16S says:

1. it widens the 16S species call to its group (`resolve_unit`, `widened`), costing specificity; and
2. its own taxon is intersected with the rest, so an off-target read makes the sample
   `app_discordant`, or — once the 16S call has been widened — can narrow the sample to an organism
   no 16S read ever named.

The laboratory's algorithm (AHB 32.50103, *Algorithmus Identifizierung von positiven Kulturen*)
does not work that way. Each refining assay is ordered for one 16S outcome and answers only for it:

| 16S result | refining step |
| --- | --- |
| *M. chelonae* / *M. abscessus* complex | rpoB (then erm(41)) |
| *M. fortuitum* group | rpoB |
| *M. kansasii* / *M. gastri* | hsp65 + photochromogenicity |
| *M. marinum* / *M. ulcerans* | 16S 3' end + photochromogenicity |
| everything else, the MAC included | species identification from 16S alone |

So an hsp65 read naming a MAC species is not a refinement of anything: hsp65 is ordered only on a
*M. kansasii*/*gastri* 16S, and the MAC is identified from 16S directly. Such a read is evidence of
a contaminated reaction or a mix-up, which is what `not_mtbc` already says for the MTBC resistance
assays and what `identifying_assay` settled for the NTM 23S read
([06](06-mclr-23s-names-no-species.md)). Today it instead overrides or contradicts a clean 16S read.

The table above is **already in the code**, in `pending_steps`, read forwards: given a 16S group, it
names the refining gene the algorithm asks for next. The same table read backwards is the rule this
ticket needs, so the two must come from one place rather than be written twice.

A mismatch of exactly this shape is in the private notes (`lab-comparison-07.md`, folder:
`CLAUDE.local.md`): a clean 16S read names the *M. kansasii* complex over its full reference span,
two hsp65 reads of the same sample carry ~9 % mixed positions and match no species at all, and the
sample's outcome has been `app_discordant` and then `mismatch` — never the 16S answer the ordered
hsp65 workup implies the laboratory itself started from.

## Done when

- [ ] One table maps a species group to the gene that refines it, and both `pending_steps` and the
      refining rule read it; neither restates the mapping.
- [ ] A refining read whose call shares no taxon with the group its gene refines contributes no
      taxon to the unit's identification and does not widen the 16S call. The 16S call stands.
- [ ] Such a read is flagged, naming the gene, its call and the 16S group, in the wording of the
      existing contamination flags rather than of `summary-flag-genes-disagree`; it no longer makes
      the sample `discordant` on its own.
- [ ] A refining read **within** its group behaves exactly as it does now: it names the species, and
      the 16S call is widened to the group as before
      (`refining_gene_names_the_species_in_the_16s_group` still holds).
- [ ] A unit whose only reads are off-group refining reads is decided: either the 16S call alone, or
      no call, with the reason stated here.
- [ ] erm(41) keeps its own rule (it names the *M. abscessus* subspecies by alignment, and the
      erm(41)/rpoB discrepancy flag is unchanged).
- [ ] Reads of a gene that refines nothing — 16S itself, the MTBC resistance assays, the NTM 23S —
      are untouched.
- [ ] `ANALYSIS_VERSION` bumped with a history line.
- [ ] `just lab-id-test` run before and after; every sample that changes is listed in the private
      notes, the three gene pairs of the private `LAB_COMPARISON.md` §7.10 named explicitly.
- [ ] `docs/REPORTS.md` §7 step 2 and step 4, `CLAUDE.md` and `docs/SEQUENCING.md` state the scope
      rule, not "the refining gene names the species within the group".

## Comments

2027-01-02: Raised from the investigation of one of the open mismatches of
[01](01-check-samples.md). `high` because it can put a contaminant's species on a sample report in
place of a clean 16S call, which is a wrong species call.

The three gene pairs of the private `LAB_COMPARISON.md` §7.10 are the set to watch: in two of the
three a clean 16S read stands against a read of another gene carrying a mixed trace, and §7.10
already calls one of those "a contaminated rpoB PCR rather than a second mycobacterium" without the
code being able to act on it. The third is two clean reads and must not change. §7.10's closing paragraph declines to drop such a read automatically
because that "would also hide a real second organism in a mixed culture" — this ticket is narrower
than that and does not reopen it: an off-group refining read is still shown, still flagged, and
still in the report; it only stops *identifying*, exactly as the 23S read stopped in 06. A second
organism in a mixed culture shows up in the unit's 16S reads, which this ticket does not touch.
