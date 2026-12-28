# A M. fortuitum group sample reads M. senegalense on rpoB and the complex on 16S

Status: ready-for-agent
Priority: high
Blocked by: read-trimming/01, read-trimming/02, read-trimming/03, read-trimming/04

## Problem

One sample of the comparison set, which the laboratory reported as the *M. fortuitum* group, is
called wrongly on both of its usable reads (sample and reads: see the private notes,
`lab-comparison-04.md`, folder: `CLAUDE.local.md`):

- **rpoB** (2573f): the app calls *M. farcinogenes* at 98.61 % (GTDB *M. fortuitum* at 96.94 %).
  It should be ***M. senegalense***. The laboratory's BLAST places *M. senegalense* and
  *M. farcinogenes* one mismatch apart over ~685 bases (99.9 % each).
- **16S** (Mbak14, culture): the app calls "*Mycobacterium* sp." at 99.77 % (GTDB
  *M. houstonense*, also 99.77 %). It should be the ***M. fortuitum* complex**. The laboratory
  reads it as the *M. fortuitum* group at 100 %.

The sample summary therefore contradicts the laboratory, and it will keep doing so after both reads
are fixed unless *M. senegalense* shares a taxon with the *M. fortuitum* complex.

What is known already (`LAB_COMPARISON.md` §7.2 and §7.7, private folder):

- The NCBI *M. farcinogenes* rpoB in the pool is `AY262742.1`, a complete cds of strain 3753,
  added because BLAST ranked it first. The type strain has only a 398 bp partial (AY544910), and the
  species' only genome (NZ_CP080510.1) reads such reads 1.8 % worse than *M. fortuitum* does. Which
  *M. senegalense* rpoB records the pool holds, and why `AY262742.1` beats them on this read, is not
  yet known.
- NCBI places neither *M. farcinogenes* (taxid 1802) nor *M. senegalense* in subgenus
  *Mycolicibacterium*, so both are in no group of `tables/species_groups.tsv`. A tied ungrouped
  species counts as a taxon of its own (`batch::mycobacterial_call`), so a 16S tie spanning the
  *M. fortuitum* complex and either of them gives "*Mycobacterium* sp." This is the likely cause of
  the 16S call. §7.2 left the question of whether the curated table should re-adopt the
  farcinogenes–senegalense clade open. This ticket answers it for *M. senegalense* at least, since
  the expected 16S call needs it.
- Another sample (§7.10) reads 16S *M. syngnathidarum* against rpoB *M. senegalense* at 99.16 %
  and is discordant because neither has a subgenus. It will move too.

## Done when

- [ ] Both reads are re-run after the [read-trimming](../../read-trimming/epic.md) epic. If they
      already give the expected calls, record that, pin them in `golden_calls.txt` and close the
      ticket without the items below.
- [ ] `just lab-id-hits` on both reads is recorded in the private notes: the tied hits, their
      spans and which hit each call rests on.
- [ ] The cause of the rpoB call is stated: the pool's *M. senegalense* records (length, coverage
      of the 2573f/3337r read), the tie rule, `prefer_long_reference`, or the record `AY262742.1`
      itself.
- [ ] The rpoB read is called *M. senegalense*, without breaking the three samples §7.2 fixed with
      `AY262742.1` (still *M. farcinogenes* where the laboratory reports *M. fortuitum*), or the
      case is left open with what was found.
- [ ] The 16S read is called the *M. fortuitum* complex. If that takes a curated row in
      `tb-refs/data/species_groups.tsv` (an override, which needs the word "override" in its note),
      the note gives the reason, and the bundle is re-exported with `just refs export`.
- [ ] The sample summary for the sample is no longer discordant with the laboratory, and its entry
      in the private `LAB_MISMATCHES.md` is ticked.
- [ ] `just lab-id-test` before and after says what else moved (at least the §7.10 sample), and a
      `golden_calls.txt` case pins each changed call. `ANALYSIS_VERSION` is bumped if the calls
      change by rule and not only by reference data.

## Comments

2026-12-28: Opened at the user's request. The user gave the expected calls: rpoB *M. senegalense*,
16S *M. fortuitum* complex. `just lab-id-hits` could not be run on this machine, since the test
data folder is missing.

2026-12-28: Blocked by the read-trimming epic, at the user's request. Its new read extent and the
removal of alignment end trimming change the spans and identities that decide both calls, so the
problem may already be solved.
