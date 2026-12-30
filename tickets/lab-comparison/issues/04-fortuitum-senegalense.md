# A M. fortuitum group sample reads M. senegalense on rpoB

Status: ready-for-agent
Priority: high
Blocked by: 05

## Problem

One sample of the comparison set, which the laboratory reported as the *M. fortuitum* group, is
called wrongly on both of its usable reads (sample and reads: see the private notes,
`lab-comparison-04.md`, folder: `CLAUDE.local.md`):

- **rpoB** (2573f): the app calls *M. farcinogenes* at 98.61 % (GTDB *M. fortuitum* at 96.94 %).
  It should be ***M. senegalense***. The laboratory's BLAST places *M. senegalense* and
  *M. farcinogenes* one mismatch apart over ~685 bases (99.9 % each).
- **16S** (Mbak14, culture): "*Mycobacterium* sp." where it should be the *M. fortuitum* complex.
  This read is now [05](05-farcinogenes-fortuitum-complex.md).

The sample summary therefore contradicts the laboratory. *M. senegalense* is in the
*M. fortuitum* complex, so an rpoB *M. senegalense* call agrees with the 16S complex call once 05
has fixed that read.

What is known already (`LAB_COMPARISON.md` §7.2 and §7.7, private folder):

- The NCBI *M. farcinogenes* rpoB in the pool is `AY262742.1`, a complete cds of strain 3753,
  added because BLAST ranked it first. The type strain has only a 398 bp partial (AY544910), and the
  species' only genome (NZ_CP080510.1) reads such reads 1.8 % worse than *M. fortuitum* does. Which
  *M. senegalense* rpoB records the pool holds, and why `AY262742.1` beats them on this read, is not
  yet known.
- NCBI does not place *M. farcinogenes* (taxid 1802) in subgenus *Mycolicibacterium*, but it does
  place *M. senegalense* there (see the comment of 2026-12-30). Ticket 05 adds *M. farcinogenes* to
  the complex by an override row, which answers §7.2's open question of re-adopting the
  farcinogenes–senegalense clade.
- Another sample (§7.10) reads 16S *M. syngnathidarum* against rpoB *M. senegalense* at 99.16 %
  and is discordant. *M. senegalense* is in the complex already; *M. syngnathidarum* is in no group,
  so 05 does not move it.

## Done when

- [ ] The rpoB read is re-run after [05](05-farcinogenes-fortuitum-complex.md). If it already
      gives *M. senegalense*, record that, pin it in `golden_calls.txt` and close the ticket without
      the items below.
- [ ] `just lab-id-hits` on the rpoB read is recorded in the private notes: the tied hits, their
      spans and which hit the call rests on.
- [ ] The cause of the rpoB call is stated: the pool's *M. senegalense* records (length, coverage
      of the 2573f/3337r read), the tie rule, `prefer_long_reference`, or the record `AY262742.1`
      itself.
- [ ] The rpoB read is called *M. senegalense*, without breaking the three samples §7.2 fixed with
      `AY262742.1` (still *M. farcinogenes* where the laboratory reports *M. fortuitum*), or the
      case is left open with what was found.
- [ ] The sample summary for the sample is no longer discordant with the laboratory, and its entry
      in the private `LAB_MISMATCHES.md` is ticked.
- [ ] `just lab-id-test` before and after says what else moved, and a
      `golden_calls.txt` case pins each changed call. `ANALYSIS_VERSION` is bumped if the calls
      change by rule and not only by reference data.

## Comments

2026-12-28: Opened at the user's request. The user gave the expected calls: rpoB *M. senegalense*,
16S *M. fortuitum* complex. `just lab-id-hits` could not be run on this machine, since the test
data folder is missing.

2026-12-28: Blocked by the read-trimming epic, at the user's request. Its new read extent and the
removal of alignment end trimming change the spans and identities that decide both calls, so the
problem may already be solved.

2026-12-30: Narrowed to the rpoB read at the user's request. The 16S read is now
[05](05-farcinogenes-fortuitum-complex.md), which blocks this ticket in place of the read-trimming
tickets (01 and 02 are done). On version 96 that read still gives "*Mycobacterium* sp."; five NCBI
hits tie over 868 bases: *M. houstonense*, *M. farcinogenes* and *M. senegalense*. The bundle's
`species_groups.tsv` lists *M. senegalense* (taxid 1796) in subgenus *Mycolicibacterium*, so the
claim above that it is in no group was wrong: *M. farcinogenes* is the only ungrouped species of the
tie.
