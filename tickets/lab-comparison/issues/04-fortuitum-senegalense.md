# An rpoB read of the senegalense–farcinogenes lineage gives the M. fortuitum complex

Status: in-progress
Priority: high

## Problem

One sample of the comparison set, which the laboratory reports as the *M. fortuitum* group, has an
rpoB read (2573f) that the app calls *M. farcinogenes* at 99.72 % (2/704). The laboratory's BLAST
found *M. senegalense* 1/685 and *M. farcinogenes* 1/684 and reported the *M. fortuitum* group, since
the two cannot be told apart. The app should say the same: **"M. fortuitum complex"** (sample,
read and hit lists: see the private notes, `lab-comparison-04.md`, folder: `CLAUDE.local.md`).

Its 16S read gives the complex since [05](05-farcinogenes-fortuitum-complex.md), so the sample
summary is *M. farcinogenes*, counted as `app_more_specific`. With an rpoB complex call the
summary is the complex, as the laboratory reports.

Why the app names *M. farcinogenes* (2026-12-31):

- NCBI's rpoB records of the clade fall into two sequence groups that do not follow the species
  names. Group A, which the read belongs to: **KU240545.1** (*M. senegalense* strain P 64, 685 bp)
  and **KY947149.1** (*M. farcinogenes* strain NTM 410, 684 bp), identical over 684 bases;
  `AY262742.1` (*M. farcinogenes* strain 3753, complete cds) 1 difference from both; `AY262738.1`
  (*M. senegalense* CIP 104941, complete cds) 4. Group B: the *M. senegalense* type strain ATCC 35796
  (`JF706631.1`, `AY684056.1`), the GTDB *M. senegalense* representative and *M. conceptionense*
  CIP 108544, 0–3 differences among themselves. The groups are 21–26 differences apart, more
  than *M. fortuitum* and *M. houstonense* (7/761, the closest GTDB pair of the complex).
- The pool holds `AY262742.1` from group A, but its only *M. senegalense* records are from group B,
  22 differences from the read. So *M. farcinogenes* wins by pool composition, not by the
  sequence.
- The two records the laboratory's BLAST found are KU240545.1 and KY947149.1. Added to the NCBI
  rpoB pool, they should give the read 1/685 and 1/684 (99.85 % each), a tie of two species of
  the complex, which `batch::mycobacterial_call` names "M. fortuitum complex". `AY262742.1` at
  2/704 stays outside the tie (more than half a mismatch behind), and `prefer_long_reference`
  does not promote it: it compares the reference bases covered (704 against 685, more than
  80 %), not the record lengths.

Neither record is type material, and which name is right for group A is open (the
*M. senegalense* type strain is in group B, and the *M. farcinogenes* genome NZ_CP080510.1 reads
such reads 1.8 % worse than *M. fortuitum*, §7.7). That is the reason to add one record of each
name: rpoB cannot separate them here, so the call should not pick one.

At risk: the three samples of `LAB_COMPARISON.md` §7.2 (private folder) that match the
laboratory's *M. farcinogenes* through `AY262742.1`. If their reads also tie with the new records,
they become "M. fortuitum complex" (`app_less_specific`).

## Done when

- [ ] KU240545.1 and KY947149.1 are `[[append]]` entries for `myco_rpob.fasta` in
      `res/sequences/sequences.toml`, with a comment giving the reason: the laboratory's BLAST
      hits, one record of each name of a lineage rpoB cannot separate. `references.lock` is
      updated.
- [ ] The rpoB read is called "M. fortuitum complex" (NCBI), shown with `just lab-id-hits`: the
      two new records tie, `AY262742.1` is outside the tie. Recorded in the private notes.
- [ ] The sample summary for the sample is "M. fortuitum complex", a `match` with the
      laboratory, and its entry in the private `LAB_MISMATCHES.md` is ticked.
- [ ] `just lab-id-test` before and after says what else moved, in the private notes, at least
      the three §7.2 samples and the *M. senegalense* samples (§7.10 and the one now
      `app_more_specific` with *M. senegalense*). If the §7.2 samples drop to `app_less_specific`,
      that is recorded and accepted as the same call the laboratory makes for this lineage, or the
      ticket is left open with the question for the user.
- [ ] A `golden_calls.txt` case pins the complex call. `ANALYSIS_VERSION` stays (a reference-data
      change, covered by `REF_FINGERPRINT`), unless a rule had to change too.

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

2026-12-31: Unblocked: 05 is done. Its `just lab-id-test` run moved this sample from `mismatch` to
`app_more_specific`: the 16S read is now the *M. fortuitum* complex, the rpoB read is still
*M. farcinogenes*, and so is the summary. The rpoB read therefore does not already give
*M. senegalense*, and the remaining items stand. The test data folder is present again, so
`just lab-id-hits` can be run on the rpoB read.

2026-12-31: Rewritten at the user's request: the ticket now asks for "M. fortuitum complex" on
the rpoB read, so the app and the laboratory agree, instead of *M. senegalense*. It adds the
laboratory's two BLAST hits, KU240545.1 and KY947149.1, to the pool. The hit lists and the local
alignments against every NCBI *M. senegalense* and *M. farcinogenes* rpoB record are in the
private notes. The earlier items (re-run after 05, record the hits, state the cause) are answered
by them and the Problem section.
