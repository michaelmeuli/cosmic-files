# M. farcinogenes joins the M. fortuitum complex

Status: ready-for-agent
Priority: high

## Problem

A 16S read (Mbak14, culture) of a sample the laboratory reports as the *M. fortuitum* group is called
"*Mycobacterium* sp." at 99.88 % (GTDB *M. houstonense*, also 99.88 %). It should be the
***M. fortuitum* complex** (sample, read and hit list: see the private notes,
`lab-comparison-05.md`, folder: `CLAUDE.local.md`).

Five NCBI hits tie at the top over the same 868 reference bases: two *M. houstonense*, two
*M. farcinogenes* and one *M. senegalense*. *M. houstonense* and *M. senegalense* are in the
*M. fortuitum* complex of `tables/species_groups.tsv` (NCBI subgenus *Mycolicibacterium*).
***M. farcinogenes* is the only tied species in no group**: NCBI does not place taxid 1802 in the
subgenus. A tied species in no group counts as a taxon of its own (`batch::mycobacterial_call`), so
the tie spans the complex and an ungrouped species, and the read gives "*Mycobacterium* sp."

*M. farcinogenes* belongs to the *M. fortuitum* group (the farcinogenes–senegalense clade), so the
fix is a curated override row in `tb-refs/data/species_groups.tsv`, not a change to the tie rule,
which applies to every gene.

This was the 16S half of [04](04-fortuitum-senegalense.md); it is split off because it does not
depend on the rpoB question.

## Done when

- [ ] `tb-refs/data/species_groups.tsv` has a row putting *M. farcinogenes* in the *M. fortuitum*
      complex, its note containing "override" and giving the reason with a source.
- [ ] The bundle is re-exported with `just refs export` (after `--dry-run`), not edited by hand.
- [ ] The read is called "M. fortuitum complex".
- [ ] `just lab-id-test` before and after says what else moved, at least the three *M. farcinogenes*
      rpoB samples of `LAB_COMPARISON.md` §7.2 (private folder), and the moves are recorded in the
      private notes.
- [ ] A `golden_calls.txt` case pins the call. `ANALYSIS_VERSION` stays (a reference-data change,
      covered by `REF_FINGERPRINT`), unless a rule had to change too.

## Comments

2026-12-30: Opened at the user's request, from the hit list of version 96.
