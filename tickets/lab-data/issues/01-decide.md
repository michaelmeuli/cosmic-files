# Decide what may be public

Status: done
Priority: high

## Problem

The repository is public and names samples by lab number, in places together with the diagnosis.
Tracked files with such numbers on 2026-12-26 (matching lines):

- Docs: LAB_COMPARISON (89), LAB_MISMATCHES (59), FILENAME_PARSING (8), PRIMERS (5), CASE (2, also in its
  file name), REPORTS, RESISTANCE and SEQUENCING_INTERNALS (1 each).
- Code, mostly tests: `ab1_filename.rs` (83), `sample_summary.rs` (29) and ten others, plus the
  `justfile`. Some of these may be invented numbers.

## Decide

- [x] May a lab number be public, alone or with a diagnosis? Ask whoever is responsible for data
      protection at the lab.
- [x] Which files move to the private folder, and which get invented numbers?
- [x] Does the git history have to be cleaned too? That means a rewrite and a force push, and copies
      made earlier (forks, caches) stay.

## Comments

2026-12-26: Decided by the maintainer. The lab's data protection has not confirmed it yet.
- Lab numbers: not public, alone or with a diagnosis.
- Files: LAB_COMPARISON, LAB_MISMATCHES and CASE move to the private folder. Tests, the other docs
  and the justfile get invented numbers.
- History: rewrite and force push (`lab-data/03`). Existing forks and caches are accepted as out of
  reach.
- Still open for data protection: does it agree, and do the numbers already published need any
  further step?
