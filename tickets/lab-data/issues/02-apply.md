# Remove lab numbers from the current files

Status: done
Priority: high
Blocked by: 01

## Problem

Tracked files name samples by lab number. `lab-data/01` decided that no lab number is public. This
ticket covers the current files only; the history is `lab-data/03`.

## Done when

- [x] `docs/LAB_COMPARISON.md`, `docs/LAB_MISMATCHES.md` and `docs/CASE_*.md` are copied to the private
      folder (path in `CLAUDE.local.md`), the copies are checked, and the files are removed from git.
- [x] Every real lab number in the other tracked files (docs, code, tests, `justfile`, comments in
      data files, file names) is replaced by an invented one of the same format, the same one
      wherever tests rely on it. If it is unclear whether a number is real, it is replaced.
- [x] No list that maps real to invented numbers is in the repository.
- [x] Links and references to the moved documents are removed or reworded, including those in
      `CLAUDE.md`, `docs/`, `res/sequences/sequences.toml`, `batch.rs` and `tickets/lab-comparison/`.
- [x] A search of all tracked files and file names finds no real lab number, including numbers
      written with a prefix, a suffix or separators.
- [x] `just test` and `just board` pass.

## Comments

2026-12-26: Invented numbers keep the year and have a counter from 900001, above every range the lab
uses. Comments that cited a sample as evidence no longer give a number. Numbers in ntm-db (a DOI) and in
the golden files (NCBI names) are not lab numbers and stay. Run dates, times and wells in the example
file names are unchanged. See the private notes for `lab-data/03`.
