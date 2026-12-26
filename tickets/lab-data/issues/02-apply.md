# Remove lab numbers from the current files

Status: ready-for-agent
Priority: high
Blocked by: 01

## Problem

Tracked files name samples by lab number. `lab-data/01` decided that no lab number is public. This
ticket covers the current files only; the history is `lab-data/03`.

## Done when

- [ ] `docs/LAB_COMPARISON.md`, `docs/LAB_MISMATCHES.md` and `docs/CASE_*.md` are copied to the private
      folder (path in `CLAUDE.local.md`), the copies are checked, and the files are removed from git.
- [ ] Every real lab number in the other tracked files (docs, code, tests, `justfile`, comments in
      data files, file names) is replaced by an invented one of the same format, the same one
      wherever tests rely on it. If it is unclear whether a number is real, it is replaced.
- [ ] No list that maps real to invented numbers is in the repository.
- [ ] Links and references to the moved documents are removed or reworded, including those in
      `CLAUDE.md`, `docs/`, `res/sequences/sequences.toml`, `batch.rs` and `tickets/lab-comparison/`.
- [ ] A search of all tracked files and file names finds no real lab number, including numbers
      written with a prefix, a suffix or separators.
- [ ] `just test` and `just board` pass.
