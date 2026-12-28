# just sop-check reports SOPs that changed revision or went away

Status: ready-for-agent
Priority: normal
Type: task
Blocked by: 02

## Question

Add `just sop-check`: for every row of `docs/sops.tsv`, check that `path` still exists under
`X:\Diagnostik\Arbeitshandbuecher` and that no newer revision of the same protocol sits beside it
(`32.43604-2-…` superseded by `32.43604-3-…`). It fails on either, naming the row, and otherwise
prints that the index is current. Root overridable by an environment variable, like
`TB_SSH_HOST` for `just tbdb-check`.

How the lab numbers revisions is set by 32.50107 (*Dokumentation*; see [01](01-uncited-sops.md)):
`/N` in the footer with a new release date. Check that the file-name suffix follows it. 32.50107 is
itself the one SOP missing from the index: 01 recorded its revision (5) but no path, and a row needs
one ([02](02-sop-index.md)). Pick its path up on the lab PC and add the row, family `lab-numbers`.

The index already guarantees what the recipe parses: `tb-refs/tests/sops.rs` checks that every row's
`revision` is the one its `path` carries, so a mismatch the recipe reports is the share's, not a
typo. Rows with revision `-` (every `NZM <n>` protocol and 32.54007) have no revision in the file
name, so only their existence can be checked.

It reaches the `X:` drive, so it is a local recipe like `just tbdb-check`: not in `just test`, not
in CI.

## Done when

- [ ] `just sop-check` passes on the lab PC against the index as committed.
- [ ] It fails, naming the row, on a missing file and on a newer revision (tested on a temp tree).
- [ ] The recipe is listed with the other commands in `CLAUDE.md` and the developer docs.

## Answer
