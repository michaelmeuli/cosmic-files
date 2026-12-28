# just sop-check reports SOPs that changed revision or went away

Status: ready-for-human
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
- [x] It fails, naming the row, on a missing file and on a newer revision (tested on a temp tree).
- [x] The recipe is listed with the other commands in `CLAUDE.md` and the developer docs.

## Answer

`just sop-check` compiles `scripts/sop_check.rs` with plain `rustc` and runs it, like `just board`:
no dependencies, no cargo build, and its own tests under `just sop-check-test`, which `just test`
does not include. The root comes from `TB_SOP_DIR`, defaulting to
`X:\Diagnostik\Arbeitshandbuecher`; an unreachable root is reported and nothing is checked, so a run
off a lab PC never passes by finding nothing.

### What it reports

One line per row that no longer matches the share, and exit code 1:

- `<protocol>: the index has revision <n>, the share has <m> (<file>)` — a document naming the same
  protocol with a higher revision sits in the row's folder.
- `<protocol>: <path> is no longer on the share` — the document is gone and nothing newer explains
  it.
- `<protocol>: the folder <folder> is gone` — the folder itself cannot be read, so the handbook was
  reorganised rather than revised.

A clean run prints `docs/sops.tsv: 55 SOPs, every one current in <root>`.

The newer revision is reported **instead of** the absence, not beside it: a new revision moves its
predecessor to `Archiv\`, so one event would otherwise produce two lines, and the second would be
the less informative one. A lower revision beside the row (an old copy not yet archived) is not
reported.

### What it checks of 32.50107 and what it cannot

32.50107 (*Dokumentation*) is the SOP that sets how the lab numbers revisions; the Question records
the rule, and it is also in the private SOP notes. The recipe reads the file name's `-N` suffix
alone, since what the document itself carries is inside it, and no recipe here opens a document.
That is enough, because
`tb-refs/tests/sops.rs` already holds each row's `revision` to the revision its `path` carries, so
the two together cover the chain: the index agrees with the file name (in CI) and the file name
agrees with the share (locally). A document whose footer says `/6` while its name still says `-5-`
is invisible to both, and would show up only in the content comparison of its family.

Rows whose `revision` is `-` carry no revision in the file name — the thirteen `NZM <n>` research
protocols and `32.54007` — so only their existence is checked, as the question says. The revision
rule is the one `tb-refs/tests/sops.rs` uses: an optional `ahb_` prefix, the protocol number dotted
(`32.43604-2-…`) or dashed (`ahb_32-43604-2_…`), then the digits after `-`. It is written out twice,
once per suite, because a standalone `rustc` script cannot import the crate's; what keeps the two
honest is that each runs over all 55 real file names in its own suite, so a disagreement about a name
the index actually holds fails one of them.

### 32.50107 is now in the index

It is the row 02 left out for want of a path:

| protocol | revision | path | family |
|---|---|---|---|
| 32.50107 | 5 | `Mykobakteriologie Arbeitshandbuch/I Allgemeines_Algorithmen/ahb_32-50107-5_dokumentation.docx` | `lab-numbers` |

Revision 5, as 01 recorded. The path came from a copy of the share on the development machine, not
from a lab PC. `followed_by` is `scripts/sop_check.rs; tb-refs/tests/sops.rs; docs/JUSTFILE.md`:
this SOP is followed by the revision check itself, which is why it belongs in an index of SOPs the
repository follows even though no analysis code reads it. The index is now 55 rows; the family
counts are unchanged except `lab-numbers`, 3 → 4.

### How it was checked

- Against a copy of `X:\Diagnostik\Arbeitshandbuecher` on the development machine: **55 SOPs, every
  one current**, exit 0. The copy is the same tree, but the `X:` default itself is exercised only on
  a lab PC — the first run there is still worth doing, and will fail loudly if the drive is mapped
  elsewhere.
- Against a temp tree built from the index with one document deleted (32.43616 pncA), one renamed to
  revision 3 (32.43604) and one folder renamed (`II Organisation`): all three lines, exit 1, each
  naming its row.
- `just sop-check-test`: three tests, each against a real temp tree, no mocks — a row whose document
  is gone, a row superseded by a newer revision (which must *not* also be called gone), and the
  committed index against a share that holds exactly what it names. The last is the lab-PC pass in
  miniature; it goes red when the revision comparison is off by one (checked with `>=`).

### Documented

`CLAUDE.md` (commands), `docs/JUSTFILE.md` §Lab SOPs (both recipes, `TB_SOP_DIR`, what revision `-`
means), and pointers from `docs/README.md` and `docs/PAPERS.md`, which already named the index.

### Left open

**The ticket stays `ready-for-human` for one command.** Everything here is built, documented and
checked, but the first box asks for a pass *on the lab PC*, and a copy of the share is not that: the
`X:` default itself has never resolved. Run `just sop-check` there once, tick the box and close the
ticket; if it fails, the drive is mapped somewhere other than `X:\Diagnostik\Arbeitshandbuecher` and
`DEFAULT_ROOT` needs the real path.

The question's "Check that the file-name suffix follows it" is answered only as far as a file name
can answer it, as above. Whether anything here should open the documents to read what they say about
themselves is now the map's question, not this ticket's.

The map's open question — whether `sop-check` should also compare each document's modification date,
to catch a revision edited without a new number — is untouched. It would need a date column in the
index, which the share's own timestamps (copied, synced, touched) make unreliable; the content
comparisons are the better place to notice it.
