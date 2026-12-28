# docs/sops.tsv indexes every SOP the repository follows

Status: done
Priority: normal
Type: task
Blocked by: 01

## Question

Build the index the revision check and the content comparisons work from.

`docs/sops.tsv`, one row per SOP: `protocol` (e.g. `32.43604`; for NZM protocols outside the AHB
their own number), `revision`, `path` (relative to `X:\Diagnostik\Arbeitshandbuecher`), `title`,
`family` (the assay family whose comparison ticket covers it), `followed_by` (documents and modules).
Rows come from `primers.tsv`'s `source_file` column and from 01's answer. No quoted SOP text.

## Done when

- [x] Every distinct `source_file` of `primers.tsv` is a row's `path`.
- [x] Every SOP 01 found is a row, including NZM 10 (rpoB for *M. marinum*), which
  `tb-refs/data/PRIMERS.md` names but `primers.tsv` does not.
- [x] A test or `tb-refs` check fails if a `primers.tsv` `source_file` is not in the index.
- [x] [docs/PAPERS.md](../../../docs/PAPERS.md) and the documentation index point at the file.

## Answer

[`docs/sops.tsv`](../../../docs/sops.tsv), 54 rows, ordered by protocol (the handbook's `32.…`
ascending, then `NZM <n>`, then the one NZM protocol with no number). Columns as the question asks:
`protocol`, `revision`, `path`, `title`, `family`, `followed_by`.

Where the rows come from:

- **38** are the distinct `source_file` values of `primers.tsv` (25 chapters of the molecular
  handbook, 13 research protocols outside it). Path, protocol and revision were taken from the
  table, not retyped, so the two agree byte for byte.
- **16** are from [01](01-uncited-sops.md): its 15 uncited SOPs and NZM 10.

`revision` is the number the file name carries (`32.43604-2-…` → 2, `ahb_32-50103-15_…` → 15), and
`-` where there is none: every `NZM <n>` protocol, and `32.54007`, whose name has no revision field
at all (`ahb_32-54007_Bioline TB Ag MPT64.docx`, separated by `_` instead of `-`). `title` is the
document's own name — the descriptive part of the file name for the primer SOPs, the title 01 read
from the document for the other 15. German as the lab writes it, so a title can be searched for on
the share. `path` uses forward slashes, as `primers.tsv` does; `just sop-check` (03) joins it to the
`X:` root.

`family` is one of six, one per comparison ticket, and the test pins the vocabulary:
`mtbc-resistance` (19 rows, 05), `nzm-protocols` (13, 08), `identification-algorithm` (10, 09),
`identification` (6, 06), `ntm-resistance` (3, 07), `lab-numbers` (3, 10), so `family` is the
index's answer to "which session checks this SOP". Every protocol a comparison ticket lists is in
that ticket's family. Three SOPs went the other way — in a family whose ticket had not listed them,
because 01 found them after the comparison tickets were written — and each ticket now names its own:
NZM 10 in [08](08-compare-nzm-protocols.md), and GenoType MTBC 32.43502 and MPT64 32.54007 in
[09](09-compare-identification-algorithm.md), both of which settle the complex outside sequencing
and belong with the algorithm they feed.

`followed_by` names the modules and documents a comparison has to read, which is not the same as the
files that cite the protocol number: `tb-sequencing/src/rrs.rs` implements 32.43304 without naming
it, and generated files (`tb-refs/data/PRIMERS.md`, the golden `primer_check.tsv`) are left out
although they carry the number. Eight SOPs have no module at all (32.43606 ITS, 32.43608 ethR,
32.43614 thyA, 32.43617 rplC and most NZM protocols): their comparison is the primer table only,
which [08](08-compare-nzm-protocols.md) already expects.

The check is `tb-refs/tests/sops.rs`, four tests, in `tb-refs` because the table it has to agree
with is that crate's input and CI already runs `cargo test -p tb-refs` (it is not in `just test`):

- `every_primer_source_file_is_indexed` — the box above, naming each missing file, and that the row
  carries the same `protocol` as `primers.tsv` does for that file.
- `protocol_and_revision_match_the_file_name` — a mistyped revision would make `sop-check` report a
  new revision that does not exist; this is what 03 relies on.
- `every_row_has_a_known_family_and_a_follower` — known family, non-empty `followed_by`.
- `every_path_is_written_once_with_forward_slashes` — no file indexed twice, and paths written as
  `primers.tsv` writes them, so `sop-check` can join them to the `X:` root.

Each was checked to fail on a perturbed copy of the index (a dropped pncA row, a protocol renumbered,
a revision typed 3 for 2, a family misspelled), so none of them passes vacuously.

### Left out, and why

- **NZM 7, 12 and 6** (01, same paragraph as NZM 10): no module and no document follows them, so
  they would be rows with an empty `followed_by` and no family. Like NZM 10 they are named in the
  generated `tb-refs/data/PRIMERS.md`, in its table of research protocols in which the script found
  no primer sequence — together with NZM 8, 11, 15 (RAPD), 17, 23 and 25, which 01 does not mention
  and which nothing follows either. Being named in that table is not being followed: what puts
  NZM 10 in the index is `rpob_region` in `ab1_filename.rs`, which gives *M. marinum* rpoB reads no
  region. If a comparison later wants the whole research folder, that is a ticket of its own.
- **32.56007** (line probe assay report texts), **32.43624** (GeneXpert MTB/XDR cartridge) and
  **32.54202** (photochromogenicity): 01 lists them under "Related, not followed" — the app names
  the last two as next steps but follows neither.
- **32.50107** (*Dokumentation*, the `/N` revision numbering) is the one real gap: 03 depends on its
  rule, but 01 recorded its revision (5) without a path, and a row needs one. Noted in
  [03](03-sop-check.md); its path has to be picked up on the lab PC.

### Where NZM 10 is named

01 is right that `tb-refs/data/PRIMERS.md` names it: not in the primer table — the 38 protocols
there are the 38 of `primers.tsv` — but in its "Research protocols without a primer sequence" table,
as `10-rpoB für M. marinum.doc`, with no primer named. Its `followed_by` is the module that acts on
those reads, `rpob_region` in `ab1_filename.rs`, which gives *M. marinum* rpoB reads no region, and
`FILENAME_PARSING.md`.
