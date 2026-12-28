# docs/sops.tsv indexes every SOP the repository follows

Status: ready-for-agent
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

- [ ] Every distinct `source_file` of `primers.tsv` is a row's `path`.
- [ ] Every SOP 01 found is a row, including NZM 10 (rpoB for *M. marinum*), which
  `tb-refs/data/PRIMERS.md` names but `primers.tsv` does not.
- [ ] A test or `tb-refs` check fails if a `primers.tsv` `source_file` is not in the index.
- [ ] [docs/PAPERS.md](../../../docs/PAPERS.md) and the documentation index point at the file.

## Answer
