# Documentation in step with the lab's SOPs

## Destination

`docs/sops.tsv` indexes every lab SOP the repository follows, cited or not, and `just sop-check`
reports when one of them has a newer revision or has gone. Every indexed SOP has been compared with
the documentation and code at a named revision, and every mismatch has a ticket of its own. The map
stops at the repository's boundary: changing an SOP is the lab's business.

## Notes

Domain: the lab's working manuals (*Arbeitshandbücher*) in `X:\Diagnostik\Arbeitshandbuecher`,
reachable only from lab PCs, and the parts of this fork that follow them: the primer table
[tb-refs/data/primers.tsv](../../tb-refs/data/primers.tsv) (`protocol`, `source_file`), the gene
modules, the filename rules, the sample summary. An SOP's file name carries its revision
(`32.43604-2-…`); superseded revisions move to `Archiv\`.

Authority, settled at charting:

- The SOP owns **procedure**: primers, amplicons, the positions an assay is meant to read, the steps
  of an algorithm. The WHO catalogue and the code own **resistance grading**.
- Every disagreement becomes a ticket; nothing is silently fixed on either side. A finding that the
  SOP itself is wrong is recorded, marked "raise with the lab", and closed once raised.

The repository is public. It carries an SOP's protocol number, revision, path with title, and its
primer sequences, nothing more. Text quoted from an SOP goes in the private folder (path in
`CLAUDE.local.md`) as `sop\<protocol>-<revision>.md`, one file per SOP revision, and the ticket says
"see the private SOP notes". Never open `Ablage Patientendaten`; read `Archiv\` only for revision
history. The SOPs are `.doc`/`.docx`; Word COM automation reads them (no pandoc on the lab PC).

Every session: consult `grilling` and `domain-modeling`; [GLOSSARY.md](../../GLOSSARY.md) holds the
settled terms. Related map: [Documentation that can be trusted](../docs-audit/map.md), which checks
the documentation against the code; this one checks it against the SOPs. `/wayfinder` conventions:
[docs/agents/issue-tracker.md](../../docs/agents/issue-tracker.md) §Wayfinding operations.

## Decisions so far

- Charting (2026-12-28): "in sync" means both a repeatable revision check and a content comparison
  per SOP; the SOP owns procedure, the catalogue owns grading, every mismatch is a ticket; SOPs the
  code follows without citing them are in scope; content comparisons go by assay family, one session
  each, with a per-SOP checklist inside. At charting all 38 SOP files cited in `primers.tsv` existed.
- Uncited SOPs (2026-12-28): 15 non-primer SOPs shape the code, chiefly the culture algorithm
  32.50103-15, SmartGene thresholds 32.46005-6 and lab-number ranges 32.45006-5; they form an
  "identification algorithm" and a "lab numbers and file names" group. See
  [01](issues/01-uncited-sops.md).
- SOP index (2026-12-28): [docs/sops.tsv](../../docs/sops.tsv) holds all 54 SOPs — the 38 of
  `primers.tsv` and 01's 16 — with the revision each file name carries and a `family` per
  comparison ticket, guarded by `tb-refs/tests/sops.rs`. The two groups 01 proposed became the
  families `identification-algorithm` and `lab-numbers`. 32.50107 (*Dokumentation*) is the one
  SOP still missing, for want of a path; 03 adds it. See [02](issues/02-sop-index.md).
- SOP check (2026-12-28): `just sop-check` (`scripts/sop_check.rs`, plain `rustc` like the board
  script, root from `TB_SOP_DIR`) holds the index against the share: a document that is gone, a
  newer revision beside it, or a renamed folder each fail it, naming the row, while a row with
  revision `-` is only checked for existence. 32.50107-5 (*Dokumentation*) is now indexed, so the
  index is complete at 55 rows. Together with `tb-refs/tests/sops.rs`, which holds each row's
  revision to its path, the chain is covered as far as the file name; a document renumbered inside
  without being renamed is left to the content comparisons. Checked against a copy of the share, not
  yet on a lab PC, so 03 waits on that one run. See [03](issues/03-sop-check.md).

## Not yet specified

- Whether `sop-check` should also compare each SOP's modification date with the one recorded in the
  index, in case a revision is edited without a new number.
- Whether anything here should open the documents to read what they say about their own revision.
  [03](issues/03-sop-check.md) checks file names only, so a document renumbered inside without being
  renamed passes it; reading more would mean Word automation in a check meant to be cheap.
- Whether the MTBC resistance family, 17 SOPs, fits one session once 04 has fixed the checklist, or
  splits by drug.

## Out of scope

- **Changing the SOPs.** Findings against an SOP are raised with the lab; its revision process is not
  tracked here.
