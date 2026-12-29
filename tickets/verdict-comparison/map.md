# Resistance verdicts checked against the laboratory's own

## Destination

A report-only **verdict comparison**, in the shape of `just lab-id-test`: for every sample and every
drug the laboratory's records cover, the app's verdict beside the laboratory's own sequencing
verdict, with outcome counts and a per-sample table. If the laboratory keeps no retrievable
per-sample sequencing verdict, the effort stops and the map records that finding.

## Notes

Domain: the *M. tuberculosis* complex resistance assays of the AB1 analysis — the fourteen genes of
[`Ab1Gene::is_mtbc_resistance_assay`](../../tb-sequencing/src/ab1_filename.rs), the WHO-catalogue
engine in `catalogue_cds.rs`, and the verdicts they produce. Vocabulary is
[GLOSSARY.md](../../GLOSSARY.md), decisions [docs/adr/](../../docs/adr).

This is the destination the documentation audit ruled out of scope: see
[docs-audit/map.md](../docs-audit/map.md) §Out of scope, "Closing the real-read validation gap".
No resistance call is checked against a real read with a known result; every gene test runs on
constructed reads. `just lab-id-test` does this for identification and nothing does for resistance.

Settled while charting: the axis is called a **verdict comparison**, not a check —
[GLOSSARY.md](../../GLOSSARY.md) reserves *check* for a test that passes or fails, and this report
never fails on a disagreement. The unit is **one row per sample per drug**, folding every gene that
bears on that drug into one answer.

Execution is in scope. The destination is a comparison that runs, so this map carries past the
decisions to the thing itself, rather than stopping at a spec.

Every session: consult `grilling` and `domain-modeling`. `/wayfinder` conventions for this tracker
are in [issue-tracker.md](../../docs/agents/issue-tracker.md) §Wayfinding operations.

No lab data in these tickets — counts and gene names only, never a lab number
([lab-data](../lab-data/epic.md), and the private notes folder named in `CLAUDE.local.md`).

Standing preference for this effort: a disagreement is a finding to investigate, not a test failure.
Report only, like `lab-id-test`, which fails only when nothing could be compared at all.

## Decisions so far

- Charting (2026-12-29): the destination is a working comparison in the `lab-id-test` shape, not a
  spec; the truth is the laboratory's **own sequencing verdict**, not the phenotypic DST in the
  strain-collection export, and if that verdict cannot be obtained **the effort stops** rather than
  falling back to phenotype; scope is the five drugs the export covers (PZA, INH, RMP, EMB, SM);
  the unit is per sample per drug; the term is *verdict comparison*; the thin susceptible side of
  the set is accepted and stated as a limit rather than fixed by gathering more reads.

## Not yet specified

- The report's shape — recipe name, module placement, columns, whether it shares the
  `lab-id-test` disk cache and scan. All of it follows from what the truth source turns out to
  look like, so none of it can be pinned before [01](issues/01-obtain-lab-verdicts.md) lands.
- How a read that **stopped short of the graded sites** should count. `catalogue_cds.rs` already
  warns `READ STOPPED SHORT` and names the sites outside the read's extent; whether such a read is
  excluded from the denominator, or is its own outcome, depends on whether the laboratory's verdict
  for it exists at all.
- Whether poor reads, and reads the contamination check flags `NotMtbc`, are excluded the way
  `lab-id-test` excludes them, or are reported as their own outcomes. The rrs Mtb reads surveyed
  while charting were poor more often than not, so this may decide whether that gene can be
  compared at all.
- Whether the comparison also belongs in `docs/EVIDENCE.md` as the real-read column that document
  currently leaves empty ([docs-audit](../docs-audit/map.md)), or stays a standalone report.

## Out of scope

- **Phenotypic DST as the truth.** The export's `MERKMALE` column holds phenotypic results
  (`PZA R`, `INH R high level`, `RMP R`, `SM R`, `EMB R`, and `RESI erfolgt` marking that testing
  happened). Comparing a single-amplicon genotype prediction against a whole-organism phenotype
  produces legitimate disagreement that says nothing about the app, so it was ruled out as this
  effort's truth. If no sequencing verdict is obtainable the effort stops instead.
- **Bedaquiline, clofazimine, linezolid, delamanid, the fluoroquinolones and the aminoglycosides**,
  and so the genes atpE, Rv0678, rrl Mtb, ddn, gyrA, tlyA and rrs Mtb. The export carries no BDQ,
  CFZ, LZD or DLM row at all, and one row each for MOX, CAP and AMK. Nothing can be compared for
  them from the laboratory's records, whatever the truth source turns out to be.
- **Widening the read corpus.** Outside pncA the set is single digits on both sides, because these
  assays are only ordered when resistance is already suspected. The report states the limit.
- **Two defects found while surveying**, neither on this route: three rrs Mtb reads whose file name
  carries a bare primer number and so dispatch to no gene at all, and the rrs Mtb poor-read rate,
  which looked high in a sample of four. Both belong in [mtbc-assays](../mtbc-assays/epic.md).
