# Pilot: SEQUENCING.md read against the code, and the procedure amended

Status: ready-for-human
Priority: normal
Type: task
Blocked by: 14

## Problem

[04](04-audit-procedure.md) wrote the audit procedure without having run it. `SEQUENCING.md` (101
lines) is the overview and touches every area, so it meets every kind of claim cheaply. The
procedure is amended once, from what this audit shows, before the other audits start.

## Done when

- [x] `docs/SEQUENCING.md` audited by [docs/agents/doc-audit.md](../../../docs/agents/doc-audit.md)
- [ ] The user has reviewed the audit
- [x] `docs/agents/doc-audit.md` amended from what the pilot showed, or the answer says why it needed
      nothing
- [x] A line in the map's "Decisions so far"

## Answer

Audited 2027-01-01 from `b4427663`; waiting for the user's review, then `done`.

73 claims checked (33 in the prose, 20 table rows of two cells each), 9 corrected:

- §1.2: trimming is Mott's trailing sum over a 20-base window with a 5-base end run, not a
  15-base window (`trim_to_min_quality_range`).
- §1.3: alignment ends are no longer trimmed (removed in `ANALYSIS_VERSION` 95).
- §1.5: complex naming is 16S and NTM rrl only; rrs Mtb and rrl Mtb, like every MTBC resistance
  assay, name no species (`identifying_assay`).
- §2: the Mtb rpoB regions and pncA name no species ("hits only", was "yes" and "best hit only").
- §2: 16S and NTM rrl name tied species by their complex, not every call; 16S names the genus
  alone from 96 to 99 %.
- §2: rrs Mtb and rrl Mtb are resistant or undetermined only.
- §3: the 96 % rule: reports also list `NotMtbc` reads, the preview calls a read when any hit
  reaches 96 %, and the caches keep the weaker hits the calls rest on.
- §3: the preview aligns a file no cache holds; only the file list just reads caches.
- §5: when the rrl anchors fail, the catalogue calls read through the alignment decide
  2058/2059.

Also fixed: the doc comment on `MIN_SPECIES_SPAN_SHARE` still gave end trimming as a reason.

Opened [misc/06](../../misc/issues/06-rrl-mtb-named-from-all-hits.md) (`low`): `named_from_all_hits`
lists rrl Mtb, which never names a species.

The procedure, amended from the pilot ([docs/agents/doc-audit.md](../../../docs/agents/doc-audit.md)):

- §2: six of the nine errors were overview sentences true of most genes and false of some, so a
  rule stated for several genes is checked gene by gene.
- §2: the `ANALYSIS_VERSION` history in `batch.rs` pointed straight at the stale claims, so it
  is where to look first.
- §3: a row for code that is inconsistent but changes no output (`low` ticket in `misc`), which
  the table had no place for.
