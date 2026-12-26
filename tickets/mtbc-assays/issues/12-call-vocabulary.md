# One word per concept in the call documentation

Status: done
Priority: normal

## Problem

Three words of the resistance-call vocabulary are used for more than one thing.

**Finding.** `findings_in` returns the calls `is_resistant` holds for, and `statement_in` lists
everything else separately — so a finding is a call that carries a resistance grade. But the
trace-check prose in [RESISTANCE.md](../../../docs/RESISTANCE.md) writes "the read is a finding
again" for an unsupported gap, meaning the opposite: a call that carries no grade. A reader
following that sentence into `findings_in` finds the call missing.

**Loss of function** names three things: the WHO catalogue's graded class (`LofKind`), the class a
read's observation shows (`CdsSnpCall::lof`), and erm(41)'s individually listed ntm-db variants,
which are no class at all.

**Gap** names both the called event (a one-base deletion or insertion, `single_gap`) and the
alignment column (`gap_runs`, `GappedAlignment`), and the called event is also spelled "one-base
gap", "single-base gap" and "one-base indel" in the same documents.

## Done when

- [x] `GLOSSARY.md` holds the settled terms.
- [x] The trace-check prose says that the call is reported without a grade, instead of calling it a
      finding.
- [x] Prose and doc comments say *loss-of-function class* for the catalogue grade and
      *loss-of-function variant* for erm(41)'s ntm-db rows, and no bare "LOF" in new prose.
- [x] Prose and doc comments say *single-base indel* for the called event and keep *gap* for the
      alignment column. Identifiers (`single_gap`, `GapTrace`, `gap_runs`, `check_gap_traces`) are
      not renamed.
- [x] No behaviour changes, so no `ANALYSIS_VERSION` bump; `just test` passes.

## Comments

2026-12-26: written from a design session, together with `mtbc-assays/11`. The wording was to have
ridden along with `mtbc-assays/10`, which was committed first.

2026-12-26: closed. Every bare "LOF" is gone and the prose says *single-base indel* for the called
event, *gap* only for the alignment column — `indel_trace.rs`'s opening paragraph keeps "gap",
since it is about the alignment column there. `cargo test -p tb-sequencing` passes (415 tests).
[ADR 0001](../../../docs/adr/0001-start-codons-and-loss-of-function.md) lands here too, with
[GLOSSARY.md](../../../GLOSSARY.md).
