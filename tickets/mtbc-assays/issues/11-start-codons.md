# Treat an alternative start codon as a start codon, not a loss of function

Status: done
Priority: high

## Problem

`CdsSnpCall::lof` calls any codon 1 that differs from the reference a `StartLost` loss of function,
which the catalogue grades "Assoc w R" for pncA, katG, Rv0678 and ethA. But *GTG* and *TTG* are
real start codons in mycobacteria — about 35 % and 4 % of the H37Rv coding sequences begin with
them — so a read showing one at position 1 still starts a protein.

The error is live for Rv0678: H37Rv `Rv0678` begins with `GTG`, so its wild-type codon 1 translates
to Val, and a read whose codon 1 reads `ATG` differs from wild type, is kept by `call_read` and is
graded a start loss — a false resistant call for bedaquiline and clofazimine. The `Rv0678-F4/-R1`
product begins at `c.-64`, so it covers codon 1. katG has the same `GTG` start but its product reads
only codons 291–523, so no read can reach it.

The test cannot be made on amino acids: Val also comes from GTA/GTC/GTT and Leu from CTT/CTC/CTA,
none of which are start codons, so an amino-acid rule would spare a genuine start loss.
`CdsCallKind::Codon` carries no query nucleotides today.

The catalogue's own start-loss rows, `p.Met1?`, are dropped silently at parse time, since `?` is
neither an amino acid nor `*`. No grade is lost — the `start_lost` class row is graded equal or
stronger for every gene — but the drop is invisible, and for katG and Rv0678 the row's `Met`
could never match the reference's `Val`.

## Done when

- [x] `CdsCallKind::Codon` carries the query codon's bases (`#[serde(default)]`, so cached calls
      written before it still load).
- [x] A codon 1 reading `ATG`, `GTG` or `TTG` is not a start loss, whatever the reference's own
      start codon is; any other codon 1 still is.
- [x] Such a call is reported with its own tag (a `call-alternative-start` Fluent entry in every
      language) and carries no grade.
- [x] It classifies as `CdsEvidence::Wildtype`, so an otherwise wild-type pncA read can still be
      called susceptible, and the nucleotide calls inside codon 1 are dropped with it.
- [x] A mixed codon 1 is a start loss only when none of the codons it can encode is a start codon.
- [x] The parse recognises the literal `p.Met1?` as `LofKind::StartLost` and merges its drugs and
      grade into `Catalogue::lof`; the `p.Ter…ext*?` stop-loss rows stay untouched.
- [x] Codon 1 is compared base by base, not by amino acid, when deciding whether a read differs
      from the reference: `GTG`→`GTA` keeps Val and loses the start.
- [x] A row graded "Not assoc w R" or "Not assoc w R - Interim" beats the loss-of-function class
      and spares the derived codon call the doubt of an uncatalogued missense.
- [x] Tests cover: Rv0678 codon 1 as `ATG` (not a start loss), as `GTA` (synonymous start loss) and
      as `ATA`; pncA codon 1 as `GTG` (verdict still susceptible), as `AGG` (start lost) and as
      `ATA` (the "Not assoc w R" row wins); a mixed `RTG` and a mixed `MTA`; and the `p.Met1?` parse.
- [x] `ANALYSIS_VERSION` is raised to 89 and `just test` passes. `golden_calls.txt` is only
      regenerated after reading which cell moved and why.
- [x] [RESISTANCE.md](../../../docs/RESISTANCE.md) states the rule, including that an alternative
      start is the one call that is reported yet counts as wild type for the verdict;
      [AB1_REPORT_CALLS.md](../../../docs/AB1_REPORT_CALLS.md) and
      [SEQUENCING_CONSTANTS.md](../../../docs/SEQUENCING_CONSTANTS.md) carry the new tags and
      constants.

## Comments

2026-12-26: written from a design session. Decisions recorded in
[ADR 0001](../../../docs/adr/0001-start-codons-and-loss-of-function.md); vocabulary in
[GLOSSARY.md](../../../GLOSSARY.md).

2026-12-26: implementing the rule turned up three things the ticket hadn't foreseen, all decided in
the same session and added above: the amino-acid filter hid a synonymous start loss for the two
`GTG`-starting genes; an alternative start left a second, uncatalogued call on the same base, which
would have cost pncA the susceptible verdict the ticket asks for; and every catalogue row inside
codon 1 is graded "Not assoc w R - Interim" while the class is graded "Assoc w R", so the stronger
grade would have contradicted an explicit row. The last one reaches beyond codon 1: a
"Not assoc w R" row now beats a loss-of-function class anywhere in these genes.

2026-12-26: closed. `cargo test -p tb-sequencing` passes (415 tests, 4 ignored) and
`cargo test -p cosmic-files` (98, 5 ignored); no cell of `golden_calls.txt` moved, so it was not
regenerated. The vocabulary fixes and the glossary ride with `mtbc-assays/12`.
