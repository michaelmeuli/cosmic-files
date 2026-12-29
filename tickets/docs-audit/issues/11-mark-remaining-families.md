# Completeness markers for the families beyond CdsGene

Status: ready-for-agent
Priority: low
Type: task
Blocked by: 09

## Problem

[03](03-pinned-claims.md) §4 limited the first marker pass to `CdsGene`, because a marker matched on
the Rust identifier cannot see a list written in prose labels, and `Ab1Gene` is written in prose far
more often than `CdsGene` is: `rrs3end` (29×), `RRS3END` (10×), `Rrs3End` (5×), and as "16S 3' end"
(6×), "16S 3'-End" (4×) and "16S 3'-end" (2×) — three apostrophe and hyphen forms, one of them `′`
against `'`. `Rrs16S` is simply "16S".

With [09](09-docs-check-module.md) shipped the question can be judged against a working checker
rather than in the abstract.

## Done when

- [ ] A decision, recorded in this ticket, between a per-variant accepted-spellings table in
      `docs_check.rs`, rewriting the affected lists to contain the identifier, and leaving prose
      lists unmarkable
- [ ] `Ab1Gene`, `LofKind`, `RpoBRegion` and `is_mtbc_resistance_assay` lists are marked under
      whichever rule that decision settles on
- [ ] The `summary-flag-*` family (12 members, enumerated by no document today) is judged: either a
      document gains the list and the marker, or the ticket records that it needs none
- [ ] `call-*` (81) and `alnpdf-*` (118) are explicitly ruled out as marker families, or the reason
      to include them is written down
- [ ] `just check` and `just test` pass
