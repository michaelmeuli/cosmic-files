# rrl Mtb reads no longer ask for the species call they never make

Status: done
Priority: low

## Problem

`batch::named_from_all_hits` lists `Ab1Gene::RrlMtb` next to `Rrl`, so an rrl Mtb read keeps all
its hits for an uncut species call (`record_from_hits`) and the 16S naming arm of
`species_call_spanning` names it. Neither ever happens: `species_call_spanning` returns
`NO_SPECIES_ASSAY` first for every *M. tuberculosis* complex resistance assay
(`identifying_assay`), rrl Mtb included. The function's doc comment already leaves out the Mtb rrs
read for exactly that reason, so the two Mtb rRNA assays are treated differently for no reason.

No call changes: the result is `NO_SPECIES_ASSAY` either way. Found by the audit of
`docs/SEQUENCING.md` ([docs-audit/15](../../docs-audit/issues/15-audit-sequencing.md)).

## Done when

- [x] ~~`named_from_all_hits` is `Rrl` alone, and its doc comment leaves out both Mtb rRNA reads~~ (removed altogether, see the comment)
- [x] `golden_calls` and the rrl Mtb tests pass unchanged

## Comments

2027-01-01: Overtaken by [lab-comparison/06](../../lab-comparison/issues/06-mclr-23s-names-no-species.md):
the NTM 23S read names no species either, so `named_from_all_hits` had no member left and was
removed with its arm in `species_call_spanning`. The rrl Mtb output is unchanged (`golden_calls`
moved only the two NTM 23S species cells).
