# rrl Mtb reads no longer ask for the species call they never make

Status: ready-for-agent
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

- [ ] `named_from_all_hits` is `Rrl` alone, and its doc comment leaves out both Mtb rRNA reads
- [ ] `golden_calls` and the rrl Mtb tests pass unchanged
