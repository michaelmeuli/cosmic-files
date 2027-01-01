# The NTM 23S (MCLR) read names no species

Status: ready-for-agent
Priority: high

## Problem

An NTM 23S read (MCLR 19F / MCLR 21R, `Ab1Gene::Rrl`) names a species today: tied species by their
complex, by the 16S rule (`batch::species_call_spanning`, `named_from_all_hits`). The sample summary
takes that name as one of the taxa a culture unit's identification is intersected from
(`sample_summary::read_call`), so a 23S read that disagrees with the 16S can make a sample
`discordant`.

The protocol, AHB 32.43605 (*Spezielle Untersuchungen*, not an identification protocol), runs the
assay as an extended resistance test on an isolate whose species is already known (its indication:
see the private notes, `lab-comparison-06.md`, folder: `CLAUDE.local.md`). The read is then a
resistance assay like the *M. tuberculosis* complex ones: it should name no species, and its call
should not take part in the identification. [docs/PRIMERS.md](../../../docs/PRIMERS.md) states the
opposite as a decision ("the MCLR 23S read names the species within its pool"); that sentence goes.

Found while reviewing the audit of `docs/SEQUENCING.md`
([docs-audit/15](../../docs-audit/issues/15-audit-sequencing.md)).

## Done when

- [ ] `batch::identifying_assay` is `false` for `Ab1Gene::Rrl`, so its reads give `NO_SPECIES_ASSAY`
      in the record, the preview, the CSV and the PDF; its hits are still shown
- [ ] Whether an NTM 23S read needs a contamination check like `not_mtbc` (its pool holds the NTM,
      so "not the complex" does not apply) is decided, in a comment here
- [ ] The sample summary takes no taxon from it (it already skips `NO_SPECIES_ASSAY`); a test shows
      a sample whose 23S read disagrees with its 16S is no longer `discordant` for that reason
- [ ] The macrolide calls (2058/2059, catalogue SNPs) are unchanged: `golden_calls` moves only in
      the species cell
- [ ] `named_from_all_hits` no longer lists `Rrl`, or says why it still must; see also
      [misc/06](../../misc/issues/06-rrl-mtb-named-from-all-hits.md), which is about `RrlMtb`
- [ ] `ANALYSIS_VERSION` bumped with a history line
- [ ] `just lab-id-test` run before and after; the samples that change are listed in the private
      notes
- [ ] `docs/PRIMERS.md`, `docs/SEQUENCING.md` (gene table: "hits only"), `CLAUDE.md` and any other
      page that says the 23S NTM read identifies are brought in step
