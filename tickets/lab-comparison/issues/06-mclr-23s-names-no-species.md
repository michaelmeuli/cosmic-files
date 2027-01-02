# The NTM 23S (MCLR) read names no species

Status: done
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

- [x] `batch::identifying_assay` is `false` for `Ab1Gene::Rrl`, so its reads give `NO_SPECIES_ASSAY`
      in the record, the preview, the CSV and the PDF; its hits are still shown
- [x] Whether an NTM 23S read needs a contamination check like `not_mtbc` (its pool holds the NTM,
      so "not the complex" does not apply) is decided, in a comment here
- [x] The sample summary takes no taxon from it (it already skips `NO_SPECIES_ASSAY`); a test shows
      a sample whose 23S read disagrees with its 16S is no longer `discordant` for that reason
- [x] The macrolide calls (2058/2059, catalogue SNPs) are unchanged: `golden_calls` moves only in
      the species cell
- [x] `named_from_all_hits` no longer lists `Rrl`, or says why it still must; see also
      [misc/06](../../misc/issues/06-rrl-mtb-named-from-all-hits.md), which is about `RrlMtb`
- [x] `ANALYSIS_VERSION` bumped with a history line
- [x] `just lab-id-test` run before and after; the samples that change are listed in the private
      notes
- [x] `docs/PRIMERS.md`, `docs/SEQUENCING.md` (gene table: "hits only"), `CLAUDE.md` and any other
      page that says the 23S NTM read identifies are brought in step

## Comments

2027-01-01: No contamination check for the 23S read. `not_mtbc` asks whether the read looks like
the one organism its assay presumes; the MCLR pool is the NTM, and the assay runs on NTM of any
species, so there is no expected organism to test against. A read of another genus still shows in
its hits, and the sample's 16S read is what would catch a mix-up. Recorded in
`batch::identifying_assay`'s doc comment and in `docs/PRIMERS.md`.

2027-01-01: `named_from_all_hits` is gone: with `Rrl` out, its only other member was `RrlMtb`,
which never reached it (`misc/06`), so the 16S-rule arm of `species_call_spanning` and the uncut
species call in `record_from_hits` went with it. The tests that used `Rrl` as a stand-in for the
16S naming rule now use `Rrs16S` (spans scaled to its 400-base minimum) or `Hsp65`. A sample of
only 23S reads now counts as `resistance_only` in `lab_comparison` (`identifying_assay`, no longer
`is_mtbc_resistance_assay`), and `docs/EVIDENCE.md` gives the 23S row the `no-species` limit.

2027-01-01: The preview: the rrl pane never showed the read's own species, only the sample's 16S
call (`preview_rrl_ntm`), so it needed no change; the sample pane words the read through
`read_result_text`, which now says "not used for identification". The alignment PDF still draws
its comparison rows from the hits, which is what "its hits are still shown" asks.

2027-01-02: `just lab-id-test` after, against the 30 Dec run (which predates the rpoB complex-tie
rule, so its changes mix in): 11 samples change, 4 of them with a 23S read. Of those, one leaves
`mismatch` and two become `resistance_only` (a sample of 23S and MTBC resistance reads only), one
`app_more_specific` becomes `match`, and one `match` becomes `app_less_specific`: its 16S reads
give the MAC and the 23S read had narrowed that to the species the laboratory reports, which is
the loss of specificity the ticket accepts. Details in the private notes.
