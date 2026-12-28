# Name the contaminant on a pncA read, instead of the complex

Status: ready-for-agent
Priority: normal

## Problem

`PNCA_REFS` drops every GTDB amplicon that is not the complex (`pool.retain(|e| e.source() ==
RefSource::Ncbi || is_mtbc(&e.description))`, "the assay and its catalogue apply to the complex
only"). The pncA-Ber amplicon file is the broadest of all the MTBC assays' amplicon files — 794
entries, 681 of them above `MIN_PNCA_REF_LEN` — and it holds exactly **one** complex entry, the
H37Rv representative, because GTDB keeps one representative per species and collapses the complex
into *M. tuberculosis*. So the filter leaves a GTDB side of one sequence and throws 680 away.

The pncA pool is then complex-only on both sources: three NCBI references (H37Rv, bovis, canettii)
and that one amplicon. `batch::not_mtbc` looks for the best tied hit that is *not* the complex and
falls back to the first hit when it finds none — which here it never can. A contaminated read
therefore warns

> NOT THE M. TUBERCULOSIS COMPLEX: best match Mycobacterium tuberculosis (85.0 %), no complex
> match >= 96 % - contamination? The assay is for the complex only.

naming the complex as the best non-complex match. The warning fires at the right time; only the
species it names is wrong, so this is not a wrong resistance call — the calls come from the NCBI
hits and are untouched.

The ten coding genes added later keep their whole amplicon file for exactly this check
(`katg.rs`: "plus the GTDB amplicons of the core primers, for the contamination check"), so pncA is
the one gene that discards it. The filter reads as an artifact of pncA being written before
`catalogue_cds` existed: identification is a sound reason to drop off-target products, but these
hits are not used for identification. pncA reads name no species
(`batch::identifying_assay`), so the extra references can add no species call.

## Done when

- [ ] A pncA read that matches no complex reference names the organism it does match, as the other
      MTBC resistance assays do.
- [ ] A read of the complex is unaffected: same species call (none), same calls, same verdict.
- [ ] Off-target products are still kept out of anything that identifies; only the contamination
      check sees them.
- [ ] A test covers the warning on a non-complex pncA read, so the fallback cannot silently return
      to naming the complex.
- [ ] `ANALYSIS_VERSION` is raised (the stored hits change) and `golden_calls.txt` is rewritten if
      its pncA cells move; `just test` passes.
- [ ] The alignment time of a pncA read is still acceptable with the wider pool.

## Comments

2026-12-29: written from a design session on the reference pools. Noted on the way, not ticketed:
every amplicon file holds just one complex entry, and several of the files are small
(`Rv0678_F4_R1` 1 entry, `ethA_f1_r1` and `tlyA_F3_R3` 7, `katG_core` 8), so those genes have no
contaminant pool to name from whatever the filter does. Whether the in-silico PCR should allow more
primer mismatches for those pairs is a question for the reference generator, not for this ticket.
