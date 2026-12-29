# Name the contaminant on a pncA read, instead of the complex

Status: done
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

- [x] A pncA read that matches no complex reference names the organism it does match, as the other
      MTBC resistance assays do.
- [x] A read of the complex is unaffected: same species call (none), same calls, same verdict.
- [x] Off-target products are still kept out of anything that identifies; only the contamination
      check sees them.
- [x] A test covers the warning on a non-complex pncA read, so the fallback cannot silently return
      to naming the complex.
- [x] `ANALYSIS_VERSION` is raised (the stored hits change) and `golden_calls.txt` is rewritten if
      its pncA cells move; `just test` passes.
- [x] The alignment time of a pncA read is still acceptable with the wider pool.

## Comments

2026-12-29: written from a design session on the reference pools. Noted on the way, not ticketed:
every amplicon file holds just one complex entry, and several of the files are small
(`Rv0678_F4_R1` 1 entry, `ethA_f1_r1` and `tlyA_F3_R3` 7, `katG_core` 8), so those genes have no
contaminant pool to name from whatever the filter does. Whether the in-silico PCR should allow more
primer mismatches for those pairs is a question for the reference generator, not for this ticket.

2026-12-29: done. The `retain` is gone; the pool keeps the whole file. It comes to 326 entries:
the 3 NCBI complex references plus 323 amplicons, of the 681 that clear `MIN_PNCA_REF_LEN`
(500 bp) — 352 of those are GTDB placeholder species (`sp<digits>`, which `ref_pool` always
leaves out) and 6 more are substring duplicates of an entry with the same description.
`ANALYSIS_VERSION` 97. `golden_calls.txt` did not move: its pncA cases are H37Rv amplicon reads,
and the complex's own amplicon is still the best GTDB hit at 100 %.

Alignment time, release build, one 620 bp read against the whole pool: **9.8 s** for pncA against
**14.8 s** for an rrl Mtb read, which keeps its whole file today (`23S_SP1F_SP2Rmod`, 1.1 Mbp,
plus the full-length NCBI and ntm-db 23S records — 905 references in all). So pncA is now the
second most expensive assay, under the one already in use, and the disk cache aligns each read
once per `ANALYSIS_VERSION`. It is the amplicon file, not the entry count, that costs: the
pncA-Ber off-target products in the pool run to 3,000 bp (median 1,802), because the in-silico PCR allowed
3+3 primer mismatches and found distant binding sites, and semiglobal alignment is
O(read x reference). Narrowing them is the reference generator's question, as the note above says.

One visible side effect, not asked for and left as it is: the **preview pane** of a contaminated
pncA read now shows its calls. `Item::read_is_callable` counts a read as callable when any hit
reaches `MIN_SEQ_ID_IDENTITY`; before, such a read had no hit that did, so the pane said "no match
>= 96 %", while now the contaminant's own pncA-Ber amplicon clears it and `preview_pnca` shows the
identity line, the alignment link and the pncA verdict read off the ~85 % H37Rv alignment, under
the contamination warning. The CSV and the PDF always carried those calls (`align_ab1` computes
them from all hits before any identity filter), so this only brings the pane into line with the
reports — but it does mean a contaminated read now shows a verdict in the pane instead of
nothing. Worth a look before the next release; a separate ticket if it should be suppressed.
