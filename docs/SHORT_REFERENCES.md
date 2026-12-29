# Short references and inflated identity

<!-- read against the code: 2026-12-29 -->

A read is compared with every reference of its gene, and the species call rests on the hit with
the highest identity. Identity is **matches ÷ aligned reference span × 100** (see
[SEQUENCING.md](SEQUENCING.md)). Bases of the read beyond the end of a reference are not counted
at all. A short reference that lies entirely inside the read can therefore reach 100 % on its
few bases, while a full-length reference of the true species, which covers the whole read,
scores 99.5 % because of one sequencing error. Without safeguards the short reference would
win.

Short references come from three places:

- **NCBI records** that are partial gene sequences (GenBank entries are consensus sequences of
  any length, see [NCBI.md](NCBI.md));
- **GTDB amplicons**, which are short by design: only the region between the lab's primers
  ([REFERENCES.md](REFERENCES.md#4-how-the-gtdb-references-are-built)). Some in-silico products
  are odd off-target fragments (the shortest in the 16S 3′-end pool is 51 bp,
  [PREVIEW_REVIEW.md](PREVIEW_REVIEW.md#9-odd-length-references-in-the-3-end-pool));
- **the read's own usable extent**, decided from its quality alone (`trim_to_min_quality`), which
  bounds how much reference any hit can span.

This page lists what the app does about it, in the order a read meets the safeguards, and what
it does not do.

## 1. How the alignment counts

`align_to_ref` aligns semiglobally (rust-bio `Aligner::semiglobal`): the read is aligned end to
end, the reference may start and end anywhere. Where the read runs past the end of a reference,
its extra bases become insertion columns, which never count towards `ref_span` or `matches` — nor
towards the difference count the reports print beneath identity (`AlignmentCounts::of`). This is
why a short reference is not penalised for the part of the read it does not cover, and why the
safeguards below are needed.

Nothing trims an alignment's ends (see
[SEQUENCING_INTERNALS.md](SEQUENCING_INTERNALS.md#no-alignment-end-trimming)): identity is computed
over every column the read reaches. A rule that cut ends by their agreement with the reference cut
hardest where a reference was most wrong, and since the cut columns left the denominator too, it
favoured exactly the references these safeguards exist to catch.

## 2. Length limits on the NCBI references

At build time ([tb-sequencing/build.rs](../tb-sequencing/build.rs), `fetch_myco_sequences`) the bulk NCBI queries take only
records of a minimum length (`[SLEN]`):

| Gene | Length (bp) |
|---|---|
| erm(41), rpoB, hsp65 | 400 or more |
| 16S (rrs), 23S (rrl) | 1,200 or more |

At runtime, `ref_pool` applies a minimum to every feed of two more pools (not only the NCBI
one — the `keep` predicate runs over all three):

| Pool | Minimum | Constant | What it drops today |
|---|---|---|---|
| rpoB, NTM region | 400 bp | `MIN_RPOB_REF_LEN` | nothing — a guard, see below |
| pncA | 500 bp | `MIN_PNCA_REF_LEN` | short NCBI pncA records, and the 113 pncA-Ber products under 500 bp |

`MIN_RPOB_REF_LEN` is **redundant with the build-time filter** and currently removes no
reference at all: the bulk query already bounds the NCBI records at 400 bp, the 2573f/3337r
amplicons are 678–791 bp, and the ntm-db and `sequences.toml` entries are full-length CDS. It
was added for consistency with the 16S and 23S limits (55eb87a5), when `REF_MYCO_RPOB` was the
pool's only feed. Keep it as a guard — against a changed fetch query, a short `[[append]]`
record or an off-target amplicon fragment — but do not read it as *the* rpoB safeguard: the
partial rpoB records the pool deliberately keeps (section 5) are all longer than 400 bp, and
what settles them is section 7, not this limit. `MIN_PNCA_REF_LEN` has no build-time twin, so
there the runtime limit is the only one.

The Mtb rpoB regions have no length filter: their only references are GTDB amplicons that are
shorter by design (Xpert 146–192 bp). They name no species (the reads are resistance reads) and
serve only the contamination check (`NotMtbc`, [PRIMERS.md](PRIMERS.md#identification-or-resistance-testing)).

The entries from `sequences.toml` and ntm-db are cut out of genomes and are full length.

## 3. Duplicates

`dedup_substring_same_desc` drops a reference that is an exact substring of a longer one of the
same species and source. The longer entry stays, so the same species is not listed twice and
the short copy cannot stand in for it.

## 4. Minimum aligned span for any species call

Only hits whose alignment covers at least **100 reference bases** count for a species call and
for the identity in the record (`MIN_SPECIES_SPAN`, `species_hits` in
[batch.rs](../tb-sequencing/src/batch.rs)). This applies to every gene and to both sources. If no
hit reaches it, the call reads `no alignment >= 100 bp` (`no_species_span`).

100 bp equals the shortest read that is reported at all (`MIN_REPORT_READ_LEN`, a poor read is
not called) and is below the shortest amplicon reference (Xpert, 146 bp). The 16S 3′-end
support for *M. marinum*/*M. ulcerans* uses the same limit.

A **5′-part 16S** read needs **400** (`MIN_SPECIES_SPAN_16S`, `min_species_span`), since its
routine assay (Mbak283f/Mbak264r, sequenced with Mbak14, handbook 32.43304) is read out well
past that: of the 2,323 such reads with a species call in the laboratory comparison
(`just lab-id-test`), 9 were shorter, while a minimum of 500 would have
silenced 410 of them. It is a floor under the routine read, not a diagnostic threshold — a
shorter 16S read names no species instead of the wrong one.

A 16S **culture** read (`LC…`) needs **600** (`MIN_SPECIES_SPAN_16S_CULTURE`, `min_species_span_for`): culture reads of the 1026 bp product run far past it (48 of the 2,022 culture reads of the comparison had less, 33 under 500), while direct-detection reads (`MTB…`, the 566 bp IMM F/IMM R2 product) align over 450–500 bases and keep 400, as do untagged reads. Nearly all of those 410 were direct-detection reads.

## 5. Covering hits: the 80 % rule

For **16S (5′ part), 16S 3′ end, rrs Mtb, rrl, rrl Mtb, pncA and erm(41)**, `covering_hits`
keeps only hits that span at least **80 % of the longest reference span** among the hits of
96 % or more (`MIN_SPECIES_SPAN_SHARE`, `longest_close_hit`). The species call and the
record's identity come from these hits (`species_hits`). The 16S 3′-end support hit for
*M. marinum*/*M. ulcerans* must cover the read as well.

Example: an 800 bp read, a truncated reference at 100 % over 300 bp, a full-length reference
at 99.0 % over 790 bp. The longest span is 790 bp, so a hit needs 632 bp; the truncated one
drops out and the read is named from the full-length one, with 99.0 %.

- **Measured against the longest hit, not the read.** Read ends that no reference covers
  (primer or vector sequence) don't push every hit out.
- **80 %, not more.** Full-length references of the right species still differ in length by
  a fixed number of bases: 16S variable regions differ by 10–15 bp between species, and a read
  does not reach every reference equally far. On a short read that is a large share (rrs Mtb reads
  are ~170 bp: 95 % would leave 8 bp of slack, 80 % leaves 34). Until version 68 the rrs
  Mtb, rrl and rrl Mtb rule used 95 %. A partial record covering 80–95 % of the read now
  counts; it has few uncovered bases and many matching ones, so it is not clearly weaker
  evidence than a full-length hit.
- **Only hits ≥ 96 % set the yardstick**, so a distant species aligned across the whole read
  cannot push out the real matches. Of equally long hits the best ranked sets it.
- **Cache trimming keeps the yardstick hit** (`truncate_per_source`), so a record reloaded
  from the cache gives the same call.
- For rrl, which is named by complex from tied hits, the call is made from all hits, not only
  the top 10 (`named_from_all_hits`; rrl Mtb, also listed there, names no species).

**Not for hsp65 and rpoB** (`needs_covering_hits`). There many species have only partial NCBI
records: 406 of the 498 NCBI hsp65 references are under 450 bp, mostly the ~401 bp Telenti
fragment, and 51 of 280 hsp65 species have no record of 420 bp or more. A good TB11/TB12 read
covers ~430 bp, so those records cover about 93 %: they would pass at 80 %, but shorter
pieces would not, and the rule would then name a neighbouring species with a full-length
record instead. rpoB has 129 records under 450 bp, pieces of the ~760 bp 2573f/3337r region,
many below 80 % of it. The pools the rule applies to are full length (NCBI 16S and 23S
≥ 1,200 bp, pncA ≥ 500 bp, the three erm(41) references) or amplicons of the read's own
primers.

## 6. Ties go to the longer alignment

When two hits have the same identity, `sort_hits_by_identity` ranks the one with the longer
aligned reference span first. A full-length gene thus beats an amplicon or partial record at
100 % each. This holds for every gene except erm(41) and pncA, which sort by identity alone.

## 7. hsp65 and rpoB: a clearly longer reference wins within 0.5 %

Section 5 keeps partial records in the hsp65 and rpoB pools, so there the ranking alone has to
settle it, and section 6 only settles exact ties. `prefer_long_reference` (`species_hits` in
[batch.rs](../tb-sequencing/src/batch.rs)) therefore names, among the hits within
**0.5 %** of the best identity (`LONG_REFERENCE_MARGIN`), the one with the longest reference
span — but only if the leading hit covers less than 80 % of that span
(`MIN_SPECIES_SPAN_SHARE`, the same share as section 5). The species call and the record's
identity come from the promoted hit; the hit list itself keeps its identity order.

Example, the case that led to the rule: an
*M. septicum* rpoB read of 710 bases. The only NCBI *M. nivoides* record covers 481 of them and
scores 98.13 %; the *M. septicum* type-strain complete cds covers all 710 at 98.05 %. The
0.08 % lead came from the 229 bases *M. nivoides* does not cover. 481 bp is 68 % of 710, so the
*M. septicum* hit is promoted and the read is named *M. septicum* — as NCBI BLAST ranks it
(1,279 bits against 1,240).

- **0.5 % is less than one mismatch in a short read** (0.5 % of 200 bp), so a species whose
  reference really matches better is never demoted. On the 710 bp read above the margin is
  3.5 bases.
- **The leading hit must cover clearly less**, below 80 % of the longer span. A partial record
  that covers 80–95 % of the read, like the ~401 bp hsp65 Telenti fragment against a ~430 bp
  read (93 %), keeps its place: it has few uncovered bases, so its identity means what it says.
- **Only the species call changes.** The preview's "Sequence identity to …" headline and the
  alignment PDFs still list the hits by identity, so the partial hit stays visible.

## 8. Resistance calls use full-length references only

Catalogue positions refer to the full-length ntm-db entries (`RefOrigin::NtmDb`), the
H37Rv references and the WHO catalogue. `best_snp_hit` anchors on the best **NCBI** species and
takes that species' full-length entry for the calls, so a short GTDB amplicon can name a
species but never supplies a resistance call. The Mtb calls (rpoB, rrs Mtb, rrl Mtb, pncA)
align to H37Rv directly.

## 9. NCBI and GTDB stay apart

Each source gets its own species call and identity (`species`/`identity` and
`species_gtdb`/`identity_gtdb`), and top-N truncation is per source (`truncate_per_source`).
A short GTDB amplicon cannot push the NCBI call aside; where the two disagree, both are shown.

## What is not covered

- **hsp65 and rpoB: a lead of more than 0.5 % still stands.** Sections 6 and 7 settle exact
  ties and leads up to 0.5 %. A reference of 100 bp or more that covers part of the read at
  100 % still outranks a full-length reference at 99.4 % (see section 5 for why the 80 % rule
  is not applied there, and section 7 for why the margin is not wider).
- **The span is shown in the preview, not in the reports.** The preview gives every identity
  with its covered length ("99.0%, 790 bp"; the alignment file: "99.0% identity over 790
  reference bases"), so a hit that rests on only part of the read stands out. The CSV and PDF
  reports give identity only. NCBI BLAST (right-click → BLAST at NCBI) also reports query
  coverage.
- **The preview's section headline is the top-ranked hit.** "Sequence identity to …" names the
  first hit of the source. For the genes of section 5 this can be a partial hit that the
  species call skips; the call and the record's identity then come from a hit further down.
- **A poor read shortens every alignment.** The usable extent is the read's own, so a read with
  poor ends loses span on every hit alike, and a hit can drop below 100 bp. What it no longer does
  is lose a *different* amount of span per reference: that was alignment end trimming, removed in
  `ANALYSIS_VERSION` 95.

## Constants

| Constant | Value | Where |
|---|---|---|
| `MIN_SPECIES_SPAN` | 100 bp | [batch.rs](../tb-sequencing/src/batch.rs) |
| `MIN_SPECIES_SPAN_16S` | 400 bp | [batch.rs](../tb-sequencing/src/batch.rs) |
| `MIN_SPECIES_SPAN_16S_CULTURE` | 600 bp | [batch.rs](../tb-sequencing/src/batch.rs) |
| `MIN_SPECIES_SPAN_SHARE` | 0.80 | [batch.rs](../tb-sequencing/src/batch.rs) |
| `LONG_REFERENCE_MARGIN` | 0.5 % | [batch.rs](../tb-sequencing/src/batch.rs) |
| `MIN_REPORT_READ_LEN` | 100 bp | [batch.rs](../tb-sequencing/src/batch.rs) |
| `MIN_SEQ_ID_IDENTITY` | 96 % | [lib.rs](../tb-sequencing/src/lib.rs) |
| `MIN_RPOB_REF_LEN` | 400 bp | [lib.rs](../tb-sequencing/src/lib.rs) (guard, drops nothing) |
| `MIN_PNCA_REF_LEN` | 500 bp | [lib.rs](../tb-sequencing/src/lib.rs) |

See [SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md) for all constants.
