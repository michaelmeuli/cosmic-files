# Comparison with the laboratory's identifications

The sample summary names one species per lab number from the reads of a run
([REPORTS.md](REPORTS.md#7-sample-summary)). This page describes the test that compares those
names with the laboratory's own results, what it found on 1,673 compared samples of the strain
collection (95.6 % concordant), and what the comparison shows about the reference data a species call rests
on.

The test is **report only**: a disagreement never fails it. It aligns thousands of reads, so it
is ignored by default.

```powershell
just lab-id-test                 # the comparison: scan, compare, write the report
just lab-id-fasta                # the contradicting samples' reads as one FASTA, for NCBI BLAST
just lab-id-hits "<file name>"   # the app's hit list for single reads, per source
```

## 1. What is compared

| | |
|---|---|
| Reads | `TB_LAB_ID_TEST_DIR/sequences` (default `D:\cosmic-myc\id-test\sequences`), walked recursively |
| Laboratory result | the `KEIM` column of the strain-collection export, the only `*.csv` in `TB_LAB_ID_TEST_DIR` |
| Joined by | `TNR`, the 10-digit lab number, which is also the sample ID of a file name ([FILENAME_PARSING.md](FILENAME_PARSING.md)) |
| Output | `TB_LAB_ID_TEST_OUT` (default `target/lab-id-test`): `lab_comparison.tsv`, one row per sample, and the SQLite scan cache |
| Alignment | standard; `TB_IUPAC_ALIGNMENT=1` aligns IUPAC-aware (the app's `iupac_alignment` setting, [SEQUENCING_INTERNALS.md](SEQUENCING_INTERNALS.md#iupac-aware-alignment-optional)) and writes to `target/lab-id-test-iupac` by default, so each mode keeps its own cache. On 2026-12-23 (1,828 samples) it changed 9 samples: 5 closer to the lab (*M. kansasii* ×2, *M. porcinum*, *M. mantenii*, *M. alvei*), 3 discordant through reads with second peaks at 131–297 positions; concordance 96.6 % → 96.5 % |

The test runs the real pipeline, `batch::scan_ab1_directory` (no age filter, so every read
counts) followed by `sample_summary::summarize_samples`. The disk cache is kept between runs, so
only the first run aligns everything; afterwards the comparison takes minutes, unless a change to
the analysis or the reference data invalidates the cache (`ANALYSIS_VERSION`, `REF_FINGERPRINT`,
see [CACHE.md](CACHE.md)).

The export is Windows-1252 and has multi-line quoted fields; the test decodes it and parses it
with the `csv` crate. Several rows can carry the same lab number; their taxa are then taken
together.

## 2. Reading the laboratory's names

`KEIM` is German free text with historical names. `lab_call` turns it into the same candidate-taxon
set the app uses for its own calls ([REPORTS.md](REPORTS.md#7-sample-summary)), so both sides are
compared with one taxonomy:

| In the export | Read as |
|---|---|
| `Mycobacterium avium - Komplex`, `…-Komplex`, `…-Gruppe` | that species group, i.e. all its species |
| `Mycobacterium gordonae/paragordonae`, `Mycobacterium kansasii / gastri` | both species |
| `Mycobacterium persicum (früher M. kansasii)` | the species, remarks in parentheses dropped |
| `Mycobacterium bovis BCG` | *M. tuberculosis* variant *bovis* (NCBI demoted the complex members to variants) |
| `Mycobacterium chimaera` | *M. intracellulare* subsp. *chimaera* |
| `Mycobacterium sp.`, `Nichttuberkulöse Mykobakterien nachgewiesen` | the genus |
| `Mycobacterium terrae - Komplex`, `… mucogenicum Gruppe` | the genus (the app has no such group) |

A `KEIM` value that cannot be read lands in the `lab_unparsed` row of the summary and is listed by
name, so the table above can be extended. In the runs so far every value was read.

## 3. How the two are compared

Both sides are taxon sets, so the comparison is their intersection (`meet`):

| Outcome | Meaning |
|---|---|
| `match` | the same taxa |
| `mtbc_not_differentiated` | the app says *M. tuberculosis* complex, the laboratory a member of it — **counted as correct**, see section 4 |
| `app_more_specific` | the app names part of what the laboratory names (laboratory *M. intracellulare*, app subsp. *chimaera*) |
| `app_less_specific` | the laboratory names part of what the app names (laboratory *M. avium*, app MAC) |
| `mtbc_contaminated` | a culture for MTBC resistance testing with another organism in it: the app names the complex and flags the other organism (status `contaminated`), the laboratory names a member of the complex — **counted as correct**, see section 4 |
| `overlap` | taxa in common, neither inside the other |
| `mismatch` | no taxon in common |
| `app_discordant` | the app found the sample's reads contradicting each other and named nothing |
| `resistance_only` | the sample's reads are all MTBC resistance reads (Mtb rpoB regions, rrs Mtb, rrl Mtb, pncA, inhA, katG, Rv0678, atpE, ethA, ddn), which name no species: the laboratory identified the complex outside sequencing (MTB probe, MPT64, GenoType MTBC), so there is nothing to compare; not counted as concordant, and the run also prints the concordance without these samples |
| `app_no_call` | no read of the sample gave a call |
| `lab_unparsed` | section 2 |

**Concordant** is the sum of the first five rows: the app and the laboratory do not contradict each
other. The app is deliberately allowed to be less specific — 16S alone names a complex — and more
specific, where a refining read resolves a subspecies.

## 4. What the sequenced genes cannot decide

Four things are outside what the sequenced genes can decide, so the test must not count them as
errors.

- **Differentiating the *M. tuberculosis* complex.** The laboratory uses GenoType MTBC
  (*gyrB* polymorphisms, reverse hybridisation; handbook 32.43502). None of the sequenced genes
  separates the members, so every complex read is widened to the complex (`mtbc_widened`), and an
  identified complex lists "differentiation (GenoType MTBC)" as the next step. A laboratory result
  inside the complex (*M. tuberculosis*, *M. bovis*, *M. bovis* BCG, *M. africanum*, *M. microti*,
  *M. caprae*) is therefore `mtbc_not_differentiated`, a correct result with a remark, not a
  mismatch.
- **pncA, inhA, katG, Rv0678, atpE, ethA and ddn.** These genes are sequenced for resistance only (handbook
  32.43616, 32.43609, 32.43610, 32.43620, 32.43618), never for identification, and the catalogue they are called against exists for
  the complex alone. Since `ANALYSIS_VERSION` 81 such a read contributes no taxon at all; its hits
  only check for contamination.
- **The *M. tuberculosis* complex *rrs* assay.** #289/#261 is sequenced for amikacin and
  capreomycin resistance (handbook 32.43613); its 212 bp product does not separate the complex from
  the *M. kansasii* complex and others, so the read names no species at all
  (`NO_SPECIES_ASSAY`, section 7.8). The 16S 3′-end assay (Bact-1098s/1525a, 32.43506)
  *is* an identification protocol and keeps its call.
- **Cultures for MTBC resistance testing.** A file named ` INH LC<n>` or ` RMP LC<n>` is a read of
  an MGIT culture grown for isoniazid or rifampicin susceptibility testing of the complex
  (`mtbc_dst_drug`), so the sample is the complex by how the culture was set up, whatever its 16S
  read shows. Another organism in such a sample is a contamination of the culture, not a second
  identification: the summary names the complex with status `contaminated` and flags each other
  read ([REPORTS.md](REPORTS.md#7-sample-summary)). The laboratory often lists the contaminant as a
  second `KEIM` of the same number, so the outcome is `mtbc_contaminated` whenever the laboratory
  names any member of the complex; a laboratory naming only the other organism is a `mismatch`.

## 5. How the reference data is produced and curated

A species call is the nearest reference, so this comparison tests the reference data as much as the
code. Three machine steps build that data; a curation layer supplies what no query can produce.
Every contradiction in section 7 is a failure of one of them, which is why that section is
organised by mechanism rather than by species.

### 5.1 Three machine steps

| Step | Built by | What it gives | What it cannot give |
|---|---|---|---|
| NCBI bulk type-material queries | `tb-sequencing/build.rs`, `MYCO_TARGETS` | full-length genes whose species names are anchored to a type strain | coverage: a species reaches the pool only if a record exists, is annotated with the searched gene term, falls in the length window **and is marked as sequence from type material** |
| GTDB in-silico amplicons | the `tb-refs` crate, `just refs amplicons` | even coverage: one representative genome per GTDB species of Mycobacteriaceae (r232, 1,801 genomes), with the laboratory's own primer pairs run on each in silico | length: the product is only the stretch between the primers, and its positions are relative to the amplicon |
| ntm-db genes cut from annotated genomes | `tb-sequencing/build.rs`, `extract_species_gff_sequences`, into `res/sequences/ntmdb_*.fasta` | the full-length entries the ntm-db SNP catalogues' positions refer to | only the species ntm-db covers |

One query per gene over `Mycobacteriales[Organism]`, restricted by `[Gene Name]` or `[Title]`, a
length window and `type_material[Filter]`, is what makes the NCBI pool trustworthy as to *names*: a
reference labelled *M. kansasii* comes from the strain that defines that name. It is also where the
pool's coverage gaps come from, because each of those four conditions can fail independently of
whether the species is real and sequenced ([NCBI.md §3](NCBI.md#3-type-material)).

The GTDB amplicons have the opposite profile: a species cluster is represented whether or not
anyone deposited a separate gene record, so coverage is even, but the products are short by design
and carry no catalogue coordinates. Resistance calls therefore rest on the NCBI and ntm-db entries
only.

The two sources are kept apart end to end (`RefSource`, `truncate_per_source`): each gets its own
species call and identity, so a short amplicon can never displace the NCBI call, and where the two
disagree both are shown ([REFERENCES.md](REFERENCES.md#1-three-feeds-two-sources)). That is why a gap in one
source shows up in the report instead of being silently filled by the other — and why in section 7.1
the two sources disagreeing was the signal.

### 5.2 What curation adds

Four things no query produces, each a judgement recorded next to the data it changes.

- **A named record for a species a query cannot reach** —
  [`res/sequences/sequences.toml`](../res/sequences/sequences.toml). An `[[append]]` row names an
  accession, a `[[genome]]` row a locus tag or a coordinate range; `build.rs` fetches it and appends
  it to the pooled FASTA. This is the only way a species absent from both machine sources enters the
  pool at all, and it is also where *which* record to add has to be decided — a question of length
  and identity, not of taxonomy (section 7.2). The reasoning goes in the comment above the row.
- **A complex the taxonomy does not have** —
  [`tb-refs/data/species_groups.tsv`](../tb-refs/data/species_groups.tsv). The
  `species-groups` step derives species groups and genus and subgenus labels from the NCBI taxonomy
  and merges this curated table into them. Where 16S cannot separate a set of species and the
  laboratory reports the set, a curated group names it: the *M. kansasii* complex and the
  *M. gordonae* complex (section 7.4). NCBI has a node for neither.
- **An `override` of a placement the species' description contradicts.** The same file can move a
  species out of the group its NCBI parent implies, when it was described as a member of another
  (*M. vulneris*, section 7.5). `tb-refs` demands the word `override` in such a row's note, so
  the departure cannot be made silently and the citation travels with it.
- **Reading NCBI's own rank spellings.** `SUBSPECIES_RANKS` (`tb-refs/src/species_groups.rs`)
  lists `SUBSPECIES` *and* `BIOTYPE`, so the *M. tuberculosis* complex members NCBI demoted to
  "variant" nodes are listed under their former species names — the names the laboratory's results
  and older deflines use (section 7.6).

A fifth kind of curation is not about the records but about the pool they form. Identity is
matches ÷ aligned **reference** span, so a reference the read overruns is never penalised for what
it does not cover, and a pool of mixed lengths therefore cannot be ranked by identity alone. The
minimum aligned span (`MIN_SPECIES_SPAN`, and `MIN_SPECIES_SPAN_16S` for the 5′ 16S assay), the
80 % covering rule, the tie going to the longer alignment and `prefer_long_reference` are all
answers to that, and they are collected in [SHORT_REFERENCES.md](SHORT_REFERENCES.md). Section 7.3
is the case the last of them exists for.

### 5.3 Why a curated change can be made safely

Curating a reference set by hand is only defensible if every change is visible and its effect on
the calls is bounded. Five mechanisms do that, all checked by `cargo test`:

| | |
|---|---|
| `res/sequences/references.lock` | the SHA-256 and entry count of every embedded reference file, so an export, a refetch, an ntm-db bump or a file a fetch step silently restored shows up as one readable line in review (`just references-lock`) |
| `tb-sequencing/src/testdata/golden_calls.txt` | the report cells for a fixed set of reads cut from those references, some with a mutation planted where a gene module's own tests verify it. A reference change that moves a species or a resistance call fails with the case and column named (`just golden-calls`) |
| `REF_FINGERPRINT` | a build-time hash of the embedded data, stored with every cached record, so changed references re-analyse every file instead of leaving old calls in place ([CACHE.md](CACHE.md)) |
| `tb-refs/tests/golden/` | the generator reproduces the last run of its predecessor cosmic-seq byte for byte, except for the rows named and counted in [`tb-refs/tests/common/mod.rs`](../tb-refs/tests/common/mod.rs): the *M. tuberculosis* complex variants, the *M. gordonae* complex and the *M. vulneris* override. Each curated departure is asserted as such, so any *other* change to the table still fails |
| `guard_ncbi_fetch` | with `CI` set and without `REFETCH_SEQUENCES` a missing file panics instead of being downloaded, so the committed files *are* the reference set and no build silently tests against whatever NCBI serves that day |

Each change in section 7 was made under those five: the pool changed, the lock recorded it, and the
golden calls showed that nothing else moved.

## 6. Results

10,305 AB1 files, of which 4,019 are reads of a gene the app analyses; the rest are other assays
(DPO, FungiQuant, ITS, gyrA) and are skipped. 2,563 samples had a usable read, 1,838 of them were
in the export. 165 of those have only reads of an MTBC resistance assay, which name no species
(section 7.8), and are counted `resistance_only` and left out, so 1,673 are compared. One scan of
the whole folder takes about nine hours in release mode.

The figures are from analysis version 85: the full run of 2026-12-24 (version 82), without the
*'M. jacuzzii'* 16S record (section 7.2), with every read's call recomputed from its cached hits
under the genus rule and the tie window of version 85 (section 7.8). Those two rules change only
how hits become a call, not the alignments, so the recomputation gives what a full scan gives.

Version 85 moved 5 samples into agreement (1,595 → 1,600 concordant). Three contradictions became
"Mycobacterium sp." (2023340098, 2023500458, 2024339484, section 7.9), and two samples whose reads
had contradicted each other are now decided by their rpoB or hsp65 read (2023500135
*M. marseillense*, 2024335461 *M. avium*), since their low-identity 16S read no longer names a
species. Twelve samples the laboratory reports as "Mycobacterium sp." now `match` instead of
counting as `app_more_specific`. The cost is 16 former exact matches, mostly *M. avium*,
*M. chimaera* and *M. fortuitum* 16S reads at 97–99 % with no refining read, that now count
`app_less_specific`.

Before that, the run of 2026-12-21 came after the file-name parser learned the 2022–2023 16S
reads named by a label only (`2023333980_LC1_…`, `2023342045 LC5`, `MTB A5`) and a primer joined
to the tag (`LC2-Mbak259r`) ([FILENAME_PARSING.md](FILENAME_PARSING.md#step-4-gene) rule 15,
[PRIMERS.md](PRIMERS.md#checked-against-the-lab-comparison-reads-2026-12-21)). That added 191
reads and 82 compared samples (46 `match`, 22 `app_less_specific`, five `app_more_specific`, eight
`app_no_call`, one `overlap`), the share of concordant samples unchanged. It also changed ten
samples already compared: six `app_no_call` became `match` (four) or `app_less_specific` (two),
2024339787's direct-detection read (`MTBA10_Mbak14`) is now read as one, which turns it from
`app_discordant` into `app_less_specific`, and three samples gained a 16S read of another culture
that contradicts the rest, so they are now `app_discordant`: 2023333227 and 2023500011 (both
`mismatch` before, section 7.9) and 2022500332 (`app_more_specific` before; the laboratory itself
names two organisms, *M. chimaera* and the *M. kansasii* complex).

The three `mtbc_contaminated` samples are cultures for MTBC resistance testing with a 16S read of
another organism (section 4): 2026336222 (*M. avium* in INH LC1), and 2023500391 and 2023500404
(MAC in their INH/RMP cultures). The laboratory names *M. tuberculosis* for all three, beside
*M. intracellulare* for the last two. Before the resistance-testing tag was read, the first was a
`mismatch` and the other two `app_discordant`.

| Outcome | Samples | % |
|---|---:|---:|
| `match` | 1,104 | 66.0 |
| `app_less_specific` | 415 | 24.8 |
| `app_more_specific` | 66 | 3.9 |
| `mtbc_not_differentiated` | 12 | 0.7 |
| `mtbc_contaminated` | 3 | 0.2 |
| **Concordant** | **1,600** | **95.6** |
| `mismatch` | 19 | 1.1 |
| `app_discordant` | 18 | 1.1 |
| `app_no_call` | 35 | 2.1 |
| `overlap` | 1 | 0.1 |

Percentages are of the 1,673 compared samples. On 2026-12-21, before MTBC resistance reads stopped
identifying, the samples now counted `resistance_only` were compared too, most of them as
`mtbc_not_differentiated` (159 then, 12 now), and the concordant share was 96.6 % of 1,828.

`app_less_specific` is the largest non-identical outcome and is where the method's real limit sits:
the app reports a complex label or the genus where the laboratory reports a species. 159 of the 415
are *M. avium* complex, 135 the *M. gordonae* complex, 46 the bare genus (sections 7.7 and 7.8),
44 *M. simiae*, 14 *M. kansasii*, nine the *M. marinum/ulcerans* group, six
*M. chelonae/abscessus*, and two others.
In each the 16S read cannot separate the members, and the laboratory's name comes from a method the
app does not run. A read of the refining gene — NTM rpoB or hsp65 — resolves them, and the pipeline
already uses it when it is there; these samples were sequenced for 16S only.

The 19 `mismatch` samples are listed one by one, with their lab numbers, in section 7.9.

Counting those samples as concordant is a statement about the scope of the method, not about its
accuracy. The honest reading of the table is row by row.

## 7. What the reference pool must handle

Every group of contradictions was examined by submitting the Q20-trimmed read to NCBI BLAST
(`blastn`, `core_nt`) and comparing its ranking with the app's own hit list (`just lab-id-hits`).
That pairing is what makes a case decidable: it separates "the app misreads the sequence" from "the
app has nothing to compare it with", which look identical in the report.

Almost all of them are one of the failure modes below — not errors in reading a sequence, but limits
of how the reference set is produced, of how a pool of mixed lengths can be ranked, or of what an
assay is for. Each subsection names the mechanism, the sample that exposed it, and the curation step
that covers it.

### 7.1 A species the NCBI query cannot reach, that GTDB has

*M. basiliense*, described from Basel in 2019, was reported as the "M. marinum/ulcerans group" in
seven samples.

The species is in the GTDB source: `GCF_900292015.1` is a representative genome, and the 16S
amplicon of the routine primer pair matches it over 1,022 bases with no primer mismatch. It was
absent from the NCBI source, and the reason is the bulk query, not the species: its 16S record
`LR216719.1` comes from the type strain and holds the full 1,518 bp gene, inside the query's
1,200–3,500 bp window, and its title contains "16S" — but the record is not marked as sequence from
type material, and `type_material[Filter]` therefore excludes it. Nothing about the record is wrong;
it simply fails a condition the query imposes to keep the species labels trustworthy (section 5.1).

What makes this failure mode worth naming is how it presents. A read with no reference of its own
species does not say so: it matches the nearest species that *does* have one, and the 16S group rule
then reports that species' complex. "M. marinum/ulcerans group" reads like a legitimate 16S result —
the kind of complex label section 6 counts as concordant — rather than like a gap. Only the two
sources disagreeing, and BLAST ranking the species' own 16S at 100 % against *M. marinum* at 99 %,
shows that 16S does separate it and that the limit was the pool.

One `[[append]]` row in `sequences.toml` names the accession; `build.rs` fetches it and appends it
to `myco_rrs.fasta`. The reads read *M. basiliense* at 99.2 %, and both sources now agree.

### 7.2 A species in neither source, and which record to add

*M. farcinogenes* was reported as *M. fortuitum* in three samples. Here both machine steps fail at
once: the NCBI pool held no *M. farcinogenes* rpoB at all, and GTDB has no representative of the
species, so no amplicon either. A curated row is the only way in.

It is also a case where the curation is a judgement about the *record*, not only about the species:

- The type strain DSM 43637 has only a 398 bp partial record (AY544910) — shorter than a
  2573f/3337r read, and therefore precisely the kind of reference that wins on
  identity-per-reference-span while covering a third of the read (section 7.3). Adding the type
  material, the obvious choice on taxonomic grounds, would have introduced the next problem.
- The species' only complete genome (NZ_CP080510.1, strain BKK/CU-MFGLA-001) matches such reads
  1.8 % *worse* than *M. fortuitum* does, which casts doubt on that genome's identity rather than
  recommending it as a reference.
- `AY262742.1`, a complete rpoB cds of strain 3753, is what BLAST ranks first at 99 %, ahead of
  *M. senegalense* and *M. fortuitum*. It was added, and the reads read *M. farcinogenes* at 98.5 %.

So "add the missing species" is not a mechanical step. Length, completeness and the identity the
candidate records actually reach against real reads all bear on it, and the reasoning is recorded in
the comment above the row because no test can reconstruct it.

One further consequence belongs with section 7.7: NCBI no longer places *M. farcinogenes* in
subgenus *Mycolicibacterium* (taxid 1802 sits directly under genus *Mycobacterium*), so the species
is in no group, and a 16S read that can say no more than "M. fortuitum complex" shares no taxon with
the rpoB call. Three of the four samples involved are decided by their rpoB read only because an
ungrouped tied species counts as a taxon of its own. The one remaining contradiction is the sample
the export itself calls the M. fortuitum group. Whether the curated part of the group table should
re-adopt the farcinogenes–senegalense clade is a question for the laboratory, not something to
decide from the reads.

The counter-example is *'M. jacuzzii'* (taxid 344984), reported as *M. wolinskyi* in two samples
(section 7.9). It is in neither source either, and the reason is the name. It was proposed for an
outbreak of wound infections after breast implants at the Sheba Medical Center in 2003, whose
isolates resembled *M. wolinskyi* biochemically but differed in 16S, hsp65, rpoB, sodA and recA
(Rahav et al. 2006, [doi:10.1086/507535](https://doi.org/10.1086/507535)). The name was never
validly published ([LPSN](https://lpsn.dsmz.de/species/mycobacterium-jacuzzii)), so there is no
type strain, no type-material record and no genome. The only candidate is `DQ137412.1`, the
outbreak isolate's 1,388 bp 16S. It was tried as an `[[append]]` row and not kept:

| `TNR` | Laboratory | Without the record | With it (*'M. jacuzzii'* vs *M. wolinskyi*) |
|---|---|---|---|
| 2023336023 (4 reads) | *M. jacuzzii* | *M. wolinskyi* | *M. jacuzzii*, 99.09 % vs 98.98 % |
| 2023500181 | *M. jacuzzii* | *M. wolinskyi* | *M. jacuzzii*, 99.10 % vs 98.99 % |
| 2026500043 | *M. wolinskyi* | *M. wolinskyi* | *M. jacuzzii*, 99.21 % vs 99.09 % |
| 2024500382 | *M. wolinskyi* | *M. wolinskyi* | *M. wolinskyi*, unchanged |

Every call turns on one base in about 880, with eight or more mismatches against the winner. A
Mbak14 read cannot separate the two, and the record only decides which way a read tips: it fixed
the two *M. jacuzzii* samples and broke a confirmed *M. wolinskyi* one. That new contradiction would
have been a full `mismatch`, not a less specific answer, because *'M. jacuzzii'* has no NCBI subgenus
and shares no taxon with *M. wolinskyi*. GTDB cannot help, since it has nothing to cut an amplicon
from; a deposited genome could go into `tb-refs/data/extra_genomes.tsv`, and a refining gene
(rpoB or hsp65, both of which the outbreak isolate has records for: `DQ137416`, `DQ137415`) is the
better place to separate the two if the laboratory sequences one. Those two records are in the NCBI
pool (`sequences.toml`, block "Species the laboratory names that the NCBI pools lacked"); the 16S
record is not.

The identities in the table are from before analysis version 82. The stricter 16S end trimming of version 82
(`TrimRule::STRICT_16S`) raises them: without the record the reads now reach 99.65–99.89 % against
the *M. wolinskyi* type strain's `AY457083.1`. The record was in the pool for the version 82 run of
2026-12-24 and flipped the same three samples (2023336023 and 2023500181 to `match`, 2026500043 to
`mismatch`), so it stays out.

Whole-genome sequencing would not confirm the name either. The laboratory does not sequence NTM
genomes routinely, but if it did, the institute's NGS pipeline
[IMMense](https://gitlab.uzh.ch/appliedmicrobiologyresearch/immense) would name the species in four
steps, none of which can return *'M. jacuzzii'*:

| Step | Database (`conf/profiles/imm.config`) | Why not *'M. jacuzzii'* | What it reports instead |
|---|---|---|---|
| GTDB-Tk `classify_wf` | GTDB release 226 | GTDB species are genome clusters; the name has no genome | *M. wolinskyi* if the assembly is within 95 % ANI of the type-strain representative `GCF_002101965.1`, else the genus only |
| 16S blastn | NCBI `16S_ribosomal_RNA`, 2026-01-23 | No RefSeq 16S record (BioProject PRJNA33175 has none; it has two of *M. wolinskyi*) | One type-strain record, kept by `-max_target_seqs 1`, which is not guaranteed to be the best hit |
| rMLST | PubMLST rMLST, 2022-05-27 | Profiles come from genomes | The species of the nearest ribosomal sequence type |
| MetaPhlAn 4 | `mpa_vJun23_CHOCOPhlAnSGB_202307` | Genome bins come from genomes | The nearest genome bin, or none |

So IMMense would report *M. wolinskyi* or the genus alone, whatever the organism is. Which one
depends on the genome-wide ANI to the *M. wolinskyi* type strain, which nobody has measured, and the
16S reads cannot predict it: 99.09 % and 98.98 % both lie above the 98.65 % that corresponds to the
95 % ANI species boundary (Kim et al. 2014,
[doi:10.1099/ijs.0.059774-0](https://doi.org/10.1099/ijs.0.059774-0)). The app and IMMense are in
the same position for the same reason: neither has a reference of the name. The paper's subsection
"A name that no genome-based method can return" gives the full argument and references.

### 7.3 A partial reference outscoring a full-length one

Two *M. septicum* samples were reported as *M. nivoides*, 16S **and** rpoB agreeing on it — a result
that looks well supported from the report alone.

The rpoB read is 710 bases. The only NCBI *M. nivoides* record covers 481 of them at 98.13 %; the
*M. septicum* type-strain complete cds covers all 710 at 98.05 %. Because identity is matches per
reference span, the 229 bases *M. nivoides* does not cover were never counted, and the shorter record
led by 0.08 %. BLAST, which scores the whole alignment, ranks *M. septicum* far ahead (1,279 bits
against 1,240).

This is the structural consequence of mixing reference lengths in one pool, and it cannot be fixed by
dropping short records: rpoB and hsp65 deliberately keep partial ones, because many species have no
other, and dropping them would hand those reads to a neighbour that happens to have a full-length
record ([SHORT_REFERENCES.md](SHORT_REFERENCES.md#5-covering-hits-the-80--rule)). The ranking changes
instead: among hits within 0.5 % of the best identity, the species call takes the one with the
longest reference, if the leading hit covers less than 80 % of it (`prefer_long_reference`,
[SHORT_REFERENCES.md §7](SHORT_REFERENCES.md#7-hsp65-and-rpob-a-clearly-longer-reference-wins-within-05-)).
The margin is below one mismatch in a short read, so a species whose reference really matches better
is never demoted. Both samples read *M. septicum*.

### 7.4 A complex the taxonomy does not have

16S reads of samples the laboratory calls *M. gordonae* were named *M. camsae*, *M. pumcae*,
*M. vicinigordonae* or *M. paragordonae*. BLAST confirms the app rather than the laboratory: one such
read is 100 % identical to *M. camsae* (1,644 bits) and one base from *M. gordonae* (1,639). 16S
cannot separate these species, and the laboratory reports the complex ("Mycobacterium gordonae
Komplex", "gordonae/paragordonae").

This is a reporting question, not a sequence question, and it is what the curated group layer exists
for: NCBI has no node for the complex, so no derived table can name it. A curated group in
[`tb-refs/data/species_groups.tsv`](../tb-refs/data/species_groups.tsv) — *M. gordonae*,
*M. paragordonae*, *M. vicinigordonae*, *M. camsae*, *M. pumcae* — names it, as the *M. kansasii*
complex is already named there, each row carrying the description that justifies it. 16S reads of all
five read "M. gordonae complex". A read that matches *M. gordonae* alone is reported as the complex
too, which is what 16S supports; the species name needs a refining gene.

### 7.5 A placement the species' description contradicts

Two samples the export calls the *M. avium* complex were read as *M. vulneris* — correct as far as
the read goes, yet the sample contradicted the laboratory instead of refining it, because NCBI puts
taxid 547163 in subgenus *Mycolicibacterium* (the *M. fortuitum* group) while the species was
described as a member of the *M. avium* complex, from MAC sequevar MAC-Q
([van Ingen et al. 2009, IJSEM 59:2277](https://doi.org/10.1099/ijs.0.008854-0); its genome
announcement likewise treats it as MAC, [Amrine et al. 2014](https://doi.org/10.1128/genomeA.00370-14)).

A group table derived from one authority inherits that authority's open questions. The curated
`override` row is where such a question is answered explicitly: it moves the species into the
complex, `tb-refs` requires the word `override` in the note so the departure cannot be made
silently, and the note carries the citation. Both samples are concordant, and two further samples the
laboratory itself calls *M. vulneris* match as before.

### 7.6 Rank spellings the generator has to read

*M. bovis* BCG, *M. bovis* and *M. microti* were named *M. tuberculosis* in twelve samples. Besides
pncA differentiating the complex (section 4), the species-group table did not hold the complex members
at all: NCBI has demoted them from species to `BIOTYPE` nodes named "Mycobacterium tuberculosis
variant bovis", and the generator read only "subsp." as a sub-species rank — so *M. bovis* counted as
a species in no group.

`SUBSPECIES_RANKS` lists `BIOTYPE` as well
([REFERENCES.md](REFERENCES.md#5-from-hits-to-a-species-name)), which adds the five variants to the
complex under their former species names. Those are the names the laboratory's own results and older
sequence deflines use, so the table has to carry both spellings for either side's name to resolve.
This is one of the three curated departures from the frozen cosmic-seq output named and asserted in
[`tb-refs/tests/common/mod.rs`](../tb-refs/tests/common/mod.rs) (section 5.3); the other two
are the *M. gordonae* complex and the *M. vulneris* override.

### 7.7 A tie spanning a group and an ungrouped species

16S cannot separate the members of a complex, so when the tied best hits include a member of a species
group the app reports the group. That rule quietly assumed every tied species *has* a group, and NCBI
leaves many directly under the genus: a tie between, say, *M. farcinogenes* and the *M. fortuitum*
group named the group, although the read cannot exclude the ungrouped species.

`mycobacterial_call` counts a tied species in no group as a taxon of its own, so such a tie reads
"Mycobacterium sp.". Two kinds of hit are excluded from the tie outright, since neither is a named
species: the GTDB *M. europaeum_A* accession of `UNGROUPED_16S_ACCESSIONS`, and GTDB `sp<digits>`
placeholders.

On the 2026-12-21 run 18 samples carried the bare genus from this rule. With the genus rule of
section 7.8 (version 85) 59 do: 46 counted `app_less_specific` and 13 matching a laboratory
"Mycobacterium sp.". The gain is at sample level: a genus call still intersects with a species call
from another gene, so five samples whose reads had contradicted each other are decided by their
refining read — among them three of the *M. farcinogenes* samples of section 7.2, which the app could
not report at all while their 16S read insisted on the *M. fortuitum* complex.

### 7.8 Reads that may not name a species

The last group is not a disagreement about a sequence but about what an assay is for.

- **The *M. tuberculosis* complex *rrs* assay** (primers #289 and #261, handbook 32.43613,
  *Spezielle Untersuchungen*) is a resistance test for amikacin and capreomycin. Its 212 bp product
  lies in a stretch of 16S that the complex shares with the *M. kansasii* complex and others, so the
  read cannot name a species — and a read allowed to try contradicted the sample's own identification
  reads, thirteen times in this comparison. It reports `not used for identification`
  (`NO_SPECIES_ASSAY`, `batch::identifying_assay`) and contributes no taxon to the sample summary.
  The MTBC sanity check of its *resistance* calls is untouched: `species_validated` reads the hits'
  descriptions, not the species call. Since `ANALYSIS_VERSION` 81 the same holds for every MTBC
  resistance assay (Mtb rpoB regions, rrl Mtb SP1/SP2, pncA, and inhA, katG, Rv0678, atpE, ethA and ddn since
  2026-12-24): the complex is identified outside
  sequencing ([PRIMERS.md](PRIMERS.md#identification-or-resistance-testing)), and their hits only
  check for contamination (`NotMtbc`).
- **A minimum length for a 16S call.** The 5′-part assay (Mbak283f/Mbak264r, handbook 32.43304,
  sequenced with Mbak14) is read out over 400 bases and more, so a call that rests on less than that
  is resting on the conserved core. A 16S species call needs an alignment of 400 reference bases
  (`MIN_SPECIES_SPAN_16S`) instead of the 100 every other gene uses; shorter reads report
  `no alignment >= 400 bp`. Of the 2,323 16S reads in this comparison only nine fall below the floor,
  where a 500 bp floor would have silenced a sixth of them — 400 is set just under the routine Mbak14
  read, not at the middle of the distribution. That sixth were the direct-detection reads (`MTB…`,
  566 bp IMM F/IMM R2 product, 450–500 bases aligned). Since `ANALYSIS_VERSION` 82 a culture read
  (`LC…`) needs 600 (`MIN_SPECIES_SPAN_16S_CULTURE`; 48 of 2,022 culture reads fall below), and the
  5′-part 16S alignments are end-trimmed more strictly (`TrimRule::STRICT_16S`).
- **A minimum identity for a 16S species call.** A Mbak14 read separates neighbouring species by a
  few bases in 900, so a best hit at 97.67 % (about 20 differences) names no species, however it
  ranks. Since `ANALYSIS_VERSION` 85 a 5′-part 16S read whose best hit is below 99 %
  (`MIN_SPECIES_IDENTITY_16S`) names the genus only, "Mycobacterium sp." (`genus_call`; another
  family "Genus sp."); below 96 % (`MIN_SEQ_ID_IDENTITY`) there is still no call. The case that
  exposed it, 2023340098, read *M. nebraskense* at 97.67 % against a laboratory *M. gordonae*, with
  three other species within one base and second peaks at 13 positions. The floor applies to 16S
  only: NTM rpoB, hsp65 and erm(41) reads name species the laboratory confirms at 98–99 %, and a
  blanket 99 % minimum for every gene was simulated and rejected (as a no-call floor for 16S it
  would have cost 34 concordant samples to fix three contradictions). With the same version, hits
  within half a mismatch of the best over its reference span are tied (`TIE_MISMATCHES`), not only
  hits of exactly the best identity: 840 of 860 bases (97.674 %) and 839 of 859 (97.672 %) are the
  same evidence, and the exact rule had named the first alone.
- **No harder trimming of culture reads.** Trimming 16S culture reads more aggressively was
  considered with version 85 and rejected. It cannot reach the cases that are left: every remaining
  16S contradiction (section 7.9) and every 16S read that makes a sample discordant (section 7.10)
  already reads at 99 % or more, and a clean read names the same organism however much of its end
  is cut. It would also undo the identity floor. In 2023340098 the differences sit in the read's
  first ~200 bases, where its quality is lowest (mean Q 20–30 per 50 bases) and which align to the
  hypervariable stretch around reference positions 130–200, the part of the read that separates
  species. Cutting it would lift the read above 99 % and let the conserved remainder name a species
  — a low identity is often the honest sign of a poor read, and trimming hides it. And it runs into
  the 600-base floor: 48 of 2,022 culture reads already fall below it, and the part a harder trim
  removes is the part that discriminates. The Phred-20 window and `TrimRule::STRICT_16S` stay the
  only trimming. One check remains worth making: if the 16 former exact matches that version 85
  turned into the genus (section 6) differ from their reference only within the last few dozen
  bases, a better end rule would rightly restore them; if their differences lie inside the read,
  as in 2023340098, the genus call stands.

Each is a scope decision, and none can be read off a sequence: an assay's purpose and its routine
read length come from the handbook, and how many differences still name a species from how far
apart the species of the pool lie. The 16S 3′-end assay (Bact-1098s/1525a, 32.43506) was examined in
the same pass and **keeps** its call, because it is the handbook's own identification protocol —
silencing it would have silenced eleven *M. marinum* identifications the laboratory confirms.

### 7.9 What no reference change explains

Nineteen samples are left where the two sides name organisms that share no taxon and no reference
or ranking change closes the gap. Almost all are between distant species (*M. tuberculosis* against
*M. avium*, *M. abscessus* against *M. kansasii*): a read and a laboratory result that far apart
point to a mix-up, a contamination or a transcription error on either side, and each needs the
sample's history. They stay in the report, listed by `KEIM` → app identification, for review with
the laboratory. [LAB_MISMATCHES.md](LAB_MISMATCHES.md) is the checklist for that review, one
checkbox and reason per sample.

The whole list, analysis version 85 (the `mismatch` rows of `lab_comparison.tsv`, section 6). Two
former entries left it with the run of 2026-12-21, when their label-only 16S reads were first
analysed (section 6): **2023333227** (laboratory *M. tuberculosis*, app *M. abscessus* from erm(41)
and rpoB) has an LC9 16S read of the *M. tuberculosis* complex beside an LC4 one of the
*M. chelonae/abscessus* complex, and **2023500011** (laboratory *M. monacense*) has an LC3 16S read
of *M. monacense* beside the LC11 one of the *M. chelonae/abscessus* complex. Both are now
`app_discordant`, with a flag naming the two cultures, and each has a read that agrees with the
laboratory — a second organism in one culture, not a wrong call.

Version 82 added four, and version 85 took three of them out again:

- **2023500458** and **2024339484** (laboratory *M. tuberculosis*) had counted as the complex
  through their pncA reads, which no longer identify (section 7.8), so their 16S read alone named
  an NTM. Both 16S reads are weak (*M. avium* complex at 96.16 % with second peaks at 143
  positions; *M. gordonae* complex at 98.97 % with 38), and with version 85 both name the genus
  only, which shares a taxon with the complex. The pncA reads match the complex at 99.3–99.8 %, so a
  mixed culture or a contaminated 16S PCR remains the likely story.
- **2023340098** (laboratory *M. gordonae*) read *M. nebraskense* at 97.67 % and is now
  "Mycobacterium sp." (section 7.8).
- **2026337907** (direct detection, laboratory *M. chimaera*) stays: *M. spongiae* `NR_178462.1`
  covers 400 of the read's 474 aligned bases and wins at 99.50 % against 99.37 % for the full-length
  *M. chimaera* records, a short reference outscoring full-length ones as in section 7.3.

| `TNR` | Laboratory (`KEIM`) | App identification | Called from | Reads |
|---|---|---|---|---:|
| 2023336023 | *M. jacuzzii* | *M. wolinskyi* | 16S | 4 |
| 2023337570 | *M. tuberculosis* | *M. chelonae/abscessus* complex | 16S, direct detection | 1 |
| 2023339046 | *M. bacteremicum/neoaurum* | *M. septicum* | 16S, rpoB | 4 |
| 2023339611 | *M. tuberculosis* complex | *M. chubuense* | 16S, direct detection | 1 |
| 2023500181 | *M. jacuzzii* | *M. wolinskyi* | 16S | 1 |
| 2023500360 | *M. tuberculosis* | *M. colombiense* | 16S, hsp65, rpoB | 3 |
| 2023500377 | *M. fortuitum* complex | *M. farcinogenes* | 16S, rpoB | 3 (1 with no call) |
| 2023500408 | *M. fortuitum* complex | *M. syngnathidarum* | 16S | 1 |
| 2024336004 | *M. fortuitum* | *M. intracellulare* subsp. *chimaera* | 16S | 1 |
| 2025500165 | *M. gordonae* | *M. avium* | rrl | 1 |
| 2026333589 | *M. tuberculosis* subsp. *bovis* (BCG) | *M. chelonae/abscessus* complex | 16S | 1 |
| 2026337907 | *M. intracellulare* subsp. *chimaera* | *M. spongiae* | 16S, direct detection | 1 |
| 2026339199 | *M. abscessus* subsp. *abscessus* | MAC (culture), *M. chelonae/abscessus* complex (direct) | 16S | 2 |
| 2026500314 | *M. abscessus* subsp. *massiliense* | *M. chelonae* | 16S, rpoB | 4 (2 with no call) |
| 2026500567 | *M. colombiense* | *M. fortuitum* | 16S | 1 |
| 2026500572 | *M. intracellulare* subsp. *intracellulare* | *M. fortuitum* | 16S | 1 |
| 2026500575 | *M. fortuitum* | *M. avium* | 16S | 1 |
| 2026500579 | *M. intracellulare* subsp. *intracellulare* | *M. avium* | 16S | 1 |
| 2026500587 | *M. abscessus* subsp. *abscessus* | *M. kansasii* | hsp65 | 1 |

The reads behind them, one row each (`just lab-id-hits`, 2026-12-25, with the version 82 end
trimming): the read's call with the best NCBI identity, the GTDB call where it differs, and for a
poor read the reason it has none. "No Q20" is "no part of the read reaches Phred 20". Every 16S
call here rests on a best hit of 99 % or more, so the genus rule leaves them as they are.

| `TNR` | File | Gene | Result |
|---|---|---|---|
| 2023336023 | `2023336023 LC19 trocken_Mbak14.ab1` | 16S | *M. wolinskyi* 99.89 % |
| 2023336023 | `2023336023 LC20 schleimig_Mbak14.ab1` | 16S | *M. wolinskyi* 99.89 % |
| 2023336023 | `2023336023 LC2_Mbak14.ab1` | 16S | *M. wolinskyi* 99.65 % |
| 2023336023 | `2023336023 LC6_Mbak14.ab1` | 16S | *M. wolinskyi* 99.89 % |
| 2023337570 | `2023337570 MTB A6_Mbak14.ab1` | 16S, direct | *M. chelonae/abscessus* complex 100.00 % |
| 2023339046 | `2023339046 LC4 weisslich_Mbak14.ab1` | 16S | *Mycobacterium* sp. 99.55 % (GTDB *M. fortuitum* complex 99.55 %) |
| 2023339046 | `2023339046 LC5 gelb_Mbak14.ab1` | 16S | *M. neoaurum* 99.77 % (GTDB 99.88 %) |
| 2023339046 | `2023339046 LC9_Mbak14.ab1` | 16S | *Mycobacterium* sp. 99.66 % (GTDB *M. fortuitum* complex 99.66 %) |
| 2023339046 | `2023339046 rpoB_rpoB-2573f.ab1` | rpoB | *M. septicum* 98.46 % |
| 2023339611 | `2023339611 MTB B11_Mbak14.ab1` | 16S, direct | *M. chubuense* 99.12 % |
| 2023500181 | `2023500181 LC9_Mbak14.ab1` | 16S | *M. wolinskyi* 99.77 % |
| 2023500360 | `2023500360 LC7_Mbak14.ab1` | 16S | *M. avium* complex (MAC) 99.89 % |
| 2023500360 | `2023500360 hsp65_Tb-11.ab1` | hsp65 | *M. colombiense* 98.69 % |
| 2023500360 | `2023500360 rpoB_rpoB-2573f.ab1` | rpoB | *M. colombiense* 98.73 % |
| 2023500377 | `2023500377 rpoB_rpoB-2573f.ab1` | rpoB | poor read: no Q20 |
| 2023500377 | `2023500377LC-8_Mbak14.ab1` | 16S | *Mycobacterium* sp. 99.77 % (GTDB *M. houstonense* 99.77 %) |
| 2023500377 | `2023500377rpoB_rpoB-2573f.ab1` | rpoB | *M. farcinogenes* 98.61 % (GTDB *M. fortuitum* 96.94 %) |
| 2023500408 | `2023500408 LC6_Mbak14.ab1` | 16S | *M. syngnathidarum* 99.77 % |
| 2024336004 | `2024336004 LC A1_Mbak14.ab1` | 16S | *M. intracellulare* subsp. *chimaera* 99.55 % (GTDB 99.43 %) |
| 2025500165 | `2025500165 rrl_MCLR21R.ab1` | rrl | *M. avium* 99.61 % (GTDB 99.74 %) |
| 2026333589 | `2026333589 LC2_Mbak14.ab1` | 16S | *M. chelonae/abscessus* complex 99.89 % |
| 2026337907 | `2026337907 MTB_Mbak14.ab1` | 16S, direct | *M. spongiae* 99.50 % over 400 bases (*M. chimaera* 99.37 % over 474) |
| 2026339199 | `2026339199 LC6_Mbak14.ab1` | 16S | *M. avium* complex (MAC) 99.67 % |
| 2026339199 | `2026339199 MTB_Mbak14.ab1` | 16S, direct | *M. chelonae/abscessus* complex 99.56 % |
| 2026500314 | `2026500314 LC10_Mbak14.ab1` | 16S | *M. chelonae/abscessus* complex 99.77 % |
| 2026500314 | `2026500314 erm41-2_erm41-f2.ab1` | erm(41) | poor read: no Q20 |
| 2026500314 | `2026500314 erm41-2_erm41-r2.ab1` | erm(41) | poor read: no Q20 |
| 2026500314 | `2026500314 rpoB-S._2573f.ab1` | rpoB | *M. chelonae* 98.87 % |
| 2026500567 | `2026500567 LC7_Mbak14.ab1` | 16S | *M. fortuitum* 99.89 % |
| 2026500572 | `2026500572 LC12_Mbak14.ab1` | 16S | *M. fortuitum* 99.89 % |
| 2026500575 | `2026500575 LC15_Mbak14.ab1` | 16S | *M. avium* 99.55 % |
| 2026500579 | `2026500579 LC18_Mbak14.ab1` | 16S | *M. avium* 99.66 % |
| 2026500587 | `2026500587 hsp65_Tb-11.ab1` | hsp65 | *M. kansasii* 99.48 % (GTDB 99.22 %) |

Thirteen of the nineteen rest on a **single read** and fifteen on a single gene, so for most of
them one repeat sequencing settles the question. That is the practical reading of the table: a
worklist, not a list of defects in the method. Four groups are worth naming.

**A run of 2026 lab numbers.** In five neighbouring numbers both sides see the same organisms
attached to different numbers: the app's call for each is the laboratory's call for an *adjacent
sequenced* number.

| `TNR` | Laboratory | App | The app's name is the laboratory's name for |
|---|---|---|---|
| 2026500567 | *M. colombiense* | *M. fortuitum* | 2026500569 (*M. fortuitum* complex), the next sequenced number |
| 2026500572 | *M. intracellulare* | *M. fortuitum* | 2026500569 before it and 2026500575 after it |
| 2026500575 | *M. fortuitum* | *M. avium* | 2026500578 (*M. avium*), the next sequenced number |
| 2026500579 | *M. intracellulare* | *M. avium* | 2026500578 (*M. avium*), the number before it |
| 2026500587 | *M. abscessus* subsp. *abscessus* | *M. kansasii* | 2026500585 (*M. kansasii*), the number before it |

The hit lists are unambiguous — …572 *M. fortuitum* 99.89 %, …575
and …579 *M. avium* 99.55 % and 99.66 % with no *M. intracellulare* in the top eight — so this is not a sequence
being misread. The displacement does not run in one direction, which is what a transposition on a
plate looks like rather than a systematic offset. It needs the laboratory's plate sheet, not a code
change.

**The laboratory reports the *M. tuberculosis* complex and the app an NTM.** Four samples, and the
ones that cannot be a naming or a ranking question: no part of the reference pool places an MTBC
sequence near any of these species.

- **2023500360** is the strongest of the nineteen. Three independent genes of the same culture
  agree against a laboratory *M. tuberculosis*: 16S places it in the *M. avium* complex, and
  hsp65 and rpoB name *M. colombiense*, a member of it. Three genes do not agree on a wrong answer.
- **2026333589** (BCG), **2023339611** and **2023337570** each rest on one 16S read,
  two of them from a direct-detection unit with no culture reads beside it
  ([REPORTS.md](REPORTS.md#7-sample-summary)). A repeat is the cheapest next step.

**Two names in one complex, or one genus apart.** The expected residue of naming a complex member
from a single gene:

- **2023500181** and **2023336023**: laboratory *M. jacuzzii*, app *M. wolinskyi*, twice. 16S
  separates the two by one base, so adding the *M. jacuzzii* record moves as many correct calls as
  wrong ones (section 7.2).
- **2023339046**: *M. bacteremicum/neoaurum* against *M. septicum*.
- **2026500314**: *M. abscessus* subsp. *massiliense* against *M. chelonae*, neighbouring species of
  the chelonae-abscessus complex, called here from 16S and rpoB together.
- **2026339199** is the only one of the nineteen whose own two units also disagree: the culture
  reads give MAC, the direct detection the *M. chelonae/abscessus* complex, and the sample carries
  the flag that says so. Neither is the laboratory's *M. abscessus*.

**Species the taxonomy does not place.** *M. syngnathidarum* and *M. jacuzzii* have no NCBI subgenus
at all (taxids 1908205 and 344984 sit directly under the genus), so like *M. farcinogenes* they
share no taxon with a *M. fortuitum* complex 16S call — which is why 2023500377 and 2023500408 count
as contradictions rather than as a less specific answer. Whether the curated part of the table
should place them is a laboratory decision, within the limits of section 5.2.

**A sample its rrs reads could not name.** `2023500014` (laboratory *M. avium*) used to contradict the
laboratory, then made no call, and is now a `match`. Seven of its eight reads are *rrs* #289/#261, the
*M. tuberculosis* complex resistance assay, which names no species at all since section 7.8; six of the
seven are poor reads in any case, and the seventh leaves 134 usable bases. The eighth,
`2023500014_LC12_2023-01-19_16-46-24_A03.ab1`, is a 16S read named by its label only, analysed
since 2026-12-21 (section 6); it names *M. avium*. Before the rrs rule the sample did
produce a species, and the way it did shows a limit of the reference pool rather than of the rules:
every separate NCBI 16S record stops inside such a short read and is dropped by the covering rule,
so the only NCBI reference spanning it was a *M. marinum* genome region at 98.50 %, where GTDB's
amplicons, which do span the read, put *M. avium* (the laboratory's answer) first at 98.51 % with
five other species one mismatch behind. `just lab-id-hits` prints each hit's reference span and
whether the call rests on it, so cases of this shape are visible at a glance.

### 7.10 Reads of one sample that disagree

The 18 `app_discordant` samples (section 6) are not a failure of the analysis. The sample summary
pools a lab number's culture reads into one unit whatever their LC number
([REPORTS.md](REPORTS.md#7-sample-summary)); when two of them share no taxon it names no winner and
reports no identification, with a flag naming the reads, because only the laboratory can say which
culture belongs to the patient.

In 15 of the 18 the disagreement is between 16S reads of different cultures of one lab number, and
the reads themselves are clean: 99.5–100 % identity, most without a second peak. Each is a good
sequence of a different organism, often of another genus or complex:

| `TNR` | Reads |
|---|---|
| 2026500081 | LC2, LC4, `fein` LC8: *M. avium* 99.7–100 % · `weiss` LC7: *M. mageritense* 99.89 % |
| 2024338534 | LC3, LC8: *M. chelonae/abscessus* complex 99.89 % · LC9: *M. xenopi* 99.78 % |
| 2023335495 | LC7, `feine Kol` LC12: *M. intracellulare* subsp. *chimaera* · `trockene Kol` LC13: *M. kansasii* complex 99.77 % |
| 2025342046 | `7H11` LC11: *M. chimaera* · `MGIT` LC10: *M. spongiae* · `wdh` LC1: *M. gordonae* complex |
| 2024500265 | LC3: *M. gordonae* complex · LC5: *M. tuberculosis* complex |
| 2023500208 | LC19: *M. avium* · LC10: *M. kansasii* complex |

The file names often say why: different colony morphologies picked from one plate (`weiss`/`fein`,
`trockene`/`feine Kol`), different media (7H11, MGIT), a repeat (`wdh`), and repeat specimens share
a lab number (section 8). So these are mixed cultures, several isolates under one number, or a
contamination or mix-up in the laboratory — questions for the sample's history, not for the
references. A read-quality rule cannot settle them either, since neither read is the weaker one.

The other three are gene pairs, and there one read usually is the weak one:

- **2024500640**: 16S *M. kansasii* complex at 99.89 %, against hsp65 reads at 96.85 % and
  95.55 % with second peaks at 20 and 30 positions.
- **2024500096**: 16S MAC at 99.77 %, against an rpoB read whose best hit is *Turicella* at
  96.02 % with second peaks at 107 positions — a contaminated rpoB PCR rather than a second
  mycobacterium.
- **2023500174**: 16S *M. syngnathidarum* at 100 % against rpoB *M. senegalense* at 99.16 %, both
  good reads; neither species has an NCBI subgenus, so the two share no taxon (sections 7.2, 7.7).

The mixed-trace warning (`summary-flag-mixed-trace`) already marks the weak reads of the gene
pairs. Leaving such a read out automatically would decide these samples, but it would also hide a
real second organism in a mixed culture, so they stay discordant.

## 8. Limits of the comparison

- **The export is the reference, not a truth.** It holds the result the laboratory reported, by
  whatever method — often MALDI-TOF, LightCycler or GenoType rather than the reads in the folder.
  Where it is based on a method the app does not run, a difference says nothing about the app.
- **Only 1,838 of 9,494 exported samples have reads here**, and 725 samples with reads are not in
  the export. The sample set is what happens to be on the disk, not a designed panel. Common species
  dominate, and a species that is rare here is represented by one or two samples or not at all —
  which is exactly where a missing reference stays hidden.
- **A sample's reads may be older or newer than its entry**, and repeat cultures share a lab
  number.
- **`app_discordant` is not counted as either side being wrong**: the app deliberately reports no
  identification when the reads of one sample contradict each other, and the 18 such samples need a
  person to look at them. Fifteen of the 18 are 16S reads of one sample's cultures naming different
  organisms, which is a question for the laboratory rather than for the analysis; the other three
  are a gene pair disagreeing (16S against rpoB twice, 16S against hsp65; section 7.10).

## 9. Files

| | |
|---|---|
| The mismatches, to check by hand | [LAB_MISMATCHES.md](LAB_MISMATCHES.md) |
| The test and the `KEIM` reader | [`tb-sequencing/src/sample_summary/lab_comparison.rs`](../tb-sequencing/src/sample_summary/lab_comparison.rs) |
| The algorithm it tests | [`tb-sequencing/src/sample_summary.rs`](../tb-sequencing/src/sample_summary.rs), [REPORTS.md](REPORTS.md#7-sample-summary) |
| How the references are built | [REFERENCES.md](REFERENCES.md), [NCBI.md](NCBI.md) |
| Reference length and ranking | [SHORT_REFERENCES.md](SHORT_REFERENCES.md) |
| Species groups | [REFERENCES.md](REFERENCES.md#5-from-hits-to-a-species-name), [`tb-refs/data/species_groups.tsv`](../tb-refs/data/species_groups.tsv) |
| Added records | [`res/sequences/sequences.toml`](../res/sequences/sequences.toml) |
