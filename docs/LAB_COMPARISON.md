# Comparison with the laboratory's identifications

The sample summary names one species per lab number from the reads of a run
([REPORTS.md](REPORTS.md#7-sample-summary)). This page describes the test that compares those
names with the laboratory's own results, what it found on 1,746 samples of the strain collection
(96.4 % concordant), and what was changed because of it.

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
| `overlap` | taxa in common, neither inside the other |
| `mismatch` | no taxon in common |
| `app_discordant` | the app found the sample's reads contradicting each other and named nothing |
| `app_no_call` | no read of the sample gave a call |
| `lab_unparsed` | section 2 |

**Concordant** is the sum of the first four rows: the app and the laboratory do not contradict each
other. The app is deliberately allowed to be less specific — 16S alone names a complex — and more
specific, where a refining read resolves a subspecies.

## 4. What the app does not decide

Three things are outside what the sequenced genes can decide, so the test must not count them as
errors.

- **Differentiating the *M. tuberculosis* complex.** The laboratory uses GenoType MTBC
  (*gyrB* polymorphisms, reverse hybridisation; handbook 32.43502). None of the sequenced genes
  separates the members, so every complex read is widened to the complex
  (`mtbc_widened`), and an identified complex lists "differentiation (GenoType MTBC)" as the next
  step. A laboratory result inside the complex (*M. tuberculosis*, *M. bovis*, *M. bovis* BCG,
  *M. africanum*, *M. microti*, *M. caprae*) is therefore `mtbc_not_differentiated`, a correct
  result with a remark, not a mismatch.
- **pncA.** pncA is sequenced for pyrazinamide resistance only (handbook 32.43616), never for
  identification. Until this comparison the sample summary let a pncA read separate *M. bovis*
  from *M. tuberculosis*, which produced 12 contradictions with the laboratory's own complex
  names. pncA now follows the same rule as every other gene
  (`read_call`, `ANALYSIS_VERSION` 77).
- **The *M. tuberculosis* complex *rrs* assay.** #289/#261 is sequenced for amikacin and
  capreomycin resistance (handbook 32.43613); its 212 bp product does not separate the complex from
  the *M. kansasii* complex, so the read names no species at all
  (`NO_SPECIES_ASSAY`, `ANALYSIS_VERSION` 79, section 6.8). The 16S 3′-end assay
  (Bact-1098s/1525a, 32.43506) *is* an identification protocol and keeps its call.

## 5. Results

10,305 AB1 files, of which 3,700 are reads of a gene the app analyses; the rest are other assays
(DPO, FungiQuant, ITS, gyrA) and are skipped. 2,438 samples had a usable read, 1,746 of them were
in the export. One scan of the whole folder takes about seven hours in release mode.

### 5.1 After the changes of section 6

| Outcome | Samples | % |
|---|---:|---:|
| `match` | 1,073 | 61.5 |
| `app_less_specific` | 379 | 21.7 |
| `mtbc_not_differentiated` | 159 | 9.1 |
| `app_more_specific` | 73 | 4.2 |
| **Concordant** | **1,684** | **96.4** |
| `app_discordant` | 22 | 1.3 |
| `mismatch` | 21 | 1.2 |
| `app_no_call` | 19 | 1.1 |
| `overlap` | 0 | 0.0 |

`app_less_specific` is the largest non-identical outcome and is where the method's real limit sits:
the app reports a complex label where the laboratory reports a species. 158 of the 379 are
*M. avium* complex, 128 the *M. gordonae* complex, 42 *M. simiae*, 19 *M. kansasii*, nine the
*M. marinum/ulcerans* group, six *M. chelonae/abscessus*, and 15 are the bare genus
(section 6.6). In each the 16S read cannot separate the members (section 6.2),
and the laboratory's name comes from a method the app does not run. A read of the refining gene —
NTM rpoB or hsp65 — resolves them, and the pipeline already uses it when it is there; these
samples were sequenced for 16S only.

### 5.2 Before the two assay rules of section 6.8

Everything up to section 6.7 was in place; the *M. tuberculosis* complex *rrs* assay still named a
species, and a 16S call still needed only 100 aligned bases:

| Outcome | Samples | % |
|---|---:|---:|
| `match` | 1,066 | 61.1 |
| `app_less_specific` | 372 | 21.3 |
| `mtbc_not_differentiated` | 159 | 9.1 |
| `app_more_specific` | 74 | 4.2 |
| **Concordant** | **1,671** | **95.7** |
| `app_discordant` | 36 | 2.1 |
| `mismatch` | 23 | 1.3 |
| `app_no_call` | 16 | 0.9 |
| `overlap` | 0 | 0.0 |

### 5.3 Before the tie rule of section 6.6

The reference and group changes of sections 6.1 to 6.4 were in place, the tie rule of 6.6 was not:

| Outcome | Samples | % |
|---|---:|---:|
| `match` | 1,065 | 61.0 |
| `app_less_specific` | 367 | 21.0 |
| `mtbc_not_differentiated` | 158 | 9.0 |
| `app_more_specific` | 73 | 4.2 |
| **Concordant** | **1,663** | **95.2** |
| `app_discordant` | 41 | 2.3 |
| `mismatch` | 24 | 1.4 |
| `app_no_call` | 16 | 0.9 |
| `overlap` | 2 | 0.1 |

### 5.4 Before all of them

The same 1,746 samples, with the reference data and rules as they stood before section 6:

| Outcome | Samples | % |
|---|---:|---:|
| `match` | 1,225 | 70.2 |
| `app_less_specific` | 252 | 14.4 |
| `app_more_specific` | 122 | 7.0 |
| **Concordant** | **1,599** | **91.6** |
| `mismatch` | 84 | 4.8 |
| `app_discordant` | 38 | 2.2 |
| `app_no_call` | 16 | 0.9 |
| `overlap` | 9 | 0.5 |

Concordance rose from 91.6 % to 96.4 % and the contradictions fell from 84 to 21. The tables are
not read column by column: `match` is *lower* in 5.1 than in 5.4, because 159 complex samples moved
to `mtbc_not_differentiated` (section 4) and about 130 *M. gordonae* samples moved to
`app_less_specific` once the group was introduced (section 6.2). Both moves are deliberate: the
app now says less than before, and what it says is right. The same holds for the step 5.3 to
5.2: it adds five samples to `app_less_specific` and takes five away from `app_discordant`, so a
rule that makes the app *less* specific on one read lets the sample as a whole be decided by
another (section 6.6).

The last step, 5.2 to 5.1, is the clearest case of the same principle. Taking the species call away
from one assay and raising the length a 16S call needs (section 6.8) silenced about sixty reads,
and **not one sample lost a correct identification**: `app_discordant` fell from 36 to 22 and
`mismatch` from 23 to 21, while `match` and `app_less_specific` each gained seven. Samples whose
reads had contradicted one another are now decided by the reads that do identify, and no
`app_discordant` flag mentions the *rrs* assay any more, where thirteen did before. Three samples
moved to `app_no_call`, where the app says nothing instead of something unfounded.

## 6. The contradictions, and what came of them

Every group of contradictions was examined by submitting the Q20-trimmed read to NCBI BLAST
(`blastn`, `core_nt`) and comparing its ranking with the app's own hit list (`just lab-id-hits`).
Four causes accounted for almost all of them, and a fifth — reads from an assay that cannot name a
species (section 6.8) — for most of the rest.

### 6.1 The *M. tuberculosis* complex (12 samples)

*M. bovis* BCG, *M. bovis* and *M. microti* were named *M. tuberculosis*. Two causes, both fixed:
pncA was differentiating (section 4), and the species-group table did not hold the complex members
at all. NCBI has demoted them from species to `BIOTYPE` nodes named "Mycobacterium tuberculosis
variant bovis", which `cosmic-refs` only read as "subsp." — so *M. bovis* counted as a species in
no group. `subspecies_as_species` now reads "variant" as well
([REFERENCES.md](REFERENCES.md#5-from-hits-to-a-species-name), `SUBSPECIES_RANKS`), which adds the five variants
to the complex. This is one of three deliberate differences from the frozen cosmic-seq output, each
named and asserted in [`cosmic-refs/tests/common/mod.rs`](../cosmic-refs/tests/common/mod.rs) so
that any *other* change to the table still fails the golden tests; the other two are the curated
*M. gordonae* complex (section 6.2) and the *M. vulneris* override (section 6.5).

### 6.2 *M. gordonae* and its new neighbours (about 40 samples)

16S reads of samples the laboratory calls *M. gordonae* were named *M. camsae*, *M. pumcae*,
*M. vicinigordonae* or *M. paragordonae*. BLAST confirms the app: one such read is 100 % identical
to *M. camsae* (1,644 bits) and one base from *M. gordonae* (1,639). 16S cannot separate these
species, and the laboratory reports the complex ("Mycobacterium gordonae Komplex",
"gordonae/paragordonae").

A curated **M. gordonae complex** was therefore added to
[`cosmic-refs/data/species_groups.tsv`](../cosmic-refs/data/species_groups.tsv) — *M. gordonae*,
*M. paragordonae*, *M. vicinigordonae*, *M. camsae*, *M. pumcae* — as the *M. kansasii* complex
already is. 16S reads of all five now read "M. gordonae complex". A read that matches
*M. gordonae* alone is reported as the complex too, which is what 16S supports; the species name
needs a refining gene.

### 6.3 A partial reference outscoring a full-length one (2 samples)

Two *M. septicum* samples were named *M. nivoides*, 16S **and** rpoB agreeing on it. The rpoB read
is 710 bases; the only NCBI *M. nivoides* record covers 481 of them at 98.13 %, the *M. septicum*
type-strain complete cds covers all 710 at 98.05 %. Identity is matches per reference span, so the
lead came from the 229 bases the shorter record does not cover. BLAST ranks *M. septicum* far
ahead (1,279 bits against 1,240).

rpoB and hsp65 deliberately keep partial records, because many species have no other
([SHORT_REFERENCES.md](SHORT_REFERENCES.md#5-covering-hits-the-80--rule)), so instead of dropping
them the species call now promotes a clearly longer reference of practically the same identity:
`prefer_long_reference`, [section 7 of SHORT_REFERENCES.md](SHORT_REFERENCES.md#7-hsp65-and-rpob-a-clearly-longer-reference-wins-within-05-).
Both samples now read *M. septicum*.

### 6.4 Species with no usable reference (10 samples)

- ***M. basiliense*** (7 samples), described from Basel in 2019, was reported as
  "M. marinum/ulcerans group". The NCBI pool held no 16S record of it, so the reads fell to the
  neighbouring group. BLAST shows its own 16S at 100 % against *M. marinum* at 99 %: 16S does
  separate it. `LR216719.1` (1,518 bp, the full gene despite its "partial" title) was added
  through [`sequences.toml`](../res/sequences/sequences.toml); the reads now read
  *M. basiliense* at 99.2 %.
- ***M. farcinogenes*** (3 samples) was reported as *M. fortuitum*: the pool had no
  *M. farcinogenes* rpoB at all, and GTDB has no representative either. BLAST puts
  `AY262742.1` (strain 3753, complete cds) first at 99 %, ahead of *M. senegalense* and
  *M. fortuitum*; it was added the same way. The type strain DSM 43637 has only a 398 bp record,
  shorter than a 2573f/3337r read and therefore the very kind of reference section 6.3 is about,
  and the species' only complete genome (NZ_CP080510.1, strain BKK/CU-MFGLA-001) matches such
  reads 1.8 % *worse* than *M. fortuitum* does — it is not used. The reads now read
  *M. farcinogenes* at 98.5 %. Three of the four samples involved now match outright, but only
  because of the tie rule of section 6.6, for a reason worth its own note: NCBI no longer
  places the species in subgenus *Mycolicibacterium* (taxid 1802 sits directly under genus
  *Mycobacterium*), so *M. farcinogenes* is in no species group, and the sample's 16S read — which
  can only say "M. fortuitum complex" — shares no taxon with the rpoB call. Until section 6.6 that made the
  samples `app_discordant`; now the 16S read says only "Mycobacterium sp." and the rpoB call
  decides. The one remaining contradiction is the sample the export itself calls the
  M. fortuitum group. Whether the curated part of the group table should re-adopt the
  farcinogenes–senegalense clade is a question for the laboratory, not something to decide from
  the reads.

### 6.5 *M. vulneris*, a MAC species NCBI files elsewhere (2 samples)

Two samples the export calls the *M. avium* complex were read as *M. vulneris* — correctly, as far
as the read goes, but the sample then contradicted the laboratory instead of refining it, because
NCBI puts taxid 547163 in subgenus *Mycolicibacterium* (the *M. fortuitum* group) while the species
was described as a member of the *M. avium* complex, from MAC sequevar MAC-Q
([van Ingen et al. 2009, IJSEM 59:2277](https://doi.org/10.1099/ijs.0.008854-0); its genome
announcement likewise treats it as MAC, [Amrine et al. 2014](https://doi.org/10.1128/genomeA.00370-14)).
A curated `override` row in
[`cosmic-refs/data/species_groups.tsv`](../cosmic-refs/data/species_groups.tsv) moves it into the
complex. Both samples are now concordant, and two further samples the laboratory itself calls
*M. vulneris* match as before.

### 6.6 A tie that spanned a group and an ungrouped species (5 samples)

16S cannot separate the members of a complex, so when the tied best hits include a member of a
species group the app reports the group. That rule quietly assumed every tied species *has* a
group, and NCBI leaves many directly under the genus: a tie between, say, *M. farcinogenes* and the
*M. fortuitum* group named the group, although the read cannot exclude the ungrouped species.

`mycobacterial_call` now counts a tied species in no group as a taxon of its own, so such a tie
reads "Mycobacterium sp." (`ANALYSIS_VERSION` 78). Two kinds of hit are excluded from the tie
outright, since neither is a named species: the GTDB *M. europaeum_A* accession of
`UNGROUPED_16S_ACCESSIONS`, and GTDB `sp<digits>` placeholders.

18 samples now carry the bare genus, 16 of them counted `app_less_specific` and 2 matching a
laboratory "Mycobacterium sp.". The gain is at sample level: a genus call still intersects with a
species call from another gene, so five samples that were `app_discordant` are now decided by
their refining read. Three of them are the *M. farcinogenes* samples of section 6.4, which the app
had been unable to report at all because their 16S read insisted on the *M. fortuitum* complex.

### 6.7 The rest

The 21 contradictions that remain are single samples, almost all between distant species
(*M. tuberculosis* against *M. avium*, *M. abscessus* against *M. kansasii*). These are not
analysis errors: a read and a laboratory result that far apart point to a mix-up, a contamination
or a transcription error on either side, and each needs the sample's history. They stay in the
report, listed by `KEIM` → app identification, for review with the laboratory. Three groups are
worth naming:

- **A run of 2026 lab numbers** (…567, …572, …575, …579, …587; a sixth, …578, left this group with
  the rules of section 6.8 and now agrees with the laboratory) where both sides see the same
  organisms attached to neighbouring numbers: in each the app's call is the laboratory's call for
  an *adjacent* sequenced number. The hit lists are unambiguous (…572
  *M. fortuitum* 98.98 %, the next species 0.45 % behind; …575 and …579 *M. avium* 99.00 % with no
  *M. intracellulare* in the top eight), so this looks like an off-by-one on a plate rather than a
  sequence being misread. It needs the laboratory's plate sheet, not a code change.
- **Two *M. jacuzzii* samples read *M. wolinskyi***, and single samples where the two names are in
  one complex (septicum/neoaurum-bacteremicum, chelonae/abscessus-massiliense). These are the
  expected residue of naming a complex member from
  one gene.
- ***M. syngnathidarum*** and ***M. jacuzzii*** have no NCBI subgenus at all (taxids 1908205 and
  344984 sit directly under the genus), so like *M. farcinogenes* they share no taxon with a
  *M. fortuitum* complex 16S call. Whether the curated part of the table should place them is a
  laboratory decision.

One sample showed a limit of the reference pool rather than of the rules, and led to the change of
section 6.8. `2023500014` has seven *rrs* reads of which six are poor; the seventh leaves 134
usable bases. Every separate NCBI 16S record stops inside such a read and is dropped, so the only
NCBI reference that spanned it was a *M. marinum* genome region at 98.50 %, and the app reported
the *M. marinum/ulcerans* group where nothing is decidable — GTDB's amplicons, which do span the
read, put *M. avium* (the laboratory's answer) first at 98.51 % with five other species one
mismatch behind. A 134 bp 16S read should not yield a species call at all. `just lab-id-hits` now
prints each hit's reference span and whether the call rests on it, so cases of this shape are
visible at a glance.

### 6.8 Reads that may not name a species (about 60 reads)

The remaining discordances were not disagreements about a sequence but about what an assay is for.

- **The *M. tuberculosis* complex *rrs* assay** (primers #289 and #261, handbook 32.43613,
  *Spezielle Untersuchungen*) is a resistance test for amikacin and capreomycin. Its 212 bp product
  lies in a stretch of 16S that the complex shares with the *M. kansasii* complex and others, so
  the read cannot name a species — and when it was allowed to try, it contradicted the sample's own
  identification reads. Thirteen of the 36 `app_discordant` samples were exactly that: an *rrs*
  read pulling against a 16S or hsp65 read that had already decided the sample. The read now
  reports `not used for identification` (`NO_SPECIES_ASSAY`, `batch::identifying_assay`) and
  contributes no taxon to the sample summary. The MTBC sanity check of its *resistance* calls is
  untouched: `species_validated` reads the hits' descriptions, not the species call.
- **A minimum length for a 16S call.** The 5′-part assay (Mbak283f/Mbak264r, handbook 32.43304,
  sequenced with Mbak14) is read out over 400 bases and more, so a call that rests on less than
  that is resting on the conserved core. A 16S species call now needs an alignment of 400 reference
  bases (`MIN_SPECIES_SPAN_16S`) instead of the 100 every other gene uses; shorter reads report
  `no alignment >= 400 bp`. Of the 2,323 16S reads in this comparison only nine fall below the
  floor, where a 500 bp floor would have silenced a sixth of them — 400 is set just under the
  routine Mbak14 read, not at the middle of the distribution.

Neither rule cost a single correct identification (section 5, 5.2 → 5.1). Together they took the
species call away from fifty *rrs* reads and nine short 16S reads: `app_discordant` fell from 36 to
22, no remaining discordance mentions the *rrs* assay, and `2023500014` — the 134 bp read above —
now reports no
identification instead of a group it could not support. The 16S 3′-end assay (Bact-1098s/1525a,
32.43506) was examined in the same pass and **keeps** its call: it is the handbook's own
identification protocol, and silencing it would have moved eleven *M. marinum* samples, all of
which the laboratory confirms, from `match` to `app_less_specific`.

## 7. Limits of the comparison

- **The export is the reference, not a truth.** It holds the result the laboratory reported, by
  whatever method — often MALDI-TOF, LightCycler or GenoType rather than the reads in the folder.
  Where it is based on a method the app does not run, a difference says nothing about the app.
- **Only 1,746 of 9,597 exported samples have reads here**, and 692 samples with reads are not in
  the export. The sample set is what happens to be on the disk, not a designed panel.
- **A sample's reads may be older or newer than its entry**, and repeat cultures share a lab
  number.
- **`app_discordant` is not counted as either side being wrong**: the app deliberately reports no
  identification when the reads of one sample contradict each other, and the 22 such samples need a
  person to look at them. Eighteen of the 22 are two 16S reads of one culture naming different
  organisms, which is a question for the laboratory rather than for the analysis; the other four
  are a gene pair disagreeing (16S against rpoB, hsp65 or pncA, and one rpoB against rpoB).

## 8. Files

| | |
|---|---|
| The test and the `KEIM` reader | [`tb-sequencing/src/sample_summary/lab_comparison.rs`](../tb-sequencing/src/sample_summary/lab_comparison.rs) |
| The algorithm it tests | [`tb-sequencing/src/sample_summary.rs`](../tb-sequencing/src/sample_summary.rs), [REPORTS.md](REPORTS.md#7-sample-summary) |
| Reference ranking | [SHORT_REFERENCES.md](SHORT_REFERENCES.md) |
| Species groups | [REFERENCES.md](REFERENCES.md#5-from-hits-to-a-species-name), [`cosmic-refs/data/species_groups.tsv`](../cosmic-refs/data/species_groups.tsv) |
