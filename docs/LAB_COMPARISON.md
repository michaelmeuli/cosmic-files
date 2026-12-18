# Comparison with the laboratory's identifications

The sample summary names one species per lab number from the reads of a run
([REPORTS.md](REPORTS.md#7-sample-summary)). This page describes the test that compares those
names with the laboratory's own results, what it found on 1,746 samples of the strain collection
(95.2 % concordant), and what was changed because of it.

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

Two tasks of the laboratory are outside the app, so the test must not count them as errors.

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

## 5. Results

10,305 AB1 files, of which 3,700 are reads of a gene the app analyses; the rest are other assays
(DPO, FungiQuant, ITS, gyrA) and are skipped. 2,438 samples had a usable read, 1,746 of them were
in the export. One scan of the whole folder takes about seven hours in release mode.

### 5.1 After the changes of section 6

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

`app_less_specific` is the largest non-identical outcome and is where the method's real limit sits:
the app reports a complex label where the laboratory reports a species. 150 of the 367 are
*M. avium* complex, 128 the *M. gordonae* complex, 42 *M. simiae*, 19 *M. kansasii*. In each the
16S read cannot separate the members (section 6.2), and the laboratory's name comes from a method
the app does not run. A read of the refining gene — NTM rpoB or hsp65 — resolves them, and the
pipeline already uses it when it is there; these samples were sequenced for 16S only.

### 5.2 Before them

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

Concordance rose from 91.6 % to 95.2 % and the contradictions fell from 84 to 24. The two tables
are not read column by column: `match` is *lower* in the first, because 158 complex samples moved
to `mtbc_not_differentiated` (section 4) and about 130 *M. gordonae* samples moved to
`app_less_specific` once the group was introduced (section 6.2). Both moves are deliberate: the
app now says less than before, and what it says is right.

## 6. The contradictions, and what came of them

Every group of contradictions was examined by submitting the Q20-trimmed read to NCBI BLAST
(`blastn`, `core_nt`) and comparing its ranking with the app's own hit list (`just lab-id-hits`).
Four causes accounted for almost all of them.

### 6.1 The *M. tuberculosis* complex (12 samples)

*M. bovis* BCG, *M. bovis* and *M. microti* were named *M. tuberculosis*. Two causes, both fixed:
pncA was differentiating (section 4), and the species-group table did not hold the complex members
at all. NCBI has demoted them from species to `BIOTYPE` nodes named "Mycobacterium tuberculosis
variant bovis", which `cosmic-refs` only read as "subsp." — so *M. bovis* counted as a species in
no group. `subspecies_as_species` now reads "variant" as well
([REFERENCES.md](REFERENCES.md#5-from-hits-to-a-species-name), `SUBSPECIES_RANKS`), which adds the five variants
to the complex. This is the one deliberate difference from the frozen cosmic-seq output, asserted
as such in `cosmic-refs/tests/species_groups.rs`.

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
  *M. farcinogenes* at 98.5 %, and one of the three samples matches outright. The other two are
  now `app_discordant`, as is a fourth the export calls the M. fortuitum group, for a reason worth its own note: NCBI no longer places the species in
  subgenus *Mycolicibacterium* (taxid 1802 sits directly under genus *Mycobacterium*), so
  *M. farcinogenes* is in no species group, and the sample's 16S read — which can only say
  "M. fortuitum complex" — shares no taxon with the rpoB call. The app is right about the species
  and right that the two reads do not agree as the table stands; whether the curated part of the
  group table should re-adopt the farcinogenes–senegalense clade is a question for the laboratory,
  not something to decide from the reads.

### 6.5 The rest

The 24 contradictions that remain are single samples, almost all between distant species
(*M. tuberculosis* against *M. avium*, *M. abscessus* against *M. kansasii*). These are not
analysis errors: a read and a laboratory result that far apart point to a mix-up, a contamination
or a transcription error on either side, and each needs the sample's history. They stay in the
report, listed by `KEIM` → app identification, for review with the laboratory.

Two pairs are not of that kind and deserve a second look: two *M. avium* complex samples read
*M. vulneris* (a MAC member the export does not use), and two *M. jacuzzii* samples read
*M. wolinskyi*. Both pairs are close relatives rather than mix-ups, and in both the two sides are
naming the same organism from different vocabularies.

## 7. Limits of the comparison

- **The export is the reference, not a truth.** It holds the result the laboratory reported, by
  whatever method — often MALDI-TOF, LightCycler or GenoType rather than the reads in the folder.
  Where it is based on a method the app does not run, a difference says nothing about the app.
- **Only 1,746 of 9,597 exported samples have reads here**, and 692 samples with reads are not in
  the export. The sample set is what happens to be on the disk, not a designed panel.
- **A sample's reads may be older or newer than its entry**, and repeat cultures share a lab
  number.
- **`app_discordant` is not counted as either side being wrong**: the app deliberately reports no
  identification when the reads of one sample contradict each other, and the 41 such samples need a
  person to look at them. Three of them are the *M. farcinogenes* case of section 6.4.

## 8. Files

| | |
|---|---|
| The test and the `KEIM` reader | [`tb-sequencing/src/sample_summary/lab_comparison.rs`](../tb-sequencing/src/sample_summary/lab_comparison.rs) |
| The algorithm it tests | [`tb-sequencing/src/sample_summary.rs`](../tb-sequencing/src/sample_summary.rs), [REPORTS.md](REPORTS.md#7-sample-summary) |
| Reference ranking | [SHORT_REFERENCES.md](SHORT_REFERENCES.md) |
| Species groups | [REFERENCES.md](REFERENCES.md#5-from-hits-to-a-species-name), [`cosmic-refs/data/species_groups.tsv`](../cosmic-refs/data/species_groups.tsv) |
