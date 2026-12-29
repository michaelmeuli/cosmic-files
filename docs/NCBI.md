# NCBI databases, type material and the references of this program

<!-- read against the code: 2026-12-29 -->

This page explains what the NCBI reference sequences of cosmic-files are, where they come from and
how far they can be trusted. For the module as a whole see [SEQUENCING.md](SEQUENCING.md); for
both reference sources and how they are used, see [REFERENCES.md](REFERENCES.md).

## 1. What this program does

cosmic-files is a fork of the COSMIC file manager that analyses the lab's mycobacterial Sanger
reads (`.ab1` files):

1. It reads the **file name** to get the lab number and the sequenced target.
2. It takes the basecalls from the file and trims low-quality ends (Q20).
3. It aligns the read against the **reference sequences** of that target.
4. It reports the closest species and, for some targets, predicted drug resistance, in a preview
   pane and in CSV and PDF reports.

The references are compiled into the program, so analysis needs no network. The reference files
are committed to the repository; NCBI is contacted only while the program is **built**, and only
for a file that is missing or empty.

A species call means "the reference most similar to this read". It can only be as good as the
references and their labels.

## 2. The NCBI databases

NCBI hosts many linked databases. The ones relevant to sequences:

| Database | Content | Used here |
|---|---|---|
| **Nucleotide** (`nuccore`) | DNA and RNA sequences: single genes, complete genomes, draft-genome contigs | yes |
| **SRA** (Sequence Read Archive) | Raw reads from high-throughput sequencing | no |
| **Trace Archive** | Older raw Sanger traces | no |
| **Assembly** / Datasets | Whole genome assemblies as units | only by the reference generator `tb-refs` (GTDB representative genomes), never at build time or in the app |
| **BioProject**, **BioSample** | Description of a study and of a biological sample | no |
| **Taxonomy** | Names, ranks and the tree used to label records | indirectly, through `[Organism]` and `type_material`; `tb-refs` reads it for the species groups |
| **Gene**, **Protein** | Gene summaries and protein sequences | no |

`tb-sequencing/build.rs` uses the E-utilities web interface: `esearch` finds records and `efetch` downloads them.
It addresses the Nucleotide database as `db=nucleotide` or `db=nuccore`; both mean the same
database.

### Record types in Nucleotide

| Type | Typical accession | Who is responsible | Notes |
|---|---|---|---|
| GenBank record | `MZ249501`, `KP676142` | The submitter | Often one gene from a PCR product. Mirrored with ENA and DDBJ (INSDC). |
| Complete genome | `CP000325`, `CU458896` | The submitter | Finished chromosome. |
| WGS contig or scaffold | `JASPGN010000025` | The submitter | A piece of a draft genome. |
| RefSeq targeted | `NR_102995` (rRNA), `NG_041982` | NCBI | Selected records, derived from INSDC data. |
| RefSeq genome | `NC_000962`, `NZ_JRMF01000040` | NCBI | Reference copy of a genome or contig, reannotated. |

### What "sequence quality" means here

- Nucleotide holds **consensus or assembled sequences**, not reads. A short GenBank rpoB or 16S
  entry may still rest on only one or two Sanger reads.
- No chromatogram comes with a record, so its base calls usually cannot be checked.
- Records can contain ambiguous bases, primer remnants or errors, mostly near the ends.
- GenBank content is changed by its submitter, not corrected by NCBI. Some deflines start with
  `UNVERIFIED:`; the program strips that prefix, so such records are used like any other.
- Species names are the ones on the record. Both *Mycobacterium* and the 2018 split genera
  (*Mycobacteroides*, *Mycolicibacterium*, …) occur.

## 3. Type material

### The concept

A bacterial species name is tied to a **type strain**: one deposited culture that defines the name.
If two organisms are to be called *M. kansasii*, the question is whether they belong with the *M.
kansasii* type strain. Type strains are kept in culture collections under several numbers (ATCC,
DSM, CIP, CCUG, JCM, NCTC); a superscript T marks them, for example CIP 108541<sup>T</sup>.

**Type material** is the broader term for any material that anchors a name: type strains and other
kinds of types, including those of subspecies.

### In NCBI

NCBI Taxonomy keeps lists of type material for names. Sequence records from such material are
marked, and `type_material[Filter]` restricts a search to them.

### What the filter gives and does not give

| It helps with | It does not guarantee |
|---|---|
| The species label: the sequence should come from the strain that defines the name | Good sequence quality |
| Avoiding misidentified clinical or environmental isolates | That every species is present: the type strain may have no record for this gene, or the record may not be marked |
| A smaller, less redundant reference set | Within-species diversity: a clinical isolate may differ from the type strain |
| | Stability: names are reclassified and sets change |

A GTDB species representative (used by the [GTDB references](REFERENCES.md#4-how-the-gtdb-references-are-built)) is
a different thing: a genome chosen to represent a genome-based species cluster. It is not
necessarily from the type strain, and GTDB has species without a validly published name
(`Mycobacterium sp022600695`).

## 4. How the NCBI references are fetched

### Step 1: bulk queries

[tb-sequencing/build.rs](../tb-sequencing/build.rs), `fetch_myco_sequences`:

| File | Gene term | Length (bp) | Type material only |
|---|---|---|---|
| `myco_erm41.fasta` | `erm(41)[Gene Name]` | 400–3000 | **no** |
| `myco_rpob.fasta` | `rpoB[Gene Name]` | 400–4500 | yes |
| `myco_hsp65.fasta` | `hsp65[Gene Name] OR groEL2[Gene Name]` | 400–3000 | yes |
| `myco_rrs.fasta` | `16S[Title] OR rrs[Gene Name]` | 1200–3500 | yes |
| `myco_rrl.fasta` | `23S ribosomal RNA[Title] OR rrl[Gene Name]` | 1200–3500 | yes |

All five are limited to `Mycobacteriales[Organism]`. That order also contains *Corynebacterium*,
*Nocardia*, *Rhodococcus* and others, so many references are not mycobacteria.

`[Gene Name]` and `[Title]` search what the record's annotation says. A record with a missing or
differently written annotation is not found.

`SLEN` limits the length of the whole record. Complete genomes are excluded, but **short WGS
contigs pass**, and are downloaded whole, including the sequence around the gene.

`myco_erm41.fasta` is generated but **not used** by the program. erm(41) reads are compared with
three fixed references (step 2).

### Step 2: single entries

`res/sequences/sequences.toml` names records to fetch by accession, locus tag or coordinates:

- the erm(41) references of *M. abscessus* subsp. *abscessus* and *bolletii* (the *massiliense*
  reference was made by hand);
- the pncA references (H37Rv, *M. bovis*, *M. canettii*);
- the H37Rv inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL and tlyA references (CDS with the promoter flank the WHO
  catalogue numbers; rpsL and tlyA also with a downstream flank, since their products run past the stop codon);
- the H37Rv rpoB, rrs, rrl and hsp65 references, used for the Mtb calls and the coordinates of
  the alignment PDFs;
- appended to the pooled files: the rpoB genes of 13 *Tsukamurella* type strains and of the
  *M. porcinum* type strain, two 16S entries, and the full-length hsp65, rrl and rrs of seven
  *M. kansasii* complex type strains.

### Step 3: ntm-db

Genes are cut out of the genomes of the [ntm-db](https://github.com/pathogen-profiler/ntm-db)
submodule and written to `ntmdb_<gene>.fasta`, one file per gene: they are a feed of their own,
reported under the NCBI source (`RefOrigin::NtmDb`, see
[REFERENCES.md](REFERENCES.md#1-three-feeds-two-sources)). Their accessions carry the genome
coordinates, `ACC:start-stop`. Resistance positions for rrs and rrl are called only on these
entries. For hsp65 only groEL2 is taken; groEL1, which is also annotated as groL, is left out
(`is_hsp65_paralog2`).

### Contents of the committed files (2026-12-19)

The git history records when a file changed; `res/sequences/references.lock` records the record
count of each.

| File | Records | Length (bp) | Written by |
|---|---|---|---|
| `myco_erm41.fasta` | 41 | 443–2948 | steps 1 and 2 |
| `myco_rpob.fasta` | 412 | 400–4405 | steps 1 and 2 |
| `myco_hsp65.fasta` | 491 | 400–1648 | steps 1 and 2 |
| `myco_rrs.fasta` | 2206 | 1220–3104 | steps 1 and 2 |
| `myco_rrl.fasta` | 44 | 1484–3401 | steps 1 and 2 |
| `ntmdb_erm41.fasta` | 1 | 522 | step 3 |
| `ntmdb_rpob.fasta` | 3 | 3435–3537 | step 3 |
| `ntmdb_hsp65.fasta` | 7 | 1617–1626 | step 3 |
| `ntmdb_rrs.fasta` | 8 | 1504–1549 | step 3 |
| `ntmdb_rrl.fasta` | 8 | 3091–3125 | step 3 |

## 5. Pitfalls

- **Files are downloaded only when missing or empty.** They are committed, so every checkout
  builds with the same references. A changed query has no effect until the file is deleted and
  the program rebuilt (or all are refetched with `just refetch-sequences`); review the diff
  before committing the new file.
- **A failed bulk download stops the build.** Each batch is retried up to five times; a batch
  that still fails, or returns something other than FASTA, ends the build with
  `fetch_myco: download of … failed`, and no partial file is written. Only an empty last batch,
  once the retries agree, ends a download early with a warning (efetch can return a few records
  fewer than esearch counted).
- **A failed single entry (step 2) only prints a warning** (`fetch_myco: failed to fetch …`).
  The build goes on without it. Look for that warning after a refresh.
- **No download date or query is stored** with the files. The git history shows when a file
  changed.
- `NCBI_API_KEY` must be set. It raises the request limit from 3 to 10 per second.
- The contact e-mail sent to NCBI is fixed in `tb-sequencing/build.rs`.

## 6. Checking or refreshing the references

1. Delete the `res/sequences/myco_*.fasta` file to refresh and rebuild, or run
   `just refetch-sequences` (`REFETCH_SEQUENCES=1 cargo build`) to refetch all of them and the
   `sequences.toml` `[[genome]]` outputs.
2. Read the `fetch_myco` / `refetch` warnings.
3. Compare the number of `>` lines with the committed file (`git diff --stat res/sequences/`).
4. Run `cargo test -p tb-sequencing`.
5. Commit the new file. The changed `REF_FINGERPRINT` makes the app re-analyse cached files; no
   `ANALYSIS_VERSION` bump is needed.

To try a query first, paste it into the search field of
<https://www.ncbi.nlm.nih.gov/nuccore>. Adding `NOT wgs[Filter]` is a candidate for excluding
draft-genome contigs. It has not been tested here, and it could remove species whose only
type-strain sequence is in a draft genome.
