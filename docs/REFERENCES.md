# Reference sequences: NCBI and GTDB

_Read against the code: not yet._

Which sequences a read is compared with, where they come from, how to update them and how a
species name is made from the hits.

For background on the NCBI databases and type material, see [NCBI.md](NCBI.md). For the
constants that embed these files, see
[SEQUENCING_CONSTANTS.md](SEQUENCING_CONSTANTS.md#6-embedded-reference-data).

## 1. Three feeds, two sources

The references come from three feeds, and every pool entry is tagged with the one it came from
(`RefOrigin::Ncbi`, `RefOrigin::NtmDb`, `RefOrigin::Gtdb`), one file per feed and gene:

| Feed | Files | What it is |
|---|---|---|
| `RefOrigin::Ncbi` | `res/sequences/myco_*.fasta`, the gene folders | NCBI `type_material` fetches and the `sequences.toml` records and genome slices |
| `RefOrigin::NtmDb` | `res/sequences/ntmdb_*.fasta` | full genes cut out of the ntm-db genomes at build time |
| `RefOrigin::Gtdb` | `res/sequences/references/` | the `tb-refs` in-silico amplicons of the GTDB species representatives |

The analysis **reports two sources**, not three: every hit is tagged `RefSource::Ncbi` or
`RefSource::Gtdb`, and the ntm-db entries count towards the NCBI one (`RefOrigin::source`). They
are ordinary identification references — for hsp65 and rpoB they carry no resistance calls at
all — so keeping them in the NCBI pool is what gives those genes their full-length references.
The feed is tracked because its *coordinate frame* is: the ntm-db `variants.csv` catalogues
number their positions in those full genes, so only `RefOrigin::NtmDb` entries carry the rrl, rrs
and 16S 3'-end resistance calls (`rrl.rs`, `rrs.rs::RRS_SNP_REFS`).

The two sources are never merged. Each is deduplicated, ranked, cut to its top 10 (plus the hits
the calls need, `truncate_per_source`) and turned into its own species call.

| | NCBI | GTDB |
|---|---|---|
| Content | Gene sequences from NCBI records and ntm-db genomes (the first two feeds) | In-silico PCR amplicons of GTDB species-representative genomes |
| Files | `res/sequences/myco_*.fasta`, `ntmdb_*.fasta`, `erm41/`, `pnca/`, `rpob/`, `rrs/`, `rrl/`, `hsp65/` | `res/sequences/references/` |
| In git | yes (committed; `tb-sequencing/build.rs` downloads a file only when it is missing or empty) | yes (committed) |
| Updated by | `tb-sequencing/build.rs` | the `tb-refs` crate (`just refs`), run by hand |
| Length | Mostly longer, partly full genes | Short, only the region between the primers |
| Used for | Species calls and resistance calls | Species calls |
| Taxonomy | Names as in the record; split genera such as *Mycobacteroides* occur | GTDB names; *Mycobacterium* includes *Mycobacteroides* and *Mycolicibacterium* |

### Why both are needed

- **Resistance calls need the ntm-db feed.** Catalogue positions are coordinates in its
  full-length sequences (`RefOrigin::NtmDb`). GTDB amplicons are too short and numbered
  differently.
- **Some species have few NCBI references.** For *M. persicum*, *M. pseudokansasii*,
  *M. ostraviense*, *M. innocens* and *M. attenuatum*, neither the NCBI type-material queries nor
  ntm-db has references. Their full-length hsp65, rrl and rrs (and those of *M. kansasii* and
  *M. gastri*) are type-strain genome regions fetched through `sequences.toml` `[[append]]`
  entries, and so, since 2026-12-24, is the rpoB of the five. For every other gene the GTDB
  amplicons are their only references, which the sample summary does not identify from.
- **Species the laboratory names** but the NCBI queries missed have their own `sequences.toml`
  block ("Species the laboratory names that the NCBI pools lacked"): the rpoB or hsp65 of 13
  species from their type-strain genomes, *M. wolinskyi* and *M. goodii* rpoB, and the hsp65 and
  rpoB records of *M. jacuzzii*. Added one by one from the lab-comparison set, since the
  sample summary identifies from NCBI alone. The *M. jacuzzii* 16S record (DQ137412.1) is left
  out on purpose: it flips a confirmed *M. wolinskyi* sample as well as the two *M. jacuzzii*
  ones.
- **The two calls can differ**, because the reference sets and species boundaries differ. Both
  are shown; the module does not choose between them. Records store them as `species` /
  `identity` (NCBI) and `species_gtdb` / `identity_gtdb`.

## 2. Which target uses which references

| Target | NCBI | GTDB amplicon files |
|---|---|---|
| 16S (5′ part) | `myco_rrs.fasta` + `ntmdb_rrs.fasta` | `16S_IMMF_IMMR2`, `16S_Mbak283f_Mbak259r`, `16S_Mbak283f_Mbak264r` |
| 16S 3′ end | `myco_rrs.fasta` + `ntmdb_rrs.fasta` | `16S_Bact1098s_Bact1525a` |
| rrs, Mtb complex (#289/#261) | `myco_rrs.fasta` + `ntmdb_rrs.fasta`; calls on the H37Rv rrs reference (`rrs/`) | `rrs_289_261` |
| rrl (23S), NTM | `myco_rrl.fasta` + `ntmdb_rrl.fasta` | `23S_MCLR19F_MCLR21R` |
| rrl, Mtb complex (SP1/SP2) | `myco_rrl.fasta` + `ntmdb_rrl.fasta`; calls on the H37Rv rrl reference (`rrl/`) | `23S_SP1F_SP2Rmod` |
| rpoB, NTM region | `myco_rpob.fasta` + `ntmdb_rpob.fasta` (entries ≥ 400 bp) | `rpoB_2573f_3337r` (entries ≥ 400 bp) |
| rpoB, Mtb RRDR | none; calls on the H37Rv rpoB CDS (`rpob/`) | `rpoB_TR1_TR2b` |
| rpoB, Mtb 5′ region | none; calls on the H37Rv rpoB CDS | `rpoB_Tb176f_Tb176r` |
| rpoB, Mtb Xpert region | none; calls on the H37Rv rpoB CDS | `rpoB_Xpert_F1_R`, `_F2_R`, `_F2_R2` |
| hsp65 | `myco_hsp65.fasta` + `ntmdb_hsp65.fasta` (type material + ntm-db groEL2) | `hsp65_TB11_TB12`, `hsp65_TB11_TB12w` |
| erm(41) | three subspecies references (*abscessus*, *bolletii*, *massiliense*) | none; the GTDB call repeats the NCBI call from the same three references |
| pncA | H37Rv, *M. bovis*, *M. canettii* (CDS + 50 bp promoter, ≥ 500 bp) | `pncA_Ber` (contamination check only; ≥ 500 bp) |
| inhA (promoter and gene) | H37Rv `inha/inha_h37rv.fasta` (CDS + 1,000 bp promoter + 200 bp downstream) | `inhAprom_for_rev`, `inhA_for_rev` (contamination check only) |
| katG | H37Rv `katg/katg_h37rv.fasta` (CDS + 600 bp promoter) | `katG_core` (contamination check only) |
| Rv0678 (mmpR5) | H37Rv `rv0678/rv0678_h37rv.fasta` (CDS + 200 bp upstream) | `Rv0678_F4_R1`, `Rv0678_F1_R2`, `Rv0678_F2_R2` (contamination check only) |
| atpE | H37Rv `atpe/atpe_h37rv.fasta` (CDS + 200 bp upstream) | `atpE_F_R` (contamination check only) |
| ethA | H37Rv `etha/etha_h37rv.fasta` (CDS + 200 bp upstream + 150 bp downstream) | `ethA_f1_r1`, `ethA_f2_r2` (contamination check only) |
| ddn (Rv3547) | H37Rv `ddn/ddn_h37rv.fasta` (CDS + 200 bp upstream + 300 bp downstream) | `ddn_Rv3547_F_R` (contamination check only) |
| embB | H37Rv `embb/embb_h37rv.fasta` (CDS only) | `embB_1f_1r`, `embB_2f_2r` (contamination check only) |
| gyrA | H37Rv `gyra/gyra_h37rv.fasta` (400 bp flank + CDS) | `gyrA_174f1_72r2` (contamination check only) |
| rpsL | H37Rv `rpsl/rpsl_h37rv.fasta` (300 bp flank + CDS + 200 bp downstream) | `rpsL_S13_S16` (contamination check only) |
| tlyA | H37Rv `tlya/tlya_h37rv.fasta` (300 bp flank + CDS + 300 bp downstream) | the five `tlyA_*` amplicons (contamination check only) |

`references/` holds many more amplicon files than these (ethR, thyA, rplC, eis, …). Only the files
named in a `REF_AMPLICON_*` constant in [lib.rs](../tb-sequencing/src/lib.rs) are used.
`myco_erm41.fasta` and `ntmdb_erm41.fasta` are generated but not used, and neither are the erm41
amplicon files
(`erm41_f_r`, `erm41_f2_r2`, `erm41prom_for_rev`).

### Filters applied when a pool is built

`ref_pool` builds each pool when it is first used:

- **Placeholder species are left out** of both sources: GTDB `sp<digits>` names and NCBI
  "Genus sp." records (`is_placeholder_species`).
- **Duplicates are removed per source**: a reference that is a substring of another with the
  same species name is dropped (`dedup_substring_same_desc`). The NCBI and ntm-db feeds are
  deduplicated as one list, since they are one source; an entry is never dropped because of an
  entry in the other source.
- **Length limits** apply to the NCBI rpoB NTM pool (≥ 400 bp) and to pncA (≥ 500 bp).

## 3. How the NCBI references are built

[tb-sequencing/build.rs](../tb-sequencing/build.rs) assembles the first two feeds in three steps.
Steps 1 and 2 write `myco_*.fasta` and the gene folders, step 3 the `ntmdb_*.fasta`:

1. **Bulk queries** per gene over `Mycobacteriales[Organism]`. The rpoB, hsp65, 16S and 23S
   queries are limited to type material and by sequence length.
2. **Single entries** listed in `res/sequences/sequences.toml`: a whole accession, a locus tag or
   a coordinate range. This provides the erm(41), pncA, H37Rv rpoB, rrs, rrl and hsp65
   references, among others. It also appends the rpoB genes of 13 *Tsukamurella* type strains and
   of the *M. porcinum* type strain (DSM 44242) to `myco_rpob.fasta`, and the full-length hsp65,
   rrl and rrs of seven *M. kansasii* complex type strains to the pooled files, and the 16S of
   the *Nocardia canadensis* (WB46) and *N. asteroides* (NBRC 15531) type strains to
   `myco_rrs.fasta`: they sit in genome records too long for the bulk query.
3. **ntm-db genomes**: genes are cut out of the genomes in the `res/sequences/ntm-db` git
   submodule, using their GFF annotation, and written to `ntmdb_<gene>.fasta`, one file per gene
   (`extract_species_gff_sequences`). For hsp65, groEL1 is left out (`is_hsp65_paralog2`).

The queries and the pitfalls are described in detail in [NCBI.md](NCBI.md#4-how-the-ncbi-references-are-fetched).
Things to know:

- The `NCBI_API_KEY` environment variable must be set, or the build stops.
- The submodule must be checked out (`git submodule update --init`).
- The files are committed, so every checkout uses the same NCBI references. A file is downloaded
  only when it is missing or empty: after changing a query, delete the file, rebuild, review the
  diff and commit it. `just refetch-sequences` (`REFETCH_SEQUENCES=1`) refetches all of them.
- Every embedded reference file is hashed into `REF_FINGERPRINT` at build time; a change
  re-analyses cached AB1 files (see [CACHE.md](CACHE.md)).
- A bulk batch that fails or returns no FASTA is retried, then stops the build, so no partial
  file is written. A failed single entry from `sequences.toml` only prints a warning.
- The build fails if `ntmdb_rrl.fasta` or `ntmdb_rrs.fasta` lacks an entry for *M. abscessus*,
  *M. avium* or *M. intracellulare* (`check_ntmdb_integrity`).
- **CI never downloads.** With `CI` set (as on GitHub Actions) and without `REFETCH_SEQUENCES`,
  a fetch step that would download a missing file panics instead (`guard_ncbi_fetch`): there the
  committed files *are* the reference set, so a missing one means a broken checkout, and a
  download would build and test against whatever NCBI serves that day.

## 3a. Safeguards against unnoticed reference changes

Three checks, all run by `cargo test`:

| Check | What it compares | Rewrite with |
|---|---|---|
| `references_lock_is_current` | SHA-256 and entry count of every embedded reference file against `res/sequences/references.lock` | `just references-lock` |
| `golden_calls_are_current` | the calls for a fixed set of reads against `tb-sequencing/src/testdata/golden_calls.txt` | `just golden-calls` |
| `check_ntmdb_integrity` (in `tb-sequencing/build.rs`) | that the SNP catalogues' species have a full-length ntm-db reference | — (fix the references) |

- **The lock** ([`references_lock`](../tb-sequencing/build.rs)) covers every file the analysis embeds: the
  pooled `myco_*.fasta`, the `ntmdb_*.fasta`, the gene folders, the `tb-refs` bundle (without `primers.tsv` and
  `MANIFEST.txt`, which the analysis does not read), the ntm-db `variants.csv` files and
  `tbprofiler/mutations.csv`. Whatever changes a reference — a `tb-refs export`, a refetch, an
  ntm-db submodule bump, a file silently restored by a fetch step — shows up as one readable
  line in review. Checksums ignore `\r`, so CRLF checkouts match.
- **The golden snapshot** ([`golden_calls.rs`](../tb-sequencing/src/golden_calls.rs)) is what the
  lock cannot give: it records the *verdicts*. Reads cut from the committed references, some
  with a mutation planted at a position the gene module's own tests verify, go through the same
  path as a scan (`hits_for_read` → `record_from_hits` → `ab1_csv_row`) and their CSV cells are
  compared with the reviewed snapshot. A reference change that moves a species call or adds or
  drops a resistance call fails here with the case and column named.

After a reviewed reference change, rewrite both files and commit them with the change. When the
calls themselves moved, also bump `ANALYSIS_VERSION`, since cached records would otherwise keep
the old ones (`REF_FINGERPRINT` covers reference-only changes, see [CACHE.md](CACHE.md)).

## 4. How the GTDB references are built

The workspace crate `tb-refs` (library and command-line tool, in `tb-refs/`) builds them.
It replaced the Python pipeline cosmic-seq and reproduces its last run byte for byte (golden
outputs in `tb-refs/tests/golden/`). It:

1. takes one representative genome per GTDB species of the family Mycobacteriaceae (release
   r232; <!-- count: tsv-rows tb-refs/data/mycobacteriaceae_representatives.tsv -->1,800
   genomes, 850 of them *Mycobacterium*), plus the genomes of `extra_genomes.tsv` (the
   *M. abscessus* subsp. *bolletii* and *massiliense* type strains), and downloads them from NCBI
   Datasets;
2. runs the lab's primer pairs on each genome in silico (up to 3 mismatches per primer, IUPAC
   codes honoured, both strands, product ≤ 3,000 bp, primers included) and keeps, per genome and
   pair, the products with the fewest mismatches. For the 16S pairs marked `fallback=homology`,
   a genome without a product gets the region homologous to the *M. tuberculosis* H37Rv product
   (`method=homology` in the header);
3. writes one FASTA file per amplicon, with headers
   `>accession|amplicon|N species [length=.. mismatches=f+r copies=..]`;
4. writes `species_groups.tsv`, which maps species to complex names (section 5), from the NCBI
   taxonomy and the curated `tb-refs/data/species_groups.tsv`.

A GTDB species representative is chosen mainly by assembly quality. It is often, but not
always, the type strain.

### Inputs

Everything the tool reads is in `tb-refs/data/` (described in its `README.md`), and that is
where changes are made:

| File | Edit it to |
|---|---|
| `primers.tsv` | add or correct a primer (name, sequence, direction) |
| `amplicons.tsv` | add a primer pair, or give it the homology fallback |
| `extra_genomes.tsv` | add a genome that is not a GTDB representative |
| `species_groups.tsv` | change a group label or the curated *M. kansasii* complex |
| `unavailable_accessions.txt` | (kept by the tool) genomes NCBI has no FASTA for |

### Updating them

Do not edit or copy the files in `references/` by hand. Run the whole chain, then look at the
dry run of the export:

```powershell
just refs all                 # species-groups, amplicons, export
# or step by step:
just refs species-groups      # NCBI taxonomy -> tb-refs/work/species_groups/
just refs amplicons           # ~1,800 genome downloads -> tb-refs/work/references/
just refs export --dry-run    # what would change in res/sequences/references/
just refs export
```

`amplicons` takes about 10 minutes with an NCBI API key (set `NCBI_API_KEY`; without one NCBI
allows fewer requests per second) and under 300 MB of memory. Finished genomes are cached in the
user cache directory (`tb-refs/per_genome.jsonl`; `--fresh` ignores it), so an interrupted
run resumes; if a download keeps failing, nothing is written and a rerun fetches only the
missing genomes. `--accession ACC` and `--limit N` run part of the genomes for a test (not for
an export). Requests to NCBI carry no personal data (User-Agent `tb-refs/<version>`).

The export mirrors its source FASTAs, reports changed record counts, checks headers, primers
and primer ends, and refuses to drop a file that a `REF_*` constant embeds. Then rebuild, run
`cargo test -p tb-sequencing`, review the diff and commit. `references/MANIFEST.txt` records the
tool version, commit and inputs. `tb-sequencing/build.rs` never touches this folder. A changed reference file
changes `REF_FINGERPRINT`, which re-analyses cached AB1 files; `MANIFEST.txt` and `primers.tsv`
don't count, so an export that changes only them re-analyses nothing.

### Command reference

`just refs <command> [options]` runs
`cargo run --release -p tb-refs --features cli,fetch -- <command> [options]`;
`just refs --help` prints the same list. Paths are relative to the repository root.

| Command | What it does | Writes |
|---|---|---|
| `check` | Reads and checks every input of `tb-refs/data/`, and prints counts | nothing |
| `update-gtdb` | Downloads `bac120_metadata_r<N>.tsv.gz` of a GTDB release (kept in `WORK/gtdb/`), keeps the species representatives whose `gtdb_taxonomy` is in `f__Mycobacteriaceae`, and prints what changes (added, removed, renamed genomes). Not part of `all` | `tb-refs/data/mycobacteriaceae_representatives.tsv` |
| `species-groups` | Species → complex table from the NCBI taxonomy and the curated `species_groups.tsv` | `WORK/species_groups/species_groups.tsv`, `groups.tsv`, NCBI answers in `raw/` |
| `amplicons` | Downloads the genomes and runs the in-silico PCR | `WORK/references/fasta/*.fasta`, `amplicons.tsv`, `coverage.tsv`, `missing_genomes.tsv` |
| `export` | Copies the results into the bundle the app embeds, with all checks | `res/sequences/references/` |
| `all` | `species-groups`, then `amplicons`, then `export` | all of the above |

`WORK` is `tb-refs/work/` (not committed).

| Option | Command | Meaning |
|---|---|---|
| `--data DIR` | all | Inputs (default `tb-refs/data/`). |
| `--work DIR` | all | Intermediate outputs (default `tb-refs/work/`). |
| `--release N` | `update-gtdb` | GTDB release, e.g. `232`. Needed unless `--metadata` is given. |
| `--metadata FILE` | `update-gtdb` | Read this `bac120_metadata_r<N>.tsv` or `.tsv.gz` instead of downloading it. |
| `--whole-line` | `update-gtdb` | Take every row that names `f__Mycobacteriaceae` in any column, as cosmic-seq step 01 did with `grep`. That also takes genomes of other GTDB families whose NCBI or Greengenes taxonomy names the family: for r232, 12 genomes (e.g. *Inquilinus*, an alphaproteobacterium), which were in the references until 2026-12-15. Only for reproducing the cosmic-seq table. |
| `--from-raw DIR` | `species-groups` | Read saved NCBI answers (e.g. `WORK/species_groups/raw/`) instead of asking NCBI; no network. |
| `--family-taxid N` | `species-groups` | Family searched for groups (default 1762, Mycobacteriaceae). |
| `--accession ACC[,ACC]` | `amplicons` | Only these genomes (repeatable). For tests: the output then covers only them, so don't export it. Not allowed with `all`. |
| `--limit N` | `amplicons` | Only the first N genomes; same caveats as `--accession`. |
| `--jobs N` | `amplicons` | Genomes processed in parallel (default: one per CPU core). NCBI's rate limit applies to all of them together. |
| `--cache FILE` | `amplicons` | Cache of finished genomes (default `<user cache dir>/tb-refs/per_genome.jsonl`, on Windows under `%LOCALAPPDATA%`). A cached genome is redone only when primers, pairs, fallbacks or limits change. |
| `--no-cache` | `amplicons` | No cache: every genome is downloaded and computed. |
| `--fresh` | `amplicons` | Ignore the cache and overwrite it. |
| `--retry-unavailable` | `amplicons` | Also try the genomes listed in `unavailable_accessions.txt` (see below). |
| `--genomes DIR` | `amplicons` | Read genomes from `DIR/<accession>/*_genomic.fna` (an NCBI datasets folder) instead of downloading them. |
| `--keep-genomes DIR` | `amplicons` | Store the downloaded zips as `DIR/<accession>.zip` and read them from there next time (about 3 GB for all genomes). Not with `--genomes`. |
| `--fasta DIR` | `export` | Amplicon FASTAs (default `WORK/references/fasta/`). |
| `--species-groups FILE` | `export` | Species groups (default `WORK/species_groups/species_groups.tsv`). |
| `--out DIR` | `export` | Target folder (default `res/sequences/references/`). |
| `--dry-run` | `update-gtdb`, `export` | Run every check and report what would change, without writing. |

Behaviour worth knowing:

- **Failed downloads.** A download that fails is retried twice, after 5 and 10 seconds. If a
  genome still can't be fetched, `amplicons` writes no tables and exits with an error; run it
  again and only the missing genomes are fetched.
- **`unavailable_accessions.txt`.** Genomes listed there are skipped and appear in
  `missing_genomes.tsv`. A full run (no `--accession` or `--limit`) **changes this file in
  `tb-refs/data/`**: it adds genomes NCBI has no FASTA for, and with `--retry-unavailable` it
  also removes listed genomes that now have one. Review and commit the change like any input.
- **NCBI.** Set `NCBI_API_KEY` for about 10 requests per second instead of 3. Requests carry no
  personal data (User-Agent `tb-refs/<version>`).

Tests: `cargo test -p tb-refs` (offline; CI runs it on Windows) and
`cargo test -p tb-refs --features fetch -- --ignored` (downloads 8 genomes and compares them
with the golden cosmic-seq run).

### Crate layout

The library has no network code by default; the app depends on it that way, for `names` and
`bundle`. Feature `fetch` adds the NCBI client (`ureq`, `zip`), feature `cli` the binary.

| File | Contents |
|---|---|
| `lib.rs` | Error type, module list, re-exports of the table types |
| `main.rs` | The command-line tool (feature `cli`): commands and options above |
| `tables.rs` | Reads and validates the inputs of `tb-refs/data/` (primers, primer pairs, GTDB representatives, extra genomes, unavailable accessions) |
| `tsv.rs` | Tab-separated tables as cosmic-seq read and wrote them (BOM and CRLF accepted, field counts checked, atomic writes) |
| `fasta.rs` | FASTA reading and writing |
| `iupac.rs` | IUPAC codes, reverse complement, primer clean-up |
| `insilico.rs` | In-silico PCR: every product of a primer pair on a contig, with the mismatches of both primers |
| `homology.rs` | Homology fallback: the region similar to the H37Rv product, for genomes without a PCR product |
| `amplicons.rs` | The `amplicons` step: per-genome records, the cache of finished genomes, the FASTA and table writers |
| `species_groups.rs` | The `species-groups` step: NCBI species groups plus the curated table |
| `ncbi.rs` | NCBI Datasets v2 client (feature `fetch`): genome downloads and taxonomy |
| `export.rs` | The `export` step: copies into `res/sequences/references/`, with all checks and `MANIFEST.txt` |
| `names.rs` | Canonical species names (NCBI split genera → GTDB *Mycobacterium*); shared with the app |
| `bundle.rs` | Formats of the bundle (FASTA headers, `primers.tsv`, `species_groups.tsv`), writer and reader in one place; shared with the app |

## 5. From hits to a species name

A read of an *M. tuberculosis* complex resistance assay (Mtb rpoB regions, rrs Mtb #289/#261,
rrl Mtb SP1/SP2, pncA; `Ab1Gene::is_mtbc_resistance_assay`) names no species at all: the call
reads `not used for identification` (`NO_SPECIES_ASSAY`, `identifying_assay`), in both sources.
These assays are the handbook's *Spezielle Untersuchungen* (32.43600), run on request once the
complex is known from outside sequencing (MTB probe, MPT64, GenoType MTBC;
[PRIMERS.md](PRIMERS.md#identification-or-resistance-testing)), and their products lie in
stretches the complex shares with others (the 212 bp rrs product with the *M. kansasii* complex,
`h37rv_amplicon_does_not_separate_species_groups`). Their hits serve as a contamination check:
if no hit of the complex ≥ 96 % is among the best tied hits, the read is warned "NOT THE M.
TUBERCULOSIS COMPLEX" (`batch::not_mtbc`, `NotMtbc`). The 16S 3′-end read
(Bact-1098s / Bact-1525a, 32.43506) does identify: it is the handbook's own identification
protocol and the only read that separates *M. marinum* from *M. ulcerans* (position 1248),
which its calls are restricted to anyway (the table below). The NTM 23S read (MCLR 19F / 21R,
32.43605) names no species either: it is an extended resistance test on an isolate already
identified. It has no contamination check, its pool being the NTM with no one organism expected.

For every other target, and each source on its own, only hits whose alignment covers at least 100 reference
bases count (`MIN_SPECIES_SPAN`, `species_hits`): identity is matches / reference span, so a short
partial alignment can reach 100 % and would otherwise outrank the full-length matches. A 5′-part
16S read (Mbak14, 32.43304) needs 400 (`MIN_SPECIES_SPAN_16S`, `min_species_span`), a floor just
below its routine read length, and a culture read (`LC…`) 600 (`MIN_SPECIES_SPAN_16S_CULTURE`,
`min_species_span_for`). For
16S, 16S 3′ end, rrs Mtb, rrl, rrl Mtb, pncA and erm(41), whose pools are full length, a hit
must also cover at least 80 % of the longest reference span among the hits ≥ 96 %
(`MIN_SPECIES_SPAN_SHARE`, `covering_hits`); not for hsp65 and rpoB, where many species have
only partial NCBI records ([SHORT_REFERENCES.md](SHORT_REFERENCES.md)). Without
such a hit the call reads `no alignment >= 100 bp` (`>= 400 bp` for 16S; `no_species_span`). If the best of them is below 96 % identity
(`MIN_SEQ_ID_IDENTITY`), no species is named and the call reads `no match >= 96%`
(`NO_SPECIES_MATCH`). Otherwise the table below applies to hits of the family Mycobacteriaceae
(NCBI taxid 1762: *Mycobacterium* and `MYCOBACTERIUM_SYNONYMS`, `is_mycobacteriaceae`). **A hit of
any other family is shown by genus alone**, e.g. "Corynebacterium sp.", for every gene, in the
reports and the preview's species and identity lines (`display_description`). Only the preview's
alignment links and the alignment view they open show the reference's own species name. Where tied
hits are named together (16S), the other genera follow the mycobacterial
name, joined by "/": "M. kansasii complex/Nocardia sp.", "Corynebacterium sp./Nocardia sp.". The
other genes name the best hit only.

| Target | Species call (per source) |
|---|---|
| 16S (5′ part) | Below 99 % (`MIN_SPECIES_IDENTITY_16S`) the read names the genus only ("Mycobacterium sp."). Hits within half a mismatch of the best (`TIE_MISMATCHES`) are tied. Tied species with a group get the group name; a tie across groups reads "Mycobacterium sp.". Ties without a group are joined by epithet. Needs an alignment of 400 bases. |
| 16S 3′ end | *M. marinum* or *M. ulcerans* from position 1248, if supported ([details](RESISTANCE.md#rrs-and-the-16s-3-end-aminoglycosides)); otherwise "not diagnostic (top: M. …)". |
| rpoB Mtb regions, rrs Mtb, rrl Mtb, pncA | None: "not used for identification" (`NO_SPECIES_ASSAY`); the hits feed the contamination check. |
| rrl (NTM, MCLR) | None: "not used for identification" (`NO_SPECIES_ASSAY`). The preview pane lists the single hits and the sample's 16S call. |
| rpoB | Description of the best hit; no grouping, no tie joining. *M. abscessus* subspecies are named like erm(41) (`DESC_*`). |
| all others | Description of the best hit. |

When two hits have equal identity, every gene except erm(41) and pncA ranks the longer
alignment first (`sort_hits_by_identity`), so a full gene beats a short amplicon. All the
safeguards against short references are collected in [SHORT_REFERENCES.md](SHORT_REFERENCES.md).

### Species groups (16S)

16S does not separate the members of a complex, so tied 16S hits are named by their group, from
`references/tables/species_groups.tsv`. (The MTBC resistance reads and the NTM 23S read are named by no rule: they
name no species, see the start of this section.) Examples of labels:

| Group | Label | Defined by |
|---|---|---|
| *M. kansasii* complex | "M. kansasii complex" | curated list in `tb-refs/data/species_groups.tsv` |
| *M. chelonae* / *M. abscessus* | "M. chelonae/abscessus complex" | NCBI genus *Mycobacteroides* (taxid 670516) |
| *M. fortuitum* complex | "M. fortuitum complex" | NCBI subgenus *Mycolicibacterium* (taxid 1866885) |
| other complexes | e.g. "M. avium complex (MAC)" | NCBI species groups |

Rules:

- The MAC and *M. fortuitum* complex labels are only the fallback for a tie between
  different species of the complex (hits within half a mismatch of the best, `TIE_MISMATCHES`). If all tied hits are one species of it, that species is
  named, e.g. "Mycobacterium colombiense" or "Mycobacterium smegmatis"
  (`batch::mycobacterial_call`, `FALLBACK_ONLY_GROUPS`; *M. avium* and *M. intracellulare* count
  as one species whatever subspecies the defline names, other species by genus and epithet, so
  "Mycolicibacterium fortuitum" and "Mycobacterium fortuitum subsp. acetamidolyticum" are one).
  Other complexes keep their label even for a single species.
- If all tied hits are *M. avium* (NCBI taxid 1764, any subspecies, also under its former
  species name from the `ncbi_name` column of `species_groups.tsv`: `is_m_avium`), the call is
  "Mycobacterium avium", not the MAC label. The same applies to every other gene except the 16S
  3′ end and rpoB, so hsp65 subspecies hits also read "Mycobacterium avium".
- rpoB (`batch::mac_rpob_call`): if all tied hits are in the *M. avium* complex (NCBI taxid
  120793), a single hit is named as written (e.g. "Mycobacterium avium subsp. hominissuis"),
  several hits that are all *M. avium* give "Mycobacterium avium", and any other tie
  "M. avium complex (MAC)".
- rpoB, any other complex (`batch::group_rpob_call`): a tie spanning more than one species of one
  group gives the group label, as for every other gene — rpoB did not tell those species apart on
  this read, and the laboratory reports the group too (ticket `lab-comparison/04`: one NCBI rpoB
  record of *M. senegalense* and one of *M. farcinogenes* match such a read equally well). A tie
  of one species keeps the best hit's own name, subspecies included, and a tie reaching outside
  the group keeps the best-hit name. Two ties that do share a group keep it too, so the two rules
  below still hold for rpoB: a tie outside Mycobacteriaceae, and a tie touching the
  *M. abscessus* complex, whose four NTM panel records are written as four species
  ("M. abscessus", "M. bolletii", "M. massiliense", "M. chelonae") and whose erm(41)-style
  subspecies the group label would otherwise swallow.
- If any tied mycobacterial hit has a group, tied mycobacterial species without one are left out.
- The table's *Corynebacterium* and *Nocardia* rows are not used: those hits are named "Genus sp.".
- A tie across groups names none of them: "Mycobacterium sp.".
- Ties without any group are joined by epithet: "Mycobacterium szulgai/malmoense".
- The lookup reads NCBI's split genera (`MYCOBACTERIUM_SYNONYMS`: *Mycobacteroides*,
  *Mycolicibacterium*, …) and bracketed `[Mycobacterium]` as GTDB's *Mycobacterium*.
- GCF_003284975.1 (GTDB's *M. europaeum_A*) counts as ungrouped (`UNGROUPED_16S_ACCESSIONS`):
  the stripped suffix would put it in the simiae complex although its 16S matches MAC.

Groups are edited in `tb-refs/data/species_groups.tsv` (the curated input), not in the bundle.

### Which hit carries the resistance calls

For rrl, rrs and the 16S 3′ end, `best_snp_hit` takes the species of the best NCBI hit and uses
the best hit of that species that carries catalogue calls (an ntm-db entry). Genus synonyms and
subspecies are ignored for this, and *M. massiliense* and *M. bolletii* count as
*M. abscessus*. The other genes take their calls from the first hit:
- **pncA:** `identify_sequence_pnca` lists the NCBI hits before the GTDB hits, so the first
  hit is the best NCBI hit even when a GTDB amplicon scores higher. Only NCBI hits carry pncA
  calls, since they need the flank + CDS coordinates.
- **rpoB (Mtb regions), rrs Mtb, rrl Mtb:** the calls are made on the read against the H37Rv
  gene and attached to the best hit of either source.
- **erm(41):** position 28 (read between anchors) and the loss-of-function SNPs (from the
  alignment to the *M. abscessus* reference) are the same on every hit; the first hit only
  decides whether the *massiliense* override applies.

See [RESISTANCE.md](RESISTANCE.md).
