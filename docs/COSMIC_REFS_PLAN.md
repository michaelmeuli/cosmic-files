# Plan: make cosmic-files independent of cosmic-seq (crate `cosmic-refs`)

Status 2026-12-14: phase 0 is done (on the S3IT cluster); phases 1–6 are to be done on a local machine with a Rust
toolchain. This file is for Claude working locally on that machine. Read it before starting, and record progress in the
checklist at the end.

## Goal

Today `res/sequences/references/` (the GTDB amplicon references, `species_groups.tsv` and `primers.tsv`) is made by the
Python pipeline [cosmic-seq](https://github.com/michaelmeuli/cosmic-seq) on the cluster. Someone copies it in by hand with
`scripts/sync_cosmic_seq.py`. Replace that with a workspace crate **`cosmic-refs`** (library + CLI) that makes the bundle
itself, in pure Rust, on Linux **and Windows**, with no conda, ncbi-datasets-cli, cluster or scp. Then retire cosmic-seq.

Not in scope: cosmic-seq branch `full-length` (full genes, SNP pairs); handbook parsing (step 02, see decisions).

## Rules that stay in force

- `build.rs` never regenerates `res/sequences/references/`. The crate is run by hand (`just refs`), then you review the
  diff and commit. `REF_FINGERPRINT` already invalidates the AB1 disk cache when these files change.
- The amplicon references use only GTDB species representatives (`gtdb_representative == t`), plus `extra_genomes.tsv`
  as the only exception (the user's rule). The ATCC 19977 representative keeps the plain label "Mycobacterium abscessus".
- Commit directly on the default branch `tbprofiler`, with no feature branches. Push only when the user asks.
- `cargo fmt`, `just check` (clippy pedantic) and `just test` must pass. CI tests on Ubuntu; add a Windows job for the crate
  (phase 6).
- Requests to NCBI must not contain personal data. Use the User-Agent `cosmic-refs/<version>`, and read an optional API key
  from the env var `NCBI_API_KEY`.

## What is already in the repo (phase 0)

`cosmic-refs/data/` holds the inputs, copied from cosmic-seq master `c5fed3c`. See its README. From now on they are
the source of truth, and cosmic-seq is frozen:
`primers.tsv`, `amplicons.tsv`, `species_groups.tsv` (curated input!), `extra_genomes.tsv`,
`mycobacteriaceae_representatives.tsv` (GTDB r232, 1,812 rows), `unavailable_accessions.txt` (11), `PRIMERS.md`.

`cosmic-refs/tests/golden/` holds the outputs of the Python pipeline for exactly these inputs:

| Path | Python step | Use |
|---|---|---|
| `references/amplicons.tsv` | 03 (run 2026-12-09, commit ecc336a, clean) | One row per reference record: amplicon, accession, genus, species, record id, length, mismatches F/R, copies, contig, 1-based start, end, strand, method. **The main golden for the PCR port** |
| `references/coverage.tsv` | 03 | Per-amplicon counts. Must match exactly |
| `references/missing_genomes.tsv` | 03 | 1 genome (GCF_050942165.1, in `unavailable_accessions.txt`) |
| `species_groups/raw/` | 04 | The saved NCBI taxonomy API answers (`<taxid>.json`, `species/`) |
| `species_groups/{species_groups.tsv,groups.tsv}` | 04 | Output of the run of 2026-11-28 (529e40d). Checked on 2026-12-14: `04 --from-raw` on current master reproduces both byte for byte |
| `primers/primer_check.tsv` | 02 | Handbook check (only needed if step 02 is ported) |
| `*/MANIFEST.txt` | — | Provenance |

The golden **bundle** is `res/sequences/references/` itself: 59 FASTAs + `species_groups.tsv` + `primers.tsv` +
`MANIFEST.txt`, identical to the cluster export of 2026-12-14.

The Python sources are the specification. Clone cosmic-seq next to this repo
(`git clone https://github.com/michaelmeuli/cosmic-seq`, master `c5fed3c`) and read the files named below. For debugging
side by side, `cosmic_seq/insilico.py` + `tables.py` + `homology.py` need only numpy
(`uv run --with numpy python ...`); feed them a genome the Rust tool downloaded.

## Crate layout (target)

The layout as planned before the port. The finished crate also has `bundle.rs` and `tsv.rs`;
its current module map is in [REFERENCES.md](REFERENCES.md#crate-layout).

```
cosmic-refs/
  Cargo.toml            workspace member; edition 2024 like the app
  data/                 inputs (above)
  tests/golden/         golden outputs (above)
  src/lib.rs
    iupac.rs            IUPAC table, revcomp (IUPAC-aware), clean_primer          <- insilico.py
    fasta.rs            read FASTA (id = first word; repeated ids are concatenated, as Python setdefault does), write 80-col
    tables.rs           Primer / Amplicon / extra genomes / representatives, all validations of tables.py + genomes.py
    names.rs            canonical_species, MYCOBACTERIUM_SYNONYMS (also used by the app, phase 5)
    insilico.rs         find_sites, primer_sites, products, best                   <- insilico.py, tables.py
    homology.rs         homology fallback                                          <- homology.py
    amplicons.rs        per-genome records (copies merged), FASTA/amplicons.tsv/coverage.tsv writers   <- 03
    species_groups.rs   NCBI taxonomy -> species_groups.tsv/groups.tsv, incl. --from-raw                 <- 04
    export.rs           write the bundle + all step-05 checks                       <- 05
    ncbi.rs             (feature "fetch") Datasets v2 REST client: genome download, taxonomy
  src/main.rs           (feature "cli") `cosmic-refs <species-groups|amplicons|export|all> ...`
```

Features: keep the default library light (no network, no zip), so that the app can depend on it in phase 5. Put
`ureq` (rustls) + `zip` + `serde_json` behind `fetch`, and the binary behind `cli` (`required-features`). `rayon`
handles per-genome parallelism. `flate2` and `zip` are already in the app's dependency tree, so check `Cargo.lock` and
reuse those versions.

## Phases

### Phase 1: skeleton and tables
- Create the crate, add it to `[workspace] members`, and add a `just refs` recipe (runs `cargo run -p cosmic-refs --features cli,fetch -- all`).
- Port `tables.py`, `genomes.py`, `names.py`, plus the TSV reading. Tests: load `data/*` without errors, check the
  validation errors (duplicate primer, wrong direction, unknown primer, bad fallback, extra genome already a representative).
- **Done when** `cargo test -p cosmic-refs` and clippy pedantic pass, and `cargo build -p cosmic-refs --target x86_64-pc-windows-msvc` works
  (or a Windows machine builds it).

### Phase 2: species groups (step 04)
- Port `scripts/04_ncbi_species_groups.py`. Endpoint: `https://api.ncbi.nlm.nih.gov/datasets/v2/taxonomy/taxon/<id>/filtered_subtree`
  (see the script for `rank_limits`, retries, the subspecies → species rule, placeholder filtering, `override` notes,
  and the check that a `taxid` row's NCBI name equals its `group`). Save the answers to `raw/` exactly like the script, so
  `--from-raw` works.
- **Done when** `--from-raw tests/golden/species_groups/raw` gives `species_groups.tsv` and `groups.tsv` identical to
  `tests/golden/species_groups/` (an integration test, offline). A live run is then compared and the differences are
  reported to the user. NCBI may have changed, and that is not a failure.

### Phase 3: export (step 05), replacing `scripts/sync_cosmic_seq.py`
- Port `scripts/05_export_cosmic_files.py`: write `<amplicon>.fasta` (copied), `species_groups.tsv`, `primers.tsv`
  (`name\tsequence\tdirection`, F/R = orientation on the reference, as documented in cosmic-seq README "Export for
  cosmic-files"), and `MANIFEST.txt` (new format: crate version, git commit, inputs; it doesn't have to match the old
  one). Remove stale FASTAs. Run every check: FASTA headers, no species in two groups, `compact()` name collisions,
  `REQUIRED_PRIMERS`, primer-end check per FASTA, binding sites of unpaired primers, primer length 12–40. Drop the check
  against `PRIMERS.md` unless decision 2 says otherwise.
- Keep the rule of `sync_cosmic_seq.py`: refuse to remove a file the code embeds with `include_str!`.
- **Done when** an export from the golden inputs (FASTAs from `res/sequences/references/`, species groups from the
  golden) leaves `git diff --exit-code res/sequences/references/` clean apart from `MANIFEST.txt`. Then delete
  `scripts/sync_cosmic_seq.py` and update its mentions (CLAUDE.md, docs/, `sequencing/mod.rs` docs).

### Phase 4: in-silico PCR and genomes (steps 01 + 03)
Semantics to keep exactly (read `insilico.py`, `tables.py`, `homology.py`, `scripts/03_reference_amplicons.py`):
- Match: substitutions only, no gaps, ≤ `MAX_MISMATCHES` = 3 per primer. The primer's IUPAC codes are honoured. A genome base
  other than A/C/G/T (code 4) mismatches **every** primer base, N included. Lower-case genome bases count as upper case.
  The 10-base prefilter is only an optimisation, and results must be the same as a full scan.
- `products`: forward site on `+`, then the **nearest** reverse-site end ≥ fstart + len(F), product ≤ 3,000 bp. Mirror case
  for `-` (nearest reverse `+` site upstream; the sequence is reverse-complemented). The sequence is upper case, with primers
  included (the genome's own bases under the primers).
- `best`: keep the products with the minimal sum of F + R mismatches, per genome and amplicon, over all contigs.
- Homology fallback only for `fallback=homology` amplicons without a PCR product. The template is the H37Rv product
  (GCF_000195955.2, `min` by (contig, start)). The run fails if a fallback amplicon has no H37Rv product.
- Per genome: products sorted by (contig **name, lexicographic**, start); identical sequences are merged into `copies`; record
  ids are `acc|amplicon|n` with n counted per genome within the amplicon; output order = representatives order, then
  `extra_genomes.tsv`; amplicon order = `amplicons.tsv`.
- FASTA header: `>{id} {species} [length={L} mismatches={F}+{R} copies={C}{ method=homology}]`. Species = the GTDB
  species of the representatives table, as written (not canonicalised); for extra genomes, their label. Wrap at 80
  columns. `coverage.tsv`: median = `lengths[len // 2]` of the sorted lengths; counts as in the script.
- `missing_genomes.tsv`: genomes for which no FASTA could be obtained.

Genomes: no shared genome directory. For each accession, download
`GET https://api.ncbi.nlm.nih.gov/datasets/v2/genome/accession/<acc>/download?include_annotation_type=GENOME_FASTA`
(zip; `ncbi_dataset/data/<acc>/*_genomic.fna`). Read the `.fna` from the zip in memory, compute, and keep only the records.
- Respect the NCBI rate limits (without a key about 3–5 requests/s, more with `NCBI_API_KEY`). Retry with backoff.
- Skip `unavailable_accessions.txt` by default (`--retry-unavailable` tries them once more and updates the file).
- Cache: one JSON line per finished genome in the user cache dir (`dirs::cache_dir()/cosmic-refs/per_genome.jsonl`), keyed by a
  hash of the primers, pairings, fallbacks, templates, limits and a `HOMOLOGY_VERSION`, so an interrupted run resumes.
  `--keep-genomes DIR` optionally stores the zips (for debugging).
- Expect about 1,814 downloads (roughly 3 GB). Report runtime and peak memory to the user.

Order of work:
1. Unit tests ported or new: IUPAC primer vs N in the genome, nearest-site pairing in both orientations, ≤ 3 kb limit, `best`
   keeping tied rRNA copies, merging of copies, revcomp of IUPAC.
2. `cosmic-refs amplicons --accession GCF_000195955.2` (H37Rv) plus a handful of accessions chosen from the golden
   `amplicons.tsv`: one with 16S multi-copy merging, one hsp65 with the groEL1 paralog (weaker product dropped), one
   `method=homology` row (for example the *Corynebacterium durum* representative), a `-` strand row, and the two extra genomes. Their rows
   must equal the golden rows. Write this as an `#[ignore]` network test.
3. Full run, then: generated `amplicons.tsv` and `coverage.tsv` == golden, generated FASTAs == `res/sequences/references/*.fasta`.
   If a difference comes only from NCBI changes (genome now (un)available), list it for the user and don't paper over it.

### Phase 5: one code path for app and generator
- The app (`cosmic-files`) depends on `cosmic-refs` (default features, no network) for: `MYCOBACTERIUM_SYNONYMS` /
  `canonical_binomial`-style genus mapping, the reference header format (`ACC|amplicon|n species [...]`), primer-name
  compaction (`[a-z0-9]` lower case) and reading `primers.tsv`/`species_groups.tsv` if useful. Remove the duplicated code
  in `src/sequencing/` and keep behaviour identical (`cargo test -- sequencing` must pass unchanged). Don't bump
  `ANALYSIS_VERSION` unless calls change.

### Phase 6: docs, CI, retirement
- CLAUDE.md: replace the "synced from cosmic-seq ... `sync_cosmic_seq.py`" paragraph and "Groups are edited in cosmic-seq"
  with the crate (`cosmic-refs/data/` is where primers, pairs and groups are edited). Update `src/sequencing/mod.rs`
  module docs ("# GTDB amplicon references"), `docs/REFERENCES.md`, `docs/SHORT_REFERENCES.md`, README, and
  `ab1_filename.rs` mentions of cosmic-seq `PRIMERS.md`.
- CI: add a Windows job (`cargo test -p cosmic-refs`, offline tests only).
- Tell the user what remains on the cluster side (done there, not locally): cosmic-seq README pointer to cosmic-files +
  archive, kansasii-docs entry, Claude memory updates on the cluster.

## Decisions (defaults until the user says otherwise)

1. Handbook check (step 02, reads `data/Arbeitshandbücher` .doc/.docx): **not ported**. `primers.tsv` is now edited in
   cosmic-files directly. Ask the user before porting it.
2. `PRIMERS.md`: frozen copy in `cosmic-refs/data/`. Not regenerated, and step 05's comparison with it is dropped.
3. Branch `full-length` of cosmic-seq: out of scope.
4. References stay compiled in (`include_str!`). No "update references" action in the app.
5. GTDB release stays r232. The `update-gtdb` subcommand (download `bac120_metadata_r<N>.tsv.gz`, filter
   `f__Mycobacteriaceae` representatives) exists since 2026-12-15 (module `gtdb.rs`). It filters on `gtdb_taxonomy`;
   cosmic-seq's whole-line `grep` also took 12 genomes of other GTDB families, which `--whole-line` reproduces
   (r232: identical table). **User decision (2026-12-15):** the 12 are dropped (table rewritten without
   `--whole-line`, 1,800 genomes) and the references rebuilt; the golden outputs in `tests/golden/` stay as the
   cosmic-seq run made them.

## Checklist

- [x] 0 inputs + golden copied from the cluster (2026-12-14)
- [x] 1 skeleton + tables (2026-12-14). Modules `tsv`, `iupac` (`clean_primer`, `revcomp`; the matching code comes in
  phase 4), `names`, `tables` (`Inputs::load` reads all of `data/` but the curated species groups, which phase 2 reads).
  The TSV reader is stricter than `csv.DictReader`: a ragged row and a field that starts with `"` are errors. Features
  `cli` and `fetch` exist but `fetch` has no dependencies yet. The CLI parses its arguments by hand and has an extra
  `check` subcommand (`just refs check`); the other subcommands fail with "not implemented yet". `just refs` builds
  with `--release`. Clippy pedantic is on via `[lints]` in the crate's Cargo.toml (`just check` lints only the app).
- [x] 2 species groups (golden from raw: identical) (2026-12-14). `species_groups.rs` (default features: `Taxonomy`
  trait, `RawDir`, curated table, `build`) and `ncbi.rs` (feature `fetch`: throttled ureq client, `LiveTaxonomy`, which
  saves `raw/` in the format of `json.dumps(indent=1, sort_keys=True)`; all 204 golden answers round-trip). The `edges`
  are read in JSON order with their own visitor; serde_json's `preserve_order` stays off, because feature unification
  would carry it into the app. `cosmic-refs species-groups [--from-raw DIR]` writes `cosmic-refs/work/species_groups/`
  (gitignored). Test `tests/species_groups.rs`: byte-identical to the golden. Live run of 2026-12-14 (204 requests,
  56 s, with API key): the same 552 species in 9 groups, with identical taxids and NCBI names. Only NCBI's counts grew:
  `ncbi_assemblies` in 32 rows (e.g. M. abscessus 2676 → 2738, M. avium 624 → 655), and the species nodes, placeholders
  included, of Corynebacterium (1261 → 1331), Nocardia (1478 → 1481), Mycobacteroides (30 → 35) and subgenus
  Mycolicibacterium (205 → 241) in `groups.tsv`. **Open for phase 3:** the bundle's `species_groups.tsv` carries
  `ncbi_assemblies`, so exporting a live run changes those 32 rows with no change to any group. It also changes `REF_FINGERPRINT`
  (build.rs hashes every file in `references/` except `primers.tsv`), which empties the users' AB1 disk caches. Ask the user whether to export the golden or a live result, or drop the column from the bundle.
- [x] 3 export (bundle identical), `sync_cosmic_seq.py` removed (2026-12-14). **User decision:** the bundle's
  `species_groups.tsv` drops `ncbi_assemblies`, so NCBI's growing counts no longer touch the bundle or `REF_FINGERPRINT`.
  The app reads the file by column name, so nothing else changes, and the golden and the live species groups now
  give the same bundle file. `export.rs`: every step-05 check except the `PRIMERS.md` comparison (decision 2), the
  include_str! guard of the sync script, writes only changed files (LF; content compared without `\r`), `--dry-run`.
  `insilico.rs` starts with `encode`/`find_sites` (a full scan, no prefilter) for the binding sites of the unpaired
  primers; `fasta.rs` reads records. `cosmic-refs export [--fasta DIR] [--species-groups FILE] [--out DIR]` defaults to
  `work/references/fasta`, `work/species_groups/species_groups.tsv` and `res/sequences/references/`. New `MANIFEST.txt`:
  tool, commit, UTC date, command, inputs (paths relative to the repository). Test `tests/export.rs`: an export from the
  bundle's FASTAs plus the golden species groups is identical to the committed bundle apart from `MANIFEST.txt`; all PCR
  records match both primer ends (as in the cosmic-seq run). Mentions of the sync script updated in CLAUDE.md,
  docs/MAINTENANCE.md, REFERENCES.md, SEQUENCING_CONSTANTS.md, SUSCEPTIBILITY_REPORT.md and `sequencing/mod.rs` (the
  "groups are edited in cosmic-seq" lines too, since they had become wrong). The rest of the cosmic-seq wording is phase 6.
- [x] 4 in-silico PCR + homology + genome download (full run identical). Done 2026-12-14: `insilico.rs` (bit-parallel
  shift-add matcher for primers up to 32 nt with up to 7 mismatches, else a scan; a randomized test checks both agree),
  `homology.rs` (seeds, anchor alignment, banded edit distance as in cosmic-seq `homology.py`), `amplicons.rs` (per-genome
  records, JSON-lines cache keyed by FNV-1a of primers, pairings, fallbacks, H37Rv templates, limits and
  `HOMOLOGY_VERSION`; rayon over genomes; tables), `ncbi.rs` (`NcbiGenomes`: Datasets zip read in memory, 400/404/410 or
  a zip without `*_genomic.fna` = unavailable, other failures retried; one throttle shared by all threads; connect/read
  timeouts). `cosmic-refs amplicons [--accession ACC,..] [--limit N] [--jobs N] [--cache FILE | --no-cache] [--fresh]
  [--retry-unavailable] [--genomes DIR | --keep-genomes DIR]` writes `work/references/`; it writes nothing if a genome
  failed transiently (rerun resumes from the cache), and a full run adds new unavailable genomes to
  `unavailable_accessions.txt` (with `--retry-unavailable` it also drops those that now have a FASTA). `all` runs
  species-groups, amplicons and export and refuses `--accession`/`--limit`. Ignored network test `tests/amplicons.rs`
  (H37Rv, 16S homology on three copies, homology on the minus strand, a four-copy 16S, hsp65 next to groEL1, a GCA
  genome, both extra genomes) equals the golden rows. Full run (Windows, NCBI API key, default jobs): 1,813 genomes
  downloaded and computed in 610 s, peak working set 288 MB, 13 transient download errors all recovered by retries;
  `amplicons.tsv`, `coverage.tsv`, `missing_genomes.tsv` identical to the golden, all 59 FASTAs identical to
  `res/sequences/references/`, `export --dry-run` changes nothing. No differences caused by NCBI.

- [x] 5 app uses the crate's shared code. Done 2026-12-14: the app depends on `cosmic-refs` (default features: no
  network, no zip). New crate module `bundle.rs` holds the formats of the embedded files, writer next to reader:
  `record_id`/`fasta_header` (written by `amplicons.rs`), `record_accession`/`gtdb_epithet` (read by the app's
  `parse_multi_fasta` and `kansasii_align_pdf.rs`), `primers_tsv`/`parse_primers_tsv`/`compact_primer_name` (export;
  the app's `PRIMER_TABLE` in `ab1_filename.rs`), `species_labels` (the app's `parse_species_groups`), and the
  bundle headers. `names.rs` has `canonical_genus`, shared by `canonical_species` (generator) and
  `canonical_binomial` (moved from the app, unchanged). Removed from `src/sequencing/`: `MYCOBACTERIUM_SYNONYMS`,
  `canonical_binomial`, `compact_primer_name`, the primers.tsv and species_groups.tsv parsers, the amplicon-id split.
  `compact_primer_name` is the app's ASCII version; the export used Python's `lower()` version, which differs only
  for non-ASCII names (the export's golden test still reproduces the bundle). `cargo test -p cosmic-files --
  sequencing`: all pass, 4 ignored, no test changed. No `ANALYSIS_VERSION` bump: calls are unchanged.

- [x] 6 docs, Windows CI, cosmic-seq retirement handed back to the cluster side. Done 2026-12-14: CLAUDE.md (the
  "in progress" note replaced by a description of the crate, `just refs` and `cargo test -p cosmic-refs` under
  Commands, primer table and generator named instead of cosmic-seq), `src/sequencing/mod.rs` "# GTDB amplicon
  references" rewritten for `cosmic-refs`, `REF_AMPLICON_*`/`REF_SPECIES_GROUPS`/`RefSource::Gtdb` docs,
  `ab1_filename.rs`, `hsp65.rs`, `erm41.rs`, `batch.rs` comments; docs/REFERENCES.md section 4 (what the crate does,
  which input to edit for what, the update procedure with runtime, cache and NCBI notes), README.md, docs/README.md,
  FILENAME_PARSING.md, MAINTENANCE.md, NCBI.md, PREVIEW_REVIEW.md, REPORTS.md, SEQUENCING_CONSTANTS.md. Links to
  cosmic-seq's `PRIMERS.md` point to the frozen copy `cosmic-refs/data/PRIMERS.md`. `ANALYSIS_VERSION` history
  entries keep their cosmic-seq references (they describe the past). docs/SHORT_REFERENCES.md had no cosmic-seq
  mention. CI: job `cosmic-refs - windows` (fmt, clippy `-D warnings` with all features, offline tests with default
  and all features). Cluster-side steps (cosmic-seq README pointer + archive, kansasii-docs entry, Claude memory on
  the cluster) are listed for the user; they are done there, not here.

