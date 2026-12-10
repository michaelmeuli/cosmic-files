# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is a fork of [cosmic-files](https://github.com/pop-os/cosmic-files) (System76's COSMIC desktop file manager) extended with TB (Tuberculosis) Profiler integration for genomic sequence analysis. The file manager features tabs, SSH/SFTP support, file operations with progress tracking, thumbnail caching, and a custom `sequencing/` module for bacterial resistance prediction from AB1 capillary sequencing files.

## Commands

```bash
# Build & run
just build-debug          # Debug build
just build-release        # Release build
just run                  # Release build + run with RUST_LOG=cosmic_files=debug
just dev                  # cargo fmt + run with debug logs

# Lint & format
just check                # cargo clippy --all-features (pedantic lints)
cargo fmt                 # Format code

# Test
just test                 # cargo test
cargo test -p cosmic-files -- sequencing  # Run only sequencing tests

# Docs
cargo doc --document-private-items --open  # Also used in CI (docs.yml)
```

**Feature flags:** Default features include `russh`. Other notable flags: `dbus-config`, `desktop`, `gvfs`, `io-uring`, `jemalloc`, `notify`, `wayland`, `wgpu`.

## Architecture

The app follows a message-driven state machine (Elm-style) via `libcosmic` (Iced-based GUI framework):

- **`app.rs`** — Core `App` struct and `Message` enum (~100+ variants). All UI events flow through `update(message)`.
- **`tab.rs`** — `Tab` struct: file listing view model, sorting, selection, search, gallery. `Location` enum covers local paths, Trash, Recents, Network (SSH/SMB), Desktop.
- **`operation/`** — Async file operations (copy/move/delete/archive) with a progress-tracking `Controller` state machine. Recursive operations are handled in `recursive.rs`.
- **`dialog.rs`** — Modal dialogs for file conflicts, open-with, and confirmations.
- **`config.rs`** — Persists settings via `cosmic_config::Config` (XDG on Linux, registry on Windows).
- **`sequencing/`** — TB Profiler genomic analysis (see below).
- **`russh/`** — Optional SSH/SFTP client (feature-gated): `Connector` trait and `CLIENTS` in `mod.rs`, the `Russh` worker in `client.rs` (OpenSSH keys/agent/`~/.ssh/config`/`known_hosts`, SFTP browsing and downloads, TB-Profiler Slurm jobs). See `docs/SSH.md`.
- **`mounter/`** — GVFS mount management.
- **`thumbnail_cacher.rs`** — Semaphore-limited (4 workers) async thumbnail generation with size-categorized JPEG caching.

### Sequencing Module (`src/sequencing/`)

The core unique feature of this fork. Parses AB1 capillary sequencer files and identifies mycobacterial species/resistance (documentation index: `docs/README.md`):

- **`mod.rs`** — AB1 chromatogram parsing, Phred-quality trimming, `align_to_ref` (semiglobal alignment via rust-bio's `pairwise::Aligner`; match +1, mismatch −1, gap open −5, gap extend −1; identity = matches / reference span; gene modules call it on both forward and reverse complement and keep the better hit), `trim_alignment_ends` (sliding-window trimming of low-identity alignment ends), pairwise alignment formatting, FASTA database lookup.
- **`tb_data.rs`** — Deserializes TBProfiler JSON output (`*.results.json`); confidence ranking (strongest: "Assoc w R" → weakest: "Not assoc w R").
- **`erm41.rs`** — erm(41) for *M. abscessus* macrolide resistance: position 28 (C/G/A28 = susceptible, T28 = inducible resistance) plus loss-of-function SNPs from ntm-db `variants.csv`, which override position 28 and give susceptible. *M. abscessus* subsp. *massiliense* is always susceptible. The combined verdict (erm41 → rrl → rrs → rrs3end → rrs_mtb → rrl_mtb → pncA → rpoB, first `Some` wins) comes from `batch::susceptibility_from_hits`, shared by the batch scan and the preview.
- **`rrl.rs`** — 23S rRNA macrolide resistance at *E. coli* positions 2058/2059 (wildtype A2058/A2059 = susceptible) plus ntm-db catalogue SNPs.
- **`rrl_mtb.rs`** — *M. tuberculosis* complex 23S (SP1 F / SP2 R mod, protocol 32.43604): linezolid calls against H37Rv rrl (`res/sequences/rrl/rrl_h37rv.fasta`), WHO-associated alleles plus the protocol's single and double mutations (`rrl_mtb_findings`), own `rrl_mtb` calls. Resistant or undetermined only; no macrolide call. MCLR reads stay in `rrl.rs`.
- **`rrs.rs`** — 16S rRNA species identification plus aminoglycoside-resistance SNPs from ntm-db `variants.csv`. Position 403 (Soetaert et al. 2016; H37Rv rrs nt 455; `RrsPosition403`, `SeqIdHit::rrs_position_403_opt`, exact anchors `RRS403_ANCHOR_L`/`_R` via `find_base_between_anchors`) is the only 16S base separating *M. intracellulare* subsp. *chimaera* (T) from subsp. *intracellulare* (C). `batch::m_intracellulare_call` names 16S reads whose top tied hits are all *M. intracellulare* (taxid 1767, `is_m_intracellulare`/`M_INTRACELLULARE_TAXON`): subsp. chimaera / subsp. intracellulare when the base agrees with the hits (GTDB's *M. intracellulare* includes chimaera, so there the base decides), otherwise "Mycobacterium intracellulare". The 16S preview shows the base and a chromatogram (`Rrs403ViewState`).
- **`rrs3end.rs`** — 16S rRNA 3′-end analysis: position 1248 discriminates *M. marinum* (A1248) from *M. ulcerans* (G1248); read between both exact anchors, either orientation (`find_position_1248`). The chromatogram window (`find_16s3end_display_window`, like the 403 one) uses `find_base_between_anchors_tolerant` (≤ 2 anchor mismatches, mixed basecalls match), since real reads often carry a mixed call or species variant in an anchor. Aminoglycoside resistance SNPs reuse `rrs.rs` (`rrs::rrs_snp_calls_for`; `RrsSnpCall3End` is an alias of `RrsSnpCall`), stored separately in `rrs_snp_calls_3end`. Report species (`species_from_16s3end`, redone after each scan by `resolve_rrs3end_species`, per source): marinum (A1248) or ulcerans (G1248) if a top tied hit of the sample's 16S read is one of the two, or, without a 16S read, if a marinum/ulcerans hit is above `MIN_RRS3END_SPECIES_IDENTITY` (99 %); otherwise "not diagnostic (top: M. …)". The preview uses its own `is_marinum`/`is_ulcerans`.
- **`rrs_mtb.rs`** — *M. tuberculosis* complex rrs (#289/#261, protocol 32.43613): WHO-catalogue calls at H37Rv 1401, 1402, 1403, 1483, 1484 (`res/sequences/rrs/rrs_h37rv.fasta`), stored in their own `rrs_mtb` calls (`RrsMtbSnpCall`, `rrs_mtb_snp_calls`). Resistant or undetermined only; a wild-type read deliberately gets no susceptible verdict. Bact-1098s/1525a reads stay in `rrs3end.rs`.
- **`rpob.rs`** — rpoB species identification, plus WHO-catalogue rifampicin calls for the Mtb regions: the read is aligned to the H37Rv rpoB CDS (`res/sequences/rpob/rpob_h37rv.fasta`) and every RRDR codon 426–452 (any missense = resistant), V170F/I491F and in-frame RRDR indels are called (`is_susceptible_rpob`; susceptible needs the full RRDR wildtype; non-*M. tuberculosis* species are called but flagged via `species_validated`). `RpoBRegion` (NTM 2573f/3337r, Mtb RRDR, Mtb 5′, Mtb Xpert) selects a region-specific reference pool; NTM keeps the `"rpoB"` gene label, the Mtb regions are labelled `"rpoB RRDR"`, `"rpoB 5'"`, `"rpoB Xpert"`.
- **`pnca.rs`** — pncA pyrazinamide resistance for *M. tuberculosis* complex; parses the WHO catalogue (`tbprofiler/mutations.csv`) at startup into per-position nucleotide/amino-acid maps (gene + 50 bp promoter flank) and calls every listed site plus any indel, matched by HGVS name against the catalogue's specific indel rows (`is_susceptible_pnca` combines them into one verdict; an unlisted indel, including a frameshift, and an amino-acid or promoter change at an unlisted position, including a premature stop, give no verdict unless another call makes the read resistant; mixed basecalls count when they include a resistance allele, and "Not assoc w R" variants count as wild type). Its pool also holds the *M. tuberculosis* complex entries of the GTDB pncA-Ber amplicons (the file's other genera are left out), for the GTDB species call only: `identify_sequence_pnca` puts the NCBI hits first and only they carry calls.
- **`hsp65.rs`** — hsp65/groEL2 species identification. NCBI references: `myco_hsp65.fasta` (`REF_MYCO_HSP65`: type material plus ntm-db groEL2; `build.rs::is_hsp65_paralog2` drops groEL1, which PGAP also annotates as groL). GTDB references: the TB11/TB12 and TB11/TB12w amplicons (`REF_AMPLICON_HSP65`). Species ID only, no SNP calls.
- **`bed.rs`** — BED file format utilities.
- **`alignment_pdf/`** — per-read PDFs in the lab's layout, `<ab1 stem> alignment.pdf` (gene map, alignment in gene coordinates with the relevant sites flagged, chromatogram, site table) and `<ab1 stem> alignment comparison.pdf` (identity/difference matrix). `model.rs` picks the coordinate reference and sites per gene, `msa.rs` merges pairwise alignments, `trace.rs` maps the AB1 traces onto the read, `draw.rs` draws (`canvas.rs` is shared with `kansasii_align_pdf.rs`). erm(41) is aligned with `Scoring::LONG_DELETIONS` (drawing only) so the *massiliense* deletion stays in one piece. `export` writes resistance reads to `TBConfig::ab1_out_dir_align_resistance` and identification reads (hsp65, NTM rpoB, 16S, 16S 3'-end) to `ab1_out_dir_align_id`, in a year subfolder, never overwriting. It runs from `report_new_files` (newest order, from the scan's records) and from the "Export alignment PDF" context-menu entry (`Message::ExportAlignmentPdf`, next to the file when no folder is set). hsp65 numbering uses H37Rv groEL2 (`res/sequences/hsp65/hsp65_h37rv.fasta`, not part of the species pool). See `docs/REPORTS.md`.
- **`blast.rs`** — "BLAST at NCBI" context-menu entry (shown when only local `.ab1` files are selected; `Message::BlastAtNcbi`): builds a multi-FASTA of the Q20-trimmed reads (`ab1_blast_query`, full basecalls if nothing reaches Q20) and opens NCBI web BLAST (blastn, `core_nt`) pre-filled in the browser. It uses a GET URL up to `MAX_GET_URL_LEN`, otherwise an auto-submitting POST page in the temp dir. No in-app network I/O.
- **`disk_cache.rs`** — SQLite (`rusqlite`, bundled) on-disk cache of analysed AB1 files, one row per canonical path checked against mtime, size and `ANALYSIS_VERSION`; batched upserts during a scan, pruning of unseen files under the scan dir. All caches store only hits with identity ≥ 96 % (`MIN_SEQ_ID_IDENTITY`, the same threshold the CSV/PDF reports and preview calls use), the top 10 per source (`MAX_HITS_PER_SOURCE`, `retain_cacheable`) plus the hits `truncate_per_source` keeps for the calls (16S ties, SNP-bearing hits, 3'-end marinum/ulcerans support). The record's species and calls are computed before the identity filter. The preview's "Show alignments below 96% identity" button re-aligns (`analyse_ab1_all_hits`) without caching. See `docs/CACHE.md`.
- **`ab1_filename.rs`** — `parse_ab1_filename` → `(sample_id, Option<Ab1Gene>)`: the single source of AB1 filename → gene dispatch for both the batch scan and the preview pane. Rules follow kansasii-docs `SANGER_LABNUMBERS.md` / `SANGER_RPOB.md` and cosmic-seq `PRIMERS.md`; rpoB reads get an `RpoBRegion` (MAB, marinum and other-genus rpoB reads get `None`).
- **`microsynth.rs`** (feature `russh`) — Downloads per-order `.zip` archives from Microsynth's secure download area (SFTP `shop.microsynth.com:22`, webshop login; password in the OS keyring) and extracts their `.ab1` files flat into `ab1_scan_path` (no subfolders; newest file wins on name clashes) (already-extracted archives tracked in `.microsynth_sync.json`) before the launch scan (`Message::SyncMicrosynth` → `ScanAb1Directory`). There is no periodic rescan: after launch, `Message::PollMicrosynth` syncs every `microsynth::POLL_INTERVAL` (15 min) and scans only when it wrote files. Connecting, listing and each download have timeouts (`CONNECT_TIMEOUT`, `LIST_TIMEOUT`, `FETCH_TIMEOUT`), so a sync always completes. One sync at a time (`microsynth_sync_running`) and one scan per directory (`App::ab1_scan` / `ab1_scan_2`, an `Ab1ScanSlot`: running + queued rerun, a scan running past `AB1_SCAN_STALL_TIMEOUT` is abandoned and its result ignored by generation). Polls pause after a rejected login (`SyncError::auth_failed`) until the credentials change or a full sync succeeds; other failures don't pause them. See `docs/SCAN_SCHEDULING.md`.

- **`kansasii_align_pdf.rs`** / **`email_notify.rs`** (`email_notify` needs feature `russh`) — the "new Microsynth files" mail. `sync_ab1` returns the `.ab1` files it wrote (`SyncSummary::new_files`); `MicrosynthSyncComplete` stores them in `App::pending_new_ab1`; `ScanAb1Directory` moves those under the current `ab1_scan_path` to `App::scanning_new_ab1`, and that scan's `Ab1ScanComplete` calls `App::report_new_files` on them (a failed or empty scan puts them back in `pending_new_ab1`). The sync also records them in `ab1_scan_path/.microsynth_pending.json` (`microsynth::add_pending`); each scan adds the listed files and `report_new_files` removes the ones it handled (`remove_pending`), so a restart between sync and scan doesn't lose the report. Only the files of the newest order folder (`microsynth::newest_order`, by remote mtime) are reported: `build_new_files_report_pdf` (only those records, no age filter) plus `build_kansasii_alignment_pdf` (port of sanger-microsynth `refalign.py::write_pdf`, built from the GTDB `seq_id_hits` for the *M. kansasii* complex species of each hsp65 record whose best GTDB hit, or one tied with it, is in the complex) are saved next to the PDF report (if `TBConfig::open_new_files_report` is on, the new-files PDF is then opened in the default viewer) and emailed over SMTP (`TBConfig::smtp_*` / `email_*`; password in the keyring). Nothing is sent when the sync wrote no files or SMTP is unconfigured.

Reference FASTA sequences (`res/sequences/myco_*.fasta`, committed so the reference set stays fixed; downloaded only when missing or empty, so delete one to refresh it and review the diff; a failed or non-FASTA NCBI batch is retried and then fails the build rather than leaving a partial file) are assembled **at build time** by `build.rs` from three sources:
- NCBI bulk `type_material` fetches per gene (`fetch_myco_sequences`).
- Single-gene NCBI ESearch/EFetch fetches driven by `res/sequences/sequences.toml` (`[[genome]]`/`[[append]]` entries, via `locus_tag` or explicit `seq_start`/`seq_stop` coordinates).
- The vendored [`pathogen-profiler/ntm-db`](https://github.com/pathogen-profiler/ntm-db) git submodule at `res/sequences/ntm-db`, whose per-species `db/<Genus>_<species>/{genome.fasta,genome.gff}` pairs are parsed (`parse_gff`/`gff_feature_matches`, walked by `build.rs::extract_species_gff_sequences()`) and matched genes appended into the pooled FASTAs.

Additionally, `res/sequences/references/` holds committed amplicon-level references generated by the [cosmic-seq](https://github.com/michaelmeuli/cosmic-seq) pipeline (headers `ACC|amplicon|N Genus species [...]`). At runtime one file per module is added to the reference pool as a separate **GTDB** source (`RefSource::Gtdb`, built by `ref_pool`), next to the **NCBI** source (`myco_*.fasta`, which includes ntm-db). Modules: rpoB, rrs, rrs3end, rrl, hsp65, pncA (*M. tuberculosis* complex entries only); for the Mtb rpoB regions the GTDB amplicons are the only references. erm(41) uses no amplicons (like `myco_erm41.fasta`, the cosmic-seq erm41 files are ignored): both sources use `REF_ERM41_*`, so `species_gtdb`/`identity_gtdb` equal the NCBI values (`batch::gtdb_hits_for`). See the `REF_AMPLICON_*` consts in `sequencing/mod.rs`. `ref_pool` leaves out placeholder species of either source (GTDB `sp<digits>`, NCBI "Genus sp."; `is_placeholder_species`). The two sources are kept apart end to end:
- deduplication and per-source top-N truncation (`truncate_per_source`);
- species/identity in the record, CSV and PDF (`species`/`identity` = NCBI, `species_gtdb`/`identity_gtdb`);
- separate sections in the preview.

The amplicons are short, so they only help species identification: SNP calls still require the full-length ntm-db entries (accession contains `:`), whose absolute positions match `variants.csv`. `best_snp_hit` therefore anchors on the best NCBI species. Identity ties between short and long references go to the longer one (`sort_hits_by_identity`). For five *M. kansasii*-complex species (persicum, pseudokansasii, ostraviense, innocens, attenuatum), neither the NCBI type-material fetches nor ntm-db has references: their full-length hsp65, rrl and rrs (and those of *M. kansasii* and *M. gastri*) are type-strain genome regions fetched through `sequences.toml` `[[append]]` entries (the regions formerly cut from the `res/sequences/kansasii-complex/` genomes, removed in 3683c5f) (test `ncbi_fastas_have_kansasii_complex_full_length_genes`); for every other gene the amplicons are their **only** references, so reads from a primer set that isn't wired into `REF_AMPLICON_*` can't be identified as those species.

`res/sequences/references/` is synced from the cosmic-seq export bundle by hand, never by a build step (`build.rs` does not touch it): `uv run --no-project python scripts/sync_cosmic_seq.py --dry-run --remote mimeul@cluster.s3it.uzh.ch:/shares/sander.imm.uzh/MM/kansasii/output/cosmic-seq/results/cosmic_files`, then the same without `--dry-run` (or `--from <dir>` for a local copy); never copy files by hand. The bundle includes `species_groups.tsv` (species → complex label; NCBI species groups, the chelonae-abscessus complex as NCBI genus *Mycobacteroides* (taxid 670516), NCBI genera *Corynebacterium* and *Nocardia* (unused, see below), NCBI subgenus *Mycolicibacterium* (taxid 1866885, label "M. fortuitum complex", all its species), and the curated kansasii complex; NCBI subspecies are also listed under their former species names, e.g. *M. intracellulare* subsp. *chimaera* as "Mycobacterium chimaera", since old deflines use those), which `species_from_16s_hits` uses to name 16S calls by their complex (`species_group` in `mod.rs`). The MAC and "M. fortuitum complex" labels are only the fallback for an exact tie between different species of the complex: tied hits of one species (*M. avium* / *M. intracellulare* deflines of any subspecies count as one, others by `canonical_binomial`) name that species (`batch::mycobacterial_call`, `FALLBACK_ONLY_GROUPS`, `species_key`); other complexes keep their label. Only Mycobacteriaceae hits (NCBI taxid 1762, `is_mycobacteriaceae`) are named by species or group; any other hit is shown as "Genus sp." for every gene (`display_description`), except on the preview's alignment links and in the alignment view, which show `SeqIdHit::description` as written. The table uses GTDB's genus *Mycobacterium*; the lookup (`canonical_binomial`) maps NCBI's split genera (`MYCOBACTERIUM_SYNONYMS`: Mycobacteroides, Mycolicibacterium, …) and bracketed `[Mycobacterium]` to it, so either spelling matches. Hit descriptions stay as each reference writes them (`item/metadata.rs` compares exact "Mycobacteroides abscessus subsp. …" descriptions). The one exception is the rpoB species call: `species_from_rpob_hits` names *M. abscessus* subspecies like erm(41), using `DESC_ABSCESSUS` / `DESC_BOLLETII` / `DESC_MASSILIENSE` (`abscessus_subspecies_desc` in `mod.rs`). For every gene but rrs3end, if all top tied hits are *M. avium* (NCBI taxid 1764, any subspecies; `is_m_avium` / `M_AVIUM_TAXON` in `mod.rs`), the call is "Mycobacterium avium" (`batch::m_avium_call`), ahead of the MAC group label and the rpoB best-hit name. Groups are edited in cosmic-seq (`species_groups.tsv` at its repo root), not here. Bump `ANALYSIS_VERSION` when the calls change.

Key types:
```rust
SeqData          // Full result for one AB1 file
Ab1Channels      // Raw chromatogram traces + basecalls + peak positions
SeqIdHit         // Species match with identity %, SNP calls, alignment
Erm41Position28  // C28 | T28 | G28 | A28 | Undetermined
```

### Conventions

- **`FxOrderMap<K, V>`** — type alias for `OrderMap` with `FxBuildHasher`; used throughout for ordered, fast maps.
- **`LazyLock` singletons** for widget IDs (e.g., `PERMANENT_DELETE_BUTTON_ID`).
- **`#[cfg(not(windows))]` / `#[cfg(windows)]`** gates throughout; platform-specific deps (`fork`, `uzers`, `procfs`) only on Unix.
- Async I/O uses **compio** (io_uring on Linux, IOCP on Windows), not tokio's fs.
- Localization via **Fluent** `.ftl` files in `i18n/`; language-aware sorting via ICU.
- `res/tb_ecoli_mapping.csv` maps TB gene mutations to *E. coli* coordinates.

## Testing Notes

`TESTING.md` contains a manual QA regression checklist. Unit tests exist in `tab.rs` and `mime_app.rs`. The `sequencing/` module has inline tests for alignment and resistance calls.

CI (`ci.yml`) runs tests with `--no-default-features`, default features, and `--all-features` on Ubuntu.
