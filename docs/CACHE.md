# Sequencing cache architecture

<!-- read against the code: 2026-12-29 -->

How analysed AB1 files are cached so that alignment never runs on the UI thread and unchanged
files are not aligned twice. For when caches are written and read, see
[SCAN_SCHEDULING.md](SCAN_SCHEDULING.md#4-when-results-are-cached); for cache file locations,
see [CONFIGURATION.md](CONFIGURATION.md#2-files-the-module-writes).

## Layer 1 — Disk cache (SQLite)

`scan_ab1_directory` and `analyse_ab1_for_preview` store one row per analysed AB1 file in an SQLite database (`DiskCache`, `disk_cache.rs`):

| column | meaning |
|---|---|
| `path` | canonical path (primary key; same key as `AB1_SEQ_CACHE`) |
| `mtime_secs`, `file_size` | staleness check |
| `version` | `ANALYSIS_VERSION` the record was produced with |
| `refs` | `REF_FINGERPRINT` the record was produced with, `+iupac` appended in IUPAC-aware mode (`analysis_fingerprint`) |
| `record` | `SampleSusceptibilityRecord` as serde_json text |

`REF_FINGERPRINT` is a hash that `tb-sequencing/build.rs` (`reference_fingerprint`) computes over the reference data the analysis embeds: `res/sequences/*.fasta`, the `atpe`, `ddn`, `erm41`, `etha`, `hsp65`, `inha`, `katg`, `pnca`, `references`, `rpob`, `rrl`, `rrs` and `rv0678` folders, the ntm-db `variants.csv` files and `tbprofiler/mutations.csv`. A changed or refetched reference file therefore re-analyses every cached file without an `ANALYSIS_VERSION` bump.

The IUPAC-aware alignment setting (`iupac_alignment`, [CONFIGURATION.md](CONFIGURATION.md)) is part of the key the same way: in that mode `refs` is `REF_FINGERPRINT+iupac`, so rows of the other mode miss and are redone (one row per path: switching back re-analyses again). The record also carries the mode (`iupac_alignment`), which `cached_record_current` compares, and switching empties `AB1_SEQ_CACHE`.

**Hit condition:** mtime, size, version and refs match, and `cached_record_current` holds (the gene the filename parser assigns hasn't changed). A record without hits also counts as a hit, because re-aligning would only give the same result.

**On hit:** loads the stored record directly, without running alignment.

**On miss or stale:** runs the full pipeline (AB1 parse → quality trim → alignment → resistance calls), then upserts the row. During a scan, rows are buffered (`DiskCache::queue`) and written in one short transaction when 20 have collected, or when a row arrives 5 s or more after the last write attempt, and once more at the end of the scan. An interrupted first scan therefore keeps most of its progress, and the write lock is held only while rows are written, never during alignment. A write that fails because the database is busy leaves its rows buffered for the next attempt. `DiskCache::open_existing` opens the database read-only, and `DiskCache::open` writes only when the schema version differs (a new or outdated file), so neither needs the write lock.

A record has no hits when the file name has no gene keyword, or when no alignment reached 96 % identity (see *What is stored*). An unreadable file stores no record, so it is a miss on every scan.

**Two passes:** the scan first walks the whole tree and serves every hit, collecting the misses. It aligns the misses only afterwards, so no cached result waits behind a slow alignment. The misses are aligned in parallel on `SCAN_POOL`, a dedicated rayon pool of half the logical cores (1–8 threads). Both scan directories share this pool, so two concurrent scans stay within that budget. Workers send finished records back to the scan thread, which alone writes to the database. Preview alignments don't use the pool.

**Startup preload:** `preload_disk_cache` loads every current row of the scan cache(s) (`scan_cache_files`) into the in-memory caches in one query. A row is current when its file still exists with the same mtime and size and `cached_record_current` holds. The preload runs at launch (`Message::PreloadAb1Cache`), ahead of the scan, which may first wait for a Microsynth sync. It opens the database read-only (`DiskCache::open_existing`), as do the preview's lookups in the scan caches. A database with another schema version is skipped, not rebuilt.

**Pruning:** after a scan, rows for paths under the scan directory that the scan didn't see are deleted. This covers deleted files, renamed files and files outside the directory's age limit (`report_max_age_days`, or `report_max_age_days_2` for the second scan directory). Rows outside the scan directory are kept, so one database can serve several scan directories. The deletes run in one transaction; if it can't commit (the database is busy), nothing is deleted and the next scan prunes again.

**Location:** `ab1_cache_path` (a directory, or a file; a legacy `*.json` name maps to `*.sqlite`), otherwise the user cache dir (`dirs::cache_dir()/cosmic-files`). Avoid cloud-synced folders: opening a database there logs a warning. Each time `DiskCache::open` opens a database for writing, it runs `PRAGMA quick_check`; a database that isn't readable or is damaged is moved to `*.corrupt` and rebuilt. A busy database is left alone, and read-only opens neither check nor move files.

**What is stored:** every cache (scan record, preview record, `AB1_SEQ_CACHE`, `SIXTEEN_S_HITS_CACHE`) keeps the same hits, chosen by `retain_cacheable`: identity ≥ `MIN_SEQ_ID_IDENTITY` (96 %) and the top `MAX_HITS_PER_SOURCE` (10) per reference source, plus the hits `truncate_per_source` keeps for the calls (the whole best-identity tie of a 16S read, the SNP-bearing hits, the *M. marinum* / *M. ulcerans* support hit of a 3'-end read), as far as they reach 96 % themselves. The record's species, identity and susceptibility calls are computed from the same cut before the 96 % filter. The preview recomputes the calls from the stored hits (`ab1_susceptibility`, and the panes read SNP calls off the hits), so when a read has any hit ≥ 96 %, `retain_cacheable` also keeps the hits the calls rest on below 96 %, in their places (`call_hits`): the first hit (for the WHO-catalogue coding genes the best NCBI hit, listed before the GTDB hits, which carries the catalogue calls), the best NCBI hit (`best_snp_hit` takes the species from it), and the SNP-bearing ntm-db hits (`RefOrigin::NtmDb`) `best_snp_hit` picks for rrl, rrs and the 16S 3′ end. A read without any hit ≥ 96 % stores no hits. The CSV and PDF reports filter records on the same `MIN_SEQ_ID_IDENTITY` (best hit of either source), and the preview's `read_is_callable` likewise asks for any hit ≥ 96 %, so the cached preview shows the reads the reports include, with their calls. The stored hits include the alignment rows (serialised as strings), so the preview panel can show alignments without re-running them. Two things are left out to keep rows small:
- pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL and tlyA calls on every hit but the top one; only the top hit is ever read. <!-- complete: CdsGene -->
- `CdsSnpCall::resistance_alts` (pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL, tlyA), which is a copy of the WHO catalogue entry and is looked up again on deserialisation, from the call's `gene`. <!-- complete: CdsGene -->

---

## Layer 2 — In-memory cache (`AB1_SEQ_CACHE`)

A static `LazyLock<RwLock<HashMap<PathBuf, CachedHits>>>` in `batch.rs`; `CachedHits` holds the hits and the `(mtime_secs, file_size)` stamp of the file they were computed for.

It is filled both on a disk-cache hit and after a fresh alignment, with the same hits as the disk record: identity ≥ 96 %, cut per reference source as above, in the order the gene's `identify_sequence_*` returned them: by identity, except the WHO-catalogue coding genes (pncA, inhA, katG, Rv0678, atpE, ethA, ddn, embB, gyrA, rpsL, tlyA), whose NCBI hits come first. The full hit list against every reference is never retained, because scanning many AB1 files would otherwise keep one unbounded hit list per file for the life of the process. <!-- complete: CdsGene -->

The key is the **canonical path** (with the `\\?\` prefix on Windows), so it matches what `item_from_entry` in `tab.rs` looks up when building file list items on the UI thread.

Read it with `batch::cached_hits(path, metadata)`, which returns the hits only when the file's mtime and size still match the stamp. The UI-thread readers pass the `fs::Metadata` the item was listed with (`Item::ab1_cached_hits`), so the check does no file I/O. A file that changed since its hits were computed gets none, so the preview re-analyses it (`analyse_ab1_for_preview` stats the file first).

---

## How the two layers interlock

```
preload_disk_cache()  (startup, background thread)
  └─ all current scan-cache rows → AB1_SEQ_CACHE → tabs get Ab1CacheUpdated

scan_ab1_directory()  (background thread)
  ├─ pass 1: disk cache hit?  → populate AB1_SEQ_CACHE, return record
  ├─ pass 2: misses           → align → populate AB1_SEQ_CACHE → queue row
  └─ end                      → flush, prune unseen rows; tabs get Ab1CacheUpdated

analyse_ab1_for_preview()  (selected AB1 item without stored hits)
  └─ AB1_SEQ_CACHE → scan cache(s) → preview cache → align (stored in preview cache)
       → Ab1Analysed stores the hits on the item and recomputes its susceptibility calls
     until then (SeqData::analysed = false) the preview shows "Aligning…" and no
     "Show alignments below 96% identity" button

tab::Message::Ab1CacheUpdated
  └─ listed AB1 items without stored hits take theirs from AB1_SEQ_CACHE (+ calls)

tab::Message::Ab1LoadMoreHits  (preview button "Show alignments below 96% identity")
  └─ analyse_ab1_all_hits(): re-align, unfiltered top 10 per source, NOT cached
       → Ab1MoreHits stores them on the item (SeqData::more_hits = Loaded) + calls;
         Ab1Analysed / Ab1CacheUpdated no longer overwrite that item

item_from_entry()     (UI thread, per file)
  └─ cached_hits(&canonical_path, &metadata)   (stamp must match)
       → SeqIdHit list for preview panel (no alignment on UI thread)

Item::seq_id_hits_cached()  (preview panel)
  ├─ stored hits on Item non-empty? → use those
  └─ else fall back to Item::ab1_cached_hits()
```

A folder listing (`item_from_entry`) doesn't read AB1 files at all: an item starts with only its cached hits (`SeqData::read_opt` = `None`). The chromatogram, lengths and quality are read (`item::read_ab1`) on a worker thread when the file is first previewed (`tab::Message::Ab1Read`), separately from the alignment.

The key design constraint: alignment is too slow for the UI thread, so the background scan pre-computes results and the UI thread only does a hash map read.
