# Configuration and files

<!-- read against the code: 2026-12-29 -->

The settings that control the sequencing module, and the files it reads and writes. The settings
are `TBConfig` in [config.rs](../src/config.rs) and appear in the app's settings page under
**TB Profiler**. The View-menu options for AB1 files (Show sequence analysis, Show susceptible
samples, TB Lab genes, Show as samples) are described in
[PREVIEWS.md](PREVIEWS.md#7-file-list-options).

## 1. Settings

### Scan directories

| Setting (label) | Field | Default | Effect |
|---|---|---|---|
| AB1 scan directory | `ab1_scan_path` | empty | Folder scanned recursively at launch and when Microsynth delivers new files. Empty = no scan. Microsynth downloads go here. |
| Report max sample age (days, 0 = no limit) | `report_max_age_days` | 60 | Limits which files are scanned and reported, and which Microsynth orders are listed. |
| AB1 cache dir | `ab1_cache_path` | empty | Folder or file (`.sqlite`, `.sqlite3`, `.db`, `.json`) of the scan cache. Empty = user cache folder. |
| AB1 CSV output directory | `ab1_out_dir_csv` | empty | Where the CSV reports go. Empty = the scan directory. |
| AB1 PDF report output directory | `ab1_out_dir_pdf` | empty | Where the PDF reports go. Empty = next to the CSV. |
| Resistance alignment PDF directory | `ab1_out_dir_align_resistance` | empty | Where the [alignment PDFs](REPORTS.md#4-alignment-pdfs) of resistance reads go: filled after each scan of the AB1 scan directory with the reads of the last `report_max_age_days` that have none yet; right-click exports from either directory. Empty = no automatic export. |
| Identification alignment PDF directory | `ab1_out_dir_align_id` | empty | The same for identification reads (hsp65, NTM rpoB, 16S, 16S 3′ end). |
| … 2 | `ab1_scan_path_2`, `report_max_age_days_2`, `ab1_cache_path_2`, `ab1_out_dir_csv_2`, `ab1_out_dir_pdf_2` | as above | A second scan directory, without Microsynth sync. Its report is sent with the first one's. |
| IUPAC-aware alignment | `iupac_alignment` | off | Mixed basecalls and the references' ambiguity codes count by how far their bases agree, in the alignment and the identity ([SEQUENCING_INTERNALS.md](SEQUENCING_INTERNALS.md#iupac-aware-alignment-optional)). Off: every ambiguity code is a mismatch. Toggling rescans both directories; each file is re-analysed once in the new mode. |

Missing folders, including their parents, are created when they are used: the scan directory
before a scan, the cache and report folders before writing. A cache path is a file only with one
of the extensions above, a CSV or PDF output path only if it ends in `.csv` or `.pdf`; any other
path is a folder. The remote TB Profiler output directory is created before a job is submitted.

The settings at the top of the page (script path, output directory, DOCX template, pair suffixes)
are for TB-Profiler jobs on a remote server and are described in [SSH.md](SSH.md#settings).

A new scan path is first scanned at the next launch or Microsynth delivery, not right away.

### Notifications

| Setting (label) | Field | Effect |
|---|---|---|
| ntfy topic | `ntfy_topic` | Push the new files' results as one text message after scans with new Microsynth files (only then). A bare name uses the public `https://ntfy.sh`; give a full URL for a private server. |

### Microsynth download (feature `russh`)

| Setting (label) | Field | Effect |
|---|---|---|
| Microsynth username (SFTP download) | `microsynth_username` | Webshop login for `shop.microsynth.com`. |
| Microsynth password | OS keyring, service `cosmic-files-microsynth` | Typed in the settings, saved with Enter. Not stored in the config. |
| Open new-files report after Microsynth download | `open_new_files_report` | Off by default. When on, `ab1_new_files_report.pdf` is opened in the default PDF viewer each time it is written ([REPORTS.md](REPORTS.md#3-new-microsynth-files)). |

Sync is on when both are set. It then runs at launch (before the scan) and as a poll every
15 minutes. See [SCAN_SCHEDULING.md](SCAN_SCHEDULING.md#sync-syncmicrosynth--pollmicrosynth).

### Report email (feature `russh`)

| Setting (label) | Field | Default | Effect |
|---|---|---|---|
| SMTP host (new-files email) | `smtp_host` | empty | Empty = no email; the PDFs are only saved. |
| SMTP port | `smtp_port` | 587 | 465 uses implicit TLS; every other port uses STARTTLS. |
| SMTP username | `smtp_username` | empty | |
| SMTP password | OS keyring, service `cosmic-files-smtp` | | Not stored in the config. |
| Email from | `email_from` | empty | Sender address. |
| Email to (comma separated) | `email_to` | empty | Recipients. |

Renaming a keyring service in the code orphans the stored password, which then has to be entered
again.

## 2. Files the module writes

| File | Location | Content |
|---|---|---|
| `ab1_scan_cache.sqlite` | `ab1_cache_path` (folder, or the file itself), else the user cache folder | Analysed files of the first scan directory |
| `ab1_scan_cache_2.sqlite` | `ab1_cache_path_2`, else the user cache folder | Same, second scan directory |
| `ab1_preview_cache.sqlite` | Next to the scan cache, else the user cache folder | Files analysed only for the preview |
| `.microsynth_sync.json` | The scan directory | Microsynth archives already extracted |
| `.microsynth_pending.json` | The scan directory | Synced `.ab1` files not yet in a new-files report; absent when there are none |
| `*.ab1` | The scan directory, flat (no subfolders) | Extracted from Microsynth archives; on a name clash the newest file wins |
| Reports (CSV, PDF) | See [SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md#1-the-files) and [REPORTS.md](REPORTS.md) | |

The user cache folder is `dirs::cache_dir()/cosmic-files`, for example
`%LOCALAPPDATA%\cosmic-files` on Windows or `~/.cache/cosmic-files` on Linux.

### Cache file notes

- A legacy `*.json` cache name maps to the same name with `.sqlite`. The old JSON file is no
  longer read and can be deleted.
- **Keep caches out of cloud-synced folders** (OneDrive, Dropbox, Google Drive, iCloud). Syncing
  an SQLite file mid-write can corrupt it; opening one there logs a warning.
- An unreadable or damaged database is moved to `*.corrupt` and rebuilt. This is checked each
  time the cache is opened for writing.
- Deleting a cache file is safe. The next scan re-aligns every file, which can take minutes.

## 3. Build-time configuration

| Variable or file | Needed for |
|---|---|
| `NCBI_API_KEY` (environment) | Downloading the NCBI references; the build stops without it |
| `res/sequences/ntm-db` (git submodule) | ntm-db genes and catalogues: `git submodule update --init` |
| `res/sequences/sequences.toml` | Single NCBI entries to fetch |
| Cargo feature `russh` (default) | Microsynth sync and email |

See [REFERENCES.md](REFERENCES.md#3-how-the-ncbi-references-are-built).
