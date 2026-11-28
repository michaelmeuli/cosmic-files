# Scan scheduling: when files are synced, cached, aligned and reported

This page explains **when** the app downloads, aligns, caches and reports AB1 files, and **in
what order**. For what the cache stores and how its two layers fit together, see
[`src/sequencing/CACHE.md`](../src/sequencing/CACHE.md). For the per-file analysis itself, see
[SEQUENCING_INTERNALS.md](SEQUENCING_INTERNALS.md).

All of this lives in `App::update` and `App::subscription` in [`app.rs`](../src/app.rs). The
app is Elm-style: a timer or a finished background task sends a `Message`, and `update` decides
what runs next. Slow work (SFTP, alignment) always runs off the UI thread
(`Task::future` + `spawn_blocking`). The UI thread only reads caches and writes the reports.

---

## 1. Triggers

| Trigger | When | Message | Condition |
|---|---|---|---|
| Startup | Once, at launch | `PreloadAb1Cache` | A scan cache file exists |
| Startup | Once, at launch | `SyncMicrosynth`, or `ScanAb1Directory` when sync is off | `ab1_scan_path` set |
| Startup | Once, at launch | `ScanAb1Directory2` | `ab1_scan_path_2` set |
| Subscription | Every 15 min (`microsynth::POLL_INTERVAL`) | `PollMicrosynth` | `ab1_scan_path` set and Microsynth sync enabled |
| Subscription | Every 2 h | `SyncMicrosynth`, or `ScanAb1Directory` when sync is off | `ab1_scan_path` set |
| Subscription | Every 2 h | `ScanAb1Directory2` | `ab1_scan_path_2` set |
| Preview | An AB1 file is selected and has no cached hits | `analyse_ab1_for_preview` | — |
| Preview button | "Show alignments below 96% identity" | `Ab1LoadMoreHits` | — |

Microsynth sync is **enabled** when a Microsynth username is configured and the keyring holds its
password (`App::microsynth_sync_enabled`). It needs the `russh` feature, which is on by default.

### How the subscriptions behave

- `iced::time::every` sends its first tick **one interval after** the subscription starts, not
  straight away. That is why startup sends its own first sync or scan.
- `subscription()` is rebuilt after every update, but iced keeps a timer running as long as an
  identical subscription is returned. A timer is restarted only when it appears or changes: for
  example when a scan path goes from empty to set, or when sync becomes enabled (the 2-hour timer
  then maps to `SyncMicrosynth` instead of `ScanAb1Directory`, which counts as a new
  subscription).
- Setting a scan path in the settings doesn't scan right away. The first scan of the new path
  comes with the next 2-hour tick, or at the next launch.

---

## 2. The sequence for `ab1_scan_path`

```mermaid
flowchart TD
    P(["⏱ every 15 min<br/>PollMicrosynth"]) --> F{last sync failed?}
    F -- yes --> X([skip])
    F -- no --> G
    T(["⏱ every 2 h / startup<br/>SyncMicrosynth"]) --> G{sync running?}
    G -- yes --> M["remember: scan afterwards<br/>(full sync only)"]
    G -- no --> S["microsynth::sync_ab1()<br/>SFTP → extract .ab1 into ab1_scan_path"]
    S --> C["MicrosynthSyncComplete<br/>new files → pending_new_ab1"]
    C --> D{full sync, or<br/>new files?}
    D -- no --> Y([done, no scan])
    D -- yes --> SC{scan running?}
    T2(["⏱ every 2 h<br/>(sync off)"]) --> SC
    SC -- yes --> Q["ab1_scan_queued = true"]
    SC -- no --> R["ScanAb1Directory<br/>pending_new_ab1 → scanning_new_ab1<br/>batch::scan_ab1_directory()"]
    R --> DONE["Ab1ScanComplete<br/>write CSV, rare_mutations.csv, PDF<br/>ntfy push, new-files report + email"]
    DONE --> Q2{queued?}
    Q2 -- yes --> R
```

### Sync (`SyncMicrosynth` / `PollMicrosynth`)

Both run the same `microsynth::sync_ab1`. They differ only in what happens afterwards:

- **Full sync** (`SyncMicrosynth`, at startup and every 2 h) **always scans**, even when the
  download fails or brings nothing. The scan then still picks up files that reached the folder
  another way, and the reports are rewritten.
- **Poll** (`PollMicrosynth`, every 15 min) **scans only when the sync wrote `.ab1` files**. A
  poll with nothing new costs one SSH login plus a listing of the order folders inside the age
  limit, and nothing else.

Why poll: results used to reach the folder (and the "new files" email) up to 2 hours after
Microsynth published them. Polling cuts that to about 15 minutes. Alignment, reporting and
notifications still happen only when there is something new.

Guards:

- **One sync at a time** (`microsynth_sync_running`). A sync or poll that arrives while one is
  running doesn't start a second SFTP session. If it was a full sync, it sets
  `microsynth_scan_after_sync`, so the running sync scans when it completes.
- **Back off after a failure** (`microsynth_sync_failed`). After a failed sync (wrong password,
  server down), polls are skipped until a full sync succeeds. This way a bad password is retried
  every 2 hours rather than every 15 minutes, which could lock the webshop account. A failure at
  startup also pauses polling until the next 2-hour run.
- **No re-download.** Archives already extracted are recorded in
  `ab1_scan_path/.microsynth_sync.json` (size and mtime), so they are not fetched again. Order
  folders older than `report_max_age_days` are not listed at all.

Each extracted `.ab1` gets the archive's remote mtime. A re-extracted, unchanged file therefore
keeps its cache stamp and isn't aligned again.

### Scan (`ScanAb1Directory`)

- **One scan at a time** (`ab1_scan_running`). A request that arrives during a scan sets
  `ab1_scan_queued`. When the scan completes, it runs exactly once more, however many requests
  arrived. Files a sync wrote during a scan are therefore never missed.
- **Which files count as new.** At its start, the scan moves `pending_new_ab1` into
  `scanning_new_ab1`. Only those files appear in that scan's new-files report. Files that arrive
  during the scan stay in `pending_new_ab1` for the queued scan. A file is reported once, by the
  first scan that started after it was written.

---

## 3. When files are aligned

Alignment (`analyse_ab1_file`: parse → quality trim → align against every reference → resistance
calls) is the expensive step. It runs only in three cases:

1. **During a scan, for cache misses.** A file is a miss when it is new, its mtime or size
   changed, the row was made with another `ANALYSIS_VERSION`, or the filename parser now gives a
   different gene. The scan first serves every cache hit, then aligns the misses in parallel on
   `SCAN_POOL` (half the logical cores, 1–8 threads). This way, no cached result waits behind a
   slow alignment.
2. **In the preview**, for a selected file that has no hits in memory, in the scan caches or in
   the preview cache. This is typically a file outside the scan directories. It is stored in
   `ab1_preview_cache.sqlite`.
3. **"Show alignments below 96% identity"** re-aligns the file and keeps the unfiltered top 10
   per source. This result is **not** cached.

Why: each file is aligned, both strands, against every reference in its gene's pool. On the UI
thread that would freeze the app, and repeating it for unchanged files would make every rescan
slow. Doing it only on misses makes a 2-hourly rescan nearly
free.

When to expect a full re-alignment: after bumping `ANALYSIS_VERSION`, which happens whenever the
calls change, and after deleting the cache file. Expect the first scan after that to take
minutes.

---

## 4. When results are cached

| What | Written | Read | Removed |
|---|---|---|---|
| Disk scan cache (`ab1_scan_cache.sqlite`, `…_2`) | During a scan, in transactions of 20 upserts | Scan pass 1; startup preload; preview lookups | At scan end: rows under the scan dir that the scan didn't see (deleted, renamed or too old) |
| Disk preview cache (`ab1_preview_cache.sqlite`) | After a preview alignment | Preview | Never pruned |
| In-memory `AB1_SEQ_CACHE` | Preload, every scan hit and miss, preview | UI thread when building file items | Process exit; stale stamps are ignored |
| `.microsynth_sync.json` | End of every sync | Start of every sync | — |

- **Startup preload** (`PreloadAb1Cache`) runs alongside the first sync. Cached results then
  show in the file list right away, while the startup sync may take a while. It opens the
  database read-only, so it doesn't wait for the scan's write lock.
- After **every scan** and the preload, the tabs get `Ab1CacheUpdated` (`refresh_ab1_items`), so
  listed items pick up their new hits.
- All caches keep only hits with identity ≥ 96 % (`MIN_SEQ_ID_IDENTITY`), at most 10 per source.
  Details are in [`CACHE.md`](../src/sequencing/CACHE.md).

---

## 5. When reports are generated

Every `Ab1ScanComplete` for `ab1_scan_path` does the following, whether or not anything changed:

| Output | Content | Where |
|---|---|---|
| `ab1_susceptibility_report.csv` | Records ≥ 96 % identity within `report_max_age_days` | `ab1_out_dir_csv`, else the scan dir |
| `rare_mutations.csv` | Rare SNP and Mtb rrs/rrl resistant records. Deleted when none qualifies. | Next to the CSV |
| `ab1_susceptibility_report.pdf` | Same records as the CSV | `ab1_out_dir_pdf`, else next to the CSV |
| ntfy push | That PDF | Only when `ntfy_topic` is set |

When the scan had new Microsynth files (`scanning_new_ab1` non-empty and matching records), it
also produces:

| Output | Content |
|---|---|
| `ab1_new_files_report.pdf` | Only the new files, with no age filter |
| `kansasii_complex_alignment.pdf` | The new files' GTDB hits for the *M. kansasii* complex. Skipped when none is in the complex. |
| Email | Both PDFs. Sent only when SMTP is configured; otherwise the PDFs are only saved next to the main PDF. |

Why the reports are rewritten on every scan: they must reflect the current folder. Files age out
of the window, are deleted, or are re-analysed under a new `ANALYSIS_VERSION`. Rewriting is cheap
compared with alignment.

Consequence of polling: a poll that brings new files triggers a scan, so the reports and the ntfy
push now follow new results within about 15 minutes. A poll with nothing new produces no scan
and no push. The 2-hourly full run still pushes the PDF every time.

---

## 6. The second scan directory

`ab1_scan_path_2` has its own 2-hour timer, cache (`ab1_scan_cache_2.sqlite`), age limit
(`report_max_age_days_2`) and reports (`*_2.csv`, `*_2.pdf`). It has no Microsynth sync, no
polling, no new-files email and no running or queued guard. Its scans share `SCAN_POOL` with the
first directory, so two concurrent scans stay within the same thread budget.

---

## 7. Tuning

- **Poll interval:** `POLL_INTERVAL` in [`microsynth.rs`](../src/sequencing/microsynth.rs)
  (15 min). Microsynth publishes per order, usually a few times a day. Going much below 5 minutes
  gains little and adds load on their server.
- **Full run interval:** the `2 * 60 * 60` literals in `App::subscription`.
- **Age limit:** `report_max_age_days` bounds three things: which order folders a sync lists,
  which files a scan reads, and which records the reports include. It is the main lever on the
  cost of each sync and scan.
