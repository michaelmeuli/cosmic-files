# Scan scheduling: when files are synced, cached, aligned and reported

<!-- read against the code: 2026-12-29 -->

This page explains **when** the app downloads, aligns, caches and reports AB1 files, and **in
what order**. For what the cache stores and how its two layers fit together, see
[`CACHE.md`](CACHE.md). For the per-file analysis itself, see
[SEQUENCING_INTERNALS.md](SEQUENCING_INTERNALS.md); for the content of the reports, see
[SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md) and [REPORTS.md](REPORTS.md).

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
| Preview | An AB1 file is selected and has no cached hits | `analyse_ab1_for_preview` | — |
| Preview button | "Show alignments below 96% identity" | `Ab1LoadMoreHits` | — |

Microsynth sync is **enabled** when a Microsynth username is configured and the keyring holds its
password (`App::microsynth_sync_enabled`). It needs the `russh` feature, which is on by default.

### How the subscriptions behave

- `iced::time::every` sends its first tick **one interval after** the subscription starts, not
  straight away. That is why startup sends its own first sync or scan.
- `subscription()` is rebuilt after every update, but iced keeps a timer running as long as an
  identical subscription is returned. The poll timer is started when it first appears, for
  example when sync becomes enabled.
- There is **no periodic rescan**. Setting a scan path in the settings doesn't scan right away;
  the new path is first scanned at the next launch or Microsynth delivery. Without Microsynth
  sync, scans happen only at launch.

---

## 2. The sequence for `ab1_scan_path`

```mermaid
flowchart TD
    P(["⏱ every 15 min<br/>PollMicrosynth"]) --> F{last login rejected?}
    F -- yes --> X([skip])
    F -- no --> G
    T(["startup<br/>SyncMicrosynth"]) --> G{sync running?}
    G -- yes --> M["remember: scan afterwards<br/>(full sync only)"]
    G -- no --> S["microsynth::sync_ab1()<br/>SFTP → extract .ab1 into ab1_scan_path"]
    S --> C["MicrosynthSyncComplete<br/>new files → pending_new_ab1"]
    C --> D{full sync, or<br/>this run wrote files?}
    D -- no --> Y([done, no scan])
    D -- yes --> SC{scan running?}
    T2(["startup<br/>(sync off)"]) --> SC
    D -- "wrote files" --> S2["ScanAb1Directory2"]
    SC -- yes --> Q["ab1_scan.queued = true"]
    SC -- no --> R["ScanAb1Directory<br/>pending_new_ab1 → scanning_new_ab1<br/>batch::scan_ab1_directory()"]
    R --> DONE["Ab1ScanComplete<br/>write CSV, rare_mutations.csv, PDF<br/>new-files report"]
    DONE --> FL["flush_reports<br/>ntfy + email once nothing is scanning"]
    S2 --> FL
    DONE --> Q2{queued?}
    Q2 -- yes --> R
```

### Sync (`SyncMicrosynth` / `PollMicrosynth`)

Both run the same `microsynth::sync_ab1`. They differ only in what happens afterwards:

- **Full sync** (`SyncMicrosynth`, at startup) **always scans**, even when the download fails or
  brings nothing. The scan then still picks up files that reached the folder another way, and the
  reports are rewritten.
- Either kind also scans the second directory when it wrote `.ab1` files.
- **Poll** (`PollMicrosynth`, every 15 min) **scans only when the sync wrote `.ab1` files**. A
  poll with nothing new costs one SSH login plus a listing of the order folders inside the age
  limit, and nothing else.

Why poll: results reach the folder, and the reports are sent, within about 15 minutes of
Microsynth publishing them. After the launch run, alignment, reporting and notifications happen
only when there is something new.

Guards:

- **One sync at a time** (`microsynth_sync_running`). A sync or poll that arrives while one is
  running doesn't start a second SFTP session. If it was a full sync, it sets
  `microsynth_scan_after_sync`, so the running sync scans when it completes.
- **Timeouts.** Connecting (`CONNECT_TIMEOUT`, 60 s), listing the orders (`LIST_TIMEOUT`,
  5 min) and each download (`FETCH_TIMEOUT`, 10 min) are limited in `microsynth.rs`. A stalled
  download ends the sync, keeping the files written so far. Every sync therefore sends
  `MicrosynthSyncComplete`, and `microsynth_sync_running` can't stay set.
- **Failures are counted.** A login directory that can't be listed fails the sync; an order
  folder or a file that fails is logged and counted, and the sync goes on. Files an archive
  wrote before failing are still reported as new, and the archive is fetched again next time.
- **Host key.** The server's key is verified against `~/.ssh/known_hosts` when that file has an
  entry for the host (plain or hashed); without one it is accepted, with a warning.
- **Back off after a rejected login** (`microsynth_sync_failed`). When the server rejects the
  password, or no password is stored (`SyncError::auth_failed`), polls are skipped until the
  username or password is changed, or the app is restarted and its full sync succeeds. This way a
  bad password isn't retried every 15 minutes, which could lock the webshop account. Saving a
  new password polls right away. Other failures (network down, server unreachable) don't pause
  polling.
- **No re-download.** Archives already extracted are recorded in
  `ab1_scan_path/.microsynth_sync.json` (size and mtime), so they are not fetched again. Order
  folders older than `report_max_age_days` are not listed at all.

Each extracted `.ab1` gets the archive's remote mtime. A re-extracted, unchanged file therefore
keeps its cache stamp and isn't aligned again.

### Scan (`ScanAb1Directory`)

- **One scan at a time** (`App::ab1_scan`, an `Ab1ScanSlot`). A request that arrives during a
  scan sets its `queued` flag. When the scan completes, it runs exactly once more, however many
  requests arrived. Files a sync wrote during a scan are therefore never missed.
- **Stalled scans.** A scan still running after `AB1_SCAN_STALL_TIMEOUT` (12 h) is presumed
  stalled: the next request starts a new scan instead of queueing. Each scan carries a
  generation number, and a completion from an abandoned scan is ignored.
- **Which files count as new.** At its start, the scan moves the `pending_new_ab1` files under
  the current `ab1_scan_path` into `scanning_new_ab1` (files a sync wrote to a previous path are
  dropped). Of those, only the files of the newest order appear in that scan's new-files report
  (see [`REPORTS.md`](REPORTS.md#3-new-microsynth-files)). Files that arrive during the scan stay
  in `pending_new_ab1` for the queued scan. A file is considered once, by the first scan that
  started after it was written and returned records.
- **Restarts.** The sync also records each file it writes in
  `ab1_scan_path/.microsynth_pending.json` (`microsynth::add_pending`), and the scan adds the
  files listed there to `scanning_new_ab1` too. `report_new_files` drops the files it dealt with
  from that list (`remove_pending`). If the app is closed between a sync and the end of its scan,
  the next run's first scan still reports those files, even though its sync writes nothing (the
  files are already on disk).
- **Failed scans.** When the scan task fails (panics), the reports are left unchanged and its
  new files go back to `pending_new_ab1`. A scan that returns no records also keeps them there.
- **Path changed during a scan.** `Ab1ScanComplete` carries the scanned path. When it no longer
  matches `ab1_scan_path`, the results are discarded and the new path is scanned.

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
slow. Doing it only on misses makes a rescan nearly free.

When to expect a full re-alignment: after bumping `ANALYSIS_VERSION`, which happens whenever the
calls change, and after deleting the cache file. Expect the first scan after that to take
minutes.

---

## 4. When results are cached

| What | Written | Read | Removed |
|---|---|---|---|
| Disk scan cache (`ab1_scan_cache.sqlite`, `…_2`) | During a scan, buffered and written in short transactions (20 rows or 5 s) | Scan pass 1; startup preload; preview lookups | At scan end: rows under the scan dir that the scan didn't see (deleted, renamed or too old) |
| Disk preview cache (`ab1_preview_cache.sqlite`) | After a preview alignment | Preview | Never pruned |
| In-memory `AB1_SEQ_CACHE` | Preload, every scan hit and miss, preview | UI thread when building file items | Process exit; stale stamps are ignored |
| `.microsynth_sync.json` | End of every sync | Start of every sync | — |
| `.microsynth_pending.json` | During a sync, after each archive or file that wrote `.ab1` files | Start of every scan of `ab1_scan_path` | Entries: by `report_new_files`; the file itself once empty |

- **Startup preload** (`PreloadAb1Cache`) runs alongside the first sync. Cached results then
  show in the file list right away, while the startup sync may take a while. It opens the
  database read-only, so it never takes the write lock.
- After **every scan** and the preload, the tabs get `Ab1CacheUpdated` (`refresh_ab1_items`), so
  listed items pick up their new hits.
- All caches keep only hits with identity ≥ 96 % (`MIN_SEQ_ID_IDENTITY`), the top 10 per source plus the hits the calls need.
  Details are in [`CACHE.md`](CACHE.md).

---

## 5. When reports are generated

Every `Ab1ScanComplete` for `ab1_scan_path` does the following, whether or not anything changed:

| Output | Content | Where |
|---|---|---|
| `ab1_susceptibility_report.csv` | Records ≥ 96 % identity, and poor reads, within `report_max_age_days` | `ab1_out_dir_csv`, else the scan dir |
| `rare_mutations.csv` | Rare SNP and Mtb rrs/rrl resistant records. Deleted when none qualifies. | Next to the CSV |
| `ab1_susceptibility_report.pdf` | Same records as the CSV | `ab1_out_dir_pdf`, else next to the CSV |

When the scan had new Microsynth files (`scanning_new_ab1` non-empty and matching records), it
also produces:

| Output | Content |
|---|---|
| `ab1_new_files_report.pdf` | Only the newest order's new files that the scan returned (it skips files older than `report_max_age_days`) |
| `kansasii_complex_alignment.pdf` | Those files' hsp65 GTDB hits for the *M. kansasii* complex. Skipped when no hsp65 file is in the complex. |

Sending happens in `App::flush_reports`, once no scan of either directory is running and no sync
that will scan is in progress. Only if there were new files, email (if SMTP is configured) then
gets the two PDFs above plus both main PDFs and both sample summaries, and ntfy (if `ntfy_topic` is set) the new-files
report as one text message; a round without new files sends nothing. Details:
[NOTIFICATIONS.md](NOTIFICATIONS.md).

Why the reports are rewritten on every scan: they must reflect the current folder. Files age out
of the window, are deleted, or are re-analysed under a new `ANALYSIS_VERSION`. Rewriting is cheap
compared with alignment. Between scans the reports stay as they are.

---

## 6. The second scan directory

`ab1_scan_path_2` is scanned at launch and whenever a Microsynth sync wrote files. It has its own
cache (`ab1_scan_cache_2.sqlite`), age limit (`report_max_age_days_2`) and reports (`*_2.csv`,
`*_2.pdf`). Nothing is downloaded into it and it has no new-files report, but it has the same one-scan-at-a-time guard (`App::ab1_scan_2`), stall
handling and path check as the first directory. Its scans share `SCAN_POOL` with the
first directory, so two concurrent scans stay within the same thread budget.

---

## 7. Tuning

- **Poll interval:** `POLL_INTERVAL` in [`microsynth.rs`](../src/sequencing/microsynth.rs)
  (15 min). Microsynth publishes per order, usually a few times a day. Going much below 5 minutes
  gains little and adds load on their server.
- **Age limit:** `report_max_age_days` bounds three things: which order folders a sync lists,
  which files a scan reads, and which records the reports include. It is the main lever on the
  cost of each sync and scan.
