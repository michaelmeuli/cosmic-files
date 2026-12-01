# Notifications: email and ntfy

The app can send AB1 results in two independent ways: an **email** with the reports on newly
downloaded Microsynth files, and an **ntfy push** with the susceptibility report. Both are off
until configured.

## 1. At a glance

| | Email | ntfy push |
|---|---|---|
| Sent when | a scan includes files the Microsynth sync has just downloaded | every scan completes, new files or not |
| Why | to announce new results and deliver the report on them | to keep the current susceptibility report at hand |
| Attachments | `ab1_new_files_report.pdf`, and `kansasii_complex_alignment.pdf` if applicable | the susceptibility report PDF |
| Covers | the newly downloaded files of the newest Microsynth order | all reportable records of the scan directory |
| Scan directories | the first only | both |
| Switched on by | SMTP host, sender and at least one recipient | an ntfy topic |
| Build requirement | Cargo feature `russh` (default) | none |

Both can be on at the same time. Neither depends on the other.

The app has to be running: there is no separate background service, so nothing is synced, scanned
or sent while it is closed.

## 2. When scans run

Every notification follows a completed scan.

| Trigger | First scan directory | Second scan directory |
|---|---|---|
| App launch | yes | yes |
| Every 2 hours | yes | yes |
| Microsynth poll, every 15 minutes | only if the poll downloaded `.ab1` files | no |
| Saving a new Microsynth password (starts a poll) | only if the poll downloaded `.ab1` files | no |

With Microsynth sync on, the launch and 2-hour runs of the first directory download first and then
scan, even if the download fails. A scan that is requested while one is running is run once after
it. Setting or changing a scan path does not scan right away. Details:
[SCAN_SCHEDULING.md](SCAN_SCHEDULING.md).

## 3. Email

### 3.1 Why and when it is sent

The email tells its recipients that new sequencing results have arrived from Microsynth. All of
these must be true:

1. The Microsynth sync is set up (see
   [CONFIGURATION.md](CONFIGURATION.md#microsynth-download-feature-russh)) and **wrote at least
   one `.ab1` file** into the first scan directory.
2. The following scan completed and returned records.
3. At least one of the new files of the newest order is among those records.
4. SMTP is configured.

One email is sent per such scan.

No email is sent:

- for a scan or poll that brought no new files;
- for files that reached the folder another way, for example copied by hand;
- for the second scan directory.

### 3.2 Which files it covers

Only the **newest order** is reported: the order folder on the Microsynth server that holds the
most recently delivered of the new files. All new files of that order are selected. New files of
older orders in the same run are left out and are **not reported later**; they still appear in the
susceptibility report if they pass its filters.

This matters after a longer break or on the first sync into an empty folder: many orders may be
downloaded, but only the newest one is announced.

### 3.3 Content

| Part | Text |
|---|---|
| Subject | `New AB1 files from Microsynth - N file(s)` |
| Body | `M new AB1 file(s) of order <order> were downloaded from Microsynth (N in the report).` followed by a line naming the attachments |
| `ab1_new_files_report.pdf` | Always attached. The susceptibility table for the new files only. |
| `kansasii_complex_alignment.pdf` | Attached only if a new hsp65 read has GTDB hits in the *M. kansasii* complex and is not a poor read. Alignment of each such read to the complex. |

`M` is the number of new files in the order. `N` is the number of those that the scan returned;
the scan skips files older than the report age limit. `N` can also be larger than the number of
rows in the PDF, which lists only files with a known gene that either reach 96 % identity or are
flagged as a poor read. For files from the root of the Microsynth download area, the body names
no order.

For how to read the PDFs, see [REPORTS.md](REPORTS.md#3-new-microsynth-files) and
[AB1_REPORT_CALLS.md](AB1_REPORT_CALLS.md).

Both PDFs are saved next to the susceptibility report PDF **before** sending, also when email is
not configured. The next report of this kind overwrites them.

### 3.4 Configuration

In the app's settings, section **TB Profiler**:

| Setting | Config field | Default | Notes |
|---|---|---|---|
| SMTP host (new-files email) | `smtp_host` | empty | Required. |
| SMTP port | `smtp_port` | 587 | 465 uses implicit TLS; every other port requires STARTTLS. |
| SMTP username | `smtp_username` | empty | Empty = send without login. |
| SMTP password | OS keyring, service `cosmic-files-smtp` | | Type it and press **Enter**. Not stored in the config. |
| Email from | `email_from` | empty | Required. `lab@example.org` or `Lab <lab@example.org>`. |
| Email to (comma separated) | `email_to` | empty | Required. At least one address. |

Set it up in this order:

1. Enter the host, port and username.
2. Enter the password and press Enter. The username must be set first, because the password is
   stored under it. The field then reads "saved in keyring".
3. Enter the sender and the recipients.
4. Test it (section 3.5).

Changing the username means entering the password again, unless one is already stored for the new
name. An empty password field does not delete a stored password. Unencrypted SMTP is not
supported.

### 3.5 Testing

Two tests use the saved settings and keyring password. They need the source code:

```bash
# logs in to the SMTP server, sends nothing
cargo test -p cosmic-files -- smtp_login --ignored --nocapture

# sends a real "[TEST]" email, without attachments, to the configured recipients
cargo test -p cosmic-files -- smtp_send_test_email --ignored --nocapture
```

### 3.6 Failures

A failed email is **not retried**. The PDFs stay on disk and can be sent by hand.

| Situation | Result | Log message |
|---|---|---|
| Host, sender or recipient missing | PDFs saved only | `email not configured, PDFs saved only` (info) |
| Username set, no password in the keyring | Not sent | `email failed: no SMTP password in keyring` |
| Invalid sender or recipient address | Not sent to anyone | `email failed: invalid … address` |
| Connection, TLS or login error | Not sent | `email failed: …` |
| Scan failed or returned no records | Files kept for the next scan | `reports left unchanged` or `kept for the next scan` |
| App closed before the files were reported | Never reported | none |
| Scan path changed while it was being scanned | Files of that scan are not reported | `results discarded, rescanning` (info) |

The list of files waiting to be reported is held in memory only. After a restart, files that were
already downloaded are not new any more.

## 4. ntfy push

[ntfy](https://ntfy.sh/) is a push notification service. Phones, browsers and desktops that
subscribe to a *topic* receive what is published to it.

### 4.1 Why and when it is sent

When a topic is configured, the susceptibility report PDF is pushed after **every completed scan**
of either directory. It does not depend on new files or changed results, so expect:

- one push per configured directory at each launch;
- one per directory every 2 hours, even if nothing changed;
- one more when a Microsynth poll brings new files.

A scan with no reportable records still pushes a PDF with an empty table. No push follows a failed
scan, or a scan whose path was changed while it ran.

### 4.2 What is sent

An HTTP `PUT` to the topic URL:

| Item | Value |
|---|---|
| Body | The susceptibility report PDF ([SUSCEPTIBILITY_REPORT.md](SUSCEPTIBILITY_REPORT.md)) |
| Title | `AB1 scan complete (N records)` |
| File name | `ab1_susceptibility_report.pdf`; second directory: `ab1_susceptibility_report_2.pdf` |

- `N` counts all records of the scan, which can be more than the rows in the PDF.
- Both directories use the same topic and title format; the file name says which directory the
  push is from. It is fixed, even if the configured PDF output has another name.
- The rare-mutation list, the new-files report and the alignment PDF are not pushed.

### 4.3 Configuration

| Setting | Config field | Default |
|---|---|---|
| ntfy topic | `ntfy_topic` | empty (off) |

The value takes one of two forms:

| Value | Sent to |
|---|---|
| A bare name, for example `my-lab-topic` | `https://ntfy.sh/my-lab-topic` (public server) |
| A full URL, for example `https://ntfy.example.org/my-lab-topic` | that server |

Enter it without leading or trailing spaces. Then subscribe to the same topic in the ntfy app or
web page. Clearing the field switches the push off.

There is no separate setting for a password or access token. For a protected topic, the
credentials have to be part of the URL (`https://user:password@host/topic`). They are then stored
**in plain text** in the app configuration.

The limits of the ntfy server apply, such as the maximum attachment size and how long attachments
are kept. Check them for the server you use.

### 4.4 Privacy

The report contains lab numbers and resistance calls.

- On the public `ntfy.sh`, **anyone who knows or guesses the topic name can read it**. Use a
  server of your own with access control.
- An `http://` URL sends the report unencrypted.

The app logs a warning in both cases but still sends. The `http://` warning includes the URL as
configured, including any credentials in it.

### 4.5 Failures

A failed push (network error, or an error status from the server) is logged as
`ntfy notification failed: …` and not retried. The next scan sends the then current report.

## 5. Troubleshooting

Failures are not shown in the app window; they appear only in the log. By default only errors are
printed, so start the app with warnings and info messages enabled:

```powershell
$env:RUST_LOG = "warn,cosmic_files=info"
```

The Windows release `.exe` has no console: redirect its output to a file as described in
[LOGGING.md](LOGGING.md).

| Symptom | Check |
|---|---|
| No email | Did the sync download new files (`microsynth: sync done (… .ab1 written …)`)? Are host, sender and recipient set? Is the password saved? |
| Email lacks some new files | They belong to an older order, are older than the report age limit, have no recognised gene, or are below 96 % identity without being a poor read |
| No alignment PDF | No new hsp65 read in the *M. kansasii* complex |
| No push | Is the topic set and spelled as subscribed? Is a scan directory set? |
| Too many pushes | Expected: one per directory per scan (section 4.1). There is no option to push only on changes. |

## 6. Code

| What | Where |
|---|---|
| Email transport and password | [email_notify.rs](../src/sequencing/email_notify.rs) |
| ntfy request | [ntfy_notify.rs](../src/sequencing/ntfy_notify.rs) |
| Triggers, file selection, email text | `App::report_new_files`, `Ab1ScanComplete` and `Ab1ScanComplete2` in [app.rs](../src/app.rs) |
| New files and newest order | `sync_ab1`, `newest_order` in [microsynth.rs](../src/sequencing/microsynth.rs) |
| Settings | `TBConfig` in [config.rs](../src/config.rs) |
