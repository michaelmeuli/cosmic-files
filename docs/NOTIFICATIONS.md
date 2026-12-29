# Notifications: email and ntfy

<!-- read against the code: 2026-12-29 -->

The app can send AB1 results in two independent ways: an **email** with the report PDFs and an
**ntfy push** with the new files' results as text, for reading on a phone. Both are sent at the
same time, and only after the scans that follow newly downloaded Microsynth files. A scan without new files, including the one at launch, sends nothing. Both are
off until configured.

## 1. At a glance

| | Email | ntfy push |
|---|---|---|
| Sent when | the scans after new Microsynth files have finished | same |
| Form | one message with all PDFs attached | one text message: the new-files report's rows |
| Switched on by | SMTP host, sender and at least one recipient | an ntfy topic |
| Build requirement | Cargo feature `russh` (default) | none |

Both can be on at the same time. Neither depends on the other.

The app has to be running: there is no separate background service, so nothing is synced, scanned
or sent while it is closed.

## 2. When scans run and reports are sent

There is no periodic rescan.

| Trigger | First scan directory | Second scan directory | Sends |
|---|---|---|---|
| App launch | yes | yes | only if the launch sync downloaded `.ab1` files |
| Microsynth poll, every 15 minutes | only if the poll downloaded `.ab1` files | same | only if it downloaded files |
| Saving a new Microsynth password (starts a poll) | only if the poll downloaded `.ab1` files | same | only if it downloaded files |

With Microsynth sync on, the launch run of the first directory downloads first and then scans,
even if the download fails. A scan that is requested while one is running is run once after it.
Setting or changing a scan path does not scan right away. Details:
[SCAN_SCHEDULING.md](SCAN_SCHEDULING.md).

Reports are sent once, after the scans of **both** directories have finished (and, at launch,
after the sync before the first scan). If a scan with new files finishes while the previous one's
new files are still waiting to be sent, the previous ones are sent at once.

### 2.1 What is sent

Nothing is sent unless there are new Microsynth files (section 3). When there are, the email
carries these PDFs:

| File | Sent when |
|---|---|
| `ab1_susceptibility_report.pdf` | The first directory was scanned |
| `ab1_sample_summary.pdf` | The first directory was scanned (one identification per sample, [REPORTS.md](REPORTS.md#7-sample-summary)) |
| `ab1_susceptibility_report_2.pdf` | The second directory is configured and was scanned |
| `ab1_sample_summary_2.pdf` | Same, for the second directory |
| `ab1_new_files_report.pdf` | Always |
| `kansasii_complex_alignment.pdf` | A new hsp65 read is in the *M. kansasii* complex |

The ntfy push carries no PDFs, only the rows of `ab1_new_files_report.pdf` as text (section 4.2).

The file names are fixed, even if a configured PDF output has another name. A scan with no
reportable records still sends its susceptibility PDF, with an empty table. The report of a failed scan is left
out. The rare-mutation list is never sent. A new-files report from an earlier round, still on
disk, is not sent again.

## 3. New Microsynth files

### 3.1 When there are new files

All of these must be true:

1. The Microsynth sync is set up (see
   [CONFIGURATION.md](CONFIGURATION.md#microsynth-download-feature-russh)) and **wrote at least
   one `.ab1` file** into the first scan directory.
2. The following scan completed and returned records.
3. At least one of the new files of the newest order is among those records.

Files that reached a folder another way, for example copied by hand, are not new files.

### 3.2 Which files the new-files report covers

Only the **newest order** is reported: the order folder on the Microsynth server that holds the
most recently delivered of the new files. All new files of that order are selected. New files of
older orders in the same run are left out and are **not reported later**; they still appear in the
susceptibility report if they pass its filters.

This matters after a longer break or on the first sync into an empty folder: many orders may be
downloaded, but only the newest one is announced.

### 3.3 Email content

| Part | Text |
|---|---|
| Subject | `New AB1 files from Microsynth - N file(s)` |
| Body | `M new AB1 file(s) of order <order> were downloaded from Microsynth (N in the new-files report).`, then a line naming the attachments |
| `ab1_new_files_report.pdf` | The susceptibility table for the new files only. |
| `kansasii_complex_alignment.pdf` | Only if a new hsp65 read has GTDB hits in the *M. kansasii* complex and is not a poor read. Alignment of each such read to the complex. |

`M` is the number of new files in the order. `N` is the number of those that the scan returned;
the scan skips files older than the report age limit. `N` can also be larger than the number of
rows in the PDF, which lists only files with a known gene that either reach 96 % identity or are
flagged as a poor read. For files from the root of the Microsynth download area, the body names
no order.

The per-read [alignment PDFs](REPORTS.md#4-alignment-pdfs) of the same files are saved to their
configured folders after the scan, with those of every other read of the window that has none
yet. They are not attached to the email, and a failure to save them does not hold it back.

For how to read the PDFs, see [REPORTS.md](REPORTS.md#3-new-microsynth-files) and
[AB1_REPORT_CALLS.md](AB1_REPORT_CALLS.md).

Both new-files PDFs are saved next to the susceptibility report PDF **before** sending, also when
nothing is configured. The next report of this kind overwrites them. With **Open new-files report
after Microsynth download** on, the new-files PDF is also opened on the PC
([CONFIGURATION.md](CONFIGURATION.md#microsynth-download-feature-russh)).

### 3.4 Configuration

In the app's settings, section **TB Profiler**:

| Setting | Config field | Default | Notes |
|---|---|---|---|
| SMTP host (the label still says "new-files email") | `smtp_host` | empty | Required. |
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
| App closed before the files were reported | Reported by the first scan after the restart | none |
| Scan path changed while it was being scanned | Files of that scan are not reported | `results discarded, rescanning` (info) |

The files waiting to be reported are also listed in `.microsynth_pending.json` in the scan
directory, so a restart between the download and the report does not lose them
([SCAN_SCHEDULING.md](SCAN_SCHEDULING.md#scan-scanab1directory)).

## 4. ntfy push

[ntfy](https://ntfy.sh/) is a push notification service. Phones, browsers and desktops that
subscribe to a *topic* receive what is published to it.

### 4.1 Why and when it is sent

When a topic is configured, one message is pushed at the times of section 2: only after new
Microsynth files. It is meant for a phone: the PDFs are wide tables that need zooming there, so
they go by email only.

### 4.2 What is sent

One HTTP `POST` of plain text (`text/plain`, no Markdown) to the topic URL:

- Title: `New AB1 files from Microsynth - N file(s)`, as the email subject.
- Tag `warning` (a warning emoji in the app) if any row is warned.
- Body: the first line of the email body, a blank line, then one block per row of
  `ab1_new_files_report.pdf`, same rows and order, separated by blank lines:

```
(!) 24-1234_hsp65.ab1
Mycobacterium kansasii
R (!)  WARNING … <calls>

24-1235_hsp65.ab1
NCBI: Mycobacterium kansasii | GTDB: Mycobacterium persicum

24-1236_rpoB.ab1
GTDB: Mycobacterium tuberculosis
S
```

A row that is red in the PDF starts with `(!)`. The second line is the species: named once when
the NCBI and GTDB calls are exactly the same, otherwise each call with its source (a missing call
is left out, no line without any). The gene is not repeated; it is in the file name. The third
(verdict and calls, as in the PDF's last two columns) is left out when both are empty. Without any
row, the body says `No new file has a known gene with a hit >= 96 % identity.`

ntfy.sh accepts message bodies up to 4096 bytes; a longer one (a large order) arrives as a text
attachment, `attachment.txt`, which the ntfy app opens with one tap. Self-hosted servers do the
same if attachments are enabled there.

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

The limits of the ntfy server apply, such as the message size (section 4.2) and how long messages
are kept. Check them for the server you use.

### 4.4 Privacy

The report contains lab numbers and resistance calls.

- On the public `ntfy.sh`, **anyone who knows or guesses the topic name can read it**. Use a
  server of your own with access control.
- An `http://` URL sends the report unencrypted.

The app logs a warning in both cases but still sends. The `http://` warning includes the URL as
configured, including any credentials in it.

### 4.5 Failures

A failed push (network error, an error status from the server, or no answer within 60 s) is
logged as `ntfy notification failed: …` and not retried. The email does not depend on it.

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
| No `kansasii_complex_alignment.pdf` | No new hsp65 read in the *M. kansasii* complex |
| No per-read alignment PDFs | The folder settings are empty, or the reads are poor, below 96 % or have no gene ([REPORTS.md](REPORTS.md#4-alignment-pdfs)) |
| No push | Is the topic set and spelled as subscribed? Is a scan directory set? |
| Push shows only `attachment.txt` | Expected for a body over 4096 bytes (section 4.2); tap it to read |
| Push lacks the PDFs | Expected: they go by email only |

## 6. Code

| What | Where |
|---|---|
| Email transport and password | [email_notify.rs](../src/sequencing/email_notify.rs) |
| ntfy request | [ntfy_notify.rs](../src/sequencing/ntfy_notify.rs) |
| Triggers, file selection, sending | `App::report_new_files`, `App::flush_reports`, `App::send_reports` in [app.rs](../src/app.rs) |
| What is sent, email text, titles | [report_outbox.rs](../tb-sequencing/src/report_outbox.rs) |
| New files and newest order | `sync_ab1`, `newest_order` in [microsynth.rs](../src/sequencing/microsynth.rs) |
| Settings | `TBConfig` in [config.rs](../src/config.rs) |
