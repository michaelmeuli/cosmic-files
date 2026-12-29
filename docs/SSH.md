# Remote servers (SSH) and TB-Profiler

<!-- read against the code: 2026-12-29 -->

The file manager can browse a server over SFTP, download from it, delete files on it, and submit
TB-Profiler jobs to a Slurm cluster. The code is in [`src/russh/`](../src/russh/). It needs the
Cargo feature `russh`, which is on by default. Without it the app shows nothing remote.

The Microsynth download ([SCAN_SCHEDULING.md](SCAN_SCHEDULING.md)) also uses SFTP but is a
separate client in [`microsynth.rs`](../src/sequencing/microsynth.rs). It logs in with a stored
password and never shows a prompt. Nothing on this page applies to it.

## 1. Connecting

Open **Networks**, click **Add remote drive** and enter an address:

```text
ssh://[user@]host[:port][/path]
```

- `sftp://` works too and is shown as `ssh://` afterwards. Other schemes (`ftp://`, `smb://`, …)
  are refused with "Unsupported scheme"; use **Add network drive** for those.
- Without `user@`, the `User` from `~/.ssh/config` is used. If there is none, the connection fails
  with "No username for …".
- Without a port, 22 is used. Without a path, the server's root `/` opens.

The server is then added to the sidebar under its host name and opens at the given path. A
server is added once per user, host and port; connecting again reuses it.

### Host key

On the first connection to a server not yet in `~/.ssh/known_hosts`, the app shows its key type
and SHA256 fingerprint, as `ssh` does. Compare it with the one your administrator publishes.
Accepting saves the key to `~/.ssh/known_hosts`. Rejecting it, closing the dialog or not answering
within 5 minutes cancels the connection.

If the key no longer matches the saved one, the connection is refused, as OpenSSH does. Remove
the old key only if you know the server was reinstalled. Run `ssh-keygen -R host`, or
`ssh-keygen -R "[host]:port"` for another port, then connect again.

### Login

Only public-key login works. Passwords and keyboard-interactive login are not supported. The app
tries these keys in order, like `ssh`, until the server accepts one:

1. The keys in ssh-agent (`SSH_AUTH_SOCK`). Not on Windows: Pageant and the Windows OpenSSH agent
   are not reached.
2. The `IdentityFile`s for the host in `~/.ssh/config`.
3. `~/.ssh/id_rsa`, `~/.ssh/id_ecdsa`, `~/.ssh/id_ed25519`. DSA keys are not used.

With `IdentitiesOnly yes`, only step 2 is used. A passphrase-protected key opens a dialog asking
for its passphrase. You get three tries and 5 minutes. A cancelled or wrong passphrase skips that
key. The key that worked is remembered for the session, so you are not asked again when it
reconnects.

To set up a key: `ssh-keygen -t ed25519`, then add `~/.ssh/id_ed25519.pub` to
`~/.ssh/authorized_keys` on the server (for example with `ssh-copy-id`).

### `~/.ssh/config`

| Option | Used |
|---|---|
| `Host` patterns, `Include` | Yes. The first value found wins, as in `ssh`. |
| `HostName` | Yes. The address can use an alias. |
| `Port` | Yes, when the address has no port or `:22`. |
| `User` | Yes, when the address has no `user@`. |
| `IdentityFile`, `IdentitiesOnly` | Yes, see above. A missing `IdentityFile` is logged and skipped. |
| `ProxyJump`, `ProxyCommand` | **No.** The app connects directly and logs a warning. |
| `Match` blocks | Ignored. Their settings apply to no host. |
| `%h` and other `%` tokens | Not expanded. (`~` is.) |

A config file that can't be parsed is logged and ignored.

### Dropped connections

The app sends a keepalive every 30 s and closes a session after three unanswered ones, about 90 s
after the link died (sleep, VPN drop). The next action reopens it with the same key. A listing,
or a job poll, that fails because its session dropped while it ran is retried once.

**Disconnect** in the sidebar closes the session and removes the server. Downloads, deletions and
TB-Profiler jobs then fail with "Not connected to …" until you connect again.

## 2. Browsing, downloading and deleting

Folders are listed over SFTP. A symlink is listed as what it points to, and a broken link as the
link itself. Files and folders starting with `.` count as hidden.

**Download to…** (context menu) copies the selection into a local folder:

- Files are streamed in 256 KiB chunks to `<name>.part`, which is renamed when complete. A failed
  download leaves no partial file under the real name.
- Folders are zipped on the server into one archive, `<folder>.zip` or `folders.zip` for several,
  and that zip is downloaded. Two selected folders with the same name are kept apart as `name` and
  `name (2)` in the archive. The zip is built in a private `mktemp -d` folder in `$TMPDIR` or
  `/tmp`, which is removed afterwards. This needs `zip` and `mktemp` on the server. Symlinks inside
  the folders are followed.
- An existing local file is never overwritten. The new one gets a free name such as
  `report (copy 1).pdf`, and `.tar.gz` and similar extensions stay together.
- The download stops at the first error. Files already downloaded are kept.

**Delete Remote file(s)** (context menu, files only) asks for confirmation, then runs `rm -rf` on
the server. The files are gone for good: there is no trash.

## 3. TB-Profiler

### Settings

Under **TB profiler settings** (`TBConfig` in [config.rs](../src/config.rs)). All paths are on the
server. A path starting with `~/`, or not starting with `/`, is relative to the remote home
directory (`$HOME`).

| Setting (label) | Field | Meaning |
|---|---|---|
| TB Profiler script path | `script_path` | The Slurm job script that runs TB-Profiler. |
| TB Profiler output directory | `out_dir` | Passed to the script and created if missing. Results are expected in `<out_dir>/results`. |
| TB DOCX Template Path | `docx_template_path` | Passed to the script for the DOCX report. |
| Pair 1 suffix / Pair 2 suffix | `pair1_suffix`, `pair2_suffix` | End of the read 1 and read 2 FASTQ names, e.g. `_R1.fastq.gz` and `_R2.fastq.gz`. |

### Running a job

Select the FASTQ files of one or more samples in a remote folder and choose **Run TB-Profiler**.
The menu entry appears only when the selection is files and every sample has both reads. If a pair
suffix is not set, the entry opens an error instead. The sample name is the file name without its
suffix. Before submitting, the app also checks that:

- the script path, output directory and template path are set;
- all files are in the same folder;
- no sample name contains a comma (the script uses commas to separate them).

It then runs, on the server:

```sh
mkdir -p -- <out_dir>
sbatch --parsable --array 0-<n-1> <script_path> <sample1,sample2,…> <fastq_dir> <out_dir> <docx_template_path>
```

The samples are in sorted order, one array task each. Every argument is quoted, so spaces and
shell characters in paths and names are safe. The script must pick its sample from
`SLURM_ARRAY_TASK_ID`. A dialog shows the job id.

### Progress

Every 30 s the app asks Slurm how many of the job's tasks are pending or running
(`squeue -j <id> -r -h -t PENDING,CONFIGURING,RUNNING,COMPLETING,SUSPENDED`). A progress bar shows
the finished share of all running jobs. A job counts as done when no task is left or when Slurm no
longer knows the job. After 20 failed polls in a row (about 10 minutes) the job stops being shown.
That doesn't change the job itself. Progress is not kept across restarts.

### Results

In a remote folder, every `.json` file is read as a TB-Profiler report. A report counts as
resistant when any of its `dr_variants` has a drug with confidence "Assoc w R" or
"Assoc w R - Interim", and as susceptible otherwise. The files
`<sample>.results.json`, `.results.csv` and `.results.docx` of one sample are grouped into one item
named after the sample, which shows the report. The CSV and DOCX get the JSON's verdict. A sample
without a `.json` is not grouped.

The report shows the tbdb commit it was made with (`DB: tbdb (…)`). If that isn't the commit the
AB1 analysis embeds (`tbprofiler/tbdb.toml`), a red line says so and the log gets a warning: the
WGS and AB1 calls then rest on different catalogue versions. Pin the cluster's commit as in
[TBPROFILER.md](TBPROFILER.md#3-keeping-the-cluster-and-the-app-in-sync).

A **Delete TB-Profiler results** button appears only when the open folder is the results folder,
`<out_dir>/results`. A relative or `~/` output directory is resolved against the server's `$HOME`,
which the app reads once per session, so it doesn't matter how you got to the folder. After
confirmation the app checks again on the server side that the folder is that results folder, then
runs `rm -rf -- '<results folder>'/*`. It refuses an empty output directory, `/`, a path with `..`
and `~user/…`.

## 4. Server requirements

| What | Needed for |
|---|---|
| SFTP subsystem | Everything. |
| POSIX shell | Downloads of folders, deleting, TB-Profiler. |
| `zip`, `mktemp` | Downloading folders. |
| Slurm (`sbatch`, `squeue`) | TB-Profiler. |

## 5. Troubleshooting

Turn on the client's log with `RUST_LOG=warn,cosmic_files::russh=debug`
([LOGGING.md](LOGGING.md)).

| Message | Cause and fix |
|---|---|
| No SSH key found (looked for …) | No key file. Create one (section 1, Login). |
| … refused every login that was tried: … | None of the keys listed is in `~/.ssh/authorized_keys` on the server, or a passphrase was cancelled ("not unlocked"). On Windows, keys only in an agent are not seen. |
| No username for host | Put `user@` in the address or `User` in `~/.ssh/config`. |
| The host key of host does not match … | See Host key above. |
| The host key of host was not accepted | The trust dialog was rejected, closed or timed out. |
| Unsupported scheme: … | Only `ssh://` and `sftp://` work here. Use **Add network drive** for other protocols. |
| Refusing to delete TB-Profiler results: … | The open folder is not `<out_dir>/results`, or the output directory is unset, `/` or can't be resolved. Check the setting. |
| Not connected to user@host:port | The server was disconnected. Open it again from **Add remote drive**. |
| Connection works with `ssh` but not here | Check for `ProxyJump`/`ProxyCommand`, `Match` or `%` tokens in `~/.ssh/config`, or an agent-only key on Windows. |
| zip failed / Could not create a temporary directory on the server | `zip` or `mktemp` is missing on the server, or `$TMPDIR` is not writable. |
| tbprofiler failed (exit …) | `sbatch` refused the job; its stderr is shown. |

## 6. For developers

| File | Contents |
|---|---|
| [`russh/mod.rs`](../src/russh/mod.rs) | The `Connector` trait, `ClientMessage`, `ClientItem`, the `CLIENTS` registry. Compiled without the feature too. |
| [`russh/client.rs`](../src/russh/client.rs) | `Russh`, the only connector: worker thread, sessions, logins, host keys, listing, downloads, TB-Profiler commands. |

The module documentation of `client.rs` (`cargo doc --document-private-items`) describes the
threads and how a session is opened. Points to keep:

- **Blocking calls.** `Connector::items`, `remote_scan`, `remote_parent_item` and `dir_info`
  block their caller, sometimes the UI thread. The worker therefore runs every command as its own
  task, and `dir_info` never opens a new session (`IfUnknown::Fail`), so it can't wait on a
  prompt.
- **Sessions** are keyed by user, host and port (`SessionKey`), never by host alone.
- **Shell commands.** Every value put into a remote command goes through `shell_single_quote` or
  `shell_quote_remote_path` (which keeps a leading `~` expandable). Tests in `client.rs` cover the
  `sbatch`, `rm` and `zip` commands.
- **URIs** are built with `ssh_uri` and parsed with `RemoteFile::from_str` (`ssh` or `sftp`), which
  percent-encode and decode user and path. Compare servers with `russh::same_uri`.
- **Results folder.** `russh::tbprofiler_results_dir` resolves `<out_dir>/results` with the home
  directory the worker records for each session (`Connector::home_dir`, read without blocking).
  The button in [`tab.rs`](../src/tab.rs) and the worker's check before deleting both use it.

Constants, all in `client.rs`:

| Constant | Value | Purpose |
|---|---|---|
| `DEFAULT_KEY_NAMES` | `id_rsa`, `id_ecdsa`, `id_ed25519` | Default keys tried after the agent and `IdentityFile`s. |
| `PROMPT_TIMEOUT` | 300 s | Wait for the host-key and passphrase dialogs. |
| `KEEPALIVE_INTERVAL`, `KEEPALIVE_MAX` | 30 s, 3 | Dead-link detection. |
| `LISTING_CONCURRENCY` | 16 | SFTP requests in flight while listing a folder. |
| `DOWNLOAD_CHUNK_LEN` | 256 KiB | SFTP read size for downloads. |
| `SLURM_UNFINISHED_STATES` | `PENDING,CONFIGURING,RUNNING,COMPLETING,SUSPENDED` | States counted as not finished. |
| `MAX_POLL_FAILURES` | 20 | Failed polls in a row before a job is dropped. |

The host-key probe has its own 30 s timeout. The poll interval of 30 s is written inline in
`Worker::poll_job_status`.
