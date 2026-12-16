# Release and operation on Windows

How to build a release of `tb-explorer.exe` on GitHub and keep it running on a Windows PC. All
commands are for PowerShell.

1. [Set `NCBI_API_KEY` permanently](#1-set-ncbi_api_key-permanently)
2. [Set up GitHub (once)](#2-set-up-github-once)
3. [Make a release](#3-make-a-release)
4. [GitHub workflows: when and how they run](#4-github-workflows-when-and-how-they-run)
5. [Keep the program running on Windows](#5-keep-the-program-running-on-windows)

## 1. Set `NCBI_API_KEY` permanently

[`tb-sequencing/build.rs`](../tb-sequencing/build.rs) stops without this variable. It uses it to download a reference file
from NCBI when one is missing; the files are committed, so normally nothing is downloaded. It is needed only to **build** the program, not to run the released `.exe`.

**Get a key:** sign in at [NCBI](https://account.ncbi.nlm.nih.gov/settings/) and create one under
"API Key Management" in the account settings.

**Set it for your Windows user**, using either method.

- PowerShell:

  ```powershell
  [Environment]::SetEnvironmentVariable("NCBI_API_KEY", "<your key>", "User")
  ```

  PowerShell may keep this line, including the key, in its command history. The dialog below
  avoids that.

- Dialog: open the Start menu, search for **Edit environment variables for your account**, click
  **New…** under "User variables", enter `NCBI_API_KEY` as the name and the key as the value, and
  confirm with **OK**.

The setting survives restarts. Programs that are already open don't see it: close and reopen the
terminal. For the VS Code terminal, quit VS Code completely and start it again.

**Check it** in the new terminal:

```powershell
$env:NCBI_API_KEY
```

To remove it, run
`[Environment]::SetEnvironmentVariable("NCBI_API_KEY", $null, "User")`.

Do not write the key into a file in the repository.

## 2. Set up GitHub (once)

These settings are in the repository
[michaelmeuli/cosmic-files](https://github.com/michaelmeuli/cosmic-files). Changing them needs
admin rights on it.

| Where | What to do | Needed for |
|---|---|---|
| **Settings → Secrets and variables → Actions → New repository secret** | Name `NCBI_API_KEY`, value: the key | All builds on GitHub. The local variable from step 1 is not visible to GitHub. |
| **Actions** tab | If GitHub says workflows are disabled (usual for a new fork), enable them | All workflows |
| **Settings → Pages → Build and deployment → Source** | Select **GitHub Actions** | Publishing the code documentation |

A stored secret can't be read back. To change it, for example after creating a new NCBI key,
open the secret and enter the new value.

The release workflow asks for `contents: write` itself, so the default workflow permissions can
stay as they are.

## 3. Make a release

Pushing a tag that starts with `tbprofiler-v` runs
[`release-windows.yml`](../.github/workflows/release-windows.yml). The workflow builds
`tb-explorer.exe` on GitHub and attaches it to a GitHub Release for that tag.

### Steps

Run the commands in the repository root.

1. **Commit everything that belongs in the release.** A tag points to a commit, so uncommitted
   changes are not built.

   ```powershell
   git status
   ```

2. **Test and build locally** (needs [`NCBI_API_KEY`](#1-set-ncbi_api_key-permanently)).

   ```powershell
   git submodule update --init --recursive
   cargo test
   cargo build --release
   ```

3. **Push the branch.**

   ```powershell
   git push origin tbprofiler
   ```

   On the [Actions](https://github.com/michaelmeuli/cosmic-files/actions) page, wait for
   **Cargo Build & Test** to pass. The release workflow runs no tests.

4. **Choose the tag name.** List the latest tags and the commits since the last one:

   ```powershell
   git tag --list "tbprofiler-v*" --sort=-creatordate | Select-Object -First 5
   git log --oneline "$(git describe --tags --abbrev=0 --match 'tbprofiler-v*')..HEAD"
   ```

   Only `tbprofiler-v*` tags start a release. The older `v*` tags (up to `v0.5.4`) no longer do.

5. **Tag the commit and push the tag.** Replace `tbprofiler-v0.2.0` with the new name.

   ```powershell
   git tag tbprofiler-v0.2.0
   git push origin tbprofiler-v0.2.0
   ```

6. **Check the result.**
   - [Actions](https://github.com/michaelmeuli/cosmic-files/actions): the **Release Windows** run
     passed.
   - [Releases](https://github.com/michaelmeuli/cosmic-files/releases): `tb-explorer.exe` is
     attached to the new release. Download it and open a few `.ab1` files.

### Reference sequences

The NCBI references (`res/sequences/myco_*.fasta`) and the GTDB amplicon references
(`res/sequences/references/`) are committed, so a release uses the versions of the tagged commit
and nothing is downloaded. The build still needs `NCBI_API_KEY`, because `tb-sequencing/build.rs` checks for it
first. See [REFERENCES.md](REFERENCES.md).

### Version numbers

Tag names are independent of `version` in [`Cargo.toml`](../Cargo.toml), which comes from upstream
COSMIC. For example, tag `v0.4.0.3` was built with version `1.3.0`. A release needs no change to
`Cargo.toml` or `debian/changelog`.

The About page shows the fork's own version: the name of the latest `tbprofiler-v*` tag, e.g.
`tbprofiler-v0.2.0`, which `build.rs` takes from
`git describe --tags --abbrev=0 --match "tbprofiler-v*"` (the environment variable `FORK_VERSION`
overrides it and is shown as given).

### If the build fails

- **Temporary failure** (network, NCBI, GitHub): open the run on the Actions page and choose
  **Re-run failed jobs**.
- **Missing key** (`NCBI_API_KEY must be set`, or NCBI rejects it): check the
  [repository secret](#2-set-up-github-once).
- **Problem in the code:** fix it, commit, push and use a new tag name.

To reuse a tag name instead, delete the tag locally and on GitHub, then repeat step 5:

```powershell
git tag -d tbprofiler-v0.2.0
git push origin --delete tbprofiler-v0.2.0
```

Do this only for a tag whose release nobody has downloaded.

## 4. GitHub workflows: when and how they run

GitHub starts the workflows in [`.github/workflows/`](../.github/workflows/) by itself. Nothing
has to be started on your PC.

| Workflow (file) | Triggered by | What it does |
|---|---|---|
| **Release Windows** ([`release-windows.yml`](../.github/workflows/release-windows.yml)) | Pushing a tag `tbprofiler-v*` | Builds the Windows `.exe` and publishes the release |
| **Cargo Build & Test** ([`ci.yml`](../.github/workflows/ci.yml)) | Push to `tbprofiler` or `master`; pull requests | Runs `cargo test` on Ubuntu with no, default and all features |
| **Deploy cargo doc to GitHub Pages** ([`docs.yml`](../.github/workflows/docs.yml)) | Push to `tbprofiler`; manual start | Builds the code documentation and publishes it |
| **Require Checklist** ([`require-checklist.yml`](../.github/workflows/require-checklist.yml)) | Pull request opened, edited or updated | Fails unless the description has a checklist with its items ticked |
| **Validate .desktop files** ([`validate-desktop-files.yml`](../.github/workflows/validate-desktop-files.yml)) | Push to `master`; pull requests | Checks the Linux `.desktop` files |

So in daily work:

| You do | Runs |
|---|---|
| `git commit` | nothing |
| `git push origin tbprofiler` | Cargo Build & Test, documentation |
| `git push origin tbprofiler-v0.2.0` | Release Windows |
| Push to another branch without a pull request | nothing |
| Open or update a pull request | Cargo Build & Test, Require Checklist, Validate .desktop files |

- **Tests don't block a release.** Pushing a tag starts the release even if the tests of that
  commit failed. Check them first (step 3 of [Make a release](#steps)).
- **Manual start:** only the documentation workflow has one (**Actions** → select it →
  **Run workflow**). To repeat any other run, open it and choose **Re-run jobs**.
- **Skipping:** a commit message containing `[skip ci]` suppresses runs triggered by a push or
  pull request, including a release if the tagged commit has it.
- Pull requests from forks don't receive the `NCBI_API_KEY` secret, so their builds can fail.

### What the release workflow does

1. Checks out the tagged commit with its submodules (`res/sequences/ntm-db`) and the full
   history, which `git describe` needs for the fork version on the About page.
2. Adds `#![windows_subsystem = "windows"]` to `src/main.rs`, so the released `.exe` opens no
   console window. Its logs are lost unless redirected (see [LOGGING.md](LOGGING.md)).
3. Runs `cargo build --release` with the default features and the `NCBI_API_KEY` repository
   secret. The Rust version is the one pinned in
   [`rust-toolchain.toml`](../rust-toolchain.toml).
4. Creates the GitHub Release and uploads `target/release/tb-explorer.exe`.

## 5. Keep the program running on Windows

The program syncs, scans and reports only while it is running
(see [SCAN_SCHEDULING.md](SCAN_SCHEDULING.md)). This section starts it automatically and starts it
again if it stops.

### Why not a Windows service

Use **Task Scheduler**, the Windows service that starts programs automatically. Do not register
`tb-explorer.exe` as a service of its own (`sc.exe create`, `New-Service`):

- It is not written as a service. It never reports to the Service Control Manager, so starting the
  service fails (typically error 1053) and Windows ends the process.
- Services run without access to your desktop, so the window could not be seen or used.
- The settings and the stored Microsynth and SMTP passwords belong to your Windows user. A service
  running as `LocalSystem` does not have them.

Service wrappers such as NSSM or WinSW get around the first point only. They are not set up or
tested for this program.

The consequence: the program starts when **your user signs in**, not while the PC is still at the
sign-in screen. Locking the screen is fine; signing out stops the program.

### 5.1 Install the program

1. Download `tb-explorer.exe` from
   [Releases](https://github.com/michaelmeuli/cosmic-files/releases).
2. Put it in a fixed folder. The examples use `%LOCALAPPDATA%\Programs\tb-explorer`:

   ```powershell
   $dir = "$env:LOCALAPPDATA\Programs\tb-explorer"
   New-Item -ItemType Directory -Force $dir
   Move-Item "$env:USERPROFILE\Downloads\tb-explorer.exe" $dir
   Unblock-File "$dir\tb-explorer.exe"
   ```

3. Start it once and enter the settings under **TB Profiler**, including the passwords
   (see [CONFIGURATION.md](CONFIGURATION.md)). Then close it. If the PC ran `cosmic-files.exe`
   before, follow 5.8 instead: the settings and passwords are taken over.

### 5.2 Create the start script

The script starts the program, waits until it exits and keeps its log (the release `.exe` has no
console).

```powershell
$dir = "$env:LOCALAPPDATA\Programs\tb-explorer"

@'
$dir = $PSScriptRoot
$logs = Join-Path $dir "logs"
New-Item -ItemType Directory -Force $logs | Out-Null

# Delete logs older than 30 days.
Get-ChildItem $logs -Filter *.log |
    Where-Object LastWriteTime -lt (Get-Date).AddDays(-30) |
    Remove-Item

$env:NO_COLOR = "1"
$env:RUST_LOG = "warn,cosmic_files=info"
$env:RUST_BACKTRACE = "1"
$log = Join-Path $logs ("tb-explorer-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))

Start-Process (Join-Path $dir "tb-explorer.exe") -RedirectStandardError $log -Wait
'@ | Set-Content "$dir\start-tb-explorer.ps1" -Encoding utf8
```

### 5.3 Register the task

The task starts the script when you sign in and checks every 5 minutes that it is still running.

```powershell
$dir = "$env:LOCALAPPDATA\Programs\tb-explorer"
$user = "$env:USERDOMAIN\$env:USERNAME"

$action = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$dir\start-tb-explorer.ps1`""

$atLogon = New-ScheduledTaskTrigger -AtLogOn -User $user
$repeat = New-ScheduledTaskTrigger -Once -At (Get-Date) `
    -RepetitionInterval (New-TimeSpan -Minutes 5)

# No time limit (the default stops a task after 3 days), never a second instance,
# and keep running on battery.
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -StartWhenAvailable

# Interactive: run on the desktop of the signed-in user.
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive

Register-ScheduledTask -TaskName "tb-explorer" -Action $action -Trigger $atLogon, $repeat `
    -Settings $settings -Principal $principal
```

If Windows denies access, run the commands in a PowerShell opened with **Run as administrator**
under the same user account. Company policy may restrict scripts or scheduled tasks; ask IT in
that case.

How it behaves:

- **After a crash, or after someone closes the window,** the program is started again within about
  5 minutes. Minimize the window instead of closing it.
- **A PowerShell window may appear** next to the program, for example when Windows Terminal is the
  default terminal. Minimize it; closing it ends the supervision and may end the program.
- **Don't start the `.exe` by hand** while the task is active. The task only knows about the
  instance it started, so it would start a second one, and both would sync and write reports.

### 5.4 Prepare the PC

- **No sleep.** Nothing runs while the PC sleeps or hibernates. On mains power:

  ```powershell
  powercfg /change standby-timeout-ac 0
  powercfg /change hibernate-timeout-ac 0
  ```

  The screen may still switch off.

- **Restarts** (for example after Windows Update): the program stays off until your user signs in.
  Sign in after a restart. Automatic sign-in
  ([Sysinternals Autologon](https://learn.microsoft.com/sysinternals/downloads/autologon)) removes
  this step, but lets anyone with access to the PC use your account. Use it only if IT allows it,
  and have the screen lock after sign-in.

### 5.5 Check that it works

Restart the PC, sign in and wait for the window to appear. Then:

```powershell
Get-ScheduledTask -TaskName "tb-explorer"      # State: Running
Get-Process tb-explorer                        # one process
Get-ChildItem "$env:LOCALAPPDATA\Programs\tb-explorer\logs" |
    Sort-Object LastWriteTime | Select-Object -Last 1 | Get-Content -Tail 30
```

If an AB1 scan directory is set, `ab1_susceptibility_report.csv` is rewritten after the scan at
launch (and after each later Microsynth delivery). Its modification time should therefore be
newer than the restart.

### 5.6 Update to a new release

```powershell
Disable-ScheduledTask -TaskName "tb-explorer"
Stop-Process -Name tb-explorer
# Replace tb-explorer.exe with the new download (see 5.1).
Move-Item -Force "$env:USERPROFILE\Downloads\tb-explorer.exe" "$env:LOCALAPPDATA\Programs\tb-explorer"
Unblock-File "$env:LOCALAPPDATA\Programs\tb-explorer\tb-explorer.exe"
Enable-ScheduledTask -TaskName "tb-explorer"
Start-ScheduledTask -TaskName "tb-explorer"
```

### 5.7 Stop or remove

```powershell
# Pause: disable first, otherwise the task starts the program again.
Disable-ScheduledTask -TaskName "tb-explorer"
Stop-Process -Name tb-explorer

# Remove the task.
Unregister-ScheduledTask -TaskName "tb-explorer" -Confirm:$false
```

### 5.8 Switch from `cosmic-files.exe`

Releases up to `tbprofiler-v0.1.1` were called `cosmic-files.exe`, and the setup above used the
folder `Programs\cosmic-files` and the task `cosmic-files`. From `tbprofiler-v0.1.2` on, the
program is `tb-explorer.exe`, so 5.6 doesn't work for this one update. Remove the old setup first:

```powershell
Disable-ScheduledTask -TaskName "cosmic-files"
Stop-Process -Name cosmic-files
Unregister-ScheduledTask -TaskName "cosmic-files" -Confirm:$false
```

Then follow 5.1 to 5.3 and skip entering the settings in 5.1, step 3:

- **Settings** are copied once, on the first start of `tb-explorer.exe`, from
  `%APPDATA%\cosmic\com.system76.CosmicFiles` to `%APPDATA%\cosmic\io.github.michaelmeuli.TbExplorer`.
  Later changes go only to the new folder.
- **The Microsynth and SMTP passwords** stay in the Windows Credential Manager under the same
  names and need no action.
- **Shortcuts** (desktop, Start menu, taskbar) that point to `cosmic-files.exe` must be recreated
  for `tb-explorer.exe`.

When the new task runs (5.5), delete the old folder, including its logs, if you no longer need them:

```powershell
Remove-Item -Recurse "$env:LOCALAPPDATA\Programs\cosmic-files"
```
