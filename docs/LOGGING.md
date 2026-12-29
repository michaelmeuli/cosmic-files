# Logging

<!-- read against the code: 2026-12-29 -->

How the app writes log messages, how to choose what you see, and how to keep a log in a file.

**In short:** logs go to **stderr** only. `RUST_LOG` selects what is printed; without it you see
errors only. The app does not write a log file itself, but you can redirect stderr to one. The
Windows release `.exe` has no console, so its logs are lost unless you redirect them.

## How it works

The code logs through two sets of macros:

| Macros | Used by |
|---|---|
| `log::error!`, `log::warn!`, `log::info!`, `log::debug!`, `log::trace!` | most of the code, including `tb-sequencing/src/` |
| `tracing::error!`, `tracing::info!`, … | a few places (`src/mime_app.rs`, `src/operation/recursive.rs`) |

Both end up in one `tracing-subscriber` that is set up at startup in
[`src/lib.rs`](../src/lib.rs): `main()` for the file manager and `desktop()` for the desktop
mode that `cosmic-files-applet` starts. Records from the `log` crate (the app's and its
dependencies') are forwarded to it by `tracing-subscriber`'s `tracing-log` feature.

The subscriber has two parts:

1. A **filter** (`EnvFilter`) that reads the `RUST_LOG` environment variable once, at startup.
2. A **formatter** that writes to stderr in the multi-line "pretty" format, with source file, line
   number and thread name. `main()` adds a timestamp, `desktop()` does not. The target (module
   path) is not printed.

`cosmic-files-thumbnailer` does not set up this logging.

Build messages from [`tb-sequencing/build.rs`](../tb-sequencing/build.rs) (the reference FASTA downloads) are separate. They
appear as Cargo warnings during the build and `RUST_LOG` does not affect them.

## Log levels

From least to most output. Each level includes the ones above it.

| Level | Typical content | Approx. call sites |
|---|---|---|
| `error` | an operation failed | 50 |
| `warn` | something unexpected; the app carries on | 300 |
| `info` | notable events, e.g. the Microsynth login | 100 |
| `debug` | detail for troubleshooting, e.g. AB1 scan progress and cache hits | 70 |
| `trace` | very fine detail | under 10 |
| `off` | nothing | |

## `RUST_LOG` syntax

`RUST_LOG` is a comma-separated list of `level` or `target=level`. A target is normally the
module path, and it matches everything below it. The most specific entry wins.

| Value | Shows |
|---|---|
| *(unset)* | errors from everything |
| `warn` | warnings and errors from everything |
| `info` | info and above from everything, including the GUI and graphics libraries (noisy) |
| `warn,cosmic_files=debug` | **good default for development**: app at debug, libraries at warn |
| `warn,cosmic_files=info,cosmic_files::sequencing=debug` | debug for the sequencing module only |
| `warn,cosmic_files::sequencing::microsynth=debug` | Microsynth download only |
| `warn,cosmic_files::russh=debug` | SSH/SFTP client only |
| `warn,mime-apps=debug` | application and MIME detection (uses its own target) |
| `cosmic_files=trace` | everything from the app, **nothing** from libraries |

Two things that are easy to get wrong:

- Once `RUST_LOG` names any target, everything not listed is **off**, errors included. Start with
  `warn,` (or `error,`) to keep library problems visible. This also applies to `just run`, which
  sets `cosmic_files=debug`.
- The crate name is written with an underscore: `cosmic_files`, not `cosmic-files`.

An entry that cannot be parsed is skipped with an `ignoring ...` message. A misspelled target is
accepted silently and matches nothing.

## Running with `cargo run`

Run these in the repository root. Add `--release` for an optimised build (much faster
alignment). Arguments after `--` go to the app.

### Windows, PowerShell

```powershell
# errors only
cargo run

# recommended for development
$env:RUST_LOG = "warn,cosmic_files=debug"
cargo run

# with backtraces on panic
$env:RUST_BACKTRACE = "1"
cargo run --release
```

The variables stay set for the rest of that terminal session. To clear them:

```powershell
Remove-Item Env:RUST_LOG, Env:RUST_BACKTRACE -ErrorAction SilentlyContinue
```

### Windows, Command Prompt (`cmd.exe`)

```bat
set "RUST_LOG=warn,cosmic_files=debug"
cargo run

rem clear it again
set "RUST_LOG="
```

### Linux

A variable written in front of the command applies to that run only.

```bash
# errors only
cargo run -- --no-daemon

# warnings
RUST_LOG=warn cargo run -- --no-daemon

# recommended for development
RUST_LOG=warn,cosmic_files=debug cargo run -- --no-daemon

# everything from the app, with backtraces
RUST_LOG=warn,cosmic_files=trace RUST_BACKTRACE=full cargo run --release -- --no-daemon

# shortcut: release build, cosmic_files=debug, full backtrace
just run --no-daemon
```

Use `--no-daemon` on Linux. When started from a terminal without it, the app forks into the
background: the shell prompt returns at once, log lines keep appearing in that terminal, and
`Ctrl+C` no longer stops the app. Windows does not fork, so the flag changes nothing there.

## Writing logs to a file

### With the current code: redirect stderr

Set `NO_COLOR=1` first. Otherwise the file contains ANSI colour codes.

**Linux**

```bash
# file only
NO_COLOR=1 RUST_LOG=warn,cosmic_files=debug \
    ./target/release/tb-explorer --no-daemon 2> tb-explorer.log

# terminal and file, appending
NO_COLOR=1 RUST_LOG=warn,cosmic_files=debug \
    ./target/release/tb-explorer --no-daemon 2>&1 | tee -a tb-explorer.log
```

When the app is started from the desktop menu instead of a terminal, where stderr goes depends on
the desktop session. On systemd-based sessions, look in `journalctl --user`.

**Windows (compiled `.exe`)**

```powershell
$env:NO_COLOR = "1"
$env:RUST_LOG = "warn,cosmic_files=debug"
$env:RUST_BACKTRACE = "1"
Start-Process .\tb-explorer.exe -RedirectStandardError "$env:USERPROFILE\tb-explorer.log"
```

`Start-Process` overwrites the file on each start. To append, use `cmd.exe`:

```bat
set "NO_COLOR=1"
set "RUST_LOG=warn,cosmic_files=debug"
tb-explorer.exe 2>> "%USERPROFILE%\tb-explorer.log"
```

With `cargo run`, use `cmd /c "cargo run 2> tb-explorer.log"` from PowerShell. Windows
PowerShell 5.1's own `2>` wraps stderr lines in error records, which clutters the file. Cargo's
build output also goes to stderr, so it ends up in the same file.

To follow a log while the app runs:

```powershell
Get-Content "$env:USERPROFILE\tb-explorer.log" -Wait -Tail 50
```

On Linux: `tail -f tb-explorer.log`.

**For lab users who double-click the app**, put the `cmd.exe` lines above in a `.cmd` file next to
the `.exe`, with the last line changed to
`start "" /b tb-explorer.exe 2>> "%USERPROFILE%\tb-explorer.log"`, and point the shortcut at it.
A console window may still show briefly.

### Console behaviour of Windows builds

| Build | Console | Logs without redirection |
|---|---|---|
| `cargo run`, or a local `cargo build --release` | yes (double-clicking opens a console window) | shown in the console |
| GitHub release `.exe` | no | lost |

The difference comes from [`release-windows.yml`](../.github/workflows/release-windows.yml), which
adds `#![windows_subsystem = "windows"]` to `src/main.rs` before building.

## Current limitations

- No log file, so after a problem on a lab PC there is usually nothing to look at.
- No panic hook. A crash message goes to stderr only and is lost in the Windows release.
- The default level is `error`, so the many warnings (failed scans, cache or email problems) are
  invisible unless `RUST_LOG` is set.
- The level can only be changed by setting an environment variable and restarting.
- A few messages bypass the logger with `eprintln!` (`src/localize.rs`, the daemonize error in
  `src/lib.rs`).
- `log` and `tracing` macros are mixed.
- The logging setup is duplicated in `main()` and `desktop()`.

## Possible improvements

Ordered by benefit for effort. None of this is implemented.

1. **Better default filter:** `warn` when `RUST_LOG` is unset.
2. **Built-in log file** with daily rotation (sketch below).
3. **Panic hook** that logs the panic message and a backtrace with `log::error!`.
4. **One `init_logging()` function** used by `main()` and `desktop()`.
5. **Startup line** at `info` with version, operating system, active filter and log file path.
6. **Command-line and settings options**, e.g. `--log-level debug`, `--log-file <path>`, and an
   "Open log folder" menu entry.
7. **Compact format in files** (one line per event, no ANSI codes, with target), so that files can
   be searched.
8. **Consistent messages:** one macro family, a module prefix such as `ab1_scan:` everywhere, and
   a review of levels (routine events should not be `warn`).
9. **Spans** around a scan, a Microsynth sync or a file operation, to group related lines and
   record durations.
10. **Privacy review.** Paths and file names contain lab numbers, and the Microsynth user name is
    logged at `info`. Check also that URIs are never logged with a password, restrict access to
    the log folder and delete old files.

### Sketch: built-in log file

This has not been compiled or tested.

```toml
# Cargo.toml
tracing-appender = "0.2"
```

```rust
// src/lib.rs
// SubscriberExt and SubscriberInitExt are already imported in this file.
use tracing_subscriber::{EnvFilter, filter::LevelFilter};

fn init_logging() {
    let filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::WARN.into())
        .from_env_lossy();

    // Windows: %LOCALAPPDATA%\cosmic-files\logs
    // Linux:   ~/.local/share/cosmic-files/logs
    let file_layer = dirs::data_local_dir().and_then(|dir| {
        let appender = tracing_appender::rolling::Builder::new()
            .rotation(tracing_appender::rolling::Rotation::DAILY)
            .filename_prefix("cosmic-files")
            .filename_suffix("log")
            .max_log_files(14)
            .build(dir.join("cosmic-files").join("logs"))
            .ok()?; // if the file cannot be created, keep logging to stderr
        Some(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(appender),
        )
    });

    let stderr_layer = tracing_subscriber::fmt::layer()
        .pretty()
        .with_writer(std::io::stderr);

    tracing_subscriber::registry()
        .with(file_layer) // an Option: None adds nothing
        .with(stderr_layer)
        .with(filter)
        .init();
}
```

Points to watch:

- The sketch writes to the file directly. `tracing_appender::non_blocking` avoids blocking the
  caller, but it starts a worker thread, and threads do not survive the Linux daemonize fork. If
  you use it, initialise logging **after** the fork and keep the returned `WorkerGuard` alive
  until exit.
- Several running instances share the same daily file, so their lines are interleaved. Logging
  the process ID helps to tell them apart.
- Keep the log folder local, not in a cloud-synced folder.
