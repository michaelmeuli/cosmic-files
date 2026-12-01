# Making a release

Pushing a tag that starts with `v` runs
[`release-windows.yml`](../.github/workflows/release-windows.yml). The workflow builds
`cosmic-files.exe` on GitHub and attaches it to a GitHub Release for that tag.

## Steps

The commands are for PowerShell, run in the repository root.

1. **Commit everything that belongs in the release.** A tag points to a commit, so uncommitted
   changes are not built.

   ```powershell
   git status
   ```

2. **Test and build locally.** `build.rs` needs the `NCBI_API_KEY` environment variable and stops
   without it.

   ```powershell
   $env:NCBI_API_KEY = "<your key>"
   git submodule update --init --recursive
   cargo test
   cargo build --release
   ```

3. **Push the branch** and wait for the
   [Cargo Build & Test](../.github/workflows/ci.yml) run to pass. The release workflow runs no
   tests.

   ```powershell
   git push origin tbprofiler
   ```

4. **Choose the tag name.** List the latest tags and the commits since the last one:

   ```powershell
   git tag --sort=-creatordate | Select-Object -First 5
   git log --oneline "$(git describe --tags --abbrev=0)..HEAD"
   ```

5. **Tag the commit and push the tag.** Replace `v0.5` with the new name.

   ```powershell
   git tag v0.5
   git push origin v0.5
   ```

6. **Check the result.**
   - [Actions](https://github.com/michaelmeuli/cosmic-files/actions): the "Release Windows" run
     passed. Search its build log for `fetch_myco: failed` (see
     [Reference sequences](#reference-sequences)).
   - [Releases](https://github.com/michaelmeuli/cosmic-files/releases): `cosmic-files.exe` is
     attached to the new release. Download it and open a few `.ab1` files.

## What the workflow does

1. Checks out the tagged commit with its submodules (`res/sequences/ntm-db`).
2. Adds `#![windows_subsystem = "windows"]` to `src/main.rs`, so the released `.exe` opens no
   console window. Its logs are lost unless redirected (see [LOGGING.md](LOGGING.md)).
3. Runs `cargo build --release` with the default features and the `NCBI_API_KEY` repository
   secret. The Rust version is the one pinned in
   [`rust-toolchain.toml`](../rust-toolchain.toml).
4. Creates the GitHub Release and uploads `target/release/cosmic-files.exe`.

## Reference sequences

The `res/sequences/myco_*.fasta` files are not in the repository. The release build downloads them
from NCBI each time, so:

- The references in a release can differ from those in your local build, which keeps the files it
  already has.
- **A failed download does not necessarily fail the build.** `build.rs` only prints a
  `cargo:warning` starting with `fetch_myco: failed`, so a release can be published with
  references missing. If the log shows one, re-run the workflow, which replaces the uploaded
  `.exe`.

The GTDB amplicon references in `res/sequences/references/` are committed, so the release uses the
tagged versions. See [REFERENCES.md](REFERENCES.md).

## Version numbers

Tag names are independent of `version` in [`Cargo.toml`](../Cargo.toml), which comes from upstream
COSMIC. For example, tag `v0.4.0.3` was built with version `1.3.0`. A release needs no change to
`Cargo.toml` or `debian/changelog`.

## If the build fails

- **Temporary failure** (network, NCBI, GitHub): re-run the job on the Actions page.
- **Problem in the code:** fix it, commit, push and use a new tag name.

To reuse a tag name instead, delete the tag locally and on GitHub, then repeat step 5:

```powershell
git tag -d v0.5
git push origin --delete v0.5
```

Do this only for a tag whose release nobody has downloaded.

## Linux

The workflow builds only the Windows `.exe`. Build for Linux locally with `just build-release`.
