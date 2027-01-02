# Windows has no `sh`; recipes free of shell-specific syntax run under PowerShell there
set windows-shell := ['powershell.exe', '-NoLogo', '-NoProfile', '-Command']

name := 'cosmic-files'
export APPID := 'io.github.michaelmeuli.TbExplorer'

rootdir := ''
prefix := '/usr'

base-dir := absolute_path(clean(rootdir / prefix))

export INSTALL_DIR := base-dir / 'share'

cargo-target-dir := env('CARGO_TARGET_DIR', 'target')
bin-name := 'tb-explorer'
bin-src := cargo-target-dir / 'release' / bin-name
bin-dst := base-dir / 'bin' / bin-name

thumbnailer-bin-name := name + '-thumbnailer'
thumbnailer-bin-src := cargo-target-dir / 'release' / thumbnailer-bin-name
thumbnailer-bin-dst := base-dir / 'bin' / thumbnailer-bin-name

applet-name := name + '-applet'
applet-src := cargo-target-dir / 'release' / applet-name
applet-dst := base-dir / 'bin' / applet-name

desktop := APPID + '.desktop'
desktop-src := 'target/xdgen' / desktop
desktop-dst := clean(rootdir / prefix) / 'share' / 'applications' / desktop

metainfo := APPID + '.metainfo.xml'
metainfo-src := 'target/xdgen' / metainfo
metainfo-dst := clean(rootdir / prefix) / 'share' / 'metainfo' / metainfo

thumbnailer := APPID + '.thumbnailer'
thumbnailer-src := 'res' / thumbnailer
thumbnailer-dst := clean(rootdir / prefix) / 'share' / 'thumbnailers' / thumbnailer

icons-src := 'res' / 'icons' / 'hicolor'
icons-dst := clean(rootdir / prefix) / 'share' / 'icons' / 'hicolor'

# Default recipe which runs `just build-release`
default: build-release

# Runs `cargo clean`
clean:
    cargo clean

# Removes vendored dependencies
clean-vendor:
    rm -rf .cargo vendor vendor.tar

# `cargo clean` and removes vendored dependencies
clean-dist: clean clean-vendor

# Compiles with debug profile
build-debug *args:
    cargo build {{args}}
    cargo build --package {{applet-name}} {{args}}
    cargo build --package {{thumbnailer-bin-name}} {{args}}

# Compiles with release profile
build-release *args: (build-debug '--release' args)

# Compiles release profile with vendored dependencies
build-vendored *args: vendor-extract (build-release '--frozen --offline' args)

# Deletes and redownloads the NCBI reference FASTAs (res/sequences/myco_*.fasta and the
# sequences.toml [[genome]] outputs); review `git diff res/sequences` afterwards, then
# `just references-lock`
[env('REFETCH_SEQUENCES', '1')]
refetch-sequences *args:
    cargo build {{args}}

# Rewrites res/sequences/references.lock, the checksums of the reference data the analysis
# embeds; run after a reviewed change to res/sequences/ or tbprofiler/mutations.csv
[env('UPDATE_REFERENCES_LOCK', '1')]
references-lock *args:
    cargo build {{args}}

# Rewrites tb-sequencing/src/testdata/golden_calls.txt, the reviewed calls for reads cut from the
# committed references; run after a reviewed reference or catalogue change (and bump
# ANALYSIS_VERSION when the calls themselves moved)
[env('UPDATE_GOLDEN_CALLS', '1')]
golden-calls *args:
    cargo test --release -p tb-sequencing {{args}} golden_calls -- --nocapture

# Rewrites docs/EVIDENCE.md, what each claim of the analysis rests on (the curated notes live in
# tb-sequencing/src/evidence.rs); run after a new assay, a new drug or a changed coordinate frame
[env('UPDATE_EVIDENCE', '1')]
evidence *args:
    cargo test -p tb-sequencing {{args}} evidence -- --nocapture

# Compares the sample summary with the lab's identifications (KEIM of the strain-collection
# export): scans TB_LAB_ID_TEST_DIR/sequences (default D:\cosmic-myc\id-test), writes
# lab_comparison.tsv and the disk cache to TB_LAB_ID_TEST_OUT (default target/lab-id-test).
# Report only: disagreements don't fail it.
lab-id-test *args:
    cargo test --release -p tb-sequencing {{args}} lab_identification -- --ignored --nocapture

# Rebuilds res/sequences/references/ with the tb-refs crate (inputs in tb-refs/data/);
# review the diff before committing. `just refs check` only reads and checks the inputs.
refs subcommand='all' *args:
    cargo run --release -p tb-refs --features cli,fetch -- {{subcommand}} {{args}}

# Runs a clippy check (the app and the AB1 analysis crate)
check *args:
    cargo clippy -p cosmic-files -p tb-sequencing --all-features {{args}} -- -W clippy::pedantic

# Runs a clippy check with JSON message format
check-json: (check '--message-format=json')

# Developer target
dev *args:
    cargo fmt
    just run {{args}}

# Run with debug logs
run *args:
    cargo build --release
    env RUST_LOG=cosmic_files=debug RUST_BACKTRACE=full {{bin-src}} {{args}}

# Run tests (the app and the AB1 analysis crate)
test *args:
    cargo test -p cosmic-files -p tb-sequencing {{args}}

# Checks over SSH that the cluster's TB-Profiler (the container in the job script and the newest
# results.json) uses the tbdb pinned in tbprofiler/tbdb.toml. Needs TB_SSH_HOST, TB_OUT_DIR and
# TB_SCRIPT (docs/TBPROFILER.md)
tbdb-check *args:
    cargo test -p cosmic-files --lib {{args}} -- tbprofiler_live --ignored --nocapture --test-threads 1

# Pins the WHO catalogue to a tbdb commit (the cluster's, from `just tbdb-check`): downloads its
# mutations.csv, rewrites tbprofiler/tbdb.toml and filtered_mutations.csv; review the diff after
tbdb-pin commit *args:
    cargo run --example tbdbpin -- {{commit}} {{args}}
    cargo run --example tbassocwr

flamegraph *args:
    cargo flamegraph --release --bin {{bin-name}} -- --no-daemon {{args}}
    xdg-open flamegraph.svg

heaptrack *args:
    #!/usr/bin/env bash
    set -ex
    rm -fv heaptrack.{{bin-name}}.*
    cargo heaptrack --profile release-with-debug --bin {{bin-name}} -- --no-daemon {{args}}
    zstd -dc < heaptrack.{{bin-name}}.*.raw.zst | /usr/lib/heaptrack/libexec/heaptrack_interpret | zstd -c > heaptrack.{{bin-name}}.zst
    heaptrack_gui heaptrack.{{bin-name}}.zst

# Installs files
install:
    install -Dm0755 {{bin-src}} {{bin-dst}}
    install -Dm0755 {{thumbnailer-bin-src}} {{thumbnailer-bin-dst}}
    install -Dm0755 {{applet-src}} {{applet-dst}}
    install -Dm0644 {{desktop-src}} {{desktop-dst}}
    install -Dm0644 {{metainfo-src}} {{metainfo-dst}}
    install -Dm0644 {{thumbnailer-src}} {{thumbnailer-dst}}
    for size in `ls {{icons-src}}`; do \
        install -Dm0644 "{{icons-src}}/$size/apps/{{APPID}}.svg" "{{icons-dst}}/$size/apps/{{APPID}}.svg"; \
    done

# Installs applet files
install-applet:
    install -Dm0755 {{applet-src}} {{applet-dst}}

# Uninstalls installed files
uninstall:
    rm -f {{bin-dst}} {{thumbnailer-bin-dst}} {{applet-dst}} {{thumbnailer-dst}}

# Vendor dependencies locally
vendor:
    #!/usr/bin/env bash
    mkdir -p .cargo
    cargo vendor --locked --sync Cargo.toml | head -n -1 > .cargo/config.toml
    echo 'directory = "vendor"' >> .cargo/config.toml
    echo >> .cargo/config.toml
    echo '[env]' >> .cargo/config.toml
    if [ -n "${SOURCE_DATE_EPOCH}" ]
    then
        source_date="$(date -d "@${SOURCE_DATE_EPOCH}" "+%Y-%m-%d")"
        echo "VERGEN_GIT_COMMIT_DATE = \"${source_date}\"" >> .cargo/config.toml
    fi
    if [ -n "${SOURCE_GIT_HASH}" ]
    then
        echo "VERGEN_GIT_SHA = \"${SOURCE_GIT_HASH}\"" >> .cargo/config.toml
    fi
    tar pcf vendor.tar .cargo vendor
    rm -rf .cargo vendor

# Extracts vendored dependencies
vendor-extract:
    rm -rf vendor
    tar pxf vendor.tar

# Writes the reads of the samples whose identification contradicts the lab's as one multi-FASTA
# (target/lab-id-test/mismatch_reads.fasta), from the last `just lab-id-test` run, for NCBI BLAST
lab-id-fasta *args:
    cargo test --release -p tb-sequencing {{args}} write_mismatch_fasta -- --ignored --nocapture

# Prints the app's hit list per source for single reads, to examine one lab difference:
# `just lab-id-hits "2023900033 rpoB_rpoB-2573f.ab1"` (file names or paths, separated by `;`)
[windows]
lab-id-hits reads:
    $env:TB_LAB_ID_READS = '{{reads}}'; cargo test --release -p tb-sequencing print_read_hits -- --ignored --nocapture

[unix]
lab-id-hits reads:
    TB_LAB_ID_READS='{{reads}}' cargo test --release -p tb-sequencing print_read_hits -- --ignored --nocapture

# Rewrites tickets/BOARD.md from the ticket files and reports mistakes in them
# (docs/agents/issue-tracker.md). Plain rustc: no dependencies, no cargo build
board:
    rustc --edition 2024 --out-dir target/board scripts/board.rs
    ./target/board/board

# Tests of the board script
board-test:
    rustc --edition 2024 --test --out-dir target/board/test scripts/board.rs
    ./target/board/test/board

# Checks docs/sops.tsv against the lab's handbooks: every indexed document is still there and none
# has a newer revision beside it. Reaches the share, so it is local, like `just tbdb-check`: not in
# `just test`, not in CI. TB_SOP_DIR overrides the root (default X:\Diagnostik\Arbeitshandbuecher)
sop-check:
    rustc --edition 2024 --out-dir target/sop-check scripts/sop_check.rs
    ./target/sop-check/sop_check

# Tests of the sop-check script; `just test` does not include them
sop-check-test:
    rustc --edition 2024 --test --out-dir target/sop-check/test scripts/sop_check.rs
    ./target/sop-check/test/sop_check

# Reports per gene what the lab set's catalogue-gene reads are judged as (TB_LAB_ID_TEST_DIR), and
# that none is silent: no verdict, no cut-site warning and no finding (tickets/mtbc-assays/14, 19)
catalogue-verdict-count *args:
    cargo test --release -p tb-sequencing {{args}} report_catalogue_verdicts_on_the_lab_set -- --ignored --nocapture
