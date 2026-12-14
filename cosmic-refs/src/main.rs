//! `cosmic-refs`: builds `res/sequences/references/` from `cosmic-refs/data/`.
//!
//! Only `check` works so far; the other subcommands come with phases 2–4 of
//! `docs/COSMIC_REFS_PLAN.md`.

use std::path::PathBuf;
use std::process::ExitCode;

use cosmic_refs::Inputs;

const USAGE: &str = "usage: cosmic-refs <check|species-groups|amplicons|export|all> [--data DIR]

  check           read and check the inputs in DIR (default: the crate's data/)
  species-groups  NCBI taxonomy -> species_groups.tsv (not yet implemented)
  amplicons       in-silico PCR on the GTDB representatives (not yet implemented)
  export          write res/sequences/references/ (not yet implemented)
  all             species-groups, amplicons and export";

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut command = None;
    let mut data = Inputs::default_dir();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--data" => match args.next() {
                Some(dir) => data = PathBuf::from(dir),
                None => return usage_error("--data needs a directory"),
            },
            _ if command.is_none() && !arg.starts_with('-') => command = Some(arg),
            _ => return usage_error(&format!("unexpected argument {arg:?}")),
        }
    }
    let Some(command) = command else {
        return usage_error("no subcommand");
    };
    if !matches!(
        command.as_str(),
        "check" | "species-groups" | "amplicons" | "export" | "all"
    ) {
        return usage_error(&format!("unknown subcommand {command:?}"));
    }

    let inputs = match Inputs::load(&data) {
        Ok(inputs) => inputs,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "{}: {} primers, {} amplicons ({} with homology fallback), {} genomes, {} unavailable",
        inputs.dir.display(),
        inputs.primers.len(),
        inputs.amplicons.len(),
        inputs
            .amplicons
            .values()
            .filter(|a| a.fallback == cosmic_refs::Fallback::Homology)
            .count(),
        inputs.genomes.len(),
        inputs.unavailable.len(),
    );
    if command == "check" {
        ExitCode::SUCCESS
    } else {
        eprintln!("error: `{command}` is not implemented yet (see docs/COSMIC_REFS_PLAN.md)");
        ExitCode::FAILURE
    }
}

fn usage_error(message: &str) -> ExitCode {
    eprintln!("error: {message}\n\n{USAGE}");
    ExitCode::from(2)
}
