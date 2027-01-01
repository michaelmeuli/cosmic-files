//! Comparison of the sample summary with the lab's identifications.
//!
//! `lab_identification_matches_keim` scans a folder of routine AB1 reads with the real pipeline
//! ([`scan_ab1_directory`] → [`summarize_samples`]) and compares each sample's identification
//! with the `KEIM` column of the lab's strain-collection export (matched by `TNR`, the lab
//! number). It is report only: it writes a TSV per sample and prints a summary, and fails only
//! when nothing could be compared (wrong path, changed CSV format).
//!
//! It needs local data and aligns thousands of reads on its first run, so it is ignored by
//! default: `just lab-id-test`. Environment:
//!
//! - `TB_LAB_ID_TEST_DIR`: folder with the CSV (the only `*.csv` in it) and `sequences/`
//!   (default `D:\cosmic-myc\id-test`);
//! - `TB_LAB_ID_TEST_OUT`: folder for the disk cache and `lab_comparison.tsv` (default
//!   `target/lab-id-test`, `target/lab-id-test-iupac` with `TB_IUPAC_ALIGNMENT`). Later runs
//!   reuse the cache.
//! - `TB_IUPAC_ALIGNMENT=1`: align IUPAC-aware ([`crate::set_iupac_alignment`], the app's
//!   setting), to compare both modes' TSVs.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use super::*;
use crate::batch::scan_ab1_directory;

/// The folder of the lab's own data: `TB_LAB_ID_TEST_DIR`, or the default above. The one place
/// the variable and its default are read, for every test that works on the lab set — this
/// module's and [`crate::batch`]'s pncA verdict measurement.
pub(crate) fn lab_test_dir() -> PathBuf {
    std::env::var_os("TB_LAB_ID_TEST_DIR")
        .map_or_else(|| PathBuf::from(r"D:\cosmic-myc\id-test"), PathBuf::from)
}

/// How the app's identification of a sample relates to the lab's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Outcome {
    /// Same taxa.
    Match,
    /// The app names the *M. tuberculosis* complex and the lab a member of it. Counted as
    /// correct: the complex is differentiated by GenoType MTBC (gyrB, handbook 32.43502) and by
    /// pncA sequencing for resistance (32.43616), both outside this app.
    MtbcNotDifferentiated,
    /// The app names a part of what the lab names (e.g. a subspecies of the lab's species).
    AppMoreSpecific,
    /// The lab names a part of what the app names (e.g. the app's complex for the lab's species).
    AppLessSpecific,
    /// The sample is a culture for resistance testing of the *M. tuberculosis* complex with
    /// another organism in it ([`SampleStatus::Contaminated`]): the app names the complex and
    /// flags the other organism, and the lab names a member of the complex (often next to the
    /// other organism, as a second `KEIM`). Counted as correct.
    MtbcContaminated,
    /// Some taxa shared, neither contains the other.
    Overlap,
    /// No taxon shared.
    Mismatch,
    AppDiscordant,
    /// The sample has only reads of resistance assays, which identify nothing
    /// ([`crate::batch::identifying_assay`]): the lab knew the *M. tuberculosis* complex
    /// from the MTB probe, MPT64 or GenoType MTBC, or the NTM from its identification reads,
    /// which the app doesn't see.
    ResistanceOnly,
    AppNoCall,
    /// No `KEIM` of the sample could be read as a taxon.
    LabUnparsed,
}

impl Outcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::MtbcNotDifferentiated => "mtbc_not_differentiated",
            Self::AppMoreSpecific => "app_more_specific",
            Self::AppLessSpecific => "app_less_specific",
            Self::MtbcContaminated => "mtbc_contaminated",
            Self::Overlap => "overlap",
            Self::Mismatch => "mismatch",
            Self::AppDiscordant => "app_discordant",
            Self::ResistanceOnly => "resistance_only",
            Self::AppNoCall => "app_no_call",
            Self::LabUnparsed => "lab_unparsed",
        }
    }

    fn is_concordant(self) -> bool {
        matches!(
            self,
            Self::Match
                | Self::MtbcNotDifferentiated
                | Self::AppMoreSpecific
                | Self::AppLessSpecific
                | Self::MtbcContaminated
        )
    }

    /// What the outcome means in the report, for the ones that need a remark.
    fn remark(self) -> &'static str {
        match self {
            Self::MtbcNotDifferentiated => {
                "correct, not differentiated: GenoType MTBC (32.43502) separates the complex"
            }
            Self::MtbcContaminated => "correct: MTBC resistance culture, contamination flagged",
            Self::ResistanceOnly => {
                "only MTBC resistance reads: identified outside sequencing (MTB probe, MPT64, \
                 GenoType MTBC)"
            }
            _ => "",
        }
    }
}

/// The taxa of a lab group name without its suffix ("Mycobacterium avium",
/// "Mycobacterium chelonae/abscessus"): the species group of the table, else the genus, for the
/// lab's groups that are none of the app's (*M. terrae*, *M. mucogenicum*).
fn lab_group(base: &str) -> Option<Call> {
    let first = base.split('/').next()?.trim();
    if let Some(label) = species_group(first) {
        return Some(group_taxa(label));
    }
    Some(vec![Taxon::genus(&name_taxon(first)?.genus)])
}

/// The lab's `KEIM` as a call: German group names ("Mycobacterium avium - Komplex",
/// "Mycobacterium fortuitum-Gruppe"), remarks in parentheses, "BCG", ties ("Mycobacterium
/// kansasii / gastri") and "Mycobacterium sp." / "Nichttuberkulöse Mykobakterien" (genus).
fn lab_call(keim: &str) -> Option<Call> {
    let mut plain = String::new();
    let mut depth = 0_u32;
    for c in keim.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => plain.push(c),
            _ => {}
        }
    }
    let s = plain
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace(" /", "/")
        .replace("/ ", "/");
    let s = s.strip_suffix(" BCG").unwrap_or(&s).trim();
    if s.is_empty() {
        return None;
    }
    if s.starts_with("Nichttuberkul") || s == "Mycobacterium sp." {
        return Some(vec![Taxon::genus("Mycobacterium")]);
    }
    for suffix in ["Komplex", "Gruppe", "complex", "group"] {
        if let Some(base) = s.strip_suffix(suffix) {
            return lab_group(base.trim_end_matches([' ', '-']));
        }
    }
    parse_call(s)
}

/// `true` if every taxon of the call is in the *M. tuberculosis* complex.
fn is_mtbc(call: &[Taxon]) -> bool {
    let mtbc = species_group("Mycobacterium tuberculosis");
    mtbc.is_some() && call.iter().all(|t| t.group() == mtbc)
}

/// `true` if any taxon of the call is in the *M. tuberculosis* complex.
fn has_mtbc(call: &[Taxon]) -> bool {
    let mtbc = species_group("Mycobacterium tuberculosis");
    mtbc.is_some() && call.iter().any(|t| t.group() == mtbc)
}

/// How the app's call relates to the lab's. The app widens every *M. tuberculosis* complex read
/// to the complex, so a complex call over a member the lab named counts as correct: the complex
/// is differentiated outside this app ([`Outcome::MtbcNotDifferentiated`]).
fn compare(app: &[Taxon], lab: &[Taxon]) -> Outcome {
    let both = meet(app, lab, false);
    if both.is_empty() {
        Outcome::Mismatch
    } else if app == lab {
        Outcome::Match
    } else if is_mtbc(app) && is_mtbc(lab) {
        Outcome::MtbcNotDifferentiated
    } else if both == app {
        Outcome::AppMoreSpecific
    } else if both == lab {
        Outcome::AppLessSpecific
    } else {
        Outcome::Overlap
    }
}

/// `TNR → KEIM` values of the lab's export (several rows per lab number possible). The file is
/// Windows-1252; Latin-1 decoding is exact for the letters species names use.
fn read_lab_csv(path: &Path) -> BTreeMap<String, Vec<String>> {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let text = String::from_utf8(bytes)
        .unwrap_or_else(|e| e.into_bytes().into_iter().map(char::from).collect());
    let mut reader = csv::ReaderBuilder::new()
        .flexible(true)
        .from_reader(text.as_bytes());
    let headers = reader.headers().expect("CSV header").clone();
    let column = |name: &str| {
        headers
            .iter()
            .position(|h| h.trim_start_matches('\u{feff}').trim() == name)
            .unwrap_or_else(|| panic!("no {name} column in {}", path.display()))
    };
    let (tnr, keim) = (column("TNR"), column("KEIM"));
    let mut lab: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in reader.records() {
        let row = row.expect("CSV row");
        let (Some(id), Some(name)) = (row.get(tnr), row.get(keim)) else {
            continue;
        };
        let (id, name) = (id.trim(), name.trim());
        if !id.is_empty() && !name.is_empty() {
            lab.entry(id.to_string())
                .or_default()
                .push(name.to_string());
        }
    }
    lab
}

fn percent(part: usize, whole: usize) -> f64 {
    let f = |n: usize| f64::from(u32::try_from(n).unwrap_or(u32::MAX));
    if whole == 0 {
        0.0
    } else {
        100.0 * f(part) / f(whole)
    }
}

#[test]
#[ignore = "needs the lab's reads and export (TB_LAB_ID_TEST_DIR); run with `just lab-id-test`"]
fn lab_identification_matches_keim() {
    let data = lab_test_dir();
    let sequences = data.join("sequences");
    if !sequences.is_dir() {
        eprintln!(
            "lab comparison skipped: {} not found (set TB_LAB_ID_TEST_DIR)",
            sequences.display()
        );
        return;
    }
    let csvs: Vec<PathBuf> = std::fs::read_dir(&data)
        .expect("data folder")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("csv")))
        .collect();
    let [csv_path] = &csvs[..] else {
        panic!("expected one *.csv in {}, found {csvs:?}", data.display());
    };
    let iupac = std::env::var("TB_IUPAC_ALIGNMENT").is_ok_and(|v| !v.is_empty() && v != "0");
    // Each mode keeps its own cache: the disk cache holds one row per file.
    let default_out = if iupac {
        "../target/lab-id-test-iupac"
    } else {
        "../target/lab-id-test"
    };
    let out = std::env::var_os("TB_LAB_ID_TEST_OUT").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join(default_out),
        PathBuf::from,
    );
    std::fs::create_dir_all(&out).expect("output folder");
    crate::set_iupac_alignment(iupac);
    println!(
        "alignment: {}",
        if iupac { "IUPAC-aware" } else { "standard" }
    );

    let lab = read_lab_csv(csv_path);
    let started = std::time::Instant::now();
    let records = scan_ab1_directory(sequences.clone(), Some(out.join("cache.sqlite")), 0);
    println!(
        "scanned {} AB1 files in {:.1?} ({} of a known gene)",
        records.len(),
        started.elapsed(),
        records.iter().filter(|r| gene_of(r).is_some()).count()
    );
    let summaries: Vec<SampleSummary> = summarize_samples(&records, Lang::english())
        .into_iter()
        .filter(|s| s.reads > 0)
        .collect();

    let mut writer = csv::WriterBuilder::new()
        .delimiter(b'\t')
        .from_path(out.join("lab_comparison.tsv"))
        .expect("TSV");
    writer
        .write_record([
            "sample_id",
            "keim",
            "lab_call",
            "outcome",
            "remark",
            "app_status",
            "app_identification",
            "app_level",
            "cultures",
            "direct",
            "flags",
            "reads",
            "reads_without_call",
            "files",
        ])
        .expect("TSV");

    let mut outcomes: BTreeMap<Outcome, usize> = BTreeMap::new();
    let mut mismatches: HashMap<(String, String), usize> = HashMap::new();
    let mut unparsed: BTreeMap<String, usize> = BTreeMap::new();
    let mut not_in_lab = 0;
    for summary in &summaries {
        let Some(keims) = lab.get(&summary.sample_id) else {
            not_in_lab += 1;
            continue;
        };
        let mut lab_taxa = Vec::new();
        for keim in keims {
            match lab_call(keim) {
                Some(call) => lab_taxa.extend(call),
                None => *unparsed.entry(keim.clone()).or_default() += 1,
            }
        }
        let lab_taxa = (!lab_taxa.is_empty()).then(|| normalized(lab_taxa));
        let app = summary.identification.as_deref().and_then(parse_call);
        let outcome = match (&lab_taxa, summary.status, &app) {
            (None, ..) => Outcome::LabUnparsed,
            (_, SampleStatus::Discordant, _) => Outcome::AppDiscordant,
            // A lab that names only the other organism contradicts the complex.
            (Some(lab), SampleStatus::Contaminated, _) if has_mtbc(lab) => {
                Outcome::MtbcContaminated
            }
            (Some(_), SampleStatus::Contaminated, _) => Outcome::Mismatch,
            (Some(lab), SampleStatus::Identified, Some(app)) => compare(app, lab),
            (Some(_), SampleStatus::NoCall, _)
                if summary.files.iter().all(|file| {
                    crate::ab1_filename::parse_ab1_filename(file)
                        .1
                        .is_some_and(|gene| !crate::batch::identifying_assay(Some(gene)))
                }) =>
            {
                Outcome::ResistanceOnly
            }
            _ => Outcome::AppNoCall,
        };
        *outcomes.entry(outcome).or_default() += 1;
        let keim = keims.join(" | ");
        let identification = summary.identification.clone().unwrap_or_default();
        if outcome == Outcome::Mismatch {
            *mismatches
                .entry((keim.clone(), identification.clone()))
                .or_default() += 1;
        }
        writer
            .write_record([
                summary.sample_id.as_str(),
                &keim,
                &lab_taxa.as_deref().map(call_name).unwrap_or_default(),
                outcome.as_str(),
                outcome.remark(),
                summary.status.as_str(),
                &identification,
                summary.level.map(Level::as_str).unwrap_or_default(),
                &summary.cultures.join("; "),
                &summary.direct.join("; "),
                &summary.flags.join("; "),
                &summary.reads.to_string(),
                &summary.reads_without_call.to_string(),
                &summary.files.join("; "),
            ])
            .expect("TSV");
    }
    writer.flush().expect("TSV");

    let compared: usize = outcomes.values().sum();
    let concordant: usize = outcomes
        .iter()
        .filter(|(o, _)| o.is_concordant())
        .map(|(_, n)| n)
        .sum();
    println!(
        "\n{} samples with reads of a known gene; {compared} in the lab export, {not_in_lab} not; \
         {} lab samples without reads",
        summaries.len(),
        lab.len() - compared,
    );
    println!("\noutcome                    samples      %");
    for (outcome, n) in &outcomes {
        println!(
            "{:<25} {n:>8} {:>6.1}  {}",
            outcome.as_str(),
            percent(*n, compared),
            outcome.remark()
        );
    }
    println!(
        "{:<25} {concordant:>8} {:>6.1}  (match through mtbc_contaminated)",
        "concordant",
        percent(concordant, compared)
    );
    let identifiable = compared - outcomes.get(&Outcome::ResistanceOnly).copied().unwrap_or(0);
    println!(
        "{:<25} {concordant:>8} {:>6.1}  (of the {identifiable} samples with an identifying read)",
        "concordant, identifiable",
        percent(concordant, identifiable)
    );

    let mut mismatches: Vec<_> = mismatches.into_iter().collect();
    mismatches.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    println!("\nmost frequent mismatches (lab KEIM -> app identification):");
    for ((keim, app), n) in mismatches.iter().take(40) {
        println!("{n:>5}  {keim}  ->  {app}");
    }
    if !unparsed.is_empty() {
        println!("\nKEIM values not read as a taxon:");
        for (keim, n) in &unparsed {
            println!("{n:>5}  {keim}");
        }
    }
    println!(
        "\nper-sample report: {}",
        out.join("lab_comparison.tsv").display()
    );

    assert!(
        compared > 0,
        "no sample of the reads is in {}",
        csv_path.display()
    );
}

/// Writes the Q20-trimmed reads of the samples whose identification contradicts the lab's
/// (`outcome` = mismatch or overlap in `lab_comparison.tsv`) as one multi-FASTA, to be pasted
/// into NCBI BLAST (`blastn`, `core_nt`) or submitted through its URL API. Reads the TSV of the
/// last comparison run, so it needs no scan of its own.
#[test]
#[ignore = "needs a finished lab_comparison.tsv; run with `just lab-id-fasta`"]
fn write_mismatch_fasta() {
    let data = lab_test_dir();
    let out = std::env::var_os("TB_LAB_ID_TEST_OUT").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/lab-id-test"),
        PathBuf::from,
    );
    let tsv = out.join("lab_comparison.tsv");
    let Ok(mut reader) = csv::ReaderBuilder::new().delimiter(b'\t').from_path(&tsv) else {
        eprintln!("no {} yet: run the comparison first", tsv.display());
        return;
    };

    // The TSV holds file names; index the scan folder by name to get the paths back.
    let mut by_name: HashMap<String, PathBuf> = HashMap::new();
    for entry in walkdir::WalkDir::new(data.join("sequences"))
        .into_iter()
        .filter_map(Result::ok)
    {
        if let Some(name) = entry.file_name().to_str()
            && name.to_ascii_lowercase().ends_with(".ab1")
        {
            by_name.insert(name.to_string(), entry.path().to_path_buf());
        }
    }

    let mut paths = Vec::new();
    let mut samples = 0;
    for row in reader.records().flatten() {
        if !matches!(row.get(3), Some("mismatch" | "overlap")) {
            continue;
        }
        samples += 1;
        for name in row.get(12).unwrap_or_default().split("; ") {
            if let Some(path) = by_name.get(name.trim()) {
                paths.push(path.clone());
            }
        }
    }
    let fasta = crate::blast::fasta_for_ab1_files(&paths);
    let path = out.join("mismatch_reads.fasta");
    std::fs::write(&path, &fasta).expect("FASTA");
    println!(
        "{} reads of {samples} contradicting samples -> {}",
        paths.len(),
        path.display()
    );
}

/// Prints the app's own hit list for the reads named in `TB_LAB_ID_READS` (file names or paths,
/// separated by `;`), per source and with identity, next to the record's species call: the
/// in-app counterpart of the NCBI BLAST check when a difference is examined.
///
/// Each hit carries its reference span and what the species call makes of it: `out` for one
/// [`crate::batch::species_hits`] drops (too short a span, or, for the genes of `covering_hits`,
/// a reference that stops inside the read), `tie` for one of the tied best hits the call is made
/// from, three spaces for a kept hit behind them. Tied hits below the listed ones are added, so
/// the whole tie is always visible: a hit printed at 100 % can be `out`, and then the call rests
/// on hits further down the list.
#[test]
#[ignore = "needs the lab's reads; run with `just lab-id-hits '<file name>;<file name>'`"]
fn print_read_hits() {
    let Some(reads) = std::env::var_os("TB_LAB_ID_READS") else {
        eprintln!("set TB_LAB_ID_READS to the file names to look at");
        return;
    };
    let data = lab_test_dir();
    let reads = reads.to_string_lossy().into_owned();
    for wanted in reads.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let path = if Path::new(wanted).is_file() {
            PathBuf::from(wanted)
        } else {
            let found = walkdir::WalkDir::new(data.join("sequences"))
                .into_iter()
                .filter_map(Result::ok)
                .find(|e| e.file_name().to_string_lossy() == wanted);
            match found {
                Some(entry) => entry.path().to_path_buf(),
                None => {
                    println!("\n{wanted}: not found");
                    continue;
                }
            }
        };
        let record = crate::batch::analyse_ab1_all_hits(&path);
        let (sample_id, gene) = crate::ab1_filename::parse_ab1_filename(wanted);
        let called = crate::batch::record_from_hits(
            sample_id.clone(),
            gene,
            wanted.to_string(),
            path.clone(),
            None,
            record.poor_read,
            record.hits.clone(),
        );
        println!(
            "\n{wanted}\n  sample {sample_id}, gene {}, poor read: {:?}",
            gene.map_or("unknown", Ab1Gene::label),
            record.poor_read.as_ref().map(ToString::to_string)
        );
        println!(
            "  call: NCBI {:?} ({:?}), GTDB {:?} ({:?}) -> read call {:?}",
            called.species,
            called.identity,
            called.species_gtdb,
            called.identity_gtdb,
            read_call(&called).as_deref().map(call_name)
        );
        for source in [crate::RefSource::Ncbi, crate::RefSource::Gtdb] {
            let of_source: Vec<&crate::SeqIdHit> = record
                .hits
                .iter()
                .filter(|hit| hit.source == source)
                .collect();
            let named = crate::batch::species_hits_spanning(
                gene,
                crate::batch::min_species_span_of(gene, wanted),
                &of_source,
            );
            let ties = crate::batch::tied_hits(&named);
            let holds = |hits: &[&crate::SeqIdHit], wanted: &crate::SeqIdHit| {
                hits.iter().any(|hit| std::ptr::eq(*hit, wanted))
            };
            println!("  {source:?}:");
            for hit in of_source.iter().take(MAX_HITS_SHOWN) {
                let role = if holds(&ties, hit) {
                    "tie"
                } else if holds(&named, hit) {
                    "   "
                } else {
                    "out"
                };
                println!(
                    "    {role} {:>6.2}%  span {:>4}  {}  {}",
                    hit.identity,
                    hit.ref_span(),
                    hit.accession,
                    hit.description
                );
            }
            let listed = &of_source[..of_source.len().min(MAX_HITS_SHOWN)];
            for hit in ties.iter().filter(|hit| !holds(listed, hit)) {
                println!(
                    "    tie {:>6.2}%  span {:>4}  {}  {}  (below the listed hits)",
                    hit.identity,
                    hit.ref_span(),
                    hit.accession,
                    hit.description
                );
            }
        }
    }
}

/// Hits per source that [`print_read_hits`] lists.
const MAX_HITS_SHOWN: usize = 8;

fn names(call: &[Taxon]) -> Vec<String> {
    call.iter().map(Taxon::name).collect()
}

#[test]
fn lab_call_reads_group_names() {
    let mac = lab_call("Mycobacterium avium - Komplex").unwrap();
    assert_eq!(call_name(&mac), "M. avium complex (MAC)");
    let mtbc = lab_call("Mycobacterium tuberculosis-Komplex").unwrap();
    assert_eq!(call_name(&mtbc), "M. tuberculosis complex");
    let kansasii = lab_call("Mycobacterium kansasii-Komplex").unwrap();
    assert_eq!(call_name(&kansasii), "M. kansasii complex");
    let abscessus = lab_call("Mycobacterium chelonae/abscessus-Komplex").unwrap();
    assert_eq!(call_name(&abscessus), "M. chelonae/abscessus complex");
    let fortuitum = lab_call("Mycobacterium fortuitum-Gruppe").unwrap();
    assert_eq!(call_name(&fortuitum), "M. fortuitum complex");
    let gordonae = lab_call("Mycobacterium gordonae Komplex").unwrap();
    assert_eq!(call_name(&gordonae), "M. gordonae complex");
    assert_eq!(
        lab_call("Mycobacterium gordonae/paragordonae").map(|c| names(&c)),
        Some(vec![
            "Mycobacterium gordonae".to_string(),
            "Mycobacterium paragordonae".to_string()
        ])
    );
    assert_eq!(
        names(&lab_call("Mycobacterium terrae - Komplex").unwrap()),
        ["Mycobacterium sp."]
    );
}

#[test]
fn lab_call_reads_species_names() {
    assert_eq!(
        names(&lab_call("Mycobacterium persicum (früher M. kansasii)").unwrap()),
        ["Mycobacterium persicum"]
    );
    assert_eq!(
        names(&lab_call("Mycobacterium kansasii / gastri").unwrap()),
        ["Mycobacterium gastri", "Mycobacterium kansasii"]
    );
    // NCBI demoted the complex members to variants of M. tuberculosis, so the lab's former
    // species names land on the complex (the app widens every MTBC read to it anyway).
    assert_eq!(
        names(&lab_call("Mycobacterium bovis BCG").unwrap()),
        ["Mycobacterium tuberculosis subsp. bovis"]
    );
    assert_eq!(
        names(&lab_call("Mycobacterium chimaera").unwrap()),
        ["Mycobacterium intracellulare subsp. chimaera"]
    );
    assert_eq!(
        names(&lab_call("Mycobacterium abscessus subsp. massiliense").unwrap()),
        ["Mycobacterium abscessus subsp. massiliense"]
    );
    for genus in [
        "Mycobacterium sp.",
        "Mycobacterium sp. (nicht-tuberkulös)",
        "Nichttuberkulöse Mykobakterien nachgewiesen",
    ] {
        assert_eq!(
            names(&lab_call(genus).unwrap()),
            ["Mycobacterium sp."],
            "{genus}"
        );
    }
}

#[test]
fn lab_call_compares_specificity() {
    let lab = lab_call("Mycobacterium intracellulare").unwrap();
    let app = parse_call("Mycobacterium intracellulare subsp. chimaera").unwrap();
    assert_eq!(compare(&app, &lab), Outcome::AppMoreSpecific);
    // The complex is differentiated outside the app, so this counts as correct.
    let app = parse_call("M. tuberculosis complex").unwrap();
    for keim in [
        "Mycobacterium tuberculosis",
        "Mycobacterium bovis BCG",
        "Mycobacterium africanum",
        "Mycobacterium microti",
    ] {
        let lab = lab_call(keim).unwrap();
        assert_eq!(
            compare(&app, &lab),
            Outcome::MtbcNotDifferentiated,
            "{keim}"
        );
        assert!(compare(&app, &lab).is_concordant(), "{keim}");
    }
    let lab = lab_call("Mycobacterium tuberculosis-Komplex").unwrap();
    assert_eq!(compare(&app, &lab), Outcome::Match);
    let lab = lab_call("Mycobacterium avium - Komplex").unwrap();
    let app = parse_call("Mycobacterium avium").unwrap();
    assert_eq!(compare(&app, &lab), Outcome::AppMoreSpecific);
    let lab = lab_call("Mycobacterium avium").unwrap();
    assert_eq!(compare(&lab, &lab), Outcome::Match);
    let app = parse_call("Mycobacterium gordonae").unwrap();
    assert_eq!(compare(&app, &lab), Outcome::Mismatch);
}

#[test]
fn lab_calls_with_a_complex_member() {
    // The lab lists both organisms of the contaminated resistance culture.
    let mut lab = lab_call("Mycobacterium tuberculosis").unwrap();
    lab.extend(lab_call("Mycobacterium intracellulare").unwrap());
    assert!(has_mtbc(&normalized(lab)));
    assert!(has_mtbc(&lab_call("Mycobacterium bovis BCG").unwrap()));
    assert!(!has_mtbc(
        &lab_call("Mycobacterium avium - Komplex").unwrap()
    ));
    assert!(Outcome::MtbcContaminated.is_concordant());
}
