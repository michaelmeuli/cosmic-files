//! Reference sequences of the Sanger amplicons (cosmic-seq `scripts/03_reference_amplicons.py`):
//! in-silico PCR of every primer pair on the GTDB species representatives plus
//! `extra_genomes.tsv`.
//!
//! For each genome and primer pair every product with at most [`Settings::max_mismatches`]
//! substitutions per primer and at most [`Settings::max_product`] bp is found; of these the
//! products with the fewest mismatches are kept ([`insilico::best`]). Amplicons with
//! `fallback=homology` give a genome without a primer product the region homologous to the H37Rv
//! product instead ([`homology`](crate::homology)). Identical sequences of one genome are merged into one record
//! with a `copies` count.
//!
//! Outputs ([`Tables`]): `fasta/<amplicon>.fasta` (one record per distinct sequence of a genome,
//! `>accession|amplicon|n species [length=.. mismatches=f+r copies=..( method=homology)]`),
//! `amplicons.tsv` (one row per record), `coverage.tsv` (per amplicon) and `missing_genomes.tsv`.
//! Finished genomes are cached, one JSON line each, so an interrupted run resumes.

#![allow(clippy::implicit_hasher)] // The maps are built here, with the std hasher.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use ordermap::OrderMap;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::fasta::{read_fasta, wrap80};
use crate::homology::homology_products;
use crate::insilico::{
    self, MAX_MISMATCHES, MAX_PRODUCT, Product, encode_bytes, primer_sites, products,
};
use crate::tsv::{render, write_atomic};
use crate::{Amplicon, Error, Fallback, Genome, Primer, Result};

/// Bump when [`homology`](crate::homology) changes its results: cached genomes are then redone.
pub const HOMOLOGY_VERSION: u32 = 1;
/// Bump when the cached records change their meaning or format.
pub const CACHE_VERSION: u32 = 1;
/// *M. tuberculosis* H37Rv, whose products are the templates of the homology fallback.
pub const H37RV_ACCESSION: &str = "GCF_000195955.2";
pub const MYCOBACTERIUM: &str = "Mycobacterium";

pub const AMPLICONS_HEADER: [&str; 14] = [
    "amplicon",
    "accession",
    "genus",
    "species",
    "record",
    "length",
    "mismatches_forward",
    "mismatches_reverse",
    "copies",
    "contig",
    "start",
    "end",
    "strand",
    "method",
];
pub const COVERAGE_HEADER: [&str; 14] = [
    "amplicon",
    "target",
    "scope",
    "documented_bp",
    "genomes",
    "genomes_with_product",
    "mycobacterium_genomes",
    "mycobacterium_with_product",
    "with_product_no_mismatch",
    "with_product_homology",
    "distinct_sequences",
    "min_bp",
    "median_bp",
    "max_bp",
];
pub const MISSING_HEADER: [&str; 3] = ["accession", "genus", "species"];

/// Search limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Substitutions allowed per primer.
    pub max_mismatches: usize,
    /// Longest product (bp).
    pub max_product: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_mismatches: MAX_MISMATCHES,
            max_product: MAX_PRODUCT,
        }
    }
}

/// One distinct product sequence of a genome (a line of the cache, a row of `amplicons.tsv`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub amplicon: String,
    pub length: usize,
    pub mismatches_forward: usize,
    pub mismatches_reverse: usize,
    pub copies: usize,
    pub contig: String,
    /// 1-based.
    pub start: usize,
    /// 1-based, inclusive.
    pub end: usize,
    pub strand: String,
    pub method: String,
    pub sequence: String,
}

/// Best products of one genome per amplicon (in the order of `amplicons`). Each primer is
/// searched once per contig, in both orientations. `templates` ({amplicon: H37Rv product})
/// turns on the homology fallback for amplicons with `fallback=homology`.
#[must_use]
pub fn genome_products(
    contigs: &[(String, Vec<u8>)],
    primers: &OrderMap<String, Primer>,
    amplicons: &[&Amplicon],
    settings: Settings,
    templates: &HashMap<String, String>,
) -> Vec<Vec<Product>> {
    let used: BTreeSet<&str> = amplicons
        .iter()
        .flat_map(|a| [a.forward.as_str(), a.reverse.as_str()])
        .collect();
    let mut found: Vec<Vec<Product>> = vec![Vec::new(); amplicons.len()];
    for (contig, seq) in contigs {
        let codes = encode_bytes(seq);
        let sites: HashMap<&str, insilico::Sites> = used
            .iter()
            .map(|&name| {
                (
                    name,
                    primer_sites(&codes, &primers[name].sequence, settings.max_mismatches),
                )
            })
            .collect();
        for (amplicon, products_of) in amplicons.iter().zip(found.iter_mut()) {
            products_of.extend(products(
                contig,
                seq,
                &sites[amplicon.forward.as_str()],
                &sites[amplicon.reverse.as_str()],
                settings.max_product,
            ));
        }
    }
    let mut result: Vec<Vec<Product>> = found.into_iter().map(insilico::best).collect();
    for (amplicon, best) in amplicons.iter().zip(result.iter_mut()) {
        if best.is_empty()
            && amplicon.fallback == Fallback::Homology
            && let Some(template) = templates.get(&amplicon.name)
        {
            *best = homology_products(
                contigs,
                template,
                &primers[&amplicon.forward].sequence,
                &primers[&amplicon.reverse].sequence,
            );
        }
    }
    result
}

/// {amplicon: H37Rv product} of the amplicons with a homology fallback: the product first by
/// (contig, start).
///
/// # Errors
///
/// A fallback amplicon without a product on H37Rv.
pub fn h37rv_templates(
    contigs: &[(String, Vec<u8>)],
    primers: &OrderMap<String, Primer>,
    amplicons: &OrderMap<String, Amplicon>,
    settings: Settings,
) -> Result<HashMap<String, String>> {
    let wanted: Vec<&Amplicon> = amplicons
        .values()
        .filter(|a| a.fallback == Fallback::Homology)
        .collect();
    let found = genome_products(contigs, primers, &wanted, settings, &HashMap::new());
    let mut templates = HashMap::new();
    for (amplicon, products) in wanted.iter().zip(found) {
        let first = products
            .iter()
            .min_by(|a, b| (&a.contig, a.start).cmp(&(&b.contig, b.start)))
            .ok_or_else(|| {
                Error::Amplicons(format!(
                    "amplicon {} has fallback=homology but no product on H37Rv",
                    amplicon.name
                ))
            })?;
        templates.insert(amplicon.name.clone(), first.sequence.clone());
    }
    Ok(templates)
}

/// Distinct best products of one genome: per amplicon, sorted by (contig, start); identical
/// sequences are merged and counted.
#[must_use]
pub fn genome_records(
    contigs: &[(String, Vec<u8>)],
    primers: &OrderMap<String, Primer>,
    amplicons: &OrderMap<String, Amplicon>,
    settings: Settings,
    templates: &HashMap<String, String>,
) -> Vec<Record> {
    let list: Vec<&Amplicon> = amplicons.values().collect();
    let mut records = Vec::new();
    for (amplicon, mut found) in list.iter().zip(genome_products(
        contigs, primers, &list, settings, templates,
    )) {
        found.sort_by(|a, b| (&a.contig, a.start).cmp(&(&b.contig, b.start)));
        let mut merged: OrderMap<String, Record> = OrderMap::new();
        for product in found {
            if let Some(record) = merged.get_mut(&product.sequence) {
                record.copies += 1;
                continue;
            }
            merged.insert(
                product.sequence.clone(),
                Record {
                    amplicon: amplicon.name.clone(),
                    length: product.length(),
                    mismatches_forward: product.mismatches_forward,
                    mismatches_reverse: product.mismatches_reverse,
                    copies: 1,
                    contig: product.contig.clone(),
                    start: product.start + 1,
                    end: product.end,
                    strand: product.strand.as_str().to_owned(),
                    method: product.method.as_str().to_owned(),
                    sequence: product.sequence,
                },
            );
        }
        records.extend(merged.into_values());
    }
    records
}

/// Changes whenever a primer sequence, a pairing, a fallback, a template or a search limit
/// changes: cached genomes are then redone. FNV-1a (64 bit) of a JSON description.
#[must_use]
pub fn settings_key(
    primers: &OrderMap<String, Primer>,
    amplicons: &OrderMap<String, Amplicon>,
    settings: Settings,
    templates: &HashMap<String, String>,
) -> String {
    let rows: Vec<serde_json::Value> = amplicons
        .values()
        .map(|a| {
            serde_json::json!([
                a.name,
                primers[&a.forward].sequence,
                primers[&a.reverse].sequence,
                if a.fallback == Fallback::Homology {
                    "homology"
                } else {
                    ""
                },
                templates.get(&a.name).map_or("", String::as_str),
            ])
        })
        .collect();
    let text = serde_json::json!([
        rows,
        settings.max_mismatches,
        settings.max_product,
        HOMOLOGY_VERSION,
        CACHE_VERSION
    ])
    .to_string();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

#[derive(Serialize, Deserialize)]
struct CacheLine {
    key: String,
    accession: String,
    records: Vec<Record>,
}

/// The cached records of `path` written with `key` (later lines win); lines of other keys and
/// lines cut off by a killed run are skipped. Empty if the file doesn't exist.
///
/// # Errors
///
/// The file exists but can't be read.
pub fn load_cache(path: &Path, key: &str) -> Result<HashMap<String, Vec<Record>>> {
    let mut cache = HashMap::new();
    if !path.is_file() {
        return Ok(cache);
    }
    let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })?;
    for line in text.lines() {
        if let Ok(entry) = serde_json::from_str::<CacheLine>(line)
            && entry.key == key
        {
            cache.insert(entry.accession, entry.records);
        }
    }
    Ok(cache)
}

/// Where genome FASTAs come from.
pub trait GenomeSource: Sync {
    /// The genome FASTA of `accession`; `Ok(None)` if the genome is not available.
    ///
    /// # Errors
    ///
    /// The genome could not be fetched (network, I/O); a later run may succeed.
    fn fasta(&self, accession: &str) -> Result<Option<Vec<u8>>>;
}

/// Genomes in an NCBI datasets directory: `<dir>/<accession>/*_genomic.fna` (the first by name),
/// as cosmic-seq read them.
pub struct LocalGenomes(pub PathBuf);

impl GenomeSource for LocalGenomes {
    fn fasta(&self, accession: &str) -> Result<Option<Vec<u8>>> {
        let dir = self.0.join(accession);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Ok(None);
        };
        let mut names: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .is_some_and(|n| n.to_string_lossy().ends_with("_genomic.fna"))
            })
            .collect();
        names.sort();
        let Some(path) = names.first() else {
            return Ok(None);
        };
        std::fs::read(path).map(Some).map_err(|source| Error::Io {
            path: path.clone(),
            source,
        })
    }
}

/// What to run.
pub struct Run<'a> {
    pub primers: &'a OrderMap<String, Primer>,
    pub amplicons: &'a OrderMap<String, Amplicon>,
    /// In output order (representatives, then extra genomes).
    pub genomes: &'a [Genome],
    pub settings: Settings,
    /// JSON-lines cache of finished genomes (none: no cache).
    pub cache: Option<PathBuf>,
    /// Ignore and overwrite the cache.
    pub fresh: bool,
    /// Accessions not to fetch (they count as missing).
    pub skip: HashSet<String>,
    /// Threads (none: one per core).
    pub jobs: Option<usize>,
}

/// A genome without records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Missing {
    pub genome: Genome,
    pub reason: String,
    /// `true` if the genome is not available (skipped, or NCBI has no FASTA for it); `false`
    /// if fetching it failed and a later run may succeed.
    pub unavailable: bool,
}

/// Result of a [`run`].
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// Records of every genome with a FASTA, by accession.
    pub records: HashMap<String, Vec<Record>>,
    pub missing: Vec<Missing>,
    pub cached: usize,
    pub computed: usize,
}

/// Runs the in-silico PCR on every genome of `run` not in the cache, in parallel; `log` gets
/// progress lines.
///
/// # Errors
///
/// H37Rv is not available or lacks a product of a fallback amplicon, the cache can't be read or
/// written, or the thread pool can't be built.
pub fn run(
    run: &Run<'_>,
    source: &dyn GenomeSource,
    log: &(dyn Fn(String) + Sync),
) -> Result<Outcome> {
    let h37rv = source.fasta(H37RV_ACCESSION)?.ok_or_else(|| {
        Error::Amplicons(format!(
            "no H37Rv genome ({H37RV_ACCESSION}), needed for the homology fallback"
        ))
    })?;
    let templates = h37rv_templates(
        &read_fasta(&h37rv),
        run.primers,
        run.amplicons,
        run.settings,
    )?;
    drop(h37rv);
    let key = settings_key(run.primers, run.amplicons, run.settings, &templates);
    let mut outcome = Outcome::default();
    if let Some(path) = &run.cache
        && !run.fresh
    {
        outcome.records = load_cache(path, &key)?;
    }
    let mut todo: Vec<&Genome> = Vec::new();
    for genome in run.genomes {
        if outcome.records.contains_key(&genome.accession) {
            outcome.cached += 1;
        } else if run.skip.contains(&genome.accession) {
            outcome.missing.push(Missing {
                genome: genome.clone(),
                reason: "listed in unavailable_accessions.txt".to_owned(),
                unavailable: true,
            });
        } else {
            todo.push(genome);
        }
    }
    // Only the genomes of this run count.
    let wanted: HashSet<&str> = run.genomes.iter().map(|g| g.accession.as_str()).collect();
    outcome
        .records
        .retain(|acc, _| wanted.contains(acc.as_str()));
    log(format!(
        "{} genomes, {} cached, {} skipped, {} to do",
        run.genomes.len(),
        outcome.cached,
        outcome.missing.len(),
        todo.len()
    ));

    let worker = Worker {
        run,
        source,
        templates: &templates,
        key: &key,
        cache: open_cache(run)?,
    };
    let done = AtomicUsize::new(0);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(run.jobs.unwrap_or(0))
        .build()
        .map_err(|e| Error::Amplicons(format!("thread pool: {e}")))?;
    let results: Vec<Result<std::result::Result<Vec<Record>, Missing>>> = pool.install(|| {
        todo.par_iter()
            .map(|genome| {
                let result = worker.genome(genome);
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                if n.is_multiple_of(50) || n == todo.len() {
                    log(format!("  {n}/{} genomes", todo.len()));
                }
                result
            })
            .collect()
    });
    for (genome, result) in todo.iter().zip(results) {
        match result? {
            Ok(records) => {
                outcome.computed += 1;
                outcome.records.insert(genome.accession.clone(), records);
            }
            Err(missing) => outcome.missing.push(missing),
        }
    }
    // Missing genomes in genome order, as cosmic-seq lists them.
    let order: HashMap<&str, usize> = run
        .genomes
        .iter()
        .enumerate()
        .map(|(i, g)| (g.accession.as_str(), i))
        .collect();
    outcome
        .missing
        .sort_by_key(|m| order.get(m.genome.accession.as_str()).copied());
    Ok(outcome)
}

/// The cache file of `run`, opened for appending (truncated with `fresh`).
fn open_cache(run: &Run<'_>) -> Result<Option<(PathBuf, Mutex<std::fs::File>)>> {
    let Some(path) = &run.cache else {
        return Ok(None);
    };
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|source| Error::Io {
            path: dir.to_owned(),
            source,
        })?;
    }
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(!run.fresh)
        .truncate(run.fresh)
        .open(path)
        .map_err(|source| Error::Io {
            path: path.clone(),
            source,
        })?;
    Ok(Some((path.clone(), Mutex::new(file))))
}

/// What every genome of a [`run`] shares.
struct Worker<'a> {
    run: &'a Run<'a>,
    source: &'a dyn GenomeSource,
    templates: &'a HashMap<String, String>,
    key: &'a str,
    cache: Option<(PathBuf, Mutex<std::fs::File>)>,
}

impl Worker<'_> {
    /// Records of one genome (written to the cache), or why it has none. `Err` only if the
    /// cache can't be written.
    fn genome(&self, genome: &Genome) -> Result<std::result::Result<Vec<Record>, Missing>> {
        let fasta = match self.source.fasta(&genome.accession) {
            Ok(Some(fasta)) => fasta,
            Ok(None) => {
                return Ok(Err(Missing {
                    genome: genome.clone(),
                    reason: "NCBI has no genome FASTA for it".to_owned(),
                    unavailable: true,
                }));
            }
            Err(error) => {
                return Ok(Err(Missing {
                    genome: genome.clone(),
                    reason: error.to_string(),
                    unavailable: false,
                }));
            }
        };
        let contigs = read_fasta(&fasta);
        drop(fasta);
        let records = genome_records(
            &contigs,
            self.run.primers,
            self.run.amplicons,
            self.run.settings,
            self.templates,
        );
        if let Some((path, file)) = &self.cache {
            let line = serde_json::to_string(&CacheLine {
                key: self.key.to_owned(),
                accession: genome.accession.clone(),
                records: records.clone(),
            })
            .map_err(|source| Error::Json {
                origin: path.display().to_string(),
                source,
            })?;
            let mut file = file.lock().unwrap_or_else(PoisonError::into_inner);
            writeln!(file, "{line}")
                .and_then(|()| file.flush())
                .map_err(|source| Error::Io {
                    path: path.clone(),
                    source,
                })?;
        }
        Ok(Ok(records))
    }
}

/// The output files of the step.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tables {
    /// (`<amplicon>.fasta`, text) of every amplicon with at least one record.
    pub fastas: Vec<(String, String)>,
    pub amplicons_tsv: String,
    pub coverage_tsv: String,
    pub missing_tsv: String,
    pub n_records: usize,
}

/// Builds the outputs from the records of `genomes` (in their order); genomes without records
/// in `records` count as missing and are listed in `missing` (in that order).
#[must_use]
pub fn tables(
    amplicons: &OrderMap<String, Amplicon>,
    genomes: &[Genome],
    records: &HashMap<String, Vec<Record>>,
    missing: &[Genome],
) -> Tables {
    let mut by_amplicon: OrderMap<&str, Vec<(&Genome, &Record)>> =
        amplicons.keys().map(|n| (n.as_str(), Vec::new())).collect();
    for genome in genomes {
        for record in records.get(&genome.accession).into_iter().flatten() {
            if let Some(rows) = by_amplicon.get_mut(record.amplicon.as_str()) {
                rows.push((genome, record));
            }
        }
    }
    let available = genomes
        .iter()
        .filter(|g| records.contains_key(&g.accession))
        .count();
    let n_myco = genomes
        .iter()
        .filter(|g| g.genus == MYCOBACTERIUM && records.contains_key(&g.accession))
        .count();
    let mut out = Tables::default();
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    let mut coverage_rows: Vec<Vec<String>> = Vec::new();
    for (name, amplicon) in amplicons {
        let rows = &by_amplicon[name.as_str()];
        if !rows.is_empty() {
            let mut fasta = String::new();
            let mut counter: HashMap<&str, usize> = HashMap::new();
            for &(genome, record) in rows {
                let acc = genome.accession.as_str();
                let n = counter.entry(acc).or_default();
                *n += 1;
                let record_id = format!("{acc}|{name}|{n}");
                let method = if record.method == "pcr" {
                    String::new()
                } else {
                    format!(" method={}", record.method)
                };
                let _ = writeln!(
                    fasta,
                    ">{record_id} {} [length={} mismatches={}+{} copies={}{method}]",
                    genome.species,
                    record.length,
                    record.mismatches_forward,
                    record.mismatches_reverse,
                    record.copies
                );
                fasta.push_str(&wrap80(&record.sequence));
                table_rows.push(vec![
                    name.clone(),
                    acc.to_owned(),
                    genome.genus.clone(),
                    genome.species.clone(),
                    record_id,
                    record.length.to_string(),
                    record.mismatches_forward.to_string(),
                    record.mismatches_reverse.to_string(),
                    record.copies.to_string(),
                    record.contig.clone(),
                    record.start.to_string(),
                    record.end.to_string(),
                    record.strand.clone(),
                    record.method.clone(),
                ]);
            }
            out.fastas.push((format!("{name}.fasta"), fasta));
        }
        out.n_records += rows.len();
        coverage_rows.push(coverage_row(name, amplicon, rows, available, n_myco));
    }
    out.amplicons_tsv = render(&AMPLICONS_HEADER, &table_rows);
    out.coverage_tsv = render(&COVERAGE_HEADER, &coverage_rows);
    let missing_rows: Vec<Vec<&str>> = missing
        .iter()
        .map(|g| vec![g.accession.as_str(), g.genus.as_str(), g.species.as_str()])
        .collect();
    out.missing_tsv = render(&MISSING_HEADER, &missing_rows);
    out
}

/// The `coverage.tsv` row of one amplicon: `available` and `n_myco` count the genomes with
/// records (all, *Mycobacterium*).
fn coverage_row(
    name: &str,
    amplicon: &Amplicon,
    rows: &[(&Genome, &Record)],
    available: usize,
    n_myco: usize,
) -> Vec<String> {
    let mut lengths: Vec<usize> = rows.iter().map(|(_, r)| r.length).collect();
    lengths.sort_unstable();
    let accessions = |keep: &dyn Fn(&Genome, &Record) -> bool| {
        rows.iter()
            .filter(|(g, r)| keep(g, r))
            .map(|(g, _)| g.accession.as_str())
            .collect::<HashSet<&str>>()
            .len()
    };
    let with_product = accessions(&|_, _| true);
    let myco_with_product = accessions(&|g, _| g.genus == MYCOBACTERIUM);
    let perfect = accessions(&|_, r| {
        r.method == "pcr" && r.mismatches_forward == 0 && r.mismatches_reverse == 0
    });
    let homology = accessions(&|_, r| r.method == "homology");
    let distinct: HashSet<&str> = rows.iter().map(|(_, r)| r.sequence.as_str()).collect();
    let length_at = |i: Option<usize>| {
        i.and_then(|i| lengths.get(i))
            .map(ToString::to_string)
            .unwrap_or_default()
    };
    vec![
        name.to_owned(),
        amplicon.target.clone(),
        amplicon.scope.clone(),
        amplicon
            .documented_bp
            .filter(|&bp| bp != 0)
            .map(|bp| bp.to_string())
            .unwrap_or_default(),
        available.to_string(),
        with_product.to_string(),
        n_myco.to_string(),
        myco_with_product.to_string(),
        perfect.to_string(),
        homology.to_string(),
        distinct.len().to_string(),
        length_at(Some(0)),
        length_at(Some(lengths.len() / 2)),
        length_at(lengths.len().checked_sub(1)),
    ]
}

impl Tables {
    /// Writes the outputs to `dir`: `fasta/` (old FASTAs removed first), `amplicons.tsv`,
    /// `coverage.tsv`, `missing_genomes.tsv`.
    ///
    /// # Errors
    ///
    /// A file can't be written or an old FASTA removed.
    pub fn write(&self, dir: &Path) -> Result<()> {
        let fasta_dir = dir.join("fasta");
        let io = |path: &Path| {
            let path = path.to_owned();
            move |source| Error::Io { path, source }
        };
        std::fs::create_dir_all(&fasta_dir).map_err(io(&fasta_dir))?;
        for entry in std::fs::read_dir(&fasta_dir).map_err(io(&fasta_dir))? {
            let path = entry.map_err(io(&fasta_dir))?.path();
            if path.extension().is_some_and(|e| e == "fasta") {
                std::fs::remove_file(&path).map_err(io(&path))?;
            }
        }
        for (name, text) in &self.fastas {
            write_atomic(&fasta_dir.join(name), text)?;
        }
        write_atomic(&dir.join("amplicons.tsv"), &self.amplicons_tsv)?;
        write_atomic(&dir.join("coverage.tsv"), &self.coverage_tsv)?;
        write_atomic(&dir.join("missing_genomes.tsv"), &self.missing_tsv)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tables::{parse_amplicons, parse_primers};

    const EXACT: Settings = Settings {
        max_mismatches: 0,
        max_product: MAX_PRODUCT,
    };

    const PRIMERS: &str = "primer\ttarget\tscope\tdirection\tsequence\trole\tprotocol\tsource_file
F1\tt\ts\tforward\tAAACGG\tr\tp\tf
R1\tt\ts\treverse\tTTTGCC\tr\tp\tf
";
    const AMPLICONS: &str = "amplicon\ttarget\tscope\tforward\treverse\tdocumented_bp\tuse\tsequenced_with\tprotocol\tfallback
amp\ttarget\tscope\tF1\tR1\t20\tu\tF1\tp\t
";

    fn tables_in() -> (OrderMap<String, Primer>, OrderMap<String, Amplicon>) {
        let primers = parse_primers("p", PRIMERS).unwrap();
        let amplicons = parse_amplicons("a", AMPLICONS, &primers).unwrap();
        (primers, amplicons)
    }

    #[test]
    fn copies_are_merged_per_genome() {
        let (primers, amplicons) = tables_in();
        // Product AAACGG ACGTACGT GGCAAA (reverse binds as GGCAAA). Contig b has it twice, once on
        // the minus strand, and a variant with one mismatch under R that loses to the exact ones.
        let product = "AAACGGACGTACGTGGCAAA";
        let variant = "AAACGGACGTACGTGGCAAT";
        let minus = crate::iupac::revcomp(product);
        let contigs = vec![
            (
                "b".to_owned(),
                format!("tt{product}tt{minus}tt").into_bytes(),
            ),
            ("a".to_owned(), format!("cc{variant}cc").into_bytes()),
        ];
        let records = genome_records(&contigs, &primers, &amplicons, EXACT, &HashMap::new());
        assert_eq!(records.len(), 1);
        let r = &records[0];
        assert_eq!(
            (r.contig.as_str(), r.start, r.end, r.copies),
            ("b", 3, 22, 2)
        );
        assert_eq!((r.strand.as_str(), r.method.as_str()), ("+", "pcr"));
        assert_eq!(r.sequence, product);
    }

    #[test]
    fn records_sorted_by_contig_name() {
        let (primers, amplicons) = tables_in();
        let product = "AAACGGACGTACGTGGCAAA";
        let other = "AAACGGTTTTTTTTGGCAAA";
        let contigs = vec![
            ("z".to_owned(), format!("tt{product}").into_bytes()),
            ("a".to_owned(), format!("tt{other}").into_bytes()),
        ];
        let records = genome_records(&contigs, &primers, &amplicons, EXACT, &HashMap::new());
        assert_eq!(
            records
                .iter()
                .map(|r| r.contig.as_str())
                .collect::<Vec<_>>(),
            ["a", "z"]
        );
    }

    fn genome(acc: &str, genus: &str) -> Genome {
        Genome {
            accession: acc.to_owned(),
            genus: genus.to_owned(),
            species: format!("{genus} sp{acc}"),
        }
    }

    fn record(seq: &str, method: &str, mm: usize) -> Record {
        Record {
            amplicon: "amp".to_owned(),
            length: seq.len(),
            mismatches_forward: mm,
            mismatches_reverse: 0,
            copies: 1,
            contig: "c".to_owned(),
            start: 1,
            end: seq.len(),
            strand: "+".to_owned(),
            method: method.to_owned(),
            sequence: seq.to_owned(),
        }
    }

    #[test]
    fn writes_tables() {
        let (_, amplicons) = tables_in();
        let genomes = vec![
            genome("G1", "Mycobacterium"),
            genome("G2", "Nocardia"),
            genome("G3", "Mycobacterium"),
        ];
        let mut records = HashMap::new();
        records.insert(
            "G1".to_owned(),
            vec![record("ACGT", "pcr", 0), record("ACGTT", "pcr", 0)],
        );
        records.insert(
            "G2".to_owned(),
            vec![record(&"A".repeat(85), "homology", 2)],
        );
        let tables = tables(&amplicons, &genomes, &records, &[genomes[2].clone()]);
        let fasta = &tables.fastas[0];
        assert_eq!(fasta.0, "amp.fasta");
        assert!(fasta.1.starts_with(
            ">G1|amp|1 Mycobacterium spG1 [length=4 mismatches=0+0 copies=1]\nACGT\n>G1|amp|2 "
        ));
        assert!(fasta.1.contains(
            ">G2|amp|1 Nocardia spG2 [length=85 mismatches=2+0 copies=1 method=homology]\n"
        ));
        assert_eq!(tables.n_records, 3);
        assert_eq!(
            tables.coverage_tsv.lines().nth(1).unwrap(),
            "amp\ttarget\tscope\t20\t2\t2\t1\t1\t1\t1\t3\t4\t5\t85"
        );
        assert_eq!(
            tables.missing_tsv,
            "accession\tgenus\tspecies\nG3\tMycobacterium\tMycobacterium spG3\n"
        );
        assert_eq!(
            tables.amplicons_tsv.lines().nth(1).unwrap(),
            "amp\tG1\tMycobacterium\tMycobacterium spG1\tG1|amp|1\t4\t0\t0\t1\tc\t1\t4\t+\tpcr"
        );
    }

    #[test]
    fn empty_amplicon_has_empty_lengths() {
        let (_, amplicons) = tables_in();
        let genomes = vec![genome("G1", "Mycobacterium")];
        let mut records = HashMap::new();
        records.insert("G1".to_owned(), Vec::new());
        let tables = tables(&amplicons, &genomes, &records, &[]);
        assert!(tables.fastas.is_empty());
        assert_eq!(
            tables.coverage_tsv.lines().nth(1).unwrap(),
            "amp\ttarget\tscope\t20\t1\t0\t1\t0\t0\t0\t0\t\t\t"
        );
    }

    #[test]
    fn cache_round_trip_skips_other_keys_and_broken_lines() {
        let dir = std::env::temp_dir().join(format!("cosmic-refs-cache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cache.jsonl");
        let line = |key: &str, acc: &str, seq: &str| {
            serde_json::to_string(&CacheLine {
                key: key.to_owned(),
                accession: acc.to_owned(),
                records: vec![record(seq, "pcr", 0)],
            })
            .unwrap()
        };
        let text = format!(
            "{}\n{}\n{}\n{{\"key\": \"k1\", \"acc\n",
            line("k1", "A", "AC"),
            line("k2", "B", "GG"),
            line("k1", "A", "TT")
        );
        std::fs::write(&path, text).unwrap();
        let cache = load_cache(&path, "k1").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(cache.len(), 1);
        assert_eq!(cache["A"][0].sequence, "TT");
    }

    #[test]
    fn key_depends_on_primers_and_limits() {
        let (primers, amplicons) = tables_in();
        let templates = HashMap::new();
        let base = settings_key(&primers, &amplicons, Settings::default(), &templates);
        assert_eq!(
            base,
            settings_key(&primers, &amplicons, Settings::default(), &templates)
        );
        let wider = Settings {
            max_mismatches: 4,
            ..Settings::default()
        };
        assert_ne!(base, settings_key(&primers, &amplicons, wider, &templates));
        let mut other = primers.clone();
        other.get_mut("F1").unwrap().sequence = "AAACGT".to_owned();
        assert_ne!(
            base,
            settings_key(&other, &amplicons, Settings::default(), &templates)
        );
    }
}
