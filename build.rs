use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs};
use xdgen::{App, Context, FluentString};

const BASE: &str = "https://eutils.ncbi.nlm.nih.gov/entrez/eutils";
const EMAIL: &str = "michael.meuli@gmail.com";

#[derive(serde::Deserialize)]
struct SequencesConfig {
    #[serde(default)]
    genome: Vec<GenomeEntry>,
    #[serde(default)]
    append: Vec<AppendEntry>,
}

#[derive(serde::Deserialize)]
struct GenomeEntry {
    accession: String,
    output: String,
    locus_tag: Option<String>,
    seq_start: Option<u64>,
    seq_stop: Option<u64>,
    // Extra bases fetched on the 5'/3' side of the gene (only meaningful with `locus_tag`,
    // since the strand needed to know which genomic direction is "upstream" comes from the
    // feature table lookup). E.g. upstream_flank captures promoter region before the start codon.
    #[serde(default)]
    upstream_flank: u64,
    #[serde(default)]
    downstream_flank: u64,
}

#[derive(serde::Deserialize)]
struct AppendEntry {
    accession: String,
    fasta: String,
    // genome-extraction fields (mirrors [[genome]] in sequences.toml)
    locus_tag: Option<String>,
    seq_start: Option<u64>,
    seq_stop: Option<u64>,
    #[serde(default)]
    upstream_flank: u64,
    #[serde(default)]
    downstream_flank: u64,
    strand: Option<u8>,
}

fn ncbi_url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for c in s.chars() {
        match c {
            ' ' => out.push_str("%20"),
            '[' => out.push_str("%5B"),
            ']' => out.push_str("%5D"),
            '/' => out.push_str("%2F"),
            ':' => out.push_str("%3A"),
            '"' => out.push_str("%22"),
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            c => out.push(c),
        }
    }
    out
}

fn ncbi_bulk_download(
    base: &str,
    email: &str,
    api_key: Option<&str>,
    query: &str,
    output: &str,
    batch: usize,
) -> Result<usize, String> {
    let ak = api_key
        .map(|k| format!("&api_key={}", k))
        .unwrap_or_default();
    let encoded = ncbi_url_encode(query);

    let search_url = format!(
        "{}/esearch.fcgi?db=nucleotide&term={}&usehistory=y&retmax=0&retmode=json&email={}{}",
        base, encoded, email, ak
    );
    let resp: serde_json::Value = ureq::get(&search_url)
        .call()
        .map_err(|e| e.to_string())?
        .into_json()
        .map_err(|e| e.to_string())?;

    let total: usize = resp["esearchresult"]["count"]
        .as_str()
        .unwrap_or("0")
        .parse()
        .unwrap_or(0);
    if total == 0 {
        return Err("no sequences found".into());
    }

    let web_env = resp["esearchresult"]["webenv"]
        .as_str()
        .ok_or("missing webenv in esearch response")?
        .to_string();
    let query_key = resp["esearchresult"]["querykey"]
        .as_str()
        .unwrap_or("1")
        .to_string();

    let delay_ms = if api_key.is_some() { 120 } else { 350 };
    let mut fasta = String::new();
    let mut retstart = 0usize;

    while retstart < total {
        let batch_size = batch.min(total - retstart);
        let fetch_url = format!(
            "{}/efetch.fcgi?db=nucleotide&WebEnv={}&query_key={}\
             &retstart={}&retmax={}&rettype=fasta&retmode=text&email={}{}",
            base, web_env, query_key, retstart, batch_size, email, ak
        );
        // A batch can fail transiently (rate limit, 5xx) or come back as an error body
        // without FASTA. Retry it; never write a partial file, because the appends below
        // would make it non-empty and it would never be downloaded again.
        let mut attempt = 0u32;
        let chunk = loop {
            attempt += 1;
            let result = ureq::get(&fetch_url)
                .call()
                .map_err(|e| e.to_string())
                .and_then(|r| r.into_string().map_err(|e| e.to_string()));
            match result {
                // efetch may return a few records less than esearch counted (suppressed
                // records), so only a body that isn't FASTA counts as a failure.
                Ok(text) if text.trim_start().starts_with('>') => break Some(text),
                // ... so the last batch can come back empty. Only there, and only once the
                // retries agree, does an empty reply end the download instead of failing it:
                // anywhere else it would cut the file short, which is what this guards against.
                Ok(text)
                    if attempt >= 5
                        && text.trim().is_empty()
                        && !fasta.is_empty()
                        && retstart + batch_size >= total =>
                {
                    println!(
                        "cargo:warning=fetch_myco: empty batch at {retstart} of {total}; \
                         ending the download of {output} there"
                    );
                    break None;
                }
                Ok(text) if attempt >= 5 => {
                    return Err(format!(
                        "batch at {retstart}: no FASTA returned ({})",
                        text.chars().take(200).collect::<String>()
                    ));
                }
                Err(e) if attempt >= 5 => return Err(format!("batch at {retstart}: {e}")),
                _ => {
                    std::thread::sleep(std::time::Duration::from_millis(1000 * u64::from(attempt)))
                }
            }
        };
        let Some(chunk) = chunk else {
            break;
        };
        fasta.push_str(&chunk);
        retstart += batch_size;
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
    }

    let n = fasta.matches('>').count();
    if let Some(parent) = std::path::Path::new(output).parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let tmp = format!("{output}.part");
    fs::write(&tmp, &fasta).map_err(|e| e.to_string())?;
    fs::rename(&tmp, output).map_err(|e| e.to_string())?;
    Ok(n)
}

fn ncbi_fetch_single(
    base: &str,
    email: &str,
    api_key: Option<&str>,
    accession: &str,
) -> Result<String, String> {
    let ak = api_key
        .map(|k| format!("&api_key={}", k))
        .unwrap_or_default();
    let url = format!(
        "{}/efetch.fcgi?db=nuccore&id={}&rettype=fasta&retmode=text&email={}{}",
        base, accession, email, ak
    );
    let text = ureq::get(&url)
        .call()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())?;
    if text.contains('>') {
        Ok(text)
    } else {
        Err(format!("no FASTA returned for {}", accession))
    }
}

// Returns (start, stop, strand) — coordinates are 1-based inclusive, strand 1=fwd 2=rev.
// Mirrors parse_feature_table() in scripts/fetch_sequences.py.
fn parse_feature_table(ft: &str, locus_tag: &str) -> Result<(u64, u64, u8), String> {
    let mut cur_start: Option<u64> = None;
    let mut cur_stop: Option<u64> = None;
    let mut cur_strand: u8 = 1;

    for line in ft.lines() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('>') {
            continue;
        }
        if !line.starts_with('\t') {
            let parts: Vec<&str> = stripped.split('\t').collect();
            if parts.len() >= 2 {
                let a: Option<u64> = parts[0].trim_start_matches(['<', '>']).parse().ok();
                let b: Option<u64> = parts[1].trim_start_matches(['<', '>']).parse().ok();
                if let (Some(a), Some(b)) = (a, b) {
                    cur_start = Some(a.min(b));
                    cur_stop = Some(a.max(b));
                    cur_strand = if a > b { 2 } else { 1 };
                } else {
                    cur_start = None;
                    cur_stop = None;
                }
            }
        } else {
            let parts: Vec<&str> = stripped.split('\t').collect();
            if parts.len() >= 2
                && parts[0] == "locus_tag"
                && parts[1] == locus_tag
                && let (Some(s), Some(e)) = (cur_start, cur_stop)
            {
                return Ok((s, e, cur_strand));
            }
        }
    }
    Err(format!(
        "locus_tag {:?} not found in feature table",
        locus_tag
    ))
}

#[allow(clippy::too_many_arguments)]
fn ncbi_fetch_genome_gene(
    base: &str,
    email: &str,
    api_key: Option<&str>,
    accession: &str,
    locus_tag: Option<&str>,
    seq_start: Option<u64>,
    seq_stop: Option<u64>,
    upstream_flank: u64,
    downstream_flank: u64,
    strand_override: Option<u8>,
) -> Result<String, String> {
    let ak = api_key
        .map(|k| format!("&api_key={}", k))
        .unwrap_or_default();
    let delay_ms = if api_key.is_some() { 120u64 } else { 350 };

    let (start, stop, strand) = if let Some(tag) = locus_tag {
        let ft_url = format!(
            "{}/efetch.fcgi?db=nuccore&id={}&rettype=ft&retmode=text&email={}{}",
            base, accession, email, ak
        );
        let ft = ureq::get(&ft_url)
            .call()
            .map_err(|e| e.to_string())?
            .into_string()
            .map_err(|e| e.to_string())?;
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
        parse_feature_table(&ft, tag)?
    } else {
        match (seq_start, seq_stop) {
            (Some(s), Some(e)) => (s, e, strand_override.unwrap_or(1u8)),
            _ => return Err("must specify locus_tag or both seq_start and seq_stop".into()),
        }
    };

    // `start`/`stop` are sorted ascending regardless of strand; for a forward-strand gene the
    // 5' end sits at `start`, so upstream extends below it. For a reverse-strand gene (strand 2,
    // i.e. the feature table listed coordinates descending) the 5' end sits at `stop`, so
    // upstream extends above it.
    let (start, stop) = if strand == 2 {
        (
            start.saturating_sub(downstream_flank),
            stop + upstream_flank,
        )
    } else {
        (
            start.saturating_sub(upstream_flank),
            stop + downstream_flank,
        )
    };

    let url = format!(
        "{}/efetch.fcgi?db=nuccore&id={}&rettype=fasta&retmode=text\
         &seq_start={}&seq_stop={}&strand={}&email={}{}",
        base, accession, start, stop, strand, email, ak
    );
    let text = ureq::get(&url)
        .call()
        .map_err(|e| e.to_string())?
        .into_string()
        .map_err(|e| e.to_string())?;
    if text.contains('>') {
        Ok(text)
    } else {
        Err(format!(
            "no FASTA returned for {}:{}-{}",
            accession, start, stop
        ))
    }
}

/// Bulk NCBI fetches: `(ncbi_query, filename)` in `res/sequences`.
const MYCO_TARGETS: &[(&str, &str)] = &[
    (
        "Mycobacteriales[Organism] AND erm(41)[Gene Name] AND 400:3000[SLEN]",
        "myco_erm41.fasta",
    ),
    // These files are committed so the reference set stays fixed; one is downloaded only
    // when it is missing or empty. Delete it to refresh it (or refetch all with
    // `just refetch-sequences`, see `delete_sequences_for_refetch`), then review the diff.
    // rpoB cap is 4500, not 3000: complete-cds type-strain records with flanks are
    // ~3.8–4.2 kb (Adékambi 2003/2006 set behind the 2573f/3337r SOP, e.g. AY859692
    // M. bolletii CIP 108541T, AY593981 M. massiliense, AY147164 M. abscessus). Above
    // 4.5 kb are genomes and contigs.
    (
        "Mycobacteriales[Organism] AND rpoB[Gene Name] AND 400:4500[SLEN] AND type_material[Filter]",
        "myco_rpob.fasta",
    ),
    (
        "Mycobacteriales[Organism] AND (hsp65[Gene Name] OR groEL2[Gene Name]) AND 400:3000[SLEN] AND type_material[Filter]",
        "myco_hsp65.fasta",
    ),
    (
        "Mycobacteriales[Organism] AND (16S[Title] OR rrs[Gene Name]) AND 1200:3500[SLEN] AND type_material[Filter]",
        "myco_rrs.fasta",
    ),
    (
        "Mycobacteriales[Organism] AND (23S ribosomal RNA[Title] OR rrl[Gene Name]) AND 1200:3500[SLEN] AND type_material[Filter]",
        "myco_rrl.fasta",
    ),
];

/// Whether an environment variable is set to anything but empty, `0` or `false`.
fn env_flag(name: &str) -> bool {
    println!("cargo:rerun-if-env-changed={name}");
    env::var(name).is_ok_and(|v| {
        let v = v.trim();
        !v.is_empty() && v != "0" && !v.eq_ignore_ascii_case("false")
    })
}

/// Stops a CI build (`CI` set, as on GitHub Actions) from fetching reference data from NCBI:
/// the committed files are the reference set, so one that is missing there means a broken
/// checkout, and a download would build and test against whatever NCBI serves today. Fetches
/// stay allowed with `REFETCH_SEQUENCES`, and in local builds.
fn guard_ncbi_fetch(what: &str) {
    if env_flag("CI") && !env_flag("REFETCH_SEQUENCES") {
        panic!(
            "fetch_myco: {what} would be fetched from NCBI, which CI builds don't do: the \
             reference files are committed (res/sequences/). Restore the file, or refetch it \
             locally (`just refetch-sequences`) and commit it with `just references-lock`."
        );
    }
}

fn fetch_myco_sequences(seq_dir: &std::path::Path, api_key: Option<&str>) {
    const BATCH: usize = 200;

    for &(query, filename) in MYCO_TARGETS {
        let path = seq_dir.join(filename);
        println!("cargo:rerun-if-changed=res/sequences/{}", filename);

        let needs_download =
            !path.exists() || path.metadata().map(|m| m.len() == 0).unwrap_or(true);

        if needs_download {
            guard_ncbi_fetch(filename);
            println!("cargo:warning=fetch_myco: downloading {}", filename);
            match ncbi_bulk_download(BASE, EMAIL, api_key, query, path.to_str().unwrap(), BATCH) {
                Ok(n) => println!(
                    "cargo:warning=fetch_myco: wrote {} sequences → {}",
                    n, filename
                ),
                // Fail the build: the appends after this step would otherwise create a
                // file holding only the appended entries, which is never downloaded again.
                Err(e) => panic!("fetch_myco: download of {filename} failed: {e}"),
            }
        }
    }
}

/// Whether `existing` (a FASTA file) already holds the record an `[[append]]` entry fetches,
/// judged by its header: `>ACC ` for a whole record, `>ACC:start-stop` / `>ACC:cstop-start`
/// (efetch's form for strand 1 / 2) for a region. Only headers count, so an accession named in
/// another record's description, or another coordinate region of the same accession, doesn't
/// skip it. A `locus_tag` entry's coordinates are only known after the feature-table lookup,
/// so any region of its accession (`>ACC:`) counts as present: two `locus_tag` appends from
/// one accession into the same FASTA would need that lookup first.
fn append_present(existing: &str, entry: &AppendEntry) -> bool {
    let acc = entry.accession.as_str();
    let prefixes: Vec<String> = match (entry.seq_start, entry.seq_stop) {
        (Some(s), Some(e)) => vec![format!(">{acc}:{s}-{e}"), format!(">{acc}:c{e}-{s}")],
        _ if entry.locus_tag.is_some() => vec![format!(">{acc}:")],
        _ => vec![format!(">{acc} ")],
    };
    existing
        .lines()
        .any(|l| prefixes.iter().any(|p| l.starts_with(p.as_str())))
}

fn fetch_sequences_from_toml(seq_dir: &std::path::Path, api_key: Option<&str>) {
    let toml_path = seq_dir.join("sequences.toml");
    println!("cargo:rerun-if-changed=res/sequences/sequences.toml");
    let toml_str = match fs::read_to_string(&toml_path) {
        Ok(s) => s,
        Err(_) => return,
    };
    let config = match toml::from_str::<SequencesConfig>(&toml_str) {
        Ok(c) => c,
        Err(e) => {
            println!("cargo:warning=fetch_myco: failed to parse sequences.toml: {e}");
            return;
        }
    };
    let delay_ms = if api_key.is_some() { 120u64 } else { 350 };
    for entry in &config.genome {
        let out_path = seq_dir.join(&entry.output);
        println!("cargo:rerun-if-changed=res/sequences/{}", entry.output);
        if out_path.exists() && out_path.metadata().map(|m| m.len() > 0).unwrap_or(false) {
            println!("cargo:warning=fetch_myco: {} exists — skip", entry.output);
            continue;
        }
        guard_ncbi_fetch(&entry.output);
        println!(
            "cargo:warning=fetch_myco: fetching genome gene → {}",
            entry.output
        );
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let is_genome = entry.locus_tag.is_some() || entry.seq_start.is_some();
        let fetch_result = if is_genome {
            ncbi_fetch_genome_gene(
                BASE,
                EMAIL,
                api_key,
                &entry.accession,
                entry.locus_tag.as_deref(),
                entry.seq_start,
                entry.seq_stop,
                entry.upstream_flank,
                entry.downstream_flank,
                None,
            )
        } else {
            ncbi_fetch_single(BASE, EMAIL, api_key, &entry.accession)
        };
        match fetch_result {
            Ok(seq) => match fs::write(&out_path, seq.as_bytes()) {
                Ok(_) => println!("cargo:warning=fetch_myco: wrote {}", entry.output),
                Err(e) => println!(
                    "cargo:warning=fetch_myco: write error for {}: {e}",
                    entry.output
                ),
            },
            Err(e) => println!(
                "cargo:warning=fetch_myco: failed to fetch {}: {e}",
                entry.output
            ),
        }
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
    }
    for entry in &config.append {
        let fasta_path = seq_dir.join(&entry.fasta);
        let existing = if fasta_path.exists() {
            fs::read_to_string(&fasta_path).unwrap_or_default()
        } else {
            String::new()
        };
        if append_present(&existing, entry) {
            println!(
                "cargo:warning=fetch_myco: {} already in {} — skip",
                entry.accession, entry.fasta
            );
            continue;
        }
        guard_ncbi_fetch(&format!("{} for {}", entry.accession, entry.fasta));
        println!(
            "cargo:warning=fetch_myco: appending {} → {}",
            entry.accession, entry.fasta
        );
        let is_genome = entry.locus_tag.is_some() || entry.seq_start.is_some();
        let fetch_result = if is_genome {
            ncbi_fetch_genome_gene(
                BASE,
                EMAIL,
                api_key,
                &entry.accession,
                entry.locus_tag.as_deref(),
                entry.seq_start,
                entry.seq_stop,
                entry.upstream_flank,
                entry.downstream_flank,
                entry.strand,
            )
        } else {
            ncbi_fetch_single(BASE, EMAIL, api_key, &entry.accession)
        };
        match fetch_result {
            Ok(seq) => match fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(&fasta_path)
            {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(seq.as_bytes()) {
                        println!(
                            "cargo:warning=fetch_myco: write error for {}: {e}",
                            entry.accession
                        );
                    } else {
                        println!("cargo:warning=fetch_myco: appended {}", entry.accession);
                    }
                }
                Err(e) => println!(
                    "cargo:warning=fetch_myco: open error for {}: {e}",
                    entry.fasta
                ),
            },
            Err(e) => println!(
                "cargo:warning=fetch_myco: failed to fetch {}: {e}",
                entry.accession
            ),
        }
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
    }
}

fn reverse_complement_bytes(seq: &[u8]) -> Vec<u8> {
    seq.iter()
        .rev()
        .map(|&b| match b.to_ascii_uppercase() {
            b'A' => b'T',
            b'T' => b'A',
            b'G' => b'C',
            b'C' => b'G',
            _ => b'N',
        })
        .collect()
}

fn load_genome_fasta(path: &std::path::Path) -> std::collections::HashMap<String, Vec<u8>> {
    let mut map = std::collections::HashMap::new();
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return map,
    };
    let mut cur_name = String::new();
    let mut cur_seq: Vec<u8> = Vec::new();
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix('>') {
            if !cur_name.is_empty() {
                map.insert(std::mem::take(&mut cur_name), std::mem::take(&mut cur_seq));
            }
            cur_name = rest.split_whitespace().next().unwrap_or("").to_string();
        } else {
            cur_seq.extend_from_slice(line.trim().as_bytes());
        }
    }
    if !cur_name.is_empty() {
        map.insert(cur_name, cur_seq);
    }
    map
}

struct GffFeature {
    seqname: String,
    ftype: String,
    start: usize,
    stop: usize,
    strand: char,
    attrs: std::collections::HashMap<String, String>,
}

fn parse_gff(path: &std::path::Path) -> Vec<GffFeature> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return vec![],
    };
    let mut features = Vec::new();
    for line in content.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.splitn(9, '\t').collect();
        if cols.len() < 9 {
            continue;
        }
        let start = match cols[3].parse::<usize>() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let stop = match cols[4].parse::<usize>() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let strand = cols[6].chars().next().unwrap_or('+');
        let mut attrs = std::collections::HashMap::new();
        for pair in cols[8].split(';') {
            if let Some((k, v)) = pair.split_once('=') {
                attrs.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        features.push(GffFeature {
            seqname: cols[0].to_string(),
            ftype: cols[2].to_string(),
            start,
            stop,
            strand,
            attrs,
        });
    }
    features
}

fn gff_feature_matches(f: &GffFeature, gene: &str) -> bool {
    let name = f.attrs.get("Name").map(String::as_str).unwrap_or("");
    let gene_kv = f.attrs.get("gene").map(String::as_str).unwrap_or("");
    let product = f.attrs.get("product").map(String::as_str).unwrap_or("");
    match gene {
        "rrs" => name == "rrs" || (f.ftype == "rRNA" && product.contains("16S ribosomal RNA")),
        "rrl" => name == "rrl" || (f.ftype == "rRNA" && product.contains("23S ribosomal RNA")),
        "rpoB" => name == "rpoB" || gene_kv == "rpoB",
        "erm" => !name.is_empty() && name.to_ascii_lowercase().contains("erm"),
        // PGAP annotates both mycobacterial GroEL paralogs identically as gene=groL /
        // product="chaperonin GroEL" — this only narrows to *candidates*; is_hsp65_paralog2()
        // below picks the standalone one (hsp65/groEL2), discarding the groES-operonic one
        // (groEL1).
        // Annotation styles in ntm-db: PGAP `gene=groL` (M. avium, marinum, …), Sanger
        // `Name=groEL2` without `gene=` (M. leprae), Ensembl `description=60 kDa chaperonin 2`
        // without name or gene (M. abscessus).
        "hsp65" => {
            if f.ftype != "gene" && f.ftype != "CDS" {
                return false;
            }
            let description = f
                .attrs
                .get("description")
                .or_else(|| f.attrs.get("Product"))
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            [name, gene_kv].iter().any(|n| {
                n.eq_ignore_ascii_case("groL")
                    || n.eq_ignore_ascii_case("groEL2")
                    || n.eq_ignore_ascii_case("hsp65")
            }) || product.to_ascii_lowercase().contains("chaperonin groel")
                || description.contains("chaperonin 2")
        }
        _ => false,
    }
}

/// `true` for a groES (cpn10) feature, whichever annotation style names it.
fn is_groes(f: &GffFeature) -> bool {
    let attr = |k: &str| f.attrs.get(k).map(String::as_str).unwrap_or("");
    let named = |n: &str| n.eq_ignore_ascii_case("groES") || n.eq_ignore_ascii_case("groS");
    named(attr("gene"))
        || named(attr("Name"))
        || attr("description").to_ascii_lowercase().contains("(groes)")
}

/// Mycobacteria carry two GroEL paralogs: groEL1, co-transcribed in an operon immediately
/// downstream/upstream of groES, and groEL2 (a.k.a. "hsp65", the gene used diagnostically for
/// mycobacterial species ID) standing alone elsewhere in the genome. PGAP gives both the same
/// gene=groL / product="chaperonin GroEL" annotation, so gff_feature_matches() alone can't tell
/// them apart — this rejects any groL candidate sitting near a groES gene on the same contig.
fn is_hsp65_paralog2(features: &[GffFeature], candidate: &GffFeature) -> bool {
    const OPERON_WINDOW: usize = 5000;
    !features.iter().any(|g| {
        g.seqname == candidate.seqname
            && is_groes(g)
            && candidate.start.abs_diff(g.start) < OPERON_WINDOW
    })
}

/// Walks `db_dir` for per-species `<Genus>_<species>/{genome.gff,genome.fasta}` pairs (the
/// layout of the vendored ntm-db submodule's `db/` directory) and appends matched gene
/// sequences into the pooled `myco_*.fasta` reference files under `seq_dir`.
fn extract_species_gff_sequences(
    seq_dir: &std::path::Path,
    db_dir: &std::path::Path,
    log_tag: &str,
) {
    use std::collections::HashSet;

    struct Target {
        gene: &'static str,
        fasta: &'static str,
    }
    let targets = [
        Target {
            gene: "erm",
            fasta: "myco_erm41.fasta",
        },
        Target {
            gene: "rpoB",
            fasta: "myco_rpob.fasta",
        },
        Target {
            gene: "hsp65",
            fasta: "myco_hsp65.fasta",
        },
        Target {
            gene: "rrs",
            fasta: "myco_rrs.fasta",
        },
        Target {
            gene: "rrl",
            fasta: "myco_rrl.fasta",
        },
    ];

    let entries = match fs::read_dir(db_dir) {
        Ok(e) => e,
        Err(_) => return,
    };

    for entry in entries.flatten() {
        let species_path = entry.path();
        if !species_path.is_dir() {
            continue;
        }
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        let species_name = dir_name.replace('_', " ");

        let gff_path = species_path.join("genome.gff");
        let fasta_path = species_path.join("genome.fasta");
        if !gff_path.exists() || !fasta_path.exists() {
            continue;
        }
        // Only for files that exist: a missing one makes Cargo rerun the script every build.
        println!(
            "cargo:rerun-if-changed={}/{}/genome.gff",
            db_dir.display(),
            dir_name
        );

        let genome = load_genome_fasta(&fasta_path);
        let features = parse_gff(&gff_path);

        for target in &targets {
            let target_path = seq_dir.join(target.fasta);
            let existing = if target_path.exists() {
                fs::read_to_string(&target_path).unwrap_or_default()
            } else {
                String::new()
            };

            let mut seen: HashSet<(String, usize, usize)> = HashSet::new();
            for feature in &features {
                if !gff_feature_matches(feature, target.gene) {
                    continue;
                }
                if target.gene == "hsp65" && !is_hsp65_paralog2(&features, feature) {
                    continue;
                }
                let coord_key = (feature.seqname.clone(), feature.start, feature.stop);
                if !seen.insert(coord_key) {
                    continue;
                }

                let coord_str = format!("{}:{}-{}", feature.seqname, feature.start, feature.stop);
                if existing.contains(&coord_str) {
                    continue;
                }

                let contig = match genome.get(&feature.seqname) {
                    Some(c) => c,
                    None => {
                        println!(
                            "cargo:warning={}: contig {} not found in {}",
                            log_tag, feature.seqname, dir_name
                        );
                        continue;
                    }
                };
                if feature.start == 0 || feature.stop > contig.len() {
                    println!(
                        "cargo:warning={}: coords out of range {} in {}",
                        log_tag, coord_str, dir_name
                    );
                    continue;
                }

                let mut seq = contig[feature.start - 1..feature.stop].to_vec();
                if feature.strand == '-' {
                    seq = reverse_complement_bytes(&seq);
                }

                let mut fasta_entry =
                    format!(">{} {} {}\n", coord_str, species_name, target.gene).into_bytes();
                for chunk in seq.chunks(70) {
                    fasta_entry.extend_from_slice(chunk);
                    fasta_entry.push(b'\n');
                }
                fasta_entry.push(b'\n');

                match fs::OpenOptions::new()
                    .append(true)
                    .create(true)
                    .open(&target_path)
                {
                    Ok(mut f) => match f.write_all(&fasta_entry) {
                        Ok(_) => println!(
                            "cargo:warning={}: {} {} → {}",
                            log_tag, species_name, target.gene, target.fasta
                        ),
                        Err(e) => {
                            println!(
                                "cargo:warning={}: write error {}: {e}",
                                log_tag, target.fasta
                            )
                        }
                    },
                    Err(e) => println!(
                        "cargo:warning={}: open error {}: {e}",
                        log_tag, target.fasta
                    ),
                }
            }
        }
    }
}

/// Species that must appear as descriptions in myco_rrl.fasta for RRL_RESISTANCE_SNPS lookups
/// to work. Keep in sync with the keys in RRL_RESISTANCE_SNPS in src/sequencing/rrl.rs.
const RRL_REQUIRED_SPECIES: &[&str] = &[
    "Mycobacterium abscessus",
    "Mycobacterium avium",
    "Mycobacterium intracellulare",
];

fn check_rrl_integrity(seq_dir: &std::path::Path) {
    let path = seq_dir.join("myco_rrl.fasta");
    let fasta = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => panic!("cannot read myco_rrl.fasta: {e}"),
    };
    // Mirror parse_multi_fasta(): description = word[1] + " " + word[2] of the header.
    // Only count ntm-db entries (accession contains ':') — those are full-gene sequences
    // whose coordinates match the variants.csv SNP positions used in call_rrl_snps.
    let ntm_descriptions: std::collections::HashSet<String> = fasta
        .lines()
        .filter(|l| l.starts_with('>'))
        .filter_map(|l| {
            let mut words = l[1..].splitn(4, ' ');
            let accession = words.next()?;
            if !accession.contains(':') {
                return None;
            } // skip NCBI partial sequences
            let genus = words.next()?;
            let species = words.next()?;
            Some(format!("{} {}", genus, species))
        })
        .collect();
    for species in RRL_REQUIRED_SPECIES {
        assert!(
            ntm_descriptions.contains(*species),
            "myco_rrl.fasta has no ntm-db full-gene sequence for \"{species}\" — rrl_snp_calls will always be empty (SNP positions require a full-gene reference)"
        );
    }
}

/// Species that must appear as ntm-db full-gene descriptions in myco_rrs.fasta.
/// Keep in sync with the keys in RRS_RESISTANCE_SNPS in src/sequencing/rrs.rs.
const RRS_REQUIRED_SPECIES: &[&str] = &[
    "Mycobacterium abscessus",
    "Mycobacterium avium",
    "Mycobacterium intracellulare",
];

fn check_rrs_integrity(seq_dir: &std::path::Path) {
    let path = seq_dir.join("myco_rrs.fasta");
    let fasta = match fs::read_to_string(&path) {
        Ok(s) => s,
        Err(e) => panic!("cannot read myco_rrs.fasta: {e}"),
    };
    let ntm_descriptions: std::collections::HashSet<String> = fasta
        .lines()
        .filter(|l| l.starts_with('>'))
        .filter_map(|l| {
            let mut words = l[1..].splitn(4, ' ');
            let accession = words.next()?;
            if !accession.contains(':') {
                return None;
            }
            let genus = words.next()?;
            let species = words.next()?;
            Some(format!("{} {}", genus, species))
        })
        .collect();
    for species in RRS_REQUIRED_SPECIES {
        assert!(
            ntm_descriptions.contains(*species),
            "myco_rrs.fasta has no ntm-db full-gene sequence for \"{species}\" — rrs_snp_calls will always be empty (SNP positions require a full-gene reference)"
        );
    }
}

/// With `REFETCH_SEQUENCES` set (to anything but empty or `0`), deletes the bulk
/// `myco_*.fasta` files and every `[[genome]]` output of `sequences.toml`, so the fetch steps
/// that follow download them again, and the `[[append]]` and ntm-db steps re-add their
/// entries. Set it for one build only (`just refetch-sequences`), then review the diff.
fn delete_sequences_for_refetch(seq_dir: &Path) {
    if !env_flag("REFETCH_SEQUENCES") {
        return;
    }
    let mut files: Vec<String> = MYCO_TARGETS.iter().map(|(_, f)| (*f).to_string()).collect();
    match fs::read_to_string(seq_dir.join("sequences.toml"))
        .map_err(|e| e.to_string())
        .and_then(|s| toml::from_str::<SequencesConfig>(&s).map_err(|e| e.to_string()))
    {
        Ok(config) => files.extend(config.genome.into_iter().map(|g| g.output)),
        Err(e) => panic!("refetch: cannot read sequences.toml: {e}"),
    }
    for file in files {
        let path = seq_dir.join(&file);
        match fs::remove_file(&path) {
            Ok(()) => println!("cargo:warning=refetch: deleted {file}"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("refetch: cannot delete {file}: {e}"),
        }
    }
}

/// The reference data the AB1 analysis embeds with `include_str!`, as (path relative to the
/// crate root with `/` separators, path), in sorted order: the top-level `res/sequences/*.fasta`,
/// the gene folders and the cosmic-refs bundle with its `tables/` (without `primers.tsv`,
/// `amplicons.tsv` and `MANIFEST.txt`), the ntm-db `variants.csv` files and the WHO catalogue.
/// Run after the fetch steps, which change these files.
fn reference_files(root: &Path) -> Vec<(String, PathBuf)> {
    let seq = root.join("res/sequences");

    let list = |dir: &Path| -> Vec<PathBuf> {
        fs::read_dir(dir)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file())
                    .collect()
            })
            .unwrap_or_default()
    };
    // Top-level FASTAs one by one: Cargo watches a directory recursively, and this one holds
    // the ntm-db submodule.
    let mut files: Vec<PathBuf> = list(&seq)
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "fasta"))
        .inspect(|p| println!("cargo:rerun-if-changed={}", p.display()))
        .collect();
    for sub in [
        "erm41",
        "hsp65",
        "pnca",
        "references",
        "references/tables",
        "rpob",
        "rrl",
        "rrs",
    ] {
        let dir = seq.join(sub);
        println!("cargo:rerun-if-changed={}", dir.display());
        // The primer and amplicon tables only place primers in the alignment PDFs, and
        // MANIFEST.txt only records where the bundle came from; the analysis uses none of
        // them, so they mustn't invalidate cached analyses.
        files.extend(list(&dir).into_iter().filter(|p| {
            !(sub.starts_with("references")
                && (p.ends_with("primers.tsv")
                    || p.ends_with("amplicons.tsv")
                    || p.ends_with("MANIFEST.txt")))
        }));
    }
    if let Ok(entries) = fs::read_dir(seq.join("ntm-db/db")) {
        for entry in entries.flatten() {
            let csv = entry.path().join("variants.csv");
            if csv.is_file() {
                println!("cargo:rerun-if-changed={}", csv.display());
                files.push(csv);
            }
        }
    }
    let mutations = root.join("tbprofiler/mutations.csv");
    println!("cargo:rerun-if-changed={}", mutations.display());
    files.push(mutations);

    let mut named: Vec<(String, PathBuf)> = files
        .into_iter()
        .map(|p| {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            (rel, p)
        })
        .collect();
    named.sort();
    named
}

/// FNV-1a (64-bit) over the [`reference_files`]: each file's path and its contents (`\r`
/// skipped, so CRLF checkouts hash the same). Exposed as `REF_FINGERPRINT`; the AB1 disk cache
/// drops records written with another fingerprint.
fn reference_fingerprint(named: &[(String, PathBuf)]) -> String {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            if b != b'\r' {
                hash ^= u64::from(b);
                hash = hash.wrapping_mul(PRIME);
            }
        }
    };
    for (rel, path) in named {
        let contents = fs::read(path)
            .unwrap_or_else(|e| panic!("reference fingerprint: cannot read {rel}: {e}"));
        feed(rel.as_bytes());
        feed(&[0]);
        feed(&contents);
        feed(&[0]);
    }
    format!("{hash:016x}")
}

/// Committed checksums of the [`reference_files`], relative to the crate root. A test compares
/// it with the one this build computed ([`references_lock`], in `OUT_DIR`), so no change to
/// the reference set goes unnoticed; `UPDATE_REFERENCES_LOCK` (`just references-lock`) rewrites it.
const REFERENCES_LOCK: &str = "res/sequences/references.lock";

/// The text of [`REFERENCES_LOCK`]: per reference file its SHA-256 (of the contents without
/// `\r`, so CRLF checkouts give the same sum), its number of entries (FASTA records, other
/// files non-empty lines) and its path.
fn references_lock(named: &[(String, PathBuf)]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;

    let mut out = String::from(
        "# Checksums of the reference data the AB1 analysis embeds; see build.rs `references_lock`.\n\
         # A cargo test fails when the files differ from these lines. Review the change\n\
         # (`git diff res/sequences tbprofiler`), then rewrite this file: `just references-lock`.\n\
         # sha256 of the file without \\r, entries (FASTA records or non-empty lines), path\n",
    );
    for (rel, path) in named {
        let contents: Vec<u8> = fs::read(path)
            .unwrap_or_else(|e| panic!("references lock: cannot read {rel}: {e}"))
            .into_iter()
            .filter(|&b| b != b'\r')
            .collect();
        let text = String::from_utf8_lossy(&contents);
        let entries = if rel.ends_with(".fasta") {
            text.lines().filter(|l| l.starts_with('>')).count()
        } else {
            text.lines().filter(|l| !l.trim().is_empty()).count()
        };
        let sum: String = Sha256::digest(&contents)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let _ = writeln!(out, "{sum}  {entries:>6}  {rel}");
    }
    out
}

/// Writes this build's [`references_lock`] to `OUT_DIR` (for the test that compares it with the
/// committed one) and, with `UPDATE_REFERENCES_LOCK` set, to [`REFERENCES_LOCK`].
fn write_references_lock(root: &Path, named: &[(String, PathBuf)]) {
    let lock = references_lock(named);
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    fs::write(out_dir.join("references.lock"), &lock)
        .unwrap_or_else(|e| panic!("references lock: cannot write to OUT_DIR: {e}"));
    if env_flag("UPDATE_REFERENCES_LOCK") {
        let path = root.join(REFERENCES_LOCK);
        let old = fs::read_to_string(&path)
            .unwrap_or_default()
            .replace('\r', "");
        if old != lock {
            fs::write(&path, &lock)
                .unwrap_or_else(|e| panic!("references lock: cannot write {REFERENCES_LOCK}: {e}"));
            println!("cargo:warning=references lock: rewrote {REFERENCES_LOCK}");
        }
    }
}

/// Runs `git` with `args` and returns its trimmed stdout, or `None` on failure.
fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// The fork's version: the name of the latest `tbprofiler-v*` tag reachable
/// from HEAD (`git describe --tags --abbrev=0`), e.g. `tbprofiler-v0.2.0`, also
/// on commits after the tag; `tbprofiler-untagged-abc1234` before the first tag.
/// The `FORK_VERSION` environment variable overrides it (for builds without git).
fn fork_version() -> String {
    println!("cargo:rerun-if-env-changed=FORK_VERSION");
    if let Ok(v) = env::var("FORK_VERSION") {
        if !v.trim().is_empty() {
            return v.trim().to_string();
        }
    }

    // Re-run when HEAD moves (checkout, new commit) or tags change.
    let mut watched = vec![
        "HEAD".to_string(),
        "packed-refs".to_string(),
        "refs/tags".to_string(),
    ];
    if let Some(head_ref) = git(&["rev-parse", "--symbolic-full-name", "HEAD"]) {
        if head_ref.starts_with("refs/") {
            watched.push(head_ref);
        }
    }
    for path in watched {
        if let Some(p) = git(&["rev-parse", "--git-path", &path]) {
            // A missing path would make Cargo re-run the build script every time.
            if Path::new(&p).exists() {
                println!("cargo:rerun-if-changed={p}");
            }
        }
    }

    if let Some(tag) = git(&[
        "describe",
        "--tags",
        "--abbrev=0",
        "--match",
        "tbprofiler-v*",
    ]) {
        return tag;
    }
    match git(&["rev-parse", "--short", "HEAD"]) {
        Some(hash) => format!("tbprofiler-untagged-{hash}"),
        None => "unknown".to_string(),
    }
}

/// Name of the `[[bin]]` target built from `src/main.rs`.
fn bin_name(root: &Path) -> String {
    let manifest: toml::Table = fs::read_to_string(root.join("Cargo.toml"))
        .expect("read Cargo.toml")
        .parse()
        .expect("parse Cargo.toml");
    manifest
        .get("bin")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(toml::Value::as_table)
        .find(|bin| bin.get("path").and_then(toml::Value::as_str) == Some("src/main.rs"))
        .and_then(|bin| bin.get("name").and_then(toml::Value::as_str))
        .expect("Cargo.toml needs a [[bin]] with path = \"src/main.rs\" and a name")
        .to_string()
}

fn main() {
    let seq_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap()).join("res/sequences");
    println!("cargo:rerun-if-env-changed=NCBI_API_KEY");
    let api_key = env::var("NCBI_API_KEY").expect("NCBI_API_KEY must be set");

    delete_sequences_for_refetch(&seq_dir);
    fetch_myco_sequences(&seq_dir, Some(api_key.as_str()));
    fetch_sequences_from_toml(&seq_dir, Some(api_key.as_str()));
    extract_species_gff_sequences(&seq_dir, &seq_dir.join("ntm-db/db"), "ntm-db");
    check_rrl_integrity(&seq_dir);
    check_rrs_integrity(&seq_dir);

    // Fingerprint of the embedded reference data, part of the AB1 disk-cache key.
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let reference_files = reference_files(&root);
    println!(
        "cargo:rustc-env=REF_FINGERPRINT={}",
        reference_fingerprint(&reference_files)
    );
    write_references_lock(&root, &reference_files);

    // Executable name (`[[bin]] name` in Cargo.toml) for `crate::BIN_NAME`.
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rustc-env=TB_BIN_NAME={}", bin_name(&root));

    // Embed the ntm-db submodule commit hash so the UI can display it.
    let commit = Command::new("git")
        .args(["rev-parse", "HEAD:res/sequences/ntm-db"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim()[..7].to_string())
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=NTM_DB_COMMIT={}", commit);
    println!("cargo:rerun-if-changed=.git/modules/res/sequences/ntm-db/HEAD");

    // Fork version for the About page, from the latest `tbprofiler-v*` tag.
    println!("cargo:rustc-env=FORK_VERSION={}", fork_version());

    let id = "io.github.michaelmeuli.TbExplorer";
    let ctx = Context::new("i18n", env::var("CARGO_PKG_NAME").unwrap()).unwrap();
    let app = App::new(FluentString("cosmic-files"))
        .comment(FluentString("comment"))
        .keywords(FluentString("keywords"));
    let output = PathBuf::from("target/xdgen");
    fs::create_dir_all(&output).unwrap();
    fs::write(
        output.join(format!("{}.desktop", id)),
        app.expand_desktop(format!("res/{}.desktop", id), &ctx)
            .unwrap(),
    )
    .unwrap();
    fs::write(
        output.join(format!("{}.metainfo.xml", id)),
        app.expand_metainfo(format!("res/{}.metainfo.xml", id), &ctx)
            .unwrap(),
    )
    .unwrap();
}
