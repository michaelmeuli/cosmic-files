//! NCBI Datasets v2 REST client (feature `fetch`).
//!
//! Requests carry no personal data: the User-Agent is `cosmic-refs/<version>`, and an optional
//! API key is read from the environment variable `NCBI_API_KEY` (sent as the `api-key` header).
//! Requests are spaced to stay within NCBI's rate limits (about 3 per second without a key, 10
//! with one), also across threads, and failed requests are retried with a growing pause.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::amplicons::GenomeSource;
use crate::species_groups::{Edges, Level, Taxonomy, parse_answer};
use crate::{Error, Result};

pub const API: &str = "https://api.ncbi.nlm.nih.gov/datasets/v2";
pub const USER_AGENT: &str = concat!("cosmic-refs/", env!("CARGO_PKG_VERSION"));
/// Attempts per request; attempt `n` that fails waits `5 n` seconds before the next.
pub const RETRIES: u32 = 3;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest pause between two reads of an answer (no limit on the whole download: genome zips
/// are large).
const READ_TIMEOUT: Duration = Duration::from_mins(1);
/// Largest answer read (a genome zip is a few MB).
const MAX_BODY: u64 = 1 << 30;

/// A throttled HTTP client for the Datasets API; shared by the download threads.
pub struct Client {
    agent: ureq::Agent,
    api_key: Option<String>,
    interval: Duration,
    last: Mutex<Option<Instant>>,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

impl Client {
    /// A client with the API key of `NCBI_API_KEY`, if set and not empty.
    #[must_use]
    pub fn new() -> Self {
        let api_key = std::env::var("NCBI_API_KEY")
            .ok()
            .map(|key| key.trim().to_owned())
            .filter(|key| !key.is_empty());
        let interval = Duration::from_millis(if api_key.is_some() { 110 } else { 350 });
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(CONNECT_TIMEOUT)
            .timeout_read(READ_TIMEOUT)
            .user_agent(USER_AGENT)
            .build();
        Self {
            agent,
            api_key,
            interval,
            last: Mutex::new(None),
        }
    }

    #[must_use]
    pub fn has_api_key(&self) -> bool {
        self.api_key.is_some()
    }

    /// Waits until `interval` has passed since the previous request of any thread.
    fn wait_turn(&self) {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(previous) = *last {
            let next = previous + self.interval;
            let now = Instant::now();
            if next > now {
                std::thread::sleep(next - now);
            }
        }
        *last = Some(Instant::now());
    }

    /// One GET; `Ok(None)` if NCBI answers that the resource doesn't exist (400, 404, 410).
    fn request(
        &self,
        url: &str,
        accept: &str,
    ) -> std::result::Result<Option<ureq::Response>, String> {
        self.wait_turn();
        let mut request = self.agent.get(url).set("Accept", accept);
        if let Some(key) = &self.api_key {
            request = request.set("api-key", key);
        }
        match request.call() {
            Ok(response) => Ok(Some(response)),
            Err(ureq::Error::Status(400 | 404 | 410, _)) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    /// Runs `attempt` up to [`RETRIES`] times, pausing `5 n` seconds after failure `n`.
    fn retrying<T>(
        url: &str,
        mut attempt: impl FnMut() -> std::result::Result<T, String>,
    ) -> Result<T> {
        let mut n = 1;
        loop {
            match attempt() {
                Ok(ok) => return Ok(ok),
                Err(message) if n == RETRIES => {
                    return Err(Error::Http {
                        url: url.to_owned(),
                        message,
                    });
                }
                Err(message) => {
                    eprintln!("  {url}: {message}; retry {n}/{}", RETRIES - 1);
                    std::thread::sleep(Duration::from_secs(5 * u64::from(n)));
                    n += 1;
                }
            }
        }
    }

    /// GET `url` as text; `check` validates the body (a failure is retried like a network
    /// error, as cosmic-seq retries a JSON decode error). A missing resource is retried too.
    ///
    /// # Errors
    ///
    /// [`Error::Http`] after [`RETRIES`] failed attempts.
    pub fn get_text<T>(&self, url: &str, check: impl Fn(&str) -> Result<T>) -> Result<(String, T)> {
        Self::retrying(url, || {
            let response = self
                .request(url, "application/json")?
                .ok_or_else(|| "not found".to_owned())?;
            let text = response.into_string().map_err(|error| error.to_string())?;
            check(&text)
                .map(|value| (text, value))
                .map_err(|error| error.to_string())
        })
    }

    /// GET `url` as bytes, read by `check` (a failure is retried like a network error);
    /// `Ok(None)` if the resource doesn't exist (not retried).
    ///
    /// # Errors
    ///
    /// [`Error::Http`] after [`RETRIES`] failed attempts.
    pub fn get_bytes<T>(
        &self,
        url: &str,
        accept: &str,
        check: impl Fn(Vec<u8>) -> Result<T>,
    ) -> Result<Option<T>> {
        Self::retrying(url, || {
            let Some(response) = self.request(url, accept)? else {
                return Ok(None);
            };
            let mut body = Vec::new();
            response
                .into_reader()
                .take(MAX_BODY)
                .read_to_end(&mut body)
                .map_err(|error| error.to_string())?;
            check(body).map(Some).map_err(|error| error.to_string())
        })
    }
}

/// `true` for an NCBI assembly accession (`GCF_000195955.2`): safe in URLs and file names.
#[must_use]
pub fn is_assembly_accession(accession: &str) -> bool {
    let Some((prefix, rest)) = accession.split_once('_') else {
        return false;
    };
    let Some((number, version)) = rest.split_once('.') else {
        return false;
    };
    matches!(prefix, "GCF" | "GCA")
        && number.len() == 9
        && number.bytes().all(|b| b.is_ascii_digit())
        && !version.is_empty()
        && version.bytes().all(|b| b.is_ascii_digit())
}

/// The genome FASTA in an NCBI datasets zip: the first `ncbi_dataset/data/<accession>/*_genomic.fna`
/// by name; `Ok(None)` if the zip has none (NCBI has no FASTA for the accession).
///
/// # Errors
///
/// `zip` is not a readable zip file.
pub fn genome_from_zip(zip: &[u8], accession: &str) -> Result<Option<Vec<u8>>> {
    let bad = |message: String| Error::Amplicons(format!("{accession}: {message}"));
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip))
        .map_err(|error| bad(format!("not a zip file: {error}")))?;
    let dir = format!("ncbi_dataset/data/{accession}/");
    let mut names: Vec<String> = archive
        .file_names()
        .filter_map(|name| name.ok().map(std::borrow::Cow::into_owned))
        .filter(|name| {
            name.strip_prefix(&dir)
                .is_some_and(|file| !file.contains('/') && file.ends_with("_genomic.fna"))
        })
        .collect();
    names.sort();
    let Some(name) = names.first() else {
        return Ok(None);
    };
    let mut file = archive
        .by_name(name)
        .map_err(|error| bad(format!("{name}: {error}")))?;
    let mut fasta = Vec::new();
    file.read_to_end(&mut fasta)
        .map_err(|error| bad(format!("{name}: {error}")))?;
    Ok(Some(fasta))
}

/// Genomes downloaded from NCBI Datasets, one zip per accession, read in memory. With `keep`,
/// the zips are stored there as `<accession>.zip` and read from there by later runs.
pub struct NcbiGenomes {
    pub client: Client,
    pub keep: Option<PathBuf>,
}

impl GenomeSource for NcbiGenomes {
    fn fasta(&self, accession: &str) -> Result<Option<Vec<u8>>> {
        if !is_assembly_accession(accession) {
            return Err(Error::Amplicons(format!(
                "{accession:?} is not an NCBI assembly accession"
            )));
        }
        let kept = self
            .keep
            .as_ref()
            .map(|dir| dir.join(format!("{accession}.zip")));
        if let Some(path) = &kept
            && let Ok(zip) = std::fs::read(path)
            && let Ok(fasta) = genome_from_zip(&zip, accession)
        {
            return Ok(fasta);
        }
        let url = format!(
            "{API}/genome/accession/{accession}/download?include_annotation_type=GENOME_FASTA"
        );
        let found = self.client.get_bytes(&url, "application/zip", |zip| {
            let fasta = genome_from_zip(&zip, accession)?;
            if let Some(path) = &kept {
                crate::tsv::write_atomic(path, &zip)?;
            }
            Ok(fasta)
        })?;
        Ok(found.flatten())
    }
}

/// JSON as Python's `json.dumps(value, indent=1, sort_keys=True) + "\n"` writes it (non-ASCII
/// escaped as `\uXXXX`), so that saved answers look like those of cosmic-seq.
///
/// # Errors
///
/// `text` is not JSON.
pub fn python_json(text: &str, origin: &str) -> Result<String> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|source| Error::Json {
        origin: origin.to_owned(),
        source,
    })?;
    let mut pretty = String::with_capacity(text.len() * 2);
    dump(&value, 0, &mut pretty);
    let mut ascii = String::with_capacity(pretty.len() + 1);
    for c in pretty.chars() {
        if c.is_ascii() {
            ascii.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                // Writing to a String can't fail.
                let _ = write!(ascii, "\\u{unit:04x}");
            }
        }
    }
    ascii.push('\n');
    Ok(ascii)
}

/// Pretty JSON with one space per level and object keys sorted, whatever map type `serde_json`
/// was built with (another crate of the workspace may turn on its `preserve_order`).
fn dump(value: &serde_json::Value, depth: usize, out: &mut String) {
    use serde_json::Value;
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        out.push_str(&" ".repeat(depth));
    };
    match value {
        Value::Array(items) if items.is_empty() => out.push_str("[]"),
        Value::Object(map) if map.is_empty() => out.push_str("{}"),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, depth + 1);
                dump(item, depth + 1, out);
            }
            newline(out, depth);
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push('{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                newline(out, depth + 1);
                out.push_str(&Value::String(key.clone()).to_string());
                out.push_str(": ");
                dump(item, depth + 1, out);
            }
            newline(out, depth);
            out.push('}');
        }
        scalar => out.push_str(&scalar.to_string()),
    }
}

/// Taxonomy answers from the live API; each answer is saved below `raw_dir` like cosmic-seq
/// saves it, so a later run can read them with [`crate::species_groups::RawDir`].
pub struct LiveTaxonomy {
    pub client: Client,
    pub raw_dir: PathBuf,
    /// Number of requests made.
    pub requests: usize,
}

impl LiveTaxonomy {
    #[must_use]
    pub fn new(client: Client, raw_dir: &Path) -> Self {
        Self {
            client,
            raw_dir: raw_dir.to_owned(),
            requests: 0,
        }
    }
}

impl Taxonomy for LiveTaxonomy {
    fn subtree(&mut self, taxid: u64, ranks: &[&str], level: Level) -> Result<Edges> {
        let query: Vec<String> = ranks.iter().map(|r| format!("rank_limits={r}")).collect();
        let url = format!(
            "{API}/taxonomy/taxon/{taxid}/filtered_subtree?{}",
            query.join("&")
        );
        self.requests += 1;
        // Invalid JSON is retried; an answer without edges is not (as in cosmic-seq).
        let (text, ()) = self.client.get_text(&url, |text| {
            serde_json::from_str::<serde::de::IgnoredAny>(text)
                .map(|_| ())
                .map_err(|source| Error::Json {
                    origin: url.clone(),
                    source,
                })
        })?;
        let path = level.raw_path(&self.raw_dir, taxid);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|source| Error::Io {
                path: dir.to_owned(),
                source,
            })?;
        }
        crate::tsv::write_atomic(&path, &python_json(&text, &url)?)?;
        // The edges in the API's order, as cosmic-seq uses the answer it fetched.
        parse_answer(&text, taxid, &url)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_json_matches_json_dumps() {
        let text = r#"{"edges": {"9": {"b": [1, 2], "a": "Müller 😀"}, "10": {}}, "x": []}"#;
        assert_eq!(
            python_json(text, "t").unwrap(),
            "{\n \"edges\": {\n  \"10\": {},\n  \"9\": {\n   \"a\": \"M\\u00fcller \\ud83d\\ude00\",\n   \"b\": [\n    1,\n    2\n   ]\n  }\n },\n \"x\": []\n}\n"
        );
    }

    #[test]
    fn user_agent_has_no_personal_data() {
        assert!(USER_AGENT.starts_with("cosmic-refs/"));
    }
}
