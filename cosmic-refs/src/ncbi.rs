//! NCBI Datasets v2 REST client (feature `fetch`).
//!
//! Requests carry no personal data: the User-Agent is `cosmic-refs/<version>`, and an optional
//! API key is read from the environment variable `NCBI_API_KEY` (sent as the `api-key` header).
//! Requests are spaced to stay within NCBI's rate limits (about 3 per second without a key, 10
//! with one), and failed requests are retried with a growing pause.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::species_groups::{Edges, Level, Taxonomy, parse_answer};
use crate::{Error, Result};

pub const API: &str = "https://api.ncbi.nlm.nih.gov/datasets/v2";
pub const USER_AGENT: &str = concat!("cosmic-refs/", env!("CARGO_PKG_VERSION"));
/// Attempts per request; attempt `n` that fails waits `5 n` seconds before the next.
pub const RETRIES: u32 = 3;
const TIMEOUT: Duration = Duration::from_mins(1);

/// A throttled HTTP client for the Datasets API.
pub struct Client {
    agent: ureq::Agent,
    api_key: Option<String>,
    interval: Duration,
    last: Option<Instant>,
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
            .timeout(TIMEOUT)
            .user_agent(USER_AGENT)
            .build();
        Self {
            agent,
            api_key,
            interval,
            last: None,
        }
    }

    #[must_use]
    pub fn has_api_key(&self) -> bool {
        self.api_key.is_some()
    }

    fn wait_turn(&mut self) {
        if let Some(last) = self.last {
            let next = last + self.interval;
            let now = Instant::now();
            if next > now {
                std::thread::sleep(next - now);
            }
        }
        self.last = Some(Instant::now());
    }

    fn get_once(&mut self, url: &str) -> std::result::Result<String, String> {
        self.wait_turn();
        let mut request = self.agent.get(url).set("Accept", "application/json");
        if let Some(key) = &self.api_key {
            request = request.set("api-key", key);
        }
        let response = request.call().map_err(|error| error.to_string())?;
        response.into_string().map_err(|error| error.to_string())
    }

    /// GET `url` as text; `check` validates the body (a failure is retried like a network
    /// error, as cosmic-seq retries a JSON decode error).
    ///
    /// # Errors
    ///
    /// [`Error::Http`] after [`RETRIES`] failed attempts.
    pub fn get_text<T>(
        &mut self,
        url: &str,
        check: impl Fn(&str) -> Result<T>,
    ) -> Result<(String, T)> {
        let mut attempt = 1;
        loop {
            let outcome = self.get_once(url).and_then(|text| {
                check(&text)
                    .map(|value| (text, value))
                    .map_err(|e| e.to_string())
            });
            match outcome {
                Ok(ok) => return Ok(ok),
                Err(message) if attempt == RETRIES => {
                    return Err(Error::Http {
                        url: url.to_owned(),
                        message,
                    });
                }
                Err(message) => {
                    eprintln!("  {url}: {message}; retry {attempt}/{}", RETRIES - 1);
                    std::thread::sleep(Duration::from_secs(5 * u64::from(attempt)));
                    attempt += 1;
                }
            }
        }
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
