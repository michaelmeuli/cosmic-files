//! "BLAST at NCBI" for AB1 files: builds a FASTA query from the Q20-trimmed reads and opens
//! NCBI web BLAST (blastn, `core_nt`) with it filled in. The search itself runs on NCBI's
//! site; the app does no network I/O here.

use std::path::{Path, PathBuf};

use super::{parse_ab1_quality, parse_ab1_sequence, trim_to_min_quality};

/// NCBI web BLAST.
const BLAST_URL: &str = "https://blast.ncbi.nlm.nih.gov/Blast.cgi";
/// Database the form is pre-set to: NCBI's core nucleotide database.
const BLAST_DATABASE: &str = "core_nt";
/// Longest URL handed to the OS opener; Windows `ShellExecute` truncates URLs near 2 KB.
/// Longer queries go through a local auto-submitting POST form instead.
pub const MAX_GET_URL_LEN: usize = 2000;

/// Query sequence of an AB1 file: the basecalls trimmed to Phred ≥ 20 (as the analysis and
/// preview use), or the full basecalls without quality data or with no base reaching Q20.
/// `None` when the file has no basecalls.
pub fn ab1_blast_query(bytes: &[u8]) -> Option<Vec<u8>> {
    let seq = parse_ab1_sequence(bytes)?;
    let trimmed = parse_ab1_quality(bytes)
        .and_then(|qual| trim_to_min_quality(&seq, &qual, 20).map(<[u8]>::to_vec));
    let query = trimmed.unwrap_or(seq);
    (!query.is_empty()).then_some(query)
}

/// Appends one FASTA record (`>{name}\n{seq}\n`).
pub fn push_fasta_record(fasta: &mut String, name: &str, seq: &[u8]) {
    fasta.push('>');
    fasta.push_str(name);
    fasta.push('\n');
    fasta.push_str(&String::from_utf8_lossy(seq));
    fasta.push('\n');
}

/// Multi-FASTA query of the given AB1 files, one record per file named after the file stem.
/// Unreadable files and files without basecalls are skipped with a warning. Blocking I/O.
pub fn fasta_for_ab1_files(paths: &[PathBuf]) -> String {
    let mut fasta = String::new();
    for path in paths {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) => {
                log::warn!("BLAST: failed to read {}: {err}", path.display());
                continue;
            }
        };
        let Some(seq) = ab1_blast_query(&bytes) else {
            log::warn!("BLAST: no basecalls in {}", path.display());
            continue;
        };
        let name = path
            .file_stem()
            .map_or_else(|| "read".into(), |s| s.to_string_lossy());
        push_fasta_record(&mut fasta, &name, &seq);
    }
    fasta
}

/// Form fields of a blastn search for `fasta`, shared by the GET URL and the POST page.
fn blast_params(fasta: &str) -> [(&'static str, &str); 5] {
    [
        ("PROGRAM", "blastn"),
        ("PAGE_TYPE", "BlastSearch"),
        ("LINK_LOC", "blasthome"),
        ("DATABASE", BLAST_DATABASE),
        ("QUERY", fasta),
    ]
}

/// NCBI web BLAST URL with the blastn form pre-filled with `fasta`.
pub fn ncbi_blast_url(fasta: &str) -> String {
    url::Url::parse_with_params(BLAST_URL, blast_params(fasta))
        .expect("BLAST_URL is a valid URL")
        .into()
}

/// `s` escaped for an HTML attribute value or text.
fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

/// HTML page that POSTs the same form fields as [`ncbi_blast_url`] to NCBI on load, for
/// queries too long for a URL.
pub fn ncbi_blast_post_page(fasta: &str) -> String {
    let mut inputs = String::new();
    for (name, value) in blast_params(fasta) {
        if name == "QUERY" {
            inputs.push_str(&format!(
                "<textarea name=\"{name}\" hidden>{}</textarea>\n",
                html_escape(value)
            ));
        } else {
            inputs.push_str(&format!(
                "<input type=\"hidden\" name=\"{name}\" value=\"{}\">\n",
                html_escape(value)
            ));
        }
    }
    format!(
        "<!doctype html>\n<html><head><meta charset=\"utf-8\"><title>BLAST at NCBI</title></head>\n\
         <body onload=\"document.forms[0].submit()\">\n\
         <form method=\"post\" action=\"{BLAST_URL}\">\n{inputs}\
         <noscript><button type=\"submit\">BLAST at NCBI</button></noscript>\n\
         </form></body></html>\n"
    )
}

/// Opens NCBI web BLAST for `fasta` in the default browser: directly by URL when it is short
/// enough, else through an auto-submitting page written to `post_page_path`.
pub fn open_ncbi_blast(fasta: &str, post_page_path: &Path) -> std::io::Result<()> {
    let url = ncbi_blast_url(fasta);
    if url.len() <= MAX_GET_URL_LEN {
        return open::that_detached(&url);
    }
    std::fs::write(post_page_path, ncbi_blast_post_page(fasta))?;
    open::that_detached(post_page_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blast_url_encodes_multi_fasta() {
        let mut fasta = String::new();
        push_fasta_record(&mut fasta, "S1_rpoB", b"ACGT");
        push_fasta_record(&mut fasta, "S2 16S", b"TTGA");
        let url = ncbi_blast_url(&fasta);
        assert!(url.starts_with("https://blast.ncbi.nlm.nih.gov/Blast.cgi?"));
        assert!(url.contains("PROGRAM=blastn"));
        assert!(url.contains("DATABASE=core_nt"));
        assert!(url.contains("PAGE_TYPE=BlastSearch"));
        assert!(url.contains("QUERY=%3ES1_rpoB%0AACGT%0A%3ES2+16S%0ATTGA%0A"));
        let parsed = url::Url::parse(&url).unwrap();
        let query = parsed
            .query_pairs()
            .find(|(k, _)| k == "QUERY")
            .map(|(_, v)| v.into_owned());
        assert_eq!(query.as_deref(), Some(fasta.as_str()));
    }

    #[test]
    fn post_page_escapes_query() {
        let page = ncbi_blast_post_page(">a<b>\nACGT\n");
        assert!(page.contains("&gt;a&lt;b&gt;\nACGT\n</textarea>"));
        assert!(page.contains("name=\"DATABASE\" value=\"core_nt\""));
        assert!(page.contains("method=\"post\""));
    }

    #[test]
    fn blast_query_rejects_non_ab1() {
        assert_eq!(ab1_blast_query(b"not an ab1 file"), None);
    }
}
