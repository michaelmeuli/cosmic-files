//! FASTA reading and writing.

/// (header line without `>` and surrounding whitespace, upper-case sequence) of every record, in
/// file order; lines before the first header are ignored (cosmic-seq step 05 `read_records`).
#[must_use]
pub fn read_records(text: &str) -> Vec<(String, String)> {
    let mut records: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if let Some(header) = line.strip_prefix('>') {
            records.push((header.trim().to_owned(), String::new()));
        } else if let Some((_, seq)) = records.last_mut() {
            seq.push_str(&line.trim().to_uppercase());
        }
    }
    records
}

/// Contigs of a genome FASTA as (id, sequence), in the order of their first header (cosmic-seq
/// `read_fasta`): the id is the first word of the header; records with the same id are
/// concatenated, as Python's `setdefault` does; lines before the first header are ignored;
/// sequence lines are trimmed but keep their case.
#[must_use]
pub fn read_fasta(text: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut contigs: Vec<(String, Vec<u8>)> = Vec::new();
    let mut index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let mut current: Option<usize> = None;
    for line in text.split(|&b| b == b'\n') {
        if let Some(header) = line.strip_prefix(b">") {
            let header = String::from_utf8_lossy(header);
            let id = header
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_owned();
            let next = contigs.len();
            let slot = *index.entry(id.clone()).or_insert(next);
            if slot == next {
                contigs.push((id, Vec::new()));
            }
            current = Some(slot);
        } else if let Some(slot) = current {
            contigs[slot].1.extend_from_slice(line.trim_ascii());
        }
    }
    contigs
}

/// A sequence wrapped at 80 columns, each line ending in `\n`.
#[must_use]
pub fn wrap80(sequence: &str) -> String {
    let mut out = String::with_capacity(sequence.len() + sequence.len() / 80 + 1);
    let bytes = sequence.as_bytes();
    if bytes.is_empty() {
        out.push('\n');
    }
    for chunk in bytes.chunks(80) {
        out.push_str(&String::from_utf8_lossy(chunk));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_contigs() {
        let contigs = read_fasta(b"x\n>c1 desc\r\nacg\r\nTT\n>c2\nGG\n>c1 again\nAA\n");
        assert_eq!(
            contigs,
            [
                ("c1".to_owned(), b"acgTTAA".to_vec()),
                ("c2".to_owned(), b"GG".to_vec()),
            ]
        );
    }

    #[test]
    fn wraps_at_80() {
        let seq = "A".repeat(170);
        let wrapped = wrap80(&seq);
        let lines: Vec<usize> = wrapped.lines().map(str::len).collect();
        assert_eq!(lines, [80, 80, 10]);
        assert!(wrapped.ends_with('\n'));
        assert_eq!(wrap80(&"C".repeat(80)), format!("{}\n", "C".repeat(80)));
    }

    #[test]
    fn reads_records() {
        let records = read_records("junk\r\n>a x y \r\nacg\r\nTT\n>b\n\n>c\nNN\n");
        assert_eq!(
            records,
            [
                ("a x y".to_owned(), "ACGTT".to_owned()),
                ("b".to_owned(), String::new()),
                ("c".to_owned(), "NN".to_owned()),
            ]
        );
    }
}
