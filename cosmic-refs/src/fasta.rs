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

#[cfg(test)]
mod tests {
    use super::*;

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
