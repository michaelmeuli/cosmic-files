//! Tab-separated tables with a header line, read the way the Python pipeline's
//! `csv.DictReader(handle, delimiter="\t")` reads the curated tables: empty lines are skipped, a
//! UTF-8 BOM and `\r\n` line ends are accepted. Stricter than Python where Python would silently
//! go wrong: a row must have as many fields as the header, and quoted fields (which Python would
//! unquote) are refused, since none of the tables uses them.

use std::path::Path;

use crate::{Error, Result};

/// A field as Python's `csv.writer(delimiter="\t")` writes it (`QUOTE_MINIMAL`): quoted, with
/// quotes doubled, only if it holds a tab, a quote or a line break.
fn quote(field: &str) -> std::borrow::Cow<'_, str> {
    if field.contains(['\t', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\"")).into()
    } else {
        field.into()
    }
}

/// A table with `\n` line ends, as cosmic-seq writes its TSV outputs.
pub(crate) fn render<S: AsRef<str>>(header: &[&str], rows: &[Vec<S>]) -> String {
    let mut out = String::new();
    out.push_str(
        &header
            .iter()
            .map(|f| quote(f))
            .collect::<Vec<_>>()
            .join("\t"),
    );
    out.push('\n');
    for row in rows {
        let fields: Vec<_> = row.iter().map(|f| quote(f.as_ref())).collect();
        out.push_str(&fields.join("\t"));
        out.push('\n');
    }
    out
}

/// Writes `text` to `path` through `<path>.part`, so a reader never sees half a file.
pub(crate) fn write_atomic(path: &Path, text: impl AsRef<[u8]>) -> Result<()> {
    let mut part = path.as_os_str().to_owned();
    part.push(".part");
    let part = std::path::PathBuf::from(part);
    let io = |source| Error::Io {
        path: path.to_owned(),
        source,
    };
    std::fs::write(&part, text).map_err(io)?;
    std::fs::rename(&part, path).map_err(io)
}

pub(crate) struct Table<'a> {
    file: &'a str,
    columns: Vec<&'a str>,
    rows: Vec<(usize, Vec<&'a str>)>,
}

/// One data row; `line` is 1-based (the header is line 1).
pub(crate) struct Row<'t, 'a> {
    table: &'t Table<'a>,
    pub line: usize,
    fields: &'t [&'a str],
}

impl<'a> Table<'a> {
    /// `file` names the table in error messages (the file name, as the Python scripts give it).
    pub fn parse(file: &'a str, text: &'a str) -> Result<Self> {
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut lines = text
            .split('\n')
            .map(|line| line.strip_suffix('\r').unwrap_or(line))
            .enumerate()
            .map(|(i, line)| (i + 1, line))
            .filter(|(_, line)| !line.is_empty());
        let (header_line, header) = lines.next().ok_or_else(|| Error::EmptyTable {
            file: file.to_owned(),
        })?;
        let columns: Vec<&str> = header.split('\t').collect();
        let mut rows = Vec::new();
        for (line, text) in std::iter::once((header_line, header)).chain(lines) {
            let fields: Vec<&str> = text.split('\t').collect();
            if fields.iter().any(|field| field.starts_with('"')) {
                return Err(Error::QuotedField {
                    file: file.to_owned(),
                    line,
                });
            }
            if line == header_line {
                continue;
            }
            if fields.len() != columns.len() {
                return Err(Error::FieldCount {
                    file: file.to_owned(),
                    line,
                    found: fields.len(),
                    expected: columns.len(),
                });
            }
            rows.push((line, fields));
        }
        Ok(Self {
            file,
            columns,
            rows,
        })
    }

    pub fn has_column(&self, column: &str) -> bool {
        self.columns.contains(&column)
    }

    /// Fails unless every one of `columns` is in the header.
    pub fn require(&self, columns: &[&str]) -> Result<()> {
        match columns.iter().find(|column| !self.has_column(column)) {
            Some(column) => Err(Error::MissingColumn {
                file: self.file.to_owned(),
                column: (*column).to_owned(),
            }),
            None => Ok(()),
        }
    }

    pub fn rows(&self) -> impl Iterator<Item = Row<'_, 'a>> {
        self.rows.iter().map(|(line, fields)| Row {
            table: self,
            line: *line,
            fields,
        })
    }
}

impl<'a> Row<'_, 'a> {
    /// The field of `column`, or `""` if the table has no such column (check with
    /// [`Table::require`] first for the mandatory ones).
    pub fn get(&self, column: &str) -> &'a str {
        self.table
            .columns
            .iter()
            .position(|c| *c == column)
            .map_or("", |i| self.fields[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_rows_by_column() {
        let table = Table::parse("t.tsv", "\u{feff}a\tb\r\n1\t2\r\n\n3\t\n").unwrap();
        let rows: Vec<_> = table
            .rows()
            .map(|r| (r.line, r.get("a"), r.get("b")))
            .collect();
        assert_eq!(rows, [(2, "1", "2"), (4, "3", "")]);
        assert_eq!(table.rows().next().unwrap().get("missing"), "");
    }

    #[test]
    fn refuses_ragged_rows_and_quotes() {
        assert!(matches!(
            Table::parse("t.tsv", "a\tb\n1\n"),
            Err(Error::FieldCount {
                line: 2,
                found: 1,
                expected: 2,
                ..
            })
        ));
        assert!(matches!(
            Table::parse("t.tsv", "a\tb\n\"1\"\t2\n"),
            Err(Error::QuotedField { line: 2, .. })
        ));
        // A quote inside a field is literal, as in Python's csv module.
        let table = Table::parse("t.tsv", "a\nfile \"x\"\n").unwrap();
        assert_eq!(table.rows().next().unwrap().get("a"), "file \"x\"");
        assert!(matches!(
            Table::parse("t.tsv", "\n"),
            Err(Error::EmptyTable { .. })
        ));
    }

    #[test]
    fn require_names_the_missing_column() {
        let table = Table::parse("t.tsv", "a\tb\n").unwrap();
        assert!(table.require(&["a", "b"]).is_ok());
        assert!(matches!(
            table.require(&["a", "c"]),
            Err(Error::MissingColumn { column, .. }) if column == "c"
        ));
    }
}
