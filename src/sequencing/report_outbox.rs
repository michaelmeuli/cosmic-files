//! Collects the PDFs of one round of AB1 scans, so that email and ntfy each send them together
//! once both scan directories are done.

/// File name of the sent report of `ab1_scan_path`.
pub const REPORT_NAME: &str = "ab1_susceptibility_report.pdf";
/// File name of the sent report of `ab1_scan_path_2`.
pub const REPORT_NAME_2: &str = "ab1_susceptibility_report_2.pdf";
/// File name of the report on newly downloaded Microsynth files.
pub const NEW_FILES_NAME: &str = "ab1_new_files_report.pdf";
/// File name of the *M. kansasii* complex alignment of the new files.
pub const ALIGNMENT_NAME: &str = "kansasii_complex_alignment.pdf";

/// The susceptibility report of one scan directory.
#[derive(Clone, Debug)]
pub struct ScanReport {
    pub pdf: Vec<u8>,
    /// All records of the scan.
    pub records: usize,
}

/// The reports on the files a Microsynth sync has just downloaded.
#[derive(Clone, Debug)]
pub struct NewFilesReport {
    /// New files of the reported order.
    pub files: usize,
    /// Those the scan returned.
    pub in_report: usize,
    /// Microsynth order folder; empty for the remote root.
    pub order: String,
    pub pdf: Vec<u8>,
    /// `None` when no new read is in the *M. kansasii* complex.
    pub alignment: Option<Vec<u8>>,
}

/// One PDF to send.
#[derive(Debug)]
pub struct ReportFile {
    pub name: &'static str,
    /// Title of the ntfy push.
    pub title: String,
    pub pdf: Vec<u8>,
}

/// What one round sends: one email with all `files`, one ntfy push per file.
#[derive(Debug)]
pub struct Bundle {
    /// Email subject.
    pub subject: String,
    /// Email body.
    pub body: String,
    pub files: Vec<ReportFile>,
}

/// Reports waiting for the running scans to finish.
#[derive(Clone, Debug, Default)]
pub struct ReportOutbox {
    /// Report of `ab1_scan_path`.
    pub main: Option<ScanReport>,
    /// Report of `ab1_scan_path_2`.
    pub second: Option<ScanReport>,
    pub new_files: Option<NewFilesReport>,
}

impl ReportOutbox {
    /// The email text and the files to send; `None` when nothing was collected.
    pub fn into_bundle(self) -> Option<Bundle> {
        let mut files = Vec::new();
        for (name, report) in [(REPORT_NAME, self.main), (REPORT_NAME_2, self.second)] {
            if let Some(report) = report {
                files.push(ReportFile {
                    name,
                    title: format!("AB1 scan complete ({} records)", report.records),
                    pdf: report.pdf,
                });
            }
        }
        let (subject, mut body) = match self.new_files {
            Some(new) => {
                let subject = format!("New AB1 files from Microsynth - {} file(s)", new.in_report);
                let source = if new.order.is_empty() {
                    String::new()
                } else {
                    format!(" of order {}", new.order)
                };
                let mut body = format!(
                    "{} new AB1 file(s){source} were downloaded from Microsynth ({} in the \
                     new-files report).\n",
                    new.files, new.in_report
                );
                files.push(ReportFile {
                    name: NEW_FILES_NAME,
                    title: subject.clone(),
                    pdf: new.pdf,
                });
                match new.alignment {
                    Some(pdf) => files.push(ReportFile {
                        name: ALIGNMENT_NAME,
                        title: "M. kansasii complex hsp65 alignment".to_string(),
                        pdf,
                    }),
                    None => body.push_str(
                        "No M. kansasii complex hsp65 reads among them, so no alignment PDF.\n",
                    ),
                }
                (subject, body)
            }
            None if files.is_empty() => return None,
            None => (
                "AB1 susceptibility reports".to_string(),
                "AB1 scan complete.\n".to_string(),
            ),
        };
        let names: Vec<&str> = files.iter().map(|f| f.name).collect();
        body.push_str(&format!("Attached: {}.", names.join(", ")));
        Some(Bundle {
            subject,
            body,
            files,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(records: usize) -> Option<ScanReport> {
        Some(ScanReport {
            pdf: b"%PDF".to_vec(),
            records,
        })
    }

    fn new_files(alignment: bool) -> Option<NewFilesReport> {
        Some(NewFilesReport {
            files: 3,
            in_report: 2,
            order: "123".into(),
            pdf: b"%PDF".to_vec(),
            alignment: alignment.then(|| b"%PDF".to_vec()),
        })
    }

    fn names(bundle: &Bundle) -> Vec<&str> {
        bundle.files.iter().map(|f| f.name).collect()
    }

    #[test]
    fn empty_outbox_sends_nothing() {
        assert!(ReportOutbox::default().into_bundle().is_none());
    }

    #[test]
    fn scan_without_new_files_sends_the_susceptibility_reports() {
        let bundle = ReportOutbox {
            main: report(5),
            second: report(7),
            new_files: None,
        }
        .into_bundle()
        .unwrap();
        assert_eq!(names(&bundle), [REPORT_NAME, REPORT_NAME_2]);
        assert_eq!(bundle.subject, "AB1 susceptibility reports");
        assert_eq!(bundle.files[1].title, "AB1 scan complete (7 records)");
    }

    #[test]
    fn new_files_are_announced_and_attached_after_the_reports() {
        let bundle = ReportOutbox {
            main: report(5),
            second: None,
            new_files: new_files(true),
        }
        .into_bundle()
        .unwrap();
        assert_eq!(
            names(&bundle),
            [REPORT_NAME, NEW_FILES_NAME, ALIGNMENT_NAME]
        );
        assert_eq!(bundle.subject, "New AB1 files from Microsynth - 2 file(s)");
        assert!(bundle.body.contains("3 new AB1 file(s) of order 123"));
    }

    #[test]
    fn missing_alignment_is_mentioned() {
        let bundle = ReportOutbox {
            new_files: new_files(false),
            ..ReportOutbox::default()
        }
        .into_bundle()
        .unwrap();
        assert_eq!(names(&bundle), [NEW_FILES_NAME]);
        assert!(bundle.body.contains("no alignment PDF"));
    }
}
