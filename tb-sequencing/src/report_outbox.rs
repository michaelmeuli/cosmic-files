//! Collects the reports of one round of AB1 scans, so that email (all PDFs) and ntfy (one text
//! message on the new files) each send them together once both scan directories are done.

/// File name of the sent report of `ab1_scan_path`.
pub const REPORT_NAME: &str = "ab1_susceptibility_report.pdf";
/// File name of the sent report of `ab1_scan_path_2`.
pub const REPORT_NAME_2: &str = "ab1_susceptibility_report_2.pdf";
/// File name of the sent sample summary of `ab1_scan_path`.
pub const SUMMARY_NAME: &str = "ab1_sample_summary.pdf";
/// File name of the sent sample summary of `ab1_scan_path_2`.
pub const SUMMARY_NAME_2: &str = "ab1_sample_summary_2.pdf";
/// File name of the report on newly downloaded Microsynth files.
pub const NEW_FILES_NAME: &str = "ab1_new_files_report.pdf";
/// File name of the *M. kansasii* complex alignment of the new files.
pub const ALIGNMENT_NAME: &str = "kansasii_complex_alignment.pdf";

/// The susceptibility report and the sample summary of one scan directory.
#[derive(Clone, Debug)]
pub struct ScanReport {
    pub pdf: Vec<u8>,
    /// One identification per sample ([`super::sample_summary`]).
    pub summary_pdf: Vec<u8>,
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
    /// The PDF's rows as plain text, for the ntfy push ([`super::build_new_files_report_text`]).
    pub text: String,
    /// `None` when no new read is in the *M. kansasii* complex.
    pub alignment: Option<Vec<u8>>,
}

/// One PDF to send by email.
#[derive(Debug)]
pub struct ReportFile {
    pub name: &'static str,
    pub pdf: Vec<u8>,
}

/// Title of the ntfy push; the body is only the new-files report text.
const NTFY_TITLE: &str = "New AB1 files from Microsynth:";

/// The ntfy push of one round: the new-files report as text, readable on a phone.
#[derive(Debug)]
pub struct NtfyMessage {
    pub title: String,
    pub body: String,
}

/// What one round sends: one email with all `files`, one ntfy push.
#[derive(Debug)]
pub struct Bundle {
    /// Email subject.
    pub subject: String,
    /// Email body.
    pub body: String,
    pub files: Vec<ReportFile>,
    pub ntfy: NtfyMessage,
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
    /// The email text, the files to send and the ntfy message; `None` without new Microsynth
    /// files, so a scan alone sends nothing. With new files, the susceptibility reports go along
    /// in the email too, each followed by the sample summary of its scan directory.
    pub fn into_bundle(self) -> Option<Bundle> {
        let new = self.new_files?;
        let mut files = Vec::new();
        for (name, summary_name, report) in [
            (REPORT_NAME, SUMMARY_NAME, self.main),
            (REPORT_NAME_2, SUMMARY_NAME_2, self.second),
        ] {
            if let Some(report) = report {
                files.push(ReportFile {
                    name,
                    pdf: report.pdf,
                });
                files.push(ReportFile {
                    name: summary_name,
                    pdf: report.summary_pdf,
                });
            }
        }
        let subject = format!("New AB1 files from Microsynth - {} file(s)", new.in_report);
        let source = if new.order.is_empty() {
            String::new()
        } else {
            format!(" of order {}", new.order)
        };
        let mut body = format!(
            "{} new AB1 file(s){source} were downloaded from Microsynth ({} in the new-files \
             report).\n",
            new.files, new.in_report
        );
        let ntfy = NtfyMessage {
            title: NTFY_TITLE.to_owned(),
            // Leading newline: a blank line between the title and the report in the push.
            body: format!("\n{}", new.text),
        };
        files.push(ReportFile {
            name: NEW_FILES_NAME,
            pdf: new.pdf,
        });
        match new.alignment {
            Some(pdf) => files.push(ReportFile {
                name: ALIGNMENT_NAME,
                pdf,
            }),
            None => body
                .push_str("No M. kansasii complex hsp65 reads among them, so no alignment PDF.\n"),
        }
        let names: Vec<&str> = files.iter().map(|f| f.name).collect();
        body.push_str(&format!("Attached: {}.", names.join(", ")));
        Some(Bundle {
            subject,
            body,
            files,
            ntfy,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Option<ScanReport> {
        Some(ScanReport {
            pdf: b"%PDF".to_vec(),
            summary_pdf: b"%PDF".to_vec(),
        })
    }

    fn new_files(alignment: bool) -> Option<NewFilesReport> {
        Some(NewFilesReport {
            files: 3,
            in_report: 2,
            order: "123".into(),
            pdf: b"%PDF".to_vec(),
            text: "A1_hsp65.ab1".into(),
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
    fn scan_without_new_files_sends_nothing() {
        let outbox = ReportOutbox {
            main: report(),
            second: report(),
            new_files: None,
        };
        assert!(outbox.into_bundle().is_none());
    }

    #[test]
    fn new_files_bring_both_susceptibility_reports_along() {
        let bundle = ReportOutbox {
            main: report(),
            second: report(),
            new_files: new_files(false),
        }
        .into_bundle()
        .unwrap();
        assert_eq!(
            names(&bundle),
            [
                REPORT_NAME,
                SUMMARY_NAME,
                REPORT_NAME_2,
                SUMMARY_NAME_2,
                NEW_FILES_NAME
            ]
        );
    }

    #[test]
    fn new_files_are_announced_and_attached_after_the_reports() {
        let bundle = ReportOutbox {
            main: report(),
            second: None,
            new_files: new_files(true),
        }
        .into_bundle()
        .unwrap();
        assert_eq!(
            names(&bundle),
            [REPORT_NAME, SUMMARY_NAME, NEW_FILES_NAME, ALIGNMENT_NAME]
        );
        assert_eq!(bundle.subject, "New AB1 files from Microsynth - 2 file(s)");
        assert!(bundle.body.contains("3 new AB1 file(s) of order 123"));
    }

    #[test]
    fn ntfy_gets_the_new_files_as_text() {
        let bundle = ReportOutbox {
            main: report(),
            second: report(),
            new_files: new_files(true),
        }
        .into_bundle()
        .unwrap();
        assert_eq!(bundle.ntfy.title, "New AB1 files from Microsynth:");
        assert_eq!(bundle.ntfy.body, "\nA1_hsp65.ab1");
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
