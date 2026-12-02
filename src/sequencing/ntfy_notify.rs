//! Report notifications via [ntfy](https://ntfy.sh/).

use std::time::Duration;

/// Limit for one push, so a server that never answers can't hold up the remaining PDFs.
const PUSH_TIMEOUT: Duration = Duration::from_secs(60);

/// Push `pdf_bytes` to an ntfy topic as a PDF file attachment named `file_name`.
///
/// `topic` may be a bare topic name (sent to `https://ntfy.sh/{topic}`) or a full URL.
///
/// The report lists lab numbers and resistance calls. On the public ntfy.sh server anyone who
/// knows or guesses the topic name can read it, so a bare topic logs a warning; a self-hosted
/// server URL (or an access-controlled one) avoids that.
pub async fn send_report_ntfy(
    topic: &str,
    file_name: &'static str,
    title: &str,
    pdf_bytes: Vec<u8>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let url = if topic.starts_with("http://") || topic.starts_with("https://") {
        topic.to_string()
    } else {
        log::warn!(
            "ntfy: sending the report to the public server ntfy.sh, where anyone who knows the \
             topic name can read it; set a full URL of a private server to avoid this"
        );
        format!("https://ntfy.sh/{topic}")
    };
    if url.starts_with("http://") {
        log::warn!("ntfy: {url} is unencrypted http; the report is sent in clear text");
    }

    put_pdf(&url, file_name, title, pdf_bytes, PUSH_TIMEOUT).await
}

/// Uploads the PDF to `url`, failing after `timeout`.
async fn put_pdf(
    url: &str,
    file_name: &'static str,
    title: &str,
    pdf_bytes: Vec<u8>,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    reqwest::Client::builder()
        .timeout(timeout)
        .build()?
        .put(url)
        .header("Content-Type", "application/pdf")
        .header("Filename", file_name)
        .header("Title", title)
        .body(pdf_bytes)
        .send()
        .await?
        .error_for_status()?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_to_a_silent_server_times_out() {
        // Connections are accepted by the OS backlog, but never answered.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/topic", listener.local_addr().unwrap());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = rt.block_on(put_pdf(
            &url,
            "r.pdf",
            "title",
            b"%PDF".to_vec(),
            Duration::from_millis(500),
        ));
        let error = result.unwrap_err();
        assert!(
            error
                .downcast_ref::<reqwest::Error>()
                .is_some_and(reqwest::Error::is_timeout),
            "{error}"
        );
    }
}
