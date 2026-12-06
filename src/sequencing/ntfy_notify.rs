//! Report notifications via [ntfy](https://ntfy.sh/).

use std::time::Duration;

/// Limit for one push, so a server that never answers can't hold up the app's task.
const PUSH_TIMEOUT: Duration = Duration::from_secs(60);

/// Push a plain-text message to an ntfy topic, readable in the ntfy app without a download.
///
/// `topic` may be a bare topic name (sent to `https://ntfy.sh/{topic}`) or a full URL. A body
/// with a warned row (a line starting with `(!)`) is tagged `warning`. ntfy.sh turns bodies
/// over 4096 bytes into a text attachment.
///
/// The message lists lab numbers and resistance calls. On the public ntfy.sh server anyone who
/// knows or guesses the topic name can read it, so a bare topic logs a warning; a self-hosted
/// server URL (or an access-controlled one) avoids that.
pub async fn send_text_ntfy(
    topic: &str,
    title: &str,
    body: String,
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

    post_text(&url, title, body, PUSH_TIMEOUT).await
}

/// Whether `body` has a row the reports mark as warned.
fn has_warning(body: &str) -> bool {
    body.lines().any(|l| l.starts_with("(!)"))
}

/// Posts `body` as the message to `url`, failing after `timeout`.
async fn post_text(
    url: &str,
    title: &str,
    body: String,
    timeout: Duration,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut request = reqwest::Client::builder()
        .timeout(timeout)
        .build()?
        .post(url)
        .header("Content-Type", "text/plain; charset=utf-8")
        .header("Title", title);
    if has_warning(&body) {
        request = request.header("Tags", "warning");
    }
    request.body(body).send().await?.error_for_status()?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warned_rows_are_detected() {
        assert!(has_warning("intro\n\n(!) A1.ab1\nR (!)  x"));
        assert!(!has_warning("intro\n\nA1.ab1\nS"));
    }

    #[test]
    fn push_to_a_silent_server_times_out() {
        // Connections are accepted by the OS backlog, but never answered.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/topic", listener.local_addr().unwrap());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = rt.block_on(post_text(
            &url,
            "title",
            "body".to_string(),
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
