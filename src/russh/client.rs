//! The SSH/SFTP [`Connector`]: [`Russh`], built on `async-ssh2-tokio` (sessions and remote
//! commands), `russh-sftp` (file access) and `russh` (host keys, private keys).
//!
//! # Threads
//!
//! [`Russh::new`] starts one worker thread with a single-threaded Tokio runtime. The app's
//! [`Connector`] calls become [`Cmd`]s on a channel; the worker answers each on the reply
//! channel inside the command and reports everything else as [`Event`]s, which
//! [`Connector::subscription`] turns into [`ClientMessage`]s. Every command that talks to
//! a server runs as its own task, so a long download doesn't hold up a directory listing.
//!
//! # Sessions
//!
//! One session per [`SessionKey`] (user, host, port), shared by all commands and held in
//! [`Worker`]. Opening one ([`Worker::session`]):
//!
//! 1. `~/.ssh/config` is read for the host ([`host_config`]): `HostName` and `Port` give
//!    the [`Target`], `User` fills in a URI without a user, `IdentityFile` and
//!    `IdentitiesOnly` choose the keys. `ProxyJump`/`ProxyCommand` are not followed.
//! 2. The host key is checked against `~/.ssh/known_hosts` ([`Worker::host_key_check`]).
//!    An unknown server is shown to the user first ([`HostKeyPrompt`]) and saved only if
//!    they accept; a changed key is refused.
//! 3. Each login of [`login_candidates`] is tried in turn ([`Worker::log_in`]): ssh-agent,
//!    the configured `IdentityFile`s, then `~/.ssh/id_{rsa,ecdsa,ed25519}`. An encrypted
//!    key is unlocked by asking for its passphrase ([`Worker::unlock_key`]).
//!
//! The login that worked is kept, so a session that drops (keepalives notice a dead link)
//! is reopened without asking again; [`Worker::with_session`] retries an operation once
//! when its session dropped while it ran. Passwords are not supported.
//!
//! # TB-Profiler
//!
//! A directory listing reads every JSON file in it as a TB-Profiler report and adds one
//! grouped item per sample ([`remote_sftp_list`]). [`run_tbprofiler`] submits a Slurm
//! array job, [`poll_unfinished_tasks`] follows it, [`delete_tbprofiler_results`] empties
//! the output folder. Everything run on the server goes through a shell, so every argument
//! is quoted ([`shell_single_quote`], [`shell_quote_remote_path`]).
//!
//! User-facing description: `docs/SSH.md`.

use async_ssh2_tokio::client::{AuthMethod, Client, ServerCheckMethod};
use percent_encoding::percent_decode_str;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileType;
use url::Url;

use cosmic::{
    Task,
    iced::{
        Subscription,
        futures::{SinkExt, StreamExt, stream as futures_stream},
        stream,
    },
    widget,
};
use std::{
    any::TypeId,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt,
    future::pending,
    hash::Hash,
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
};
use tokio::sync::{Mutex, RwLock, mpsc};

use super::{ClientAuth, ClientItem, ClientItems, ClientMessage, Connector, HostKeyPrompt};

use crate::{
    config::IconSizes,
    fl,
    item::{DirSize, Item as FileItem, ItemMetadata, ItemState, ItemThumbnail},
    location::Location,
    sequencing::tb_data::{TbProfilerJson, results_sample_id},
};
use mime_guess::MimeGuess;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::runtime::Builder;

use crate::config::TBConfig;

/// Collects the relevant output files produced by a single TB-Profiler sample run.
///
/// Each field holds the path to the corresponding file type on the remote host.
/// Fields are `None` when the file was not found for that sample.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SampleFiles {
    /// Path to the TBProfiler JSON report (`<sample>.results.json`).
    json: Option<PathBuf>,
    /// Path to the CSV summary file (`<sample>.results.csv`), if present.
    csv: Option<PathBuf>,
    /// Path to the DOCX report (`<sample>.results.docx`), if present.
    docx: Option<PathBuf>,
    /// Modification time (Unix seconds) of the first of the sample's files in the listing.
    mtime: u64,
}

use super::SlurmJobId;

/// Private keys in `~/.ssh` tried after ssh-agent, in the order `ssh` tries them. DSA keys
/// are left out: OpenSSH removed DSA and servers refuse it.
const DEFAULT_KEY_NAMES: &[&str] = &["id_rsa", "id_ecdsa", "id_ed25519"];

/// One way to log in. A new session tries them in turn until the server accepts one.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Login {
    /// The keys held by ssh-agent. Not on Windows: async-ssh2-tokio only reaches an agent
    /// through `SSH_AUTH_SOCK`, not Pageant or the OpenSSH agent's named pipe.
    #[cfg(not(windows))]
    Agent,
    KeyFile(PathBuf),
}

impl fmt::Display for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(not(windows))]
            Self::Agent => write!(f, "ssh-agent"),
            Self::KeyFile(path) => write!(f, "{}", path.display()),
        }
    }
}

/// What `~/.ssh/config` says about one host, as far as this client uses it. Read through
/// `ssh2-config`, which follows `Include` and `Host` patterns (first value wins, like
/// `ssh`) but not `Match` blocks (skipped, see [`without_match_blocks`]) or `%` tokens.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HostConfig {
    /// `HostName`: the real host to connect to, when the URI names an alias.
    host_name: Option<String>,
    /// `Port`.
    port: Option<u16>,
    /// `User`: the login name when the URI has none.
    user: Option<String>,
    /// `IdentityFile`s, tried before the default keys.
    identity_files: Vec<PathBuf>,
    /// `IdentitiesOnly yes`: try only the `IdentityFile`s.
    identities_only: bool,
    /// `ProxyJump` or `ProxyCommand` is set, which this client can't follow.
    proxied: bool,
}

/// The `~/.ssh/config` settings for `host`; empty if there is no config file. A file that
/// can't be parsed is logged and ignored, like a missing one.
fn host_config(host: &str) -> HostConfig {
    let Some(path) = dirs::home_dir().map(|home| home.join(".ssh").join("config")) else {
        return HostConfig::default();
    };
    let Ok(text) = std::fs::read_to_string(&path) else {
        return HostConfig::default();
    };
    host_config_from(&text, host).unwrap_or_else(|err| {
        log::warn!("Ignoring {}: {err}", path.display());
        HostConfig::default()
    })
}

fn host_config_from(text: &str, host: &str) -> Result<HostConfig, ssh2_config::SshParserError> {
    use ssh2_config::{ParseRule, SshConfig};

    let config = SshConfig::default().parse(
        &mut without_match_blocks(text).as_bytes(),
        ParseRule::ALLOW_UNKNOWN_FIELDS | ParseRule::ALLOW_UNSUPPORTED_FIELDS,
    )?;
    let params = config.query(host);
    let yes = |field: &str| {
        params
            .unsupported_fields
            .get(field)
            .and_then(|args| args.first())
            .is_some_and(|arg| arg.eq_ignore_ascii_case("yes"))
    };
    Ok(HostConfig {
        host_name: params.host_name.clone(),
        port: params.port,
        user: params.user.clone(),
        identity_files: params.identity_file.clone().unwrap_or_default(),
        identities_only: yes("identitiesonly"),
        proxied: params.proxy_jump.is_some()
            || params.unsupported_fields.contains_key("proxycommand"),
    })
}

/// `text` without its `Match` blocks (from a `Match` line up to the next `Host` line).
/// `ssh2-config` doesn't know `Match` and would apply the block's settings to every host;
/// leaving the block out is right whenever its condition doesn't hold. Blocks in
/// `Include`d files are still read that way.
fn without_match_blocks(text: &str) -> String {
    let keyword = |line: &str| {
        let line = line.trim_start();
        let end = line
            .find(|c: char| c.is_whitespace() || c == '=')
            .unwrap_or(line.len());
        line[..end].to_ascii_lowercase()
    };
    let mut in_match = false;
    let mut kept = String::with_capacity(text.len());
    for line in text.lines() {
        match keyword(line).as_str() {
            "match" => in_match = true,
            "host" => in_match = false,
            _ => {}
        }
        if !in_match {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept
}

/// Where a session actually connects: `HostName` and `Port` from `~/.ssh/config` applied to
/// the URI's host and port. The URI can't tell an explicit `:22` from no port, so the
/// config's `Port` is used whenever the URI's port is 22.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    host: String,
    port: u16,
}

impl Target {
    fn of(key: &SessionKey, config: &HostConfig) -> Self {
        Self {
            host: config.host_name.clone().unwrap_or_else(|| key.host.clone()),
            port: match (key.port, config.port) {
                (22, Some(port)) => port,
                (port, _) => port,
            },
        }
    }
}

/// The logins to try for a host: ssh-agent if one is running, then the host's
/// `IdentityFile`s, then each default key in `~/.ssh` (unless `IdentitiesOnly`).
fn login_candidates(config: &HostConfig) -> Result<Vec<Login>, String> {
    let home = dirs::home_dir().ok_or_else(|| {
        "Could not determine the user home directory, so no SSH key can be found".to_string()
    })?;
    #[cfg(not(windows))]
    let agent = std::env::var_os("SSH_AUTH_SOCK").is_some();
    #[cfg(windows)]
    let agent = false;
    login_candidates_in(&home.join(".ssh"), agent, config)
}

fn login_candidates_in(
    ssh_dir: &Path,
    agent: bool,
    config: &HostConfig,
) -> Result<Vec<Login>, String> {
    let mut logins = Vec::new();
    // With `IdentitiesOnly`, `ssh` only offers agent keys that match an `IdentityFile`;
    // this client can't match them, so it leaves the agent out.
    #[cfg(not(windows))]
    if agent && !config.identities_only {
        logins.push(Login::Agent);
    }
    #[cfg(windows)]
    let _ = agent;
    let configured = config.identity_files.iter().filter(|path| {
        let exists = path.is_file();
        if !exists {
            log::warn!(
                "IdentityFile {} from ~/.ssh/config not found",
                path.display()
            );
        }
        exists
    });
    let defaults = DEFAULT_KEY_NAMES
        .iter()
        .map(|name| ssh_dir.join(name))
        .filter(|path| !config.identities_only && path.is_file());
    for path in configured.cloned().chain(defaults) {
        let login = Login::KeyFile(path);
        if !logins.contains(&login) {
            logins.push(login);
        }
    }
    if logins.is_empty() {
        let looked_at = if config.identities_only {
            "the IdentityFiles set in ~/.ssh/config (IdentitiesOnly)".to_string()
        } else if config.identity_files.is_empty() {
            format!("{} in {}", DEFAULT_KEY_NAMES.join(", "), ssh_dir.display())
        } else {
            format!(
                "the IdentityFiles set in ~/.ssh/config and {} in {}",
                DEFAULT_KEY_NAMES.join(", "),
                ssh_dir.display()
            )
        };
        return Err(format!(
            "No SSH key found (looked for {looked_at}). Create one with \
             `ssh-keygen -t ed25519` and add its .pub file to ~/.ssh/authorized_keys on the \
             server."
        ));
    }
    Ok(logins)
}

/// Whether `err` means the server refused this login, so the next one is worth trying.
fn is_login_refused(err: &async_ssh2_tokio::Error) -> bool {
    use async_ssh2_tokio::Error as E;
    matches!(
        err,
        E::KeyAuthFailed
            | E::KeyInvalid(_)
            | E::AgentAuthError(_)
            | E::AgentConnectionFailed
            | E::AgentRequestIdentitiesFailed
            | E::AgentNoIdentities
            | E::AgentAuthenticationFailed
    )
}

/// The message for a failed connection to `key` at `target`.
fn connect_error(key: &SessionKey, target: &Target, err: &async_ssh2_tokio::Error) -> String {
    match err {
        async_ssh2_tokio::Error::ServerCheckFailed => {
            host_key_changed_message(&target.host, target.port)
        }
        err => format!("Connecting to {key} failed: {err}"),
    }
}

/// The user's `~/.ssh/known_hosts`. Passed to russh explicitly: its default on Windows is
/// `~\ssh\known_hosts`, without the dot, which OpenSSH doesn't use.
fn known_hosts_file() -> Result<PathBuf, String> {
    dirs::home_dir()
        .map(|home| home.join(".ssh").join("known_hosts"))
        .ok_or_else(|| "Could not determine the user home directory".to_string())
}

/// How long a prompt (trust an unknown host key, unlock an SSH key) waits for the user.
const PROMPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Fetches a server's host key by starting a handshake and rejecting the key, so nothing
/// is authenticated or sent.
async fn probe_host_key(host: &str, port: u16) -> Result<russh_core::keys::PublicKey, String> {
    struct Probe(Arc<std::sync::Mutex<Option<russh_core::keys::PublicKey>>>);

    impl russh_core::client::Handler for Probe {
        type Error = russh_core::Error;

        async fn check_server_key(
            &mut self,
            server_key: &russh_core::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            if let russh_core::keys::PublicKeyOrCertificate::PublicKey { key, .. } = server_key {
                *self.0.lock().unwrap() = Some(key.clone());
            }
            Ok(false)
        }
    }

    let seen = Arc::new(std::sync::Mutex::new(None));
    let handshake = russh_core::client::connect(
        Arc::new(russh_core::client::Config::default()),
        (host, port),
        Probe(Arc::clone(&seen)),
    );
    // The handshake fails once the key is rejected; only the key matters.
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(30), handshake).await;
    let key = seen.lock().unwrap().take();
    key.ok_or_else(|| match outcome {
        Err(_) => format!("Timed out reading the host key of {host}"),
        Ok(Err(err)) => format!("Could not read the host key of {host}: {err}"),
        Ok(Ok(_)) => format!("{host} did not present a plain host key"),
    })
}

/// Text for a host-key mismatch, which OpenSSH would also refuse.
fn host_key_changed_message(host: &str, port: u16) -> String {
    let target = if port == 22 {
        host.to_string()
    } else {
        format!("[{host}]:{port}")
    };
    format!(
        "The host key of {host} does not match the one in ~/.ssh/known_hosts. Someone could \
         be intercepting the connection, or the server was reinstalled. If you are sure it \
         is the latter, remove the old key with `ssh-keygen -R {target}` and connect again."
    )
}

/// `(normalised uri, display name, remote path)` of `uri`, after checking over SFTP that
/// the path exists. The display name is the last path component.
pub async fn dir_info(
    client: &Client,
    uri: &str,
) -> Result<(String, String, Option<PathBuf>), String> {
    let remote_file = uri.parse::<RemoteFile>().map_err(|e| e.to_string())?;
    let resolved_uri = remote_file.uri();

    let channel = client.get_channel().await.map_err(|e| e.to_string())?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| e.to_string())?;
    let sftp = SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| e.to_string())?;

    if let Err(err) = sftp.metadata(&remote_file.path).await {
        return Err(format!(
            "dir_info(): metadata error for {}: {}",
            remote_file.path, err
        ));
    }

    // Display name = last component of `remote_file.path`
    let display_name = Path::new(&remote_file.path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(&remote_file.path)
        .to_string();
    let filepath: Option<PathBuf> = Some(PathBuf::from(&remote_file.path));

    Ok((resolved_uri, display_name, filepath))
}

/// Lists the remote directory of `uri` over a new SFTP channel of `client`.
///
/// Symlinks are listed as what they point to. Besides one item per entry, it adds the
/// TB-Profiler view:
///
/// - every JSON file (by extension) is read and parsed as a TB-Profiler report; it shows as
///   susceptible when all its `dr_variants` are susceptible;
/// - files named `<sample>.results.<ext>` are grouped by sample. A sample with a `.json`
///   gets one extra item (named after the sample, `is_tbprofiler_result_as_sample`) that
///   links its JSON, CSV and DOCX, and its raw files are flagged
///   `is_tbprofiler_groupable_raw_result_file` and given the JSON's verdict, so the view
///   can show either the grouped or the raw files without listing again.
async fn remote_sftp_list(
    client: &Client,
    uri: &str,
    sizes: IconSizes,
) -> Result<Vec<FileItem>, String> {
    let remote_file = uri.parse::<RemoteFile>().map_err(|e| e.to_string())?;
    let path = remote_file.path.clone();
    let channel = client.get_channel().await.map_err(|e| e.to_string())?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| e.to_string())?;
    let sftp = SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| e.to_string())?;
    let entries = sftp
        .read_dir(path.clone())
        .await
        .map_err(|e| format!("read_dir {path}: {e:?}"))?;

    // `read_dir` describes a symlink itself, not what it points to. Stat each link's
    // target so a link to a directory lists and opens as a directory and a link to a file
    // shows the file's size and type; a dangling link keeps the link's own attributes.
    let entries: Vec<_> = futures_stream::iter(entries)
        .map(|entry| {
            let (sftp, path) = (&sftp, &path);
            async move {
                let name = entry.file_name();
                let attrs = entry.metadata();
                if attrs.is_symlink() {
                    let remote = format!("{}/{}", path.trim_end_matches('/'), name);
                    match sftp.metadata(remote.as_str()).await {
                        Ok(target) => return (name, target),
                        Err(e) => log::info!("Could not follow symlink {remote}: {e}"),
                    }
                }
                (name, attrs)
            }
        })
        .buffered(LISTING_CONCURRENCY)
        .collect()
        .await;

    // Fetch what the items need up front, over this one SFTP session with several requests
    // in flight: every JSON file once (a sample's `.results.json` serves both its own item
    // and the grouped sample item) and the child count of every subdirectory.
    let child_paths = |want_dir: bool| -> Vec<(PathBuf, String)> {
        entries
            .iter()
            .filter(|(_, attrs)| attrs.is_dir() == want_dir)
            .map(|(name, _)| name)
            .filter(|name| want_dir || is_json_path(Path::new(name)))
            .map(|name| {
                let remote = format!("{}/{}", path.trim_end_matches('/'), name);
                (PathBuf::from(&path).join(name), remote)
            })
            .collect()
    };
    let mut jsons: HashMap<PathBuf, Result<TbProfilerJson, String>> =
        futures_stream::iter(child_paths(false))
            .map(|(local, remote)| {
                let sftp = &sftp;
                async move { (local, read_remote_json(sftp, &remote).await) }
            })
            .buffer_unordered(LISTING_CONCURRENCY)
            .collect()
            .await;
    let child_counts: HashMap<PathBuf, usize> = futures_stream::iter(child_paths(true))
        .map(|(local, remote)| {
            let sftp = &sftp;
            async move { (local, count_children(sftp, &remote).await) }
        })
        .buffer_unordered(LISTING_CONCURRENCY)
        .collect()
        .await;

    let mut items = Vec::new();
    let mut samples: HashMap<String, SampleFiles> = HashMap::new();

    // ------------------------------------------------------------
    // First pass — collect samples & normal files
    // ------------------------------------------------------------
    for (entry_name, info) in entries {
        let child_path = PathBuf::from(entry_name);
        let file_type = info.file_type();
        let name = child_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let new_path = PathBuf::from(&path).join(&child_path);
        let child_uri = ssh_uri(
            remote_file.username.as_deref(),
            &remote_file.host,
            remote_file.port,
            &format!("{}/{}", path.trim_end_matches('/'), name),
        );
        let location = Location::Remote(child_uri.clone(), name.clone(), Some(new_path.clone()));

        // Always register .results.* files in the samples map for grouped items,
        // but also add them individually (is_tbprofiler_groupable_raw_result_file = true) so the
        // display layer can toggle without a rescan.
        let mut is_tbprofiler_groupable_raw_result_file = false;
        if file_type == FileType::File
            && let Some((sample_id, suffix)) = name.split_once(".results.")
        {
            let entry = samples.entry(sample_id.to_string()).or_insert(SampleFiles {
                json: None,
                csv: None,
                docx: None,
                mtime: info
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            });

            match suffix {
                "json" => entry.json = Some(new_path.clone()),
                "csv" => entry.csv = Some(new_path.clone()),
                "docx" => entry.docx = Some(new_path.clone()),
                _ => {}
            }

            is_tbprofiler_groupable_raw_result_file = true;
        }

        let metadata = {
            let mtime = info
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let is_dir = info.is_dir();
            let size_opt = (!is_dir).then_some(info.size).flatten();
            let children_opt = is_dir.then(|| child_counts.get(&new_path).copied().unwrap_or(0));
            let is_tbprofiler_json = is_json_path(&new_path);
            let mut tbprofilerjson_opt = None;
            let mut is_susceptible = None;
            if is_tbprofiler_json {
                match jsons.get(&new_path) {
                    Some(Ok(json)) => {
                        is_susceptible = Some(json.dr_variants.iter().all(|v| v.is_susceptible()));
                        tbprofilerjson_opt = Some(json.clone());
                    }
                    Some(Err(e)) => {
                        log::info!("Failed to load JSON for {}: {}", new_path.display(), e);
                    }
                    None => {}
                }
            }
            let is_tbprofiler_result_as_sample = tbprofilerjson_opt.is_some();
            ItemMetadata::RusshPath {
                mtime,
                size_opt,
                children_opt,
                is_tbprofiler_json,
                tbprofilerjson_opt,
                is_tbprofiler_result_as_sample,
                is_tbprofiler_groupable_raw_result_file,
                sample_json_path_opt: None,
                sample_csv_path_opt: None,
                sample_docx_path_opt: None,
                is_susceptible,
            }
        };

        let (mime, icon_handle_grid, icon_handle_list, icon_handle_list_condensed) =
            remote_mime_and_icons(metadata.is_dir(), &new_path, sizes);

        // Check if item is hidden
        let hidden = name.starts_with('.');

        items.push(FileItem {
            name: name.clone(),
            is_mount_point: false,
            is_client_point: false,
            display_name: name.clone(),
            metadata,
            hidden,
            location_opt: Some(location),
            image_dimensions: None,
            mime,
            icon_handle_grid,
            icon_handle_list,
            icon_handle_list_condensed,
            thumbnail_opt: Some(ItemThumbnail::NotImage),
            dir_size: DirSize::NotDirectory,
            state: ItemState::default(),
        });
    }

    // Susceptibility of each sample, from its `.results.json` (read above). Both verdicts
    // are kept, so a resistant sample's CSV and DOCX are marked resistant too.
    let sample_susceptibility: HashMap<String, bool> = items
        .iter()
        .filter_map(|item| {
            if let ItemMetadata::RusshPath {
                is_tbprofiler_groupable_raw_result_file: true,
                is_susceptible: Some(susceptible),
                ..
            } = &item.metadata
            {
                Some((results_sample_id(&item.name)?.to_string(), *susceptible))
            } else {
                None
            }
        })
        .collect();

    // Reset is_tbprofiler_groupable_raw_result_file for items whose sample group has no JSON,
    // and propagate susceptibility to non-JSON raw files
    for item in &mut items {
        let name = item.name.clone();
        if let ItemMetadata::RusshPath {
            is_tbprofiler_groupable_raw_result_file,
            is_susceptible,
            ..
        } = &mut item.metadata
            && *is_tbprofiler_groupable_raw_result_file
        {
            let sample_id = results_sample_id(&name);
            if sample_id.is_none_or(|id| samples.get(id).is_none_or(|f| f.json.is_none())) {
                *is_tbprofiler_groupable_raw_result_file = false;
            } else if let Some(id) = sample_id
                && let Some(&sus) = sample_susceptibility.get(id)
            {
                *is_susceptible = Some(sus);
            }
        }
    }

    // ------------------------------------------------------------
    // Second pass — build grouped sample items
    // ------------------------------------------------------------
    for (sample_id, files) in samples {
        if files.json.is_none() {
            continue;
        }
        let mut tbprofilerjson_opt = None;
        let mut is_susceptible = None;

        if let Some(json_path) = &files.json {
            // Read above with the other JSON files; the raw item kept its own copy.
            match jsons.remove(json_path) {
                Some(Ok(json)) => {
                    is_susceptible = Some(json.dr_variants.iter().all(|v| v.is_susceptible()));
                    tbprofilerjson_opt = Some(json);
                }
                Some(Err(e)) => log::warn!("Failed to load sample JSON: {}", e),
                None => {}
            }
        }

        let location = Location::Remote(uri.to_string(), sample_id.clone(), None);

        let metadata = ItemMetadata::RusshPath {
            mtime: files.mtime,
            size_opt: None,
            children_opt: None,
            is_tbprofiler_json: true,
            tbprofilerjson_opt,
            is_tbprofiler_result_as_sample: true,
            is_tbprofiler_groupable_raw_result_file: false,
            sample_json_path_opt: files.json.clone(),
            sample_csv_path_opt: files.csv.clone(),
            sample_docx_path_opt: files.docx.clone(),
            is_susceptible,
        };

        items.push(FileItem {
            name: sample_id.clone(),
            display_name: sample_id.clone(),
            metadata,
            hidden: false,
            location_opt: Some(location),
            image_dimensions: None,
            mime: "application/json".parse().unwrap(),
            icon_handle_grid: widget::icon::from_name("text-x-generic")
                .size(sizes.grid())
                .handle(),
            icon_handle_list: widget::icon::from_name("text-x-generic")
                .size(sizes.list())
                .handle(),
            icon_handle_list_condensed: widget::icon::from_name("text-x-generic")
                .size(sizes.list_condensed())
                .handle(),
            is_mount_point: false,
            is_client_point: false,
            thumbnail_opt: Some(ItemThumbnail::NotImage),
            dir_size: DirSize::NotDirectory,
            state: ItemState::default(),
        });
    }

    Ok(items)
}

/// The item for the remote location of `uri` itself (no TB-Profiler fields).
async fn remote_sftp_parent(
    client: &Client,
    uri: &str,
    sizes: IconSizes,
) -> Result<FileItem, String> {
    let remote_file = uri.parse::<RemoteFile>().map_err(|e| e.to_string())?;
    let path = remote_file.path.clone();
    let channel = client.get_channel().await.map_err(|e| e.to_string())?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| e.to_string())?;
    let sftp = SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| e.to_string())?;
    let metadata = sftp
        .metadata(path.clone())
        .await
        .map_err(|e| format!("metadata {path}: {e:?}"))?;

    let child_path = PathBuf::from(remote_file.path.clone());
    let name = child_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    let child_uri = remote_file.uri();

    let location = Location::Remote(
        child_uri.clone(),
        name.clone(),
        Some(PathBuf::from(remote_file.path.clone())),
    );

    let item_metadata = {
        let mtime = metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let is_dir = metadata.is_dir();
        let size_opt = (!is_dir).then_some(metadata.size).flatten();
        let children_opt = if is_dir {
            Some(count_children(&sftp, &remote_file.path).await)
        } else {
            None
        };
        ItemMetadata::RusshPath {
            mtime,
            size_opt,
            children_opt,
            is_tbprofiler_json: false,
            tbprofilerjson_opt: None,
            is_tbprofiler_result_as_sample: false,
            is_tbprofiler_groupable_raw_result_file: false,
            sample_json_path_opt: None,
            sample_csv_path_opt: None,
            sample_docx_path_opt: None,
            is_susceptible: None,
        }
    };
    let (mime, icon_handle_grid, icon_handle_list, icon_handle_list_condensed) =
        remote_mime_and_icons(metadata.is_dir(), Path::new(&remote_file.path), sizes);
    let hidden = name.starts_with('.');
    let item = FileItem {
        name: name.clone(),
        is_mount_point: false,
        is_client_point: false,
        display_name: name,
        metadata: item_metadata,
        hidden,
        location_opt: Some(location),
        image_dimensions: None,
        mime,
        icon_handle_grid,
        icon_handle_list,
        icon_handle_list_condensed,
        thumbnail_opt: Some(ItemThumbnail::NotImage),
        dir_size: DirSize::NotDirectory,
        state: ItemState::default(),
    };
    Ok(item)
}

/// MIME type and grid/list/condensed icons of a remote entry, guessed from its name (a
/// directory is `inode/directory`). Shared by the listing and the location's own item, so
/// a remote file gets the same type whichever of the two produced it.
fn remote_mime_and_icons(
    is_dir: bool,
    path: &Path,
    sizes: IconSizes,
) -> (
    mime::Mime,
    widget::icon::Handle,
    widget::icon::Handle,
    widget::icon::Handle,
) {
    // TODO: get mime from content_type?
    let mime = if is_dir {
        "inode/directory".parse().unwrap()
    } else {
        MimeGuess::from_path(path).first_or_octet_stream()
    };
    let icon_name = if is_dir {
        "folder"
    } else if mime.type_() == mime::IMAGE {
        "image-x-generic"
    } else if mime == mime::APPLICATION_PDF {
        "application-pdf"
    } else {
        "text-x-generic"
    };
    let icon = |size| widget::icon::from_name(icon_name).size(size).handle();
    (
        mime,
        icon(sizes.grid()),
        icon(sizes.list()),
        icon(sizes.list_condensed()),
    )
}

/// SFTP requests a directory listing keeps in flight at once (JSON reads, child counts).
/// Requests share one session, so this bounds open file handles and server load while
/// hiding most of the round-trip latency.
const LISTING_CONCURRENCY: usize = 16;

/// Whether `path` is treated as a (possibly TB-Profiler) JSON file, by its extension.
fn is_json_path(path: &Path) -> bool {
    MimeGuess::from_path(path).first_or_octet_stream() == mime::APPLICATION_JSON
}

/// Number of entries in the remote directory `dir`, or 0 if it can't be read.
async fn count_children(sftp: &SftpSession, dir: &str) -> usize {
    match sftp.read_dir(dir).await {
        Ok(entries) => entries
            .filter(|e| e.file_name() != "." && e.file_name() != "..")
            .count(),
        Err(e) => {
            log::info!("Could not read directory to count children: {dir}: {e}");
            0
        }
    }
}

/// Reads and parses the TB-Profiler JSON report at the remote path `path`.
async fn read_remote_json(sftp: &SftpSession, path: &str) -> Result<TbProfilerJson, String> {
    let mut file = sftp.open(path).await.map_err(|e| e.to_string())?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .await
        .map_err(|e| e.to_string())?;

    let parsed: TbProfilerJson = serde_json::from_str(&contents).map_err(|e| e.to_string())?;
    warn_tbdb_mismatch(path, &parsed);
    Ok(parsed)
}

/// Logs, once per path, that the report at `path` was made with another tbdb than the one
/// whose catalogue the AB1 analysis embeds (`tbprofiler/tbdb.toml`).
fn warn_tbdb_mismatch(path: &str, json: &TbProfilerJson) {
    static WARNED: std::sync::LazyLock<std::sync::Mutex<HashSet<String>>> =
        std::sync::LazyLock::new(Default::default);
    let db = &json.pipeline.db_version;
    if db.matches_embedded() {
        return;
    }
    let mut warned = WARNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if warned.insert(path.to_string()) {
        log::warn!(
            "{path}: TB-Profiler used {} {}, but the AB1 analysis embeds tbdb {}",
            db.name,
            db.commit,
            crate::sequencing::tb_data::TBDB_COMMIT
        );
    }
}

/// Downloads the remote `paths` into the local directory `to`, sending one `()` on
/// `progress_tx` per finished file or folder.
///
/// All directories among `paths` go into one zip built on the server
/// ([`zip_dirs_command`], in a private temp dir from [`create_remote_temp_dir`] that is
/// removed afterwards): saved at `zip_output` if given, otherwise as `<dir>.zip` or
/// `folders.zip` in `to`. Plain files are fetched one by one ([`download_streaming`]). A
/// name that already exists locally gets a free one from [`download_unique_path`]. Needs
/// `zip`, `mktemp` and a POSIX shell on the server for folders. Stops at the first error.
async fn perform_download(
    client: &Client,
    paths: Box<[PathBuf]>,
    to: PathBuf,
    zip_output: Option<PathBuf>,
    progress_tx: &tokio::sync::mpsc::UnboundedSender<()>,
) -> Result<(), anyhow::Error> {
    let mut reserved = HashSet::new();

    // Open one SFTP session to check whether each path is a directory.
    let channel = client.get_channel().await?;
    channel.request_subsystem(true, "sftp").await?;
    let sftp = SftpSession::new(channel.into_stream()).await?;

    // Partition into directories and plain files.
    let mut dirs: Vec<&PathBuf> = Vec::new();
    let mut files: Vec<&PathBuf> = Vec::new();
    for from in paths.iter() {
        if from.file_name().is_none() {
            continue;
        }
        let remote = from.to_string_lossy().replace('\\', "/");
        let is_dir = sftp
            .metadata(&remote)
            .await
            .map(|m| m.is_dir())
            .unwrap_or(false);
        if is_dir {
            dirs.push(from);
        } else {
            files.push(from);
        }
    }

    // --- Multiple (or single) directories → one combined zip ---
    if !dirs.is_empty() {
        let tmp_dir = create_remote_temp_dir(client).await?;
        let remote_zip = format!("{tmp_dir}/download.zip");
        let result = async {
            let remote_dirs: Vec<String> = dirs
                .iter()
                .map(|dir| dir.to_string_lossy().replace('\\', "/"))
                .collect();
            let zip_cmd = zip_dirs_command(&tmp_dir, &remote_zip, &remote_dirs);

            let res = client.execute(&zip_cmd).await?;
            if res.exit_status != 0 {
                return Err(anyhow::anyhow!(
                    "zip failed: stdout: {} stderr: {}",
                    res.stdout,
                    res.stderr
                ));
            }

            // Use the user-chosen path when provided (SaveFile dialog), otherwise derive a name.
            let local_target = if let Some(ref out) = zip_output {
                out.clone()
            } else {
                let zip_name = if dirs.len() == 1 {
                    format!("{}.zip", dirs[0].file_name().unwrap().to_string_lossy())
                } else {
                    "folders.zip".to_string()
                };
                let zip_stem_path = PathBuf::from(&zip_name);
                let mut t = to.join(&zip_name);
                if t.try_exists().unwrap_or(false) || reserved.contains(&t) {
                    t = download_unique_path(&zip_stem_path, &to, &mut reserved);
                }
                t
            };
            reserved.insert(local_target.clone());

            download_streaming(&sftp, &remote_zip, &local_target)
                .await
                .map_err(|err| anyhow::anyhow!("Download failed for zip: {}", err))
        }
        .await;
        // Removed whether the zip was made and fetched or not.
        let _ = client
            .execute(&format!("rm -rf -- {}", shell_single_quote(&tmp_dir)))
            .await;
        result?;
        // Each directory in dirs counts as one completed item
        for _ in dirs.iter() {
            let _ = progress_tx.send(());
        }
    }

    // --- Plain files downloaded individually ---
    for from in files {
        let name = from.file_name().unwrap();
        let remote = from.to_string_lossy().replace('\\', "/");
        let mut target = to.join(name);
        if target.try_exists().unwrap_or(false) || reserved.contains(&target) {
            target = download_unique_path(from, &to, &mut reserved);
        }
        reserved.insert(target.clone());

        if let Err(err) = download_streaming(&sftp, &remote, &target).await {
            return Err(anyhow::anyhow!("Download failed for {}: {}", remote, err));
        }
        let _ = progress_tx.send(());
    }

    Ok(())
}

/// Creates a private temporary directory on the server for a folder download's zip, in
/// `$TMPDIR` or else `/tmp`. `mktemp -d` picks an unguessable name and mode 0700, so on a
/// shared login node no other user can create the file first: `zip` would append to an
/// existing archive, and a planted symlink could redirect it.
async fn create_remote_temp_dir(client: &Client) -> anyhow::Result<String> {
    let res = client
        .execute(r#"mktemp -d "${TMPDIR:-/tmp}/cosmic-files.XXXXXXXXXX""#)
        .await?;
    parse_mktemp_output(res.exit_status, &res.stdout, &res.stderr)
}

/// The shell command that zips the remote directories `dirs` into `zip`. Each directory
/// is linked into `<tmp_dir>/stage` under its name in the archive ([`archive_names`]) and
/// zipped from there; `zip` follows the links, as it follows any symlink without `-y`.
/// Directories with the same name from different places therefore stay apart instead of
/// merging into one folder of the archive.
fn zip_dirs_command(tmp_dir: &str, zip: &str, dirs: &[String]) -> String {
    let names = archive_names(dirs);
    let stage = format!("{tmp_dir}/stage");
    let mut cmd = format!("mkdir -- {}", shell_single_quote(&stage));
    for (dir, name) in dirs.iter().zip(&names) {
        cmd.push_str(&format!(
            " && ln -s -- {} {}",
            shell_single_quote(dir),
            shell_single_quote(&format!("{stage}/{name}"))
        ));
    }
    cmd.push_str(&format!(
        " && cd {} && zip -r {}",
        shell_single_quote(&stage),
        shell_single_quote(zip)
    ));
    for name in &names {
        // `./` keeps a name starting with `-` from being read as an option; zip drops it.
        cmd.push_str(&format!(" {}", shell_single_quote(&format!("./{name}"))));
    }
    cmd
}

/// The top-level folder name of each of `dirs` in a downloaded zip: the directory's own
/// name, with ` (2)`, ` (3)`, … added when an earlier one already has it.
fn archive_names(dirs: &[String]) -> Vec<String> {
    let mut used = HashSet::new();
    dirs.iter()
        .map(|dir| {
            let base = dir
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .filter(|name| !name.is_empty())
                .unwrap_or("root")
                .to_string();
            let mut name = base.clone();
            let mut n = 2;
            while !used.insert(name.clone()) {
                name = format!("{base} ({n})");
                n += 1;
            }
            name
        })
        .collect()
}

/// The directory `mktemp -d` printed, if it succeeded and printed one absolute path.
fn parse_mktemp_output(exit_status: u32, stdout: &str, stderr: &str) -> anyhow::Result<String> {
    let dir = stdout.trim();
    if exit_status != 0 || !dir.starts_with('/') || dir.contains('\n') {
        return Err(anyhow::anyhow!(
            "Could not create a temporary directory on the server (exit {exit_status}): {}",
            stderr.trim()
        ));
    }
    Ok(dir.to_string())
}

/// Bytes requested per SFTP read while downloading. Reads are sequential round trips and
/// OpenSSH serves up to 255 KiB per request, so a large buffer keeps throughput up.
const DOWNLOAD_CHUNK_LEN: usize = 256 * 1024;

/// Streams the remote file `remote` to `local` chunk by chunk, so memory use doesn't grow
/// with the file size (async-ssh2-tokio's `download_file` reads the whole file into memory
/// first). Data goes to `<local>.part`, which is renamed to `local` only once complete, so
/// a failed download leaves no truncated file under the real name.
async fn download_streaming(
    sftp: &SftpSession,
    remote: &str,
    local: &Path,
) -> Result<(), anyhow::Error> {
    let part = partial_download_path(local);
    let result = async {
        let mut remote_file = sftp.open(remote).await?;
        let mut local_file = tokio::fs::File::create(&part).await?;
        let mut buf = vec![0u8; DOWNLOAD_CHUNK_LEN];
        loop {
            let n = remote_file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            local_file.write_all(&buf[..n]).await?;
        }
        // Finish pending writes before the file is closed and renamed.
        local_file.flush().await?;
        drop(local_file);
        tokio::fs::rename(&part, local).await?;
        Ok(())
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&part).await;
    }
    result
}

/// `<local>.part`, where [`download_streaming`] writes until the download is complete.
fn partial_download_path(local: &Path) -> PathBuf {
    let mut part = local.as_os_str().to_owned();
    part.push(".part");
    PathBuf::from(part)
}

/// A path in `to` for the file name of `from` that neither exists nor is in `reserved`,
/// and reserves it: the name itself, else `<stem> (copy N).<ext>` (localised "copy").
/// Compound extensions such as `.tar.gz` stay together.
pub fn download_unique_path(from: &Path, to: &Path, reserved: &mut HashSet<PathBuf>) -> PathBuf {
    // List of compound extensions to check
    const COMPOUND_EXTENSIONS: &[&str] = &[
        ".tar.gz",
        ".tar.bz2",
        ".tar.xz",
        ".tar.zst",
        ".tar.lz",
        ".tar.lzma",
        ".tar.sz",
        ".tar.lzo",
        ".tar.br",
        ".tar.Z",
        ".tar.pz",
    ];

    let to = to.to_owned();
    let file_name = from.file_name().and_then(|n| n.to_str()).unwrap();
    let file_name = file_name.to_string();

    // --- split into stem/ext correctly ---
    let (stem, ext) = COMPOUND_EXTENSIONS
        .iter()
        .copied()
        .find(|&e| file_name.ends_with(e))
        .map(|e| {
            (
                file_name.strip_suffix(e).unwrap().to_string(),
                Some(e[1..].to_string()),
            )
        })
        .unwrap_or_else(|| {
            from.file_stem()
                .and_then(|s| s.to_str())
                .map_or((file_name.clone(), None), |s| {
                    (
                        s.to_string(),
                        from.extension()
                            .and_then(|e| e.to_str())
                            .map(str::to_string),
                    )
                })
        });

    // --- find free name ---
    for n in 0.. {
        let new_name = if n == 0 {
            file_name.clone()
        } else {
            match &ext {
                Some(ext) => format!("{} ({} {}).{}", stem, fl!("copy_noun"), n, ext),
                None => format!("{} ({} {})", stem, fl!("copy_noun"), n),
            }
        };

        let candidate = to.join(new_name);

        // IMPORTANT: check both filesystem AND reserved names
        if !candidate.exists() && !reserved.contains(&candidate) {
            reserved.insert(candidate.clone());
            return candidate;
        }
    }

    unreachable!()
}

/// Submits TB-Profiler for the paired FASTQ files `paths` as one Slurm array job.
///
/// Every file name must end in `tb_config.pair1_suffix` or `pair2_suffix`; the part before
/// it is the sample name. Each sample needs both files, no name may contain a comma, and
/// all files must be in one directory. `out_dir` is created, then
/// [`sbatch_tbprofiler_command`] submits `script_path` as an array of one task per sample,
/// passing the sorted, comma-separated sample names, the FASTQ directory, `out_dir` and
/// `docx_template_path`. Returns the job with all tasks counted as running.
pub async fn run_tbprofiler(
    client: &Client,
    paths: Box<[PathBuf]>,
    tb_config: TBConfig,
) -> Result<SlurmJobId, anyhow::Error> {
    if tb_config.script_path.is_empty()
        || tb_config.out_dir.is_empty()
        || tb_config.docx_template_path.is_empty()
    {
        return Err(anyhow::anyhow!(
            "Please configure paths under TB profiler settings..."
        ));
    }
    let mut sample_map: BTreeMap<String, BTreeSet<u8>> = BTreeMap::new();
    for path in paths.iter() {
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| anyhow::anyhow!("Invalid filename in path: {:?}", path))?;
        if let Some(sample) = filename.strip_suffix(tb_config.pair1_suffix.as_str()) {
            sample_map.entry(sample.to_string()).or_default().insert(1);
        } else if let Some(sample) = filename.strip_suffix(tb_config.pair2_suffix.as_str()) {
            sample_map.entry(sample.to_string()).or_default().insert(2);
        } else {
            return Err(anyhow::anyhow!(
                "Unexpected FASTQ filename format: {}",
                filename
            ));
        }
    }
    if sample_map.is_empty() {
        return Err(anyhow::anyhow!("No valid FASTQ files provided"));
    }
    for (sample, reads) in &sample_map {
        if reads.len() != 2 {
            return Err(anyhow::anyhow!(
                "Sample {} does not have both {} and {} FASTQ files",
                sample,
                tb_config.pair1_suffix,
                tb_config.pair2_suffix
            ));
        }
    }
    // The script splits its sample argument on commas.
    if let Some(sample) = sample_map.keys().find(|s| s.contains(',')) {
        return Err(anyhow::anyhow!(
            "Sample name {sample:?} contains a comma, which TB-Profiler's job script \
             uses to separate samples"
        ));
    }
    let sample_ids: Vec<String> = sample_map.keys().cloned().collect();
    let sample_ids_string = sample_ids.join(",");
    let array_end = sample_ids
        .len()
        .checked_sub(1)
        .ok_or_else(|| anyhow::anyhow!("Need at least 1 sample"))?;

    let raw_sequence_dir_paired = {
        let first_parent = paths
            .first()
            .and_then(|p| p.parent())
            .ok_or_else(|| anyhow::anyhow!("Could not determine parent directory"))?;

        for p in paths.iter() {
            let parent = p
                .parent()
                .ok_or_else(|| anyhow::anyhow!("Path has no parent: {:?}", p))?;
            if parent != first_parent {
                return Err(anyhow::anyhow!(
                    "FASTQ files are in different directories: {:?} vs {:?}",
                    first_parent,
                    parent
                ));
            }
        }
        first_parent.to_string_lossy().into_owned()
    };

    // Quoted the same way here, in the sbatch command and in `delete_tbprofiler_results`,
    // so all three see the same directory.
    let out_dir = shell_quote_remote_path(&tb_config.out_dir);
    let res = client.execute(&format!("mkdir -p -- {out_dir}")).await?;
    if res.exit_status != 0 {
        return Err(anyhow::anyhow!(
            "Failed to create output directory {} (exit {}):\nstderr:\n{}",
            tb_config.out_dir,
            res.exit_status,
            res.stderr
        ));
    }

    let command_run_tbprofiler = sbatch_tbprofiler_command(
        array_end,
        &tb_config,
        &sample_ids_string,
        &raw_sequence_dir_paired,
    );
    let res = client.execute(&command_run_tbprofiler).await?;
    if res.exit_status != 0 {
        return Err(anyhow::anyhow!(
            "tbprofiler failed (exit {}):\nstdout:\n{}\nstderr:\n{}",
            res.exit_status,
            res.stdout,
            res.stderr
        ));
    }
    if !res.stderr.is_empty() {
        log::warn!("tbprofiler stderr: {}", res.stderr);
    }
    let job_id: usize = res.stdout.split(';').next().unwrap().trim().parse()?;
    let tasks = array_end
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("Overflow when calculating tasks"))?;
    let job_id = SlurmJobId {
        array_id: job_id,
        tasks,
        running_tasks: tasks,
    };
    Ok(job_id)
}

/// Slurm states of a task that has not finished yet. Counting only `RUNNING` would make a
/// job whose tasks are all still queued look finished.
const SLURM_UNFINISHED_STATES: &str = "PENDING,CONFIGURING,RUNNING,COMPLETING,SUSPENDED";

/// Number of tasks of array job `array_id` that have not finished (pending or running).
///
/// Returns `Ok(0)` once Slurm no longer knows the job, and `Err` when `squeue` itself fails
/// (e.g. the controller is busy), so a transient failure is not mistaken for completion.
async fn poll_unfinished_tasks(client: &Client, array_id: usize) -> Result<usize, anyhow::Error> {
    let cmd = format!("squeue -j {array_id} -r -h -t {SLURM_UNFINISHED_STATES} -o %i");
    let res = client.execute(&cmd).await?;
    count_unfinished_tasks(res.exit_status, &res.stdout, &res.stderr)
}

/// Interprets the output of the `squeue` call in [`poll_unfinished_tasks`].
fn count_unfinished_tasks(
    exit_status: u32,
    stdout: &str,
    stderr: &str,
) -> Result<usize, anyhow::Error> {
    if exit_status == 0 {
        return Ok(stdout.lines().filter(|l| !l.trim().is_empty()).count());
    }
    // A job that has left the controller's memory is reported as an invalid id.
    if stderr.contains("Invalid job id") {
        return Ok(0);
    }
    Err(anyhow::anyhow!(
        "squeue failed (exit {exit_status}): {}",
        stderr.trim()
    ))
}

/// Consecutive failed polls after which a job's status is no longer tracked.
const MAX_POLL_FAILURES: u32 = 20;

/// Deletes the remote `paths` with one `rm -rf` (recursive, permanent). Returns their file
/// names, one per line.
pub async fn delete_remote_files(
    client: &Client,
    paths: &[PathBuf],
) -> Result<String, anyhow::Error> {
    if paths.is_empty() {
        return Ok(String::new());
    }
    let filenames: Vec<String> = paths
        .iter()
        .map(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("<invalid>")
                .to_string()
        })
        .collect();
    let files = paths
        .iter()
        .map(|p| {
            let remote = p.to_string_lossy().replace('\\', "/");
            format!("'{}'", remote.replace('\'', "'\\''"))
        })
        .collect::<Vec<_>>()
        .join(" ");
    let command = format!("rm -rf {}", files);
    let res = client.execute(&command).await?;
    if res.exit_status != 0 {
        return Err(anyhow::anyhow!(
            "Failed to delete files (exit {}):\nstderr:\n{}",
            res.exit_status,
            res.stderr
        ));
    }
    Ok(filenames.join("\n"))
}

/// Quotes a configured remote path for the shell. A leading `~` or `~/` is kept expandable
/// (as `"$HOME"`); the rest is single-quoted, so spaces and shell metacharacters stay part
/// of the path instead of splitting it into several arguments.
fn shell_quote_remote_path(path: &str) -> String {
    if path == "~" {
        "\"$HOME\"".to_string()
    } else if let Some(rest) = path.strip_prefix("~/") {
        format!("\"$HOME\"/{}", shell_single_quote(rest))
    } else {
        shell_single_quote(path)
    }
}

/// Quotes `s` as one literal shell word.
fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// The `sbatch` command that submits one array task per sample. Every argument is quoted,
/// so paths with spaces stay one argument and sample names taken from file names can't
/// inject shell commands. Configured paths keep a leading `~` expandable.
fn sbatch_tbprofiler_command(
    array_end: usize,
    tb_config: &TBConfig,
    sample_ids: &str,
    raw_sequence_dir: &str,
) -> String {
    format!(
        "sbatch --parsable --array 0-{array_end} {} {} {} {} {}",
        shell_quote_remote_path(&tb_config.script_path),
        shell_single_quote(sample_ids),
        shell_single_quote(raw_sequence_dir),
        shell_quote_remote_path(&tb_config.out_dir),
        shell_quote_remote_path(&tb_config.docx_template_path),
    )
}

/// The `rm` command that empties the results folder `results_dir`, an absolute path ending
/// in `/results` as [`super::results_dir_in`] gives it; an error for any other path.
fn delete_tbprofiler_results_command(results_dir: &str) -> Result<String, anyhow::Error> {
    if !results_dir.starts_with('/') || !results_dir.ends_with("/results") {
        return Err(anyhow::anyhow!(
            "Refusing to delete TB-Profiler results in {results_dir:?}: not an absolute path \
             to a results folder"
        ));
    }
    // The glob stays outside the quotes so the shell still expands it.
    Ok(format!("rm -rf -- {}/*", shell_single_quote(results_dir)))
}

/// Deletes everything in the results folder `results_dir` on the server (see
/// [`delete_tbprofiler_results_command`]). Returns the command's stdout.
pub async fn delete_tbprofiler_results(
    client: &Client,
    results_dir: &str,
) -> Result<String, anyhow::Error> {
    let command = delete_tbprofiler_results_command(results_dir)?;
    let res = client.execute(&command).await?;
    if res.exit_status != 0 {
        return Err(anyhow::anyhow!(
            "Failed to delete remote file (exit {}):\nstderr:\n{}",
            res.exit_status,
            res.stderr
        ));
    }
    Ok(res.stdout)
}

/// A parsed `ssh://[user@]host[:port]/path` URI (`sftp://` is accepted too), with the user
/// and path percent-decoded.
/// Parse one with [`str::parse`]; [`RemoteFile::uri`] builds it again.
#[derive(Debug, Clone)]
pub struct RemoteFile {
    pub host: String,
    /// 22 when the URI has no port.
    pub port: u16,
    /// `None` when the URI has none; the session then takes `User` from `~/.ssh/config`.
    pub username: Option<String>,
    /// Absolute remote path without a trailing slash; `/` for the root.
    pub path: String,
}

impl RemoteFile {
    /// The normalised URI (explicit port, percent-encoded user and path).
    pub fn uri(&self) -> String {
        ssh_uri(self.username.as_deref(), &self.host, self.port, &self.path)
    }
}

/// Builds an `ssh://` URI from a decoded username and remote path, percent-encoding both.
///
/// `RemoteFile::from_str` decodes them again, so a path with spaces, `#`, `?`, `%` or
/// non-ASCII characters round-trips unchanged.
pub fn ssh_uri(username: Option<&str>, host: &str, port: u16, path: &str) -> String {
    let userpart = username.map(|u| format!("{u}@")).unwrap_or_default();
    let Ok(mut url) = Url::parse(&format!("ssh://{host}:{port}")) else {
        return format!("ssh://{userpart}{host}:{port}{path}");
    };
    if let Some(user) = username {
        let _ = url.set_username(user);
    }
    // `set_path` leaves `%` alone (it may start an escape), so escape it first.
    url.set_path(&path.replace('%', "%25"));
    url.to_string()
}

/// Why a string isn't a usable `ssh://` URI.
#[derive(Debug)]
pub enum RemoteFileError {
    InvalidUrl(String),
    UnsupportedScheme(String),
    MissingHost,
}

impl fmt::Display for RemoteFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RemoteFileError::InvalidUrl(e) => write!(f, "Invalid URL: {e}"),
            RemoteFileError::UnsupportedScheme(s) => {
                write!(f, "Unsupported scheme: {s}")
            }
            RemoteFileError::MissingHost => write!(f, "Missing host"),
        }
    }
}

impl FromStr for RemoteFile {
    type Err = RemoteFileError;

    fn from_str(uri: &str) -> Result<Self, Self::Err> {
        let url = Url::parse(uri).map_err(|e| RemoteFileError::InvalidUrl(e.to_string()))?;
        // `sftp://` names the same thing; `uri()` writes it back as `ssh://`.
        if !matches!(url.scheme(), "ssh" | "sftp") {
            return Err(RemoteFileError::UnsupportedScheme(url.scheme().to_string()));
        }
        let host = url
            .host_str()
            .ok_or(RemoteFileError::MissingHost)?
            .to_string();
        let port = url.port().unwrap_or(22);
        // `Url` returns username and path percent-encoded; SFTP and SSH need them decoded.
        let username = if url.username().is_empty() {
            None
        } else {
            Some(
                percent_decode_str(url.username())
                    .decode_utf8()
                    .map_err(|e| RemoteFileError::InvalidUrl(e.to_string()))?
                    .into_owned(),
            )
        };
        let mut path = percent_decode_str(url.path())
            .decode_utf8()
            .map_err(|e| RemoteFileError::InvalidUrl(e.to_string()))?
            .into_owned();
        if path.is_empty() {
            path = "/".into();
        }
        if path.len() > 1 && path.ends_with('/') {
            path.pop();
        }
        Ok(Self {
            host,
            port,
            username,
            path,
        })
    }
}

/// A request from [`Russh`] to the worker thread, one per [`Connector`] method. Each
/// carries the channel its answer goes back on.
enum Cmd {
    Items(IconSizes, mpsc::Sender<ClientItems>),
    /// Send the sidebar items as an [`Event::Items`].
    Rescan,
    Connect(ClientItem, tokio::sync::oneshot::Sender<anyhow::Result<()>>),
    RemoteDrive(String, tokio::sync::oneshot::Sender<anyhow::Result<()>>),
    RemoteScan(
        String,
        IconSizes,
        mpsc::Sender<Result<Vec<FileItem>, String>>,
    ),
    RemoteParent(String, IconSizes, mpsc::Sender<Result<FileItem, String>>),
    #[allow(clippy::type_complexity)]
    DirInfo(
        String,
        mpsc::Sender<Result<(String, String, Option<PathBuf>), anyhow::Error>>,
    ),
    Disconnect(ClientItem),
    Download(
        Box<[PathBuf]>,
        Vec<String>,
        PathBuf,
        Option<PathBuf>,
        tokio::sync::oneshot::Sender<anyhow::Result<()>>,
        tokio::sync::mpsc::UnboundedSender<()>,
    ),
    RunTbProfiler(
        Box<[PathBuf]>,
        Vec<String>,
        TBConfig,
        tokio::sync::oneshot::Sender<anyhow::Result<SlurmJobId>>,
    ),
    DeleteRemoteFiles(
        Box<[PathBuf]>,
        Vec<String>,
        tokio::sync::oneshot::Sender<anyhow::Result<String>>,
    ),
    DeleteTbProfilerResults(
        String,
        TBConfig,
        tokio::sync::oneshot::Sender<anyhow::Result<String>>,
    ),
    PollJobStatus(usize, String),
}

/// What the worker reports to the app; mapped one-to-one onto [`ClientMessage`] by
/// [`Connector::subscription`], except `Changed`.
enum Event {
    /// The sidebar items changed; the subscription asks for them with [`Cmd::Rescan`].
    Changed,
    Items(ClientItems),
    ClientResult(ClientItem, Result<bool, String>),
    /// Asks for an SSH key's passphrase (the dialog's password field).
    RemoteAuth(String, ClientAuth, mpsc::Sender<ClientAuth>),
    RemoteHostKey(HostKeyPrompt, mpsc::Sender<bool>),
    RemoteResult(String, Result<bool, String>),
    RunTbProfilerResult(String, Result<SlurmJobId, String>),
    DeleteRemoteFilesResult(String, Result<String, String>),
    JobStatusUpdate(String, usize, usize),
}

/// A server in the sidebar, with the login and host-key check its session was opened
/// with, so [`Connector::connect`] can open it again.
#[derive(Clone, Debug)]
pub struct Item {
    name: String,
    is_connected: bool,
    icon_opt: Option<PathBuf>,
    icon_symbolic_opt: Option<PathBuf>,
    path_opt: Option<PathBuf>,
    uri: String,
    host: String,
    port: u16,
    username: String,
    auth: AuthMethod,
    server_check: ServerCheckMethod,
}

impl Item {
    pub fn name(&self) -> String {
        self.name.clone()
    }

    pub const fn is_connected(&self) -> bool {
        self.is_connected
    }

    pub fn uri(&self) -> String {
        self.uri.clone()
    }

    pub fn host(&self) -> String {
        self.host.clone()
    }

    pub fn icon(&self, symbolic: bool) -> Option<widget::icon::Handle> {
        if symbolic {
            self.icon_symbolic_opt.as_ref()
        } else {
            self.icon_opt.as_ref()
        }
        .map(|icon| widget::icon::from_path(icon.clone()))
    }

    pub fn path(&self) -> Option<PathBuf> {
        self.path_opt.clone()
    }
}

/// The SSH connector. A handle to the worker thread that does the work (see the module
/// documentation); cloning the channels is all [`Connector`] calls do on the caller's
/// thread.
pub struct Russh {
    command_tx: mpsc::UnboundedSender<Cmd>,
    event_rx: Arc<Mutex<mpsc::UnboundedReceiver<Event>>>,
    /// Shared with the worker, read without waiting for it ([`Connector::home_dir`]).
    homes: Homes,
}

/// Remote home directories of the open sessions, by [`HomeKey`]. A plain (not async) lock,
/// so the UI thread can read it; it is never held across an `await`.
type Homes = Arc<std::sync::RwLock<HashMap<HomeKey, String>>>;

/// A server as a URI names it. Unlike [`SessionKey`] the user may be missing (then it is
/// `User` from `~/.ssh/config`), so a URI can be looked up without reading that file.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct HomeKey {
    username: Option<String>,
    host: String,
    port: u16,
}

impl HomeKey {
    fn of(remote_file: &RemoteFile) -> Self {
        Self {
            username: remote_file.username.clone(),
            host: remote_file.host.clone(),
            port: remote_file.port,
        }
    }

    fn of_session(key: &SessionKey) -> Self {
        Self {
            username: Some(key.username.clone()),
            host: key.host.clone(),
            port: key.port,
        }
    }
}

/// The remote `$HOME`, which the shell commands expand `~` to.
async fn remote_home(client: &Client) -> Result<String, String> {
    let res = client
        .execute(r#"printf '%s' "$HOME""#)
        .await
        .map_err(|e| e.to_string())?;
    parse_remote_home(res.exit_status, &res.stdout)
}

/// The home directory `printf '%s' "$HOME"` printed, if it is one absolute path.
fn parse_remote_home(exit_status: u32, stdout: &str) -> Result<String, String> {
    let home = stdout.trim_end_matches('/');
    if exit_status != 0 || !stdout.starts_with('/') || stdout.contains('\n') {
        return Err(format!("unexpected $HOME {stdout:?} (exit {exit_status})"));
    }
    Ok(if home.is_empty() { "/" } else { home }.to_string())
}

/// Shared state of the SSH worker thread.
///
/// Every command that talks to a server runs as its own task, so a long download or a
/// slow directory listing doesn't hold up the others. `dir_info`, `items`,
/// `remote_scan` and `remote_parent_item` block their caller (some on the UI thread)
/// until the worker answers, so they must never wait behind such an operation.
#[derive(Clone)]
struct Worker {
    sessions: Arc<RwLock<HashMap<SessionKey, Session>>>,
    client_items: Arc<RwLock<Vec<ClientItem>>>,
    /// Held while opening a session, so concurrent commands share one.
    connect_lock: Arc<Mutex<()>>,
    event_tx: mpsc::UnboundedSender<Event>,
    /// Filled by [`Worker::remember_home`] whenever a session is used.
    homes: Homes,
}

/// Identifies one SSH session. The same host with another user or port gets its own, so
/// `ssh://bob@host` never runs on a session that logged in as alice.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct SessionKey {
    username: String,
    host: String,
    port: u16,
}

impl SessionKey {
    /// The session for `remote_file`. A URI without a username takes `User` from
    /// `~/.ssh/config`.
    fn of(remote_file: &RemoteFile) -> Result<Self, String> {
        let username = match &remote_file.username {
            Some(username) => username.clone(),
            None => host_config(&remote_file.host).user.ok_or_else(|| {
                format!(
                    "No username for {}: put one in the address (ssh://user@{}) or set User \
                     in ~/.ssh/config",
                    remote_file.host, remote_file.host
                )
            })?,
        };
        Ok(Self {
            username,
            host: remote_file.host.clone(),
            port: remote_file.port,
        })
    }

    fn of_item(item: &Item) -> Self {
        Self {
            username: item.username.clone(),
            host: item.host.clone(),
            port: item.port,
        }
    }
}

impl fmt::Display for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}:{}", self.username, self.host, self.port)
    }
}

/// An SSH session and how it was opened, so it can be opened again once it drops.
struct Session {
    client: Arc<Client>,
    target: Target,
    auth: AuthMethod,
    server_check: ServerCheckMethod,
}

/// Keepalives let russh notice a dead link (sleep, VPN drop) and close the session, which
/// [`Worker::session`] then replaces. A link is given up after about 90 s of silence.
const KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
/// Unanswered keepalives after which the session is closed.
const KEEPALIVE_MAX: usize = 3;

/// Opens a session for `key` at `target` (see [`Target`]).
async fn open_session(
    key: &SessionKey,
    target: &Target,
    auth: AuthMethod,
    server_check: ServerCheckMethod,
) -> Result<Client, async_ssh2_tokio::Error> {
    let config = async_ssh2_tokio::Config {
        keepalive_interval: Some(KEEPALIVE_INTERVAL),
        keepalive_max: KEEPALIVE_MAX,
        ..Default::default()
    };
    Client::connect_with_config(
        (target.host.as_str(), target.port),
        key.username.as_str(),
        auth,
        server_check,
        config,
    )
    .await
}

/// Whether [`Worker::session`] may open a session for a server not connected before.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IfUnknown {
    /// Open it (host-key check, logins, prompts as needed).
    Connect,
    /// Fail with "Not connected": for calls that must not show prompts, e.g. on the UI
    /// thread, or for operations on a server the user has disconnected.
    Fail,
}

impl Worker {
    /// The live session for `remote_file`'s user, host and port. A session that has
    /// dropped is reopened with the credentials it was opened with; one that never
    /// existed is opened with the user's SSH key if `if_unknown` allows it. The flag is
    /// `true` when this call opened the session. Also records the server's home directory
    /// ([`Worker::remember_home`]).
    async fn session(
        &self,
        remote_file: &RemoteFile,
        if_unknown: IfUnknown,
    ) -> Result<(Arc<Client>, bool), String> {
        let key = SessionKey::of(remote_file)?;
        let (client, fresh) = self.open_or_reuse(&key, if_unknown).await?;
        self.remember_home(&key, Some(remote_file), &client).await;
        Ok((client, fresh))
    }

    /// Stores the remote `$HOME` of `key`'s session under the session and under the way
    /// `remote_file` names the server, asking the server only the first time.
    async fn remember_home(
        &self,
        key: &SessionKey,
        remote_file: Option<&RemoteFile>,
        client: &Client,
    ) {
        let full = HomeKey::of_session(key);
        let typed = remote_file.map(HomeKey::of);
        let known = self.homes.read().unwrap().get(&full).cloned();
        if known.is_some() && typed.as_ref().is_none_or(|typed| *typed == full) {
            return;
        }
        let home = match known {
            Some(home) => home,
            None => match remote_home(client).await {
                Ok(home) => home,
                Err(err) => {
                    log::warn!("Could not read the home directory on {key}: {err}");
                    return;
                }
            },
        };
        let mut homes = self.homes.write().unwrap();
        if let Some(typed) = typed {
            homes.insert(typed, home.clone());
        }
        homes.insert(full, home);
    }

    /// The home directory of the session for `remote_file`, if recorded.
    fn home_of(&self, remote_file: &RemoteFile) -> Option<String> {
        self.homes
            .read()
            .unwrap()
            .get(&HomeKey::of(remote_file))
            .cloned()
    }

    /// The part of [`Worker::session`] that finds or opens the session.
    async fn open_or_reuse(
        &self,
        key: &SessionKey,
        if_unknown: IfUnknown,
    ) -> Result<(Arc<Client>, bool), String> {
        let key = key.clone();
        if let Some(client) = self.live_client(&key).await {
            return Ok((client, false));
        }

        let _guard = self.connect_lock.lock().await;
        // Another task may have opened it while this one waited for the lock.
        if let Some(client) = self.live_client(&key).await {
            return Ok((client, false));
        }
        let known = self
            .sessions
            .read()
            .await
            .get(&key)
            .map(|s| (s.target.clone(), s.auth.clone(), s.server_check.clone()));
        let (client, target, auth, server_check) = match known {
            Some((target, auth, server_check)) => {
                log::info!("SSH session to {key} was closed, reconnecting");
                // The login that worked before, so no passphrase is asked for again.
                let client = open_session(&key, &target, auth.clone(), server_check.clone())
                    .await
                    .map_err(|err| connect_error(&key, &target, &err))?;
                (client, target, auth, server_check)
            }
            None if if_unknown == IfUnknown::Connect => {
                let config = host_config(&key.host);
                let target = Target::of(&key, &config);
                if config.proxied {
                    log::warn!(
                        "~/.ssh/config sets ProxyJump or ProxyCommand for {}; connecting \
                         directly to {}:{} instead",
                        key.host,
                        target.host,
                        target.port
                    );
                }
                let server_check = self.host_key_check(&target.host, target.port).await?;
                let (client, auth) = self.log_in(&key, &target, &config, &server_check).await?;
                (client, target, auth, server_check)
            }
            None => return Err(format!("Not connected to {key}")),
        };
        let client = Arc::new(client);
        self.sessions.write().await.insert(
            key,
            Session {
                client: Arc::clone(&client),
                target,
                auth,
                server_check,
            },
        );
        Ok((client, true))
    }

    /// Opens a session to `key`, trying each login of [`login_candidates`] until the server
    /// accepts one, like `ssh` does. Returns the session and the login that worked, which
    /// reconnects reuse.
    async fn log_in(
        &self,
        key: &SessionKey,
        target: &Target,
        config: &HostConfig,
        server_check: &ServerCheckMethod,
    ) -> Result<(Client, AuthMethod), String> {
        let mut refused = Vec::new();
        for login in login_candidates(config)? {
            let auth = match &login {
                #[cfg(not(windows))]
                Login::Agent => AuthMethod::with_agent(),
                Login::KeyFile(path) => match self.unlock_key(key, path).await {
                    Some(auth) => auth,
                    None => {
                        refused.push(format!("{login} (not unlocked)"));
                        continue;
                    }
                },
            };
            match open_session(key, target, auth.clone(), server_check.clone()).await {
                Ok(client) => return Ok((client, auth)),
                Err(err) if is_login_refused(&err) => {
                    log::info!("{key} refused login with {login}: {err}");
                    refused.push(login.to_string());
                }
                Err(err) => return Err(connect_error(key, target, &err)),
            }
        }
        Err(format!(
            "{key} refused every login that was tried: {}. Check that one of these keys is in \
             ~/.ssh/authorized_keys on the server.",
            refused.join(", ")
        ))
    }

    /// The login for the private key at `path`. A passphrase-protected key is unlocked by
    /// asking the user (up to three tries); `None` if they cancel or the key can't be read.
    async fn unlock_key(&self, key: &SessionKey, path: &Path) -> Option<AuthMethod> {
        match russh_core::keys::load_secret_key(path, None) {
            Ok(_) => return Some(AuthMethod::with_key_file(path, None)),
            Err(russh_core::keys::Error::KeyIsEncrypted) => {}
            Err(err) => {
                log::warn!("Skipping SSH key {}: {err}", path.display());
                return None;
            }
        }
        let mut message = format!(
            "Unlock SSH key\nEnter the passphrase of {} to log in to {key}.",
            path.display()
        );
        for _ in 0..3 {
            let passphrase = self.ask_passphrase(key, message).await?;
            if russh_core::keys::load_secret_key(path, Some(&passphrase)).is_ok() {
                return Some(AuthMethod::with_key_file(path, Some(&passphrase)));
            }
            message = format!(
                "Unlock SSH key\nWrong passphrase for {}. Try again.",
                path.display()
            );
        }
        None
    }

    /// Asks the user for a passphrase with the remote-auth dialog (title and body in
    /// `message`, separated by a newline). `None` if they cancel or don't answer in time.
    async fn ask_passphrase(&self, key: &SessionKey, message: String) -> Option<String> {
        let auth = ClientAuth {
            message,
            username_opt: None,
            domain_opt: None,
            password_opt: Some(String::new()),
            remember_opt: None,
            anonymous_opt: None,
        };
        let (auth_tx, mut auth_rx) = mpsc::channel(1);
        self.event_tx
            .send(Event::RemoteAuth(format!("ssh://{key}"), auth, auth_tx))
            .ok()?;
        // Cancelling the dialog drops the sender, which reads as `None`.
        tokio::time::timeout(PROMPT_TIMEOUT, auth_rx.recv())
            .await
            .ok()
            .flatten()
            .and_then(|auth| auth.password_opt)
    }

    /// The host-key check for a new session with `host`: verification against
    /// `~/.ssh/known_hosts`. A server not listed there yet is first shown to the user (key
    /// type and SHA256 fingerprint, as `ssh` does) and its key recorded only if they accept,
    /// so a session is never opened to a server whose identity nobody confirmed.
    async fn host_key_check(&self, host: &str, port: u16) -> Result<ServerCheckMethod, String> {
        let known_hosts = known_hosts_file()?;
        let verify = ServerCheckMethod::KnownHostsFile(known_hosts.to_string_lossy().into_owned());
        // An entry that can't be parsed also means "known": verify, and let it fail.
        match russh_core::keys::known_hosts::known_host_keys_path(host, port, &known_hosts) {
            Ok(keys) if keys.is_empty() => {}
            _ => return Ok(verify),
        }

        let server_key = probe_host_key(host, port).await?;
        let prompt = HostKeyPrompt {
            host: if port == 22 {
                host.to_string()
            } else {
                format!("{host}:{port}")
            },
            algorithm: server_key.algorithm().to_string(),
            fingerprint: server_key
                .fingerprint(russh_core::keys::HashAlg::Sha256)
                .to_string(),
        };
        let (reply_tx, mut reply_rx) = mpsc::channel(1);
        self.event_tx
            .send(Event::RemoteHostKey(prompt, reply_tx))
            .map_err(|_| "Could not ask whether to trust the server".to_string())?;
        // Cancelling the dialog drops the sender, which reads as `None`.
        let accepted = tokio::time::timeout(PROMPT_TIMEOUT, reply_rx.recv())
            .await
            .ok()
            .flatten()
            .unwrap_or(false);
        if !accepted {
            return Err(format!("The host key of {host} was not accepted"));
        }
        russh_core::keys::known_hosts::learn_known_hosts_path(
            host,
            port,
            &server_key,
            &known_hosts,
        )
        .map_err(|err| {
            format!(
                "Could not save the host key to {}: {err}",
                known_hosts.display()
            )
        })?;
        log::info!(
            "Added the host key of {host}:{port} to {}",
            known_hosts.display()
        );
        Ok(verify)
    }

    /// The session for `key` if there is one and it hasn't closed.
    async fn live_client(&self, key: &SessionKey) -> Option<Arc<Client>> {
        self.sessions
            .read()
            .await
            .get(key)
            .filter(|s| !s.client.is_closed())
            .map(|s| Arc::clone(&s.client))
    }

    /// Runs `op` on the session for `remote_file`. If it fails because the session
    /// dropped while it ran (keepalives noticed a dead link), the session is reopened and
    /// `op` runs once more. Only for operations that are safe to repeat.
    async fn with_session<T, F, Fut>(
        &self,
        remote_file: &RemoteFile,
        if_unknown: IfUnknown,
        op: F,
    ) -> Result<(T, bool), String>
    where
        F: Fn(Arc<Client>) -> Fut,
        Fut: Future<Output = Result<T, String>>,
    {
        let (client, fresh) = self.session(remote_file, if_unknown).await?;
        match op(Arc::clone(&client)).await {
            Err(err) if !fresh && client.is_closed() => {
                log::info!("SSH session dropped during an operation ({err}), retrying");
                let (client, _) = self.session(remote_file, if_unknown).await?;
                op(client).await.map(|value| (value, true))
            }
            result => result.map(|value| (value, fresh)),
        }
    }

    /// The session for `uris`, which must all be on one session, and the first URI.
    async fn session_for_uris(&self, uris: &[String]) -> anyhow::Result<(String, Arc<Client>)> {
        let remote_files = uris
            .iter()
            .map(|u| u.parse::<RemoteFile>().map_err(|e| anyhow::anyhow!(e)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let (Some(uri), Some(first)) = (uris.first(), remote_files.first()) else {
            return Err(anyhow::anyhow!("No URIs provided"));
        };
        let first_key = SessionKey::of(first).map_err(|e| anyhow::anyhow!(e))?;
        for remote_file in &remote_files {
            if SessionKey::of(remote_file).map_err(|e| anyhow::anyhow!(e))? != first_key {
                return Err(anyhow::anyhow!(
                    "All URIs must be from the same user, host and port"
                ));
            }
        }
        let (client, _) = self
            .session(first, IfUnknown::Fail)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        Ok((uri.clone(), client))
    }

    /// Adds `item` to the sidebar unless its session already has an entry; `true` if added.
    async fn add_client_item(&self, item: Item) -> bool {
        let key = SessionKey::of_item(&item);
        let mut items = self.client_items.write().await;
        let has_item = items
            .iter()
            .any(|ci| matches!(ci, ClientItem::Russh(r) if SessionKey::of_item(r) == key));
        if !has_item {
            items.push(ClientItem::Russh(item));
        }
        !has_item
    }

    /// [`Connector::connect`]: reopens a sidebar item's session with its stored login.
    async fn connect(
        self,
        client_item: ClientItem,
        result_tx: tokio::sync::oneshot::Sender<anyhow::Result<()>>,
    ) {
        let ClientItem::Russh(item) = &client_item else {
            _ = result_tx.send(Err(anyhow::anyhow!("No client item")));
            return;
        };
        let key = SessionKey::of_item(item);
        let target = Target::of(&key, &host_config(&key.host));
        let res = {
            let _guard = self.connect_lock.lock().await;
            open_session(&key, &target, item.auth.clone(), item.server_check.clone()).await
        };
        match res {
            Ok(client) => {
                let client = Arc::new(client);
                let remote_file = item.uri.parse::<RemoteFile>().ok();
                self.remember_home(&key, remote_file.as_ref(), &client)
                    .await;
                self.sessions.write().await.insert(
                    key,
                    Session {
                        client,
                        target: target.clone(),
                        auth: item.auth.clone(),
                        server_check: item.server_check.clone(),
                    },
                );
                if self
                    .add_client_item(Item {
                        is_connected: true,
                        ..item.clone()
                    })
                    .await
                {
                    _ = self.event_tx.send(Event::Changed);
                }
                _ = result_tx.send(Ok(()));
                _ = self
                    .event_tx
                    .send(Event::ClientResult(client_item, Ok(true)));
            }
            Err(err) => {
                let message = connect_error(&key, &target, &err);
                _ = result_tx.send(Err(anyhow::anyhow!(message.clone())));
                _ = self
                    .event_tx
                    .send(Event::ClientResult(client_item, Err(message)));
            }
        }
    }

    /// [`Connector::remote_drive`]: opens (or reuses) the session for `uri` and adds the
    /// server to the sidebar, at the URI's path.
    async fn remote_drive(
        self,
        uri: String,
        result_tx: tokio::sync::oneshot::Sender<anyhow::Result<()>>,
    ) {
        let remote_file = match uri.parse::<RemoteFile>() {
            Ok(rf) => rf,
            Err(err) => {
                _ = result_tx.send(Err(anyhow::anyhow!("{err}")));
                _ = self
                    .event_tx
                    .send(Event::RemoteResult(uri, Err(err.to_string())));
                return;
            }
        };
        let norm_uri = remote_file.uri();
        let result: Result<(), String> = async {
            let key = SessionKey::of(&remote_file)?;
            self.session(&remote_file, IfUnknown::Connect).await?;
            let (auth, server_check) = self
                .sessions
                .read()
                .await
                .get(&key)
                .map(|s| (s.auth.clone(), s.server_check.clone()))
                .ok_or_else(|| format!("Not connected to {key}"))?;
            let added = self
                .add_client_item(Item {
                    name: remote_file.host.clone(),
                    is_connected: true,
                    icon_opt: None,
                    icon_symbolic_opt: None,
                    path_opt: Some(PathBuf::from(&remote_file.path)),
                    uri: norm_uri.clone(),
                    host: key.host,
                    port: key.port,
                    username: key.username,
                    auth,
                    server_check,
                })
                .await;
            if added {
                _ = self.event_tx.send(Event::Changed);
            }
            Ok(())
        }
        .await;
        _ = result_tx.send(result.clone().map_err(|e| anyhow::anyhow!(e)));
        _ = self
            .event_tx
            .send(Event::RemoteResult(norm_uri, result.map(|()| true)));
    }

    /// Lists a remote directory. Failures, including a lost connection that could not be
    /// reopened, are also reported to the UI as a `RemoteResult` error, so a failed listing
    /// doesn't pass for an empty folder.
    async fn remote_scan(
        self,
        uri: String,
        sizes: IconSizes,
        items_tx: mpsc::Sender<Result<Vec<FileItem>, String>>,
    ) {
        let remote_file = match uri.parse::<RemoteFile>() {
            Ok(rf) => rf,
            Err(e) => {
                _ = items_tx.send(Err(e.to_string())).await;
                return;
            }
        };
        let norm_uri = remote_file.uri();
        let result = self
            .with_session(&remote_file, IfUnknown::Connect, |client| {
                let norm_uri = norm_uri.clone();
                async move { remote_sftp_list(&client, &norm_uri, sizes).await }
            })
            .await;
        match result {
            Ok((items, fresh)) => {
                _ = items_tx.send(Ok(items)).await;
                if fresh {
                    _ = self.event_tx.send(Event::RemoteResult(norm_uri, Ok(true)));
                }
            }
            Err(err) => {
                _ = self
                    .event_tx
                    .send(Event::RemoteResult(norm_uri, Err(err.clone())));
                _ = items_tx.send(Err(err)).await;
            }
        }
    }

    /// The item for a remote location itself. Always runs right after `remote_scan` of
    /// the same location, which reports failures to the UI, so this one only returns them.
    async fn remote_parent(
        self,
        uri: String,
        sizes: IconSizes,
        items_tx: mpsc::Sender<Result<FileItem, String>>,
    ) {
        let result = async {
            let remote_file = uri.parse::<RemoteFile>().map_err(|e| e.to_string())?;
            let norm_uri = remote_file.uri();
            self.with_session(&remote_file, IfUnknown::Connect, |client| {
                let norm_uri = norm_uri.clone();
                async move { remote_sftp_parent(&client, &norm_uri, sizes).await }
            })
            .await
            .map(|(item, _)| item)
        }
        .await;
        _ = items_tx.send(result).await;
    }

    #[allow(clippy::type_complexity)]
    async fn dir_info(
        self,
        uri: String,
        result_tx: mpsc::Sender<Result<(String, String, Option<PathBuf>), anyhow::Error>>,
    ) {
        let result = async {
            let remote_file = uri.parse::<RemoteFile>().map_err(|e| e.to_string())?;
            // Called on the UI thread: reopen a dropped session, but never open a new one.
            self.with_session(&remote_file, IfUnknown::Fail, |client| {
                let uri = uri.clone();
                async move { dir_info(&client, &uri).await }
            })
            .await
            .map(|(info, _)| info)
        }
        .await
        .map_err(|e: String| anyhow::anyhow!(e));
        _ = result_tx.send(result).await;
    }

    /// [`Connector::disconnect`]: forgets the session and its sidebar item. Later commands
    /// for that server that use [`IfUnknown::Fail`] fail until it is connected again.
    async fn disconnect(self, client_item: ClientItem) {
        let ClientItem::Russh(item) = client_item else {
            return;
        };
        let key = SessionKey::of_item(&item);
        self.sessions.write().await.remove(&key);
        self.homes.write().unwrap().retain(|home_key, _| {
            home_key.host != key.host
                || home_key.port != key.port
                || home_key
                    .username
                    .as_ref()
                    .is_some_and(|u| *u != key.username)
        });
        self.client_items.write().await.retain(|ci| {
            if let ClientItem::Russh(r) = ci {
                SessionKey::of_item(r) != key
            } else {
                true
            }
        });
        _ = self.event_tx.send(Event::Changed);
    }

    async fn download(
        self,
        paths: Box<[PathBuf]>,
        uris: Vec<String>,
        to: PathBuf,
        zip_output: Option<PathBuf>,
        result_tx: tokio::sync::oneshot::Sender<anyhow::Result<()>>,
        progress_tx: tokio::sync::mpsc::UnboundedSender<()>,
    ) {
        let result = async {
            let (_, client) = self.session_for_uris(&uris).await?;
            perform_download(&client, paths, to, zip_output, &progress_tx).await
        }
        .await;
        _ = result_tx.send(result);
    }

    async fn run_tb_profiler(
        self,
        paths: Box<[PathBuf]>,
        uris: Vec<String>,
        tb_config: TBConfig,
        result_tx: tokio::sync::oneshot::Sender<anyhow::Result<SlurmJobId>>,
    ) {
        let (uri, client) = match self.session_for_uris(&uris).await {
            Ok(found) => found,
            Err(err) => {
                _ = result_tx.send(Err(err));
                return;
            }
        };
        let result = run_tbprofiler(&client, paths, tb_config).await;
        let event_result = result.as_ref().copied().map_err(|e| e.to_string());
        _ = result_tx.send(result);
        _ = self
            .event_tx
            .send(Event::RunTbProfilerResult(uri, event_result));
    }

    async fn delete_remote_files(
        self,
        paths: Box<[PathBuf]>,
        uris: Vec<String>,
        result_tx: tokio::sync::oneshot::Sender<anyhow::Result<String>>,
    ) {
        let (uri, client) = match self.session_for_uris(&uris).await {
            Ok(found) => found,
            Err(err) => {
                _ = result_tx.send(Err(err));
                return;
            }
        };
        let result = delete_remote_files(&client, &paths).await;
        let event_result = result.as_ref().cloned().map_err(|e| e.to_string());
        _ = result_tx.send(result);
        _ = self
            .event_tx
            .send(Event::DeleteRemoteFilesResult(uri, event_result));
    }

    async fn delete_tb_profiler_results(
        self,
        uri: String,
        tb_config: TBConfig,
        result_tx: tokio::sync::oneshot::Sender<anyhow::Result<String>>,
    ) {
        let result = async {
            let (_, client) = self.session_for_uris(std::slice::from_ref(&uri)).await?;
            let remote_file = uri.parse::<RemoteFile>().map_err(|e| anyhow::anyhow!(e))?;
            let expected =
                super::results_dir_in(&tb_config.out_dir, self.home_of(&remote_file).as_deref())
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "Refusing to delete TB-Profiler results: the output directory {:?} \
                             is not set, is the filesystem root, or can't be resolved",
                            tb_config.out_dir
                        )
                    })?;
            if remote_file.path != expected {
                return Err(anyhow::anyhow!(
                    "Refusing to delete TB-Profiler results: {} is not the results folder {}",
                    remote_file.path,
                    expected
                ));
            }
            delete_tbprofiler_results(&client, &expected).await
        }
        .await;
        _ = result_tx.send(result);
    }

    /// Polls Slurm every 30 s until no task of `array_id` is pending or running. The
    /// session is looked up for every poll, so polling survives a dropped connection.
    async fn poll_job_status(self, array_id: usize, uri: String) {
        let remote_file = match uri.parse::<RemoteFile>() {
            Ok(rf) => rf,
            Err(e) => {
                log::warn!("PollJobStatus: invalid URI {uri}: {e}");
                return;
            }
        };
        let mut failures = 0;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            let polled = self
                .with_session(&remote_file, IfUnknown::Fail, |client| async move {
                    poll_unfinished_tasks(&client, array_id)
                        .await
                        .map_err(|e| e.to_string())
                })
                .await;
            let unfinished = match polled {
                Ok((n, _)) => {
                    failures = 0;
                    n
                }
                Err(e) => {
                    failures += 1;
                    log::warn!(
                        "Failed to poll job {array_id} ({failures}/{MAX_POLL_FAILURES}): {e}"
                    );
                    if failures < MAX_POLL_FAILURES {
                        continue;
                    }
                    log::warn!("Giving up on job {array_id}; its progress is no longer shown");
                    0
                }
            };
            if self
                .event_tx
                .send(Event::JobStatusUpdate(uri.clone(), array_id, unfinished))
                .is_err()
            {
                log::warn!(
                    "PollJobStatus: event_tx send failed for job_id={array_id}, stopping poll loop"
                );
                break;
            }
            if unfinished == 0 {
                break;
            }
        }
    }
}

impl Russh {
    /// Starts the worker thread and returns the handle to it. The thread runs until its
    /// command channel closes, which in practice is when the app exits.
    pub fn new() -> Self {
        let (command_tx, mut command_rx) = mpsc::unbounded_channel();
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let homes = Homes::default();
        let worker_homes = Arc::clone(&homes);
        std::thread::spawn(move || {
            let rt = Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async move {
                let worker = Worker {
                    sessions: Arc::new(RwLock::new(HashMap::new())),
                    client_items: Arc::new(RwLock::new(Vec::new())),
                    connect_lock: Arc::new(Mutex::new(())),
                    event_tx,
                    homes: worker_homes,
                };
                while let Some(command) = command_rx.recv().await {
                    let w = worker.clone();
                    match command {
                        Cmd::Items(_sizes, items_tx) => {
                            let items = w.client_items.read().await.clone();
                            _ = items_tx.send(items).await;
                        }
                        Cmd::Rescan => {
                            let items = w.client_items.read().await.clone();
                            _ = w.event_tx.send(Event::Items(items));
                        }
                        Cmd::Connect(client_item, result_tx) => {
                            tokio::spawn(w.connect(client_item, result_tx));
                        }
                        Cmd::RemoteDrive(uri, result_tx) => {
                            tokio::spawn(w.remote_drive(uri, result_tx));
                        }
                        Cmd::RemoteScan(uri, sizes, items_tx) => {
                            tokio::spawn(w.remote_scan(uri, sizes, items_tx));
                        }
                        Cmd::RemoteParent(uri, sizes, items_tx) => {
                            tokio::spawn(w.remote_parent(uri, sizes, items_tx));
                        }
                        Cmd::DirInfo(uri, result_tx) => {
                            tokio::spawn(w.dir_info(uri, result_tx));
                        }
                        Cmd::Disconnect(client_item) => {
                            tokio::spawn(w.disconnect(client_item));
                        }
                        Cmd::Download(paths, uris, to, zip_output, result_tx, progress_tx) => {
                            tokio::spawn(w.download(
                                paths,
                                uris,
                                to,
                                zip_output,
                                result_tx,
                                progress_tx,
                            ));
                        }
                        Cmd::RunTbProfiler(paths, uris, tb_config, result_tx) => {
                            tokio::spawn(w.run_tb_profiler(paths, uris, tb_config, result_tx));
                        }
                        Cmd::DeleteRemoteFiles(paths, uris, result_tx) => {
                            tokio::spawn(w.delete_remote_files(paths, uris, result_tx));
                        }
                        Cmd::DeleteTbProfilerResults(uri, tb_config, result_tx) => {
                            tokio::spawn(w.delete_tb_profiler_results(uri, tb_config, result_tx));
                        }
                        Cmd::PollJobStatus(array_id, uri) => {
                            tokio::spawn(w.poll_job_status(array_id, uri));
                        }
                    }
                }
            });
        });
        Self {
            command_tx,
            event_rx: Arc::new(Mutex::new(event_rx)),
            homes,
        }
    }
}

/// Hands `cmd` to the SSH worker thread. Returns `false`, after logging, if the worker has
/// stopped (it only does so by panicking); the command's reply channels are then dropped,
/// so callers waiting for an answer see the channel close instead of the UI panicking.
fn send_cmd(command_tx: &mpsc::UnboundedSender<Cmd>, cmd: Cmd) -> bool {
    let sent = command_tx.send(cmd).is_ok();
    if !sent {
        log::error!("SSH worker is not running; command dropped");
    }
    sent
}

impl Connector for Russh {
    fn items(&self, sizes: IconSizes) -> Option<ClientItems> {
        let (items_tx, mut items_rx) = mpsc::channel(1);
        send_cmd(&self.command_tx, Cmd::Items(sizes, items_tx));
        items_rx.blocking_recv()
    }

    fn connect(&self, item: ClientItem) -> Task<()> {
        let command_tx = self.command_tx.clone();
        Task::perform(
            async move {
                let (res_tx, res_rx) = tokio::sync::oneshot::channel();

                send_cmd(&command_tx, Cmd::Connect(item, res_tx));
                res_rx.await
            },
            |x| {
                if let Err(err) = x {
                    log::error!("{err:?}");
                }
            },
        )
    }

    fn remote_drive(&self, uri: String) -> Task<()> {
        let command_tx = self.command_tx.clone();
        Task::perform(
            async move {
                let (res_tx, res_rx) = tokio::sync::oneshot::channel();

                send_cmd(&command_tx, Cmd::RemoteDrive(uri, res_tx));
                res_rx.await
            },
            |x| {
                if let Err(err) = x {
                    log::error!("{err:?}");
                }
            },
        )
    }

    fn download_file(
        &self,
        paths: Box<[PathBuf]>,
        uris: Vec<String>,
        to: PathBuf,
        zip_output: Option<PathBuf>,
    ) -> cosmic::Task<super::DownloadEvent> {
        let command_tx = self.command_tx.clone();
        cosmic::Task::stream(cosmic::iced::stream::channel(
            16,
            move |mut event_tx: cosmic::iced::futures::channel::mpsc::Sender<
                super::DownloadEvent,
            >| async move {
                use cosmic::iced::futures::SinkExt;
                let (res_tx, mut res_rx) = tokio::sync::oneshot::channel();
                let (progress_tx, mut progress_rx) = tokio::sync::mpsc::unbounded_channel::<()>();

                // If the worker is gone, `res_rx` ends at once and the download reports it.
                send_cmd(
                    &command_tx,
                    Cmd::Download(paths, uris, to, zip_output, res_tx, progress_tx),
                );

                let result = loop {
                    tokio::select! {
                        Some(()) = progress_rx.recv() => {
                            let _ = event_tx.send(super::DownloadEvent::FileCompleted).await;
                        }
                        result = &mut res_rx => {
                            while let Ok(()) = progress_rx.try_recv() {
                                let _ = event_tx.send(super::DownloadEvent::FileCompleted).await;
                            }
                            break result;
                        }
                    }
                };

                let result = result
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("channel closed")))
                    .map_err(|e| e.to_string());
                let _ = event_tx.send(super::DownloadEvent::Complete(result)).await;
            },
        ))
    }

    fn remote_scan(&self, uri: &str, sizes: IconSizes) -> Option<Result<Vec<FileItem>, String>> {
        let (items_tx, mut items_rx) = mpsc::channel(1);

        if !send_cmd(
            &self.command_tx,
            Cmd::RemoteScan(uri.to_string(), sizes, items_tx),
        ) {
            return Some(Err("SSH worker is not running".into()));
        }

        items_rx.blocking_recv()
    }

    fn remote_parent_item(&self, uri: &str, sizes: IconSizes) -> Option<Result<FileItem, String>> {
        let (items_tx, mut items_rx) = mpsc::channel(1);

        if !send_cmd(
            &self.command_tx,
            Cmd::RemoteParent(uri.to_string(), sizes, items_tx),
        ) {
            return Some(Err("SSH worker is not running".into()));
        }

        items_rx.blocking_recv()
    }

    fn dir_info(&self, uri: &str) -> Option<(String, String, Option<PathBuf>)> {
        let (result_tx, mut result_rx) = mpsc::channel(1);
        send_cmd(&self.command_tx, Cmd::DirInfo(uri.to_string(), result_tx));
        result_rx.blocking_recv().and_then(|res| res.ok())
    }

    fn disconnect(&self, item: ClientItem) -> Task<()> {
        let command_tx = self.command_tx.clone();
        Task::future(async move {
            send_cmd(&command_tx, Cmd::Disconnect(item));
        })
    }

    fn run_tb_profiler(
        &self,
        paths: Box<[PathBuf]>,
        uris: Vec<String>,
        tb_config: TBConfig,
    ) -> Task<()> {
        let command_tx = self.command_tx.clone();
        Task::perform(
            async move {
                let (res_tx, res_rx) = tokio::sync::oneshot::channel();

                send_cmd(
                    &command_tx,
                    Cmd::RunTbProfiler(paths, uris, tb_config, res_tx),
                );

                res_rx.await
            },
            |x| match x {
                Ok(Ok(job)) => log::info!(
                    "TBProfiler started: job_id={}, tasks={}",
                    job.array_id,
                    job.tasks
                ),
                Ok(Err(err)) => log::error!("TBProfiler failed: {err}"),
                Err(err) => log::error!("Channel error: {err}"),
            },
        )
    }

    fn delete_remote_files(&self, paths: Box<[PathBuf]>, uris: Vec<String>) -> Task<()> {
        let command_tx = self.command_tx.clone();
        Task::perform(
            async move {
                let (res_tx, res_rx) = tokio::sync::oneshot::channel();

                send_cmd(&command_tx, Cmd::DeleteRemoteFiles(paths, uris, res_tx));

                res_rx.await
            },
            |x| match x {
                Ok(Ok(msg)) => log::info!("Remote files deleted: {msg}"),
                Ok(Err(err)) => log::error!("Remote file deletion failed: {err}"),
                Err(err) => log::error!("Channel error: {err}"),
            },
        )
    }

    fn poll_job_status(&self, job_id: usize, uri: String) -> Task<()> {
        let command_tx = self.command_tx.clone();
        Task::future(async move {
            send_cmd(&command_tx, Cmd::PollJobStatus(job_id, uri));
        })
    }

    fn delete_tb_profiler_results(&self, uri: String, tb_config: TBConfig) -> Task<()> {
        let command_tx = self.command_tx.clone();
        Task::perform(
            async move {
                let (res_tx, res_rx) = tokio::sync::oneshot::channel();

                send_cmd(
                    &command_tx,
                    Cmd::DeleteTbProfilerResults(uri, tb_config, res_tx),
                );

                res_rx.await
            },
            |x| match x {
                Ok(Ok(msg)) => log::info!("TBProfiler results deleted: {msg}"),
                Ok(Err(err)) => log::error!("TBProfiler deletion failed: {err}"),
                Err(err) => log::error!("Channel error: {err}"),
            },
        )
    }

    fn home_dir(&self, uri: &str) -> Option<String> {
        let remote_file = uri.parse::<RemoteFile>().ok()?;
        self.homes
            .read()
            .unwrap()
            .get(&HomeKey::of(&remote_file))
            .cloned()
    }

    fn subscription(&self) -> Subscription<ClientMessage> {
        let command_tx = self.command_tx.clone();
        let event_rx = self.event_rx.clone();
        struct Wrapper {
            command_tx: mpsc::UnboundedSender<Cmd>,
            event_rx: Arc<Mutex<mpsc::UnboundedReceiver<Event>>>,
        }
        impl Hash for Wrapper {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                TypeId::of::<Self>().hash(state);
            }
        }
        Subscription::run_with(
            Wrapper {
                command_tx,
                event_rx,
            },
            |Wrapper {
                 command_tx,
                 event_rx,
             }| {
                let command_tx = command_tx.clone();
                let event_rx = event_rx.clone();
                stream::channel(
                    1,
                    move |mut output: cosmic::iced::futures::channel::mpsc::Sender<
                        ClientMessage,
                    >| async move {
                        send_cmd(&command_tx, Cmd::Rescan);
                        while let Some(event) = event_rx.lock().await.recv().await {
                            let message = match event {
                                Event::Changed => {
                                    send_cmd(&command_tx, Cmd::Rescan);
                                    continue;
                                }
                                Event::Items(items) => ClientMessage::Items(items),
                                Event::ClientResult(item, res) => {
                                    ClientMessage::ClientResult(item, res)
                                }
                                Event::RemoteAuth(uri, auth, auth_tx) => {
                                    ClientMessage::RemoteAuth(uri, auth, auth_tx)
                                }
                                Event::RemoteHostKey(prompt, reply_tx) => {
                                    ClientMessage::RemoteHostKey(prompt, reply_tx)
                                }
                                Event::RemoteResult(uri, res) => {
                                    ClientMessage::RemoteResult(uri, res)
                                }
                                Event::RunTbProfilerResult(uri, res) => {
                                    ClientMessage::RunTbProfilerResult(uri, res)
                                }
                                Event::DeleteRemoteFilesResult(uri, res) => {
                                    ClientMessage::DeleteRemoteFilesResult(uri, res)
                                }
                                Event::JobStatusUpdate(uri, array_id, running_tasks) => {
                                    ClientMessage::JobStatusUpdate(uri, array_id, running_tasks)
                                }
                            };
                            // The app dropped this subscription; a new one takes over the
                            // event receiver.
                            if output.send(message).await.is_err() {
                                break;
                            }
                        }
                        pending().await
                    },
                )
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_file_decodes_path_and_username() {
        let rf: RemoteFile = "ssh://j%40doe@host:2222/data/my%20run/%C3%BC"
            .parse()
            .unwrap();
        assert_eq!(rf.username.as_deref(), Some("j@doe"));
        assert_eq!(rf.port, 2222);
        assert_eq!(rf.path, "/data/my run/ü");
    }

    #[test]
    fn ssh_uri_round_trips_special_names() {
        for path in [
            "/",
            "/data/my run",
            "/data/ü/x",
            "/a#b/c?d",
            "/50% done",
            "/literal%20escape",
        ] {
            let uri = ssh_uri(Some("user"), "host", 22, path);
            let rf: RemoteFile = uri.parse().unwrap();
            assert_eq!(rf.path, path, "uri {uri}");
            assert_eq!(rf.uri(), uri);
            assert_eq!(rf.username.as_deref(), Some("user"));
        }
    }

    #[test]
    fn unfinished_tasks_counts_pending_and_running() {
        assert_eq!(
            count_unfinished_tasks(0, "123_0\n123_1\n123_2\n", "").unwrap(),
            3
        );
        assert_eq!(count_unfinished_tasks(0, "", "").unwrap(), 0);
        assert_eq!(
            count_unfinished_tasks(1, "", "slurm_load_jobs error: Invalid job id specified")
                .unwrap(),
            0
        );
        assert!(count_unfinished_tasks(1, "", "slurm_load_jobs error: Socket timed out").is_err());
    }

    #[test]
    fn archive_names_keep_same_named_folders_apart() {
        let dirs = [
            "/data/run1/fastq".to_string(),
            "/data/run2/fastq".to_string(),
            "/data/fastq (2)".to_string(),
            "/data/run3/fastq/".to_string(),
            "/data/results".to_string(),
        ];
        assert_eq!(
            archive_names(&dirs),
            [
                "fastq",
                "fastq (2)",
                "fastq (2) (2)",
                "fastq (3)",
                "results"
            ]
        );
    }

    #[test]
    fn zip_command_stages_each_folder_under_its_archive_name() {
        let dirs = ["/a/x".to_string(), "/b/x".to_string()];
        assert_eq!(
            zip_dirs_command("/tmp/cf.1", "/tmp/cf.1/download.zip", &dirs),
            "mkdir -- '/tmp/cf.1/stage' \
             && ln -s -- '/a/x' '/tmp/cf.1/stage/x' \
             && ln -s -- '/b/x' '/tmp/cf.1/stage/x (2)' \
             && cd '/tmp/cf.1/stage' && zip -r '/tmp/cf.1/download.zip' './x' './x (2)'"
        );
    }

    #[test]
    fn logins_try_agent_then_default_keys_in_ssh_order() {
        let dir = tempfile::tempdir().unwrap();
        let none = HostConfig::default();
        assert!(login_candidates_in(dir.path(), false, &none).is_err());
        for name in ["id_ed25519", "id_rsa", "id_dsa"] {
            std::fs::write(dir.path().join(name), "").unwrap();
        }
        let keys = vec![
            Login::KeyFile(dir.path().join("id_rsa")),
            Login::KeyFile(dir.path().join("id_ed25519")),
        ];
        assert_eq!(login_candidates_in(dir.path(), false, &none).unwrap(), keys);
        #[cfg(not(windows))]
        assert_eq!(
            login_candidates_in(dir.path(), true, &none).unwrap(),
            [vec![Login::Agent], keys].concat()
        );
    }

    #[test]
    fn logins_put_identity_files_first_and_honour_identities_only() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["id_ed25519", "cluster_key"] {
            std::fs::write(dir.path().join(name), "").unwrap();
        }
        let mut config = HostConfig {
            identity_files: vec![
                dir.path().join("missing_key"),
                dir.path().join("cluster_key"),
                dir.path().join("id_ed25519"),
            ],
            ..HostConfig::default()
        };
        let configured = vec![
            Login::KeyFile(dir.path().join("cluster_key")),
            Login::KeyFile(dir.path().join("id_ed25519")),
        ];
        // Missing files are skipped and a default key that is also configured comes once.
        assert_eq!(
            login_candidates_in(dir.path(), false, &config).unwrap(),
            configured
        );
        config.identities_only = true;
        config.identity_files.truncate(2);
        assert_eq!(
            login_candidates_in(dir.path(), true, &config).unwrap(),
            [Login::KeyFile(dir.path().join("cluster_key"))]
        );
        config.identity_files.truncate(1);
        assert!(login_candidates_in(dir.path(), true, &config).is_err());
    }

    fn parse_host_config(config: &str, host: &str) -> HostConfig {
        host_config_from(config, host).unwrap()
    }

    #[test]
    fn host_config_reads_the_matching_host_block() {
        let config = "\
Host cluster
    HostName login.cluster.example.org
    User alice
    Port 2222
    IdentityFile /keys/cluster
    IdentitiesOnly yes

Host jumped
    ProxyJump gateway

Host proxied
    ProxyCommand ssh -W %h:%p gateway

Host *
    User bob
    ServerAliveInterval 60
    AddKeysToAgent yes
";
        assert_eq!(
            parse_host_config(config, "cluster"),
            HostConfig {
                host_name: Some("login.cluster.example.org".to_string()),
                port: Some(2222),
                user: Some("alice".to_string()),
                identity_files: vec![PathBuf::from("/keys/cluster")],
                identities_only: true,
                proxied: false,
            }
        );
        // `Host *` fills in only what no earlier block set.
        assert_eq!(
            parse_host_config(config, "other.example.org"),
            HostConfig {
                user: Some("bob".to_string()),
                ..HostConfig::default()
            }
        );
        assert!(parse_host_config(config, "jumped").proxied);
        assert!(parse_host_config(config, "proxied").proxied);
        assert_eq!(parse_host_config("", "cluster"), HostConfig::default());
        // `Match` blocks are skipped, not a reason to ignore the whole file.
        let with_match = format!("Match exec \"true\"\n    User carol\n\n{config}");
        assert_eq!(
            parse_host_config(&with_match, "cluster").user.as_deref(),
            Some("alice")
        );
    }

    #[test]
    fn target_applies_host_name_and_port_from_the_config() {
        let key = |port| SessionKey {
            username: "alice".to_string(),
            host: "cluster".to_string(),
            port,
        };
        let config = HostConfig {
            host_name: Some("login.example.org".to_string()),
            port: Some(2222),
            ..HostConfig::default()
        };
        let target = |host: &str, port| Target {
            host: host.to_string(),
            port,
        };
        assert_eq!(
            Target::of(&key(22), &config),
            target("login.example.org", 2222)
        );
        // A port in the URI wins over the config.
        assert_eq!(
            Target::of(&key(2200), &config),
            target("login.example.org", 2200)
        );
        assert_eq!(
            Target::of(&key(22), &HostConfig::default()),
            target("cluster", 22)
        );
    }

    #[test]
    fn mktemp_output_must_be_one_absolute_path() {
        assert_eq!(
            parse_mktemp_output(0, "/scratch/u/cosmic-files.aB3dE5fG7h\n", "").unwrap(),
            "/scratch/u/cosmic-files.aB3dE5fG7h"
        );
        assert!(parse_mktemp_output(1, "", "mktemp: No space left on device").is_err());
        assert!(parse_mktemp_output(0, "", "").is_err());
        assert!(parse_mktemp_output(0, "relative/dir\n", "").is_err());
        assert!(parse_mktemp_output(0, "/a\n/b\n", "").is_err());
    }

    #[test]
    fn partial_download_keeps_full_name() {
        assert_eq!(
            partial_download_path(Path::new("/dl/S1_R1.fastq.gz")),
            PathBuf::from("/dl/S1_R1.fastq.gz.part")
        );
        assert_eq!(
            partial_download_path(Path::new("/dl/folders.zip")),
            PathBuf::from("/dl/folders.zip.part")
        );
    }

    #[test]
    fn sbatch_command_quotes_every_argument() {
        let tb_config = TBConfig {
            script_path: "~/scripts/run tb.sh".into(),
            out_dir: "/data/tb out".into(),
            docx_template_path: "~/template.docx".into(),
            ..TBConfig::default()
        };
        assert_eq!(
            sbatch_tbprofiler_command(1, &tb_config, "S1,S$(rm -rf ~)2", "/data/fastq run"),
            "sbatch --parsable --array 0-1 \"$HOME\"/'scripts/run tb.sh' 'S1,S$(rm -rf ~)2' \
             '/data/fastq run' '/data/tb out' \"$HOME\"/'template.docx'"
        );
    }

    #[test]
    fn delete_results_command_quotes_results_dir() {
        assert_eq!(
            delete_tbprofiler_results_command("/data/my project/results").unwrap(),
            "rm -rf -- '/data/my project/results'/*"
        );
        assert_eq!(
            delete_tbprofiler_results_command("/x/it's/results").unwrap(),
            r"rm -rf -- '/x/it'\''s/results'/*"
        );
        assert!(delete_tbprofiler_results_command("").is_err());
        assert!(delete_tbprofiler_results_command("/").is_err());
        assert!(delete_tbprofiler_results_command("~/tb/results").is_err());
        assert!(delete_tbprofiler_results_command("/data/tb").is_err());
    }

    #[test]
    fn sftp_scheme_is_read_as_ssh() {
        let rf: RemoteFile = "sftp://alice@host/data/".parse().unwrap();
        assert_eq!(rf.username.as_deref(), Some("alice"));
        assert_eq!(rf.path, "/data");
        assert_eq!(rf.uri(), "ssh://alice@host:22/data");
        assert!("ftp://host/".parse::<RemoteFile>().is_err());
    }

    #[test]
    fn remote_home_must_be_one_absolute_path() {
        assert_eq!(parse_remote_home(0, "/home/alice").unwrap(), "/home/alice");
        assert_eq!(parse_remote_home(0, "/home/alice/").unwrap(), "/home/alice");
        assert_eq!(parse_remote_home(0, "/").unwrap(), "/");
        assert!(parse_remote_home(0, "").is_err());
        assert!(parse_remote_home(0, "home").is_err());
        assert!(parse_remote_home(1, "/home/alice").is_err());
        assert!(parse_remote_home(0, "/a\n/b").is_err());
    }
}

/// Checks that the cluster's TB-Profiler and the app use the same tbdb (the WHO catalogue
/// pinned in `tbprofiler/tbdb.toml`), over SSH with the app's own login code: the parsers
/// below are tested offline, the two `tbprofiler_live_*` tests need the server and are run by
/// name (`just tbdb-check`). See docs/TBPROFILER.md.
#[cfg(test)]
mod tbdb_sync {
    use super::*;
    use crate::sequencing::tb_data::{TBDB_COMMIT, commits_match};

    /// The `apptainer` binary and the container image the Slurm job script runs TB-Profiler
    /// with: the `container_path=` assignment and the program of the `… exec` line that uses
    /// it. `None` if the script doesn't have that shape.
    fn parse_job_script(script: &str) -> Option<(String, String)> {
        let unquote = |s: &str| s.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
        let container = script.lines().find_map(|line| {
            let line = line.trim();
            (!line.starts_with('#'))
                .then(|| line.strip_prefix("container_path="))
                .flatten()
                .map(unquote)
        })?;
        let apptainer = script.lines().find_map(|line| {
            let line = line.trim();
            if line.starts_with('#') {
                return None;
            }
            let (program, rest) = line.split_once(char::is_whitespace)?;
            let name = program.rsplit('/').next()?;
            (matches!(name, "apptainer" | "singularity") && rest.trim_start().starts_with("exec"))
                .then(|| program.to_string())
        })?;
        Some((apptainer, container))
    }

    /// The commit of the `tbdb` line of `tb-profiler list_db` (tab separated: name, commit,
    /// author, date, path); other lines, such as Python warnings, are skipped.
    fn parse_list_db(output: &str) -> Option<String> {
        output.lines().find_map(|line| {
            let mut fields = line.split('\t');
            (fields.next()? == "tbdb").then(|| fields.next().map(str::to_string))?
        })
    }

    #[test]
    fn job_script_gives_apptainer_and_container() {
        let script = "#!/usr/bin/env bash\n\
            #SBATCH --time=03:00:00\n\
            #container_path=/old/tb-profiler_6.3.0.sif\n\
            container_path=\"/data/singu/tb-profiler_6.6.6.sif\"\n\
            sample_id=x\n\
            /apps/apptainer-1.4.1/bin/apptainer exec \\\n\
            -B /data \\\n\
            \"$container_path\" tb-profiler profile \\\n";
        assert_eq!(
            parse_job_script(script),
            Some((
                "/apps/apptainer-1.4.1/bin/apptainer".to_string(),
                "/data/singu/tb-profiler_6.6.6.sif".to_string()
            ))
        );
        assert_eq!(
            parse_job_script("container_path=/c.sif\nsingularity exec \"$container_path\" x"),
            Some(("singularity".to_string(), "/c.sif".to_string()))
        );
        assert_eq!(parse_job_script("tb-profiler profile -1 a -2 b"), None);
        assert_eq!(
            parse_job_script("container_path=/c.sif\napptainer pull x"),
            None
        );
    }

    #[test]
    fn list_db_gives_the_tbdb_commit() {
        let output = "/usr/lib/python3.12/mutation_db.py:140: SyntaxWarning: invalid escape\n\
            tbdb\t0a909094\tjodyphelan\tTue Aug 5 10:43:00 2025 +0100\t/usr/local/share/tbprofiler/tbdb\n";
        assert_eq!(parse_list_db(output).as_deref(), Some("0a909094"));
        assert_eq!(parse_list_db("other\tabc1234\n"), None);
        assert_eq!(parse_list_db(""), None);
    }

    fn env(name: &str) -> String {
        std::env::var(name).unwrap_or_else(|_| panic!("set {name} (see docs/TBPROFILER.md)"))
    }

    /// A session to `TB_SSH_HOST` (user, `HostName` and `Port` from `~/.ssh/config`), with the
    /// app's login order and `~/.ssh/known_hosts` verification. Only unencrypted keys (and the
    /// agent, off Windows) are tried: a test can't show the passphrase dialog.
    async fn live_session() -> Client {
        let host = env("TB_SSH_HOST");
        let config = host_config(&host);
        let username = config
            .user
            .clone()
            .or_else(|| std::env::var("TB_SSH_USER").ok())
            .expect("no User for TB_SSH_HOST in ~/.ssh/config; set TB_SSH_USER");
        let key = SessionKey {
            username,
            host,
            port: 22,
        };
        let target = Target::of(&key, &config);
        let known_hosts = known_hosts_file().expect("~/.ssh/known_hosts");
        let check = ServerCheckMethod::KnownHostsFile(known_hosts.to_string_lossy().into_owned());
        let mut tried = Vec::new();
        for login in login_candidates(&config).expect("no SSH key") {
            let auth = match &login {
                #[cfg(not(windows))]
                Login::Agent => AuthMethod::with_agent(),
                Login::KeyFile(path) => {
                    if russh_core::keys::load_secret_key(path, None).is_err() {
                        tried.push(format!("{login} (encrypted or unreadable)"));
                        continue;
                    }
                    AuthMethod::with_key_file(path, None)
                }
            };
            match open_session(&key, &target, auth, check.clone()).await {
                Ok(client) => return client,
                Err(err) if is_login_refused(&err) => tried.push(login.to_string()),
                Err(err) => panic!("{}", connect_error(&key, &target, &err)),
            }
        }
        panic!("{key} refused every login: {}", tried.join(", "));
    }

    /// Runs `command` on the server and returns its stdout; panics on a non-zero exit.
    async fn run(client: &Client, command: &str) -> String {
        let res = client.execute(command).await.expect("ssh exec");
        assert_eq!(
            res.exit_status, 0,
            "`{command}` failed:\n{}{}",
            res.stdout, res.stderr
        );
        res.stdout
    }

    fn assert_same_tbdb(what: &str, commit: &str) {
        assert!(
            commits_match(commit, TBDB_COMMIT),
            "{what} uses tbdb {commit}, but tbprofiler/tbdb.toml pins {TBDB_COMMIT}. \
             Pin the cluster's commit with `just tbdb-pin <full sha>` (docs/TBPROFILER.md)."
        );
        println!("{what}: tbdb {commit} = pinned {TBDB_COMMIT}");
    }

    /// The newest `.results.json` in `$TB_OUT_DIR/results` (over SFTP, parsed by the app's
    /// `read_remote_json`) was made with the pinned tbdb.
    #[test]
    #[ignore = "needs SSH access to the cluster (TB_SSH_HOST, TB_OUT_DIR)"]
    fn tbprofiler_live_results_db() {
        let results = format!("{}/results", env("TB_OUT_DIR").trim_end_matches('/'));
        let rt = Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let client = live_session().await;
            let channel = client.get_channel().await.expect("channel");
            channel
                .request_subsystem(true, "sftp")
                .await
                .expect("sftp subsystem");
            let sftp = SftpSession::new(channel.into_stream())
                .await
                .expect("sftp session");
            let newest = sftp
                .read_dir(results.clone())
                .await
                .unwrap_or_else(|e| panic!("read_dir {results}: {e}"))
                .filter(|e| e.file_name().ends_with(".results.json"))
                .max_by_key(|e| e.metadata().modified().ok())
                .unwrap_or_else(|| panic!("no .results.json in {results}"));
            let path = format!("{results}/{}", newest.file_name());
            let json = read_remote_json(&sftp, &path)
                .await
                .unwrap_or_else(|e| panic!("{path}: {e}"));
            let db = &json.pipeline.db_version;
            assert_eq!(db.name, "tbdb", "{path}");
            assert_same_tbdb(&path, &db.commit);
        });
    }

    /// The container the job script (`$TB_SCRIPT`) runs ships the pinned tbdb, as
    /// `tb-profiler list_db` reports it. Catches a new container before any job has run.
    #[test]
    #[ignore = "needs SSH access to the cluster (TB_SSH_HOST, TB_SCRIPT)"]
    fn tbprofiler_live_container_db() {
        let script_path = env("TB_SCRIPT");
        let rt = Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let client = live_session().await;
            let script = run(
                &client,
                &format!("cat -- {}", shell_quote_remote_path(&script_path)),
            )
            .await;
            let (apptainer, container) = parse_job_script(&script).unwrap_or_else(|| {
                panic!("{script_path}: no container_path= and apptainer exec line")
            });
            let output = run(
                &client,
                &format!(
                    "{} exec {} tb-profiler list_db 2>/dev/null",
                    shell_quote_remote_path(&apptainer),
                    shell_quote_remote_path(&container)
                ),
            )
            .await;
            let commit = parse_list_db(&output)
                .unwrap_or_else(|| panic!("no tbdb line in `tb-profiler list_db`:\n{output}"));
            assert_same_tbdb(&container, &commit);
        });
    }
}
