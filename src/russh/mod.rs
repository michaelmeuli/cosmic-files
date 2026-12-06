//! Remote servers reached over SSH: the "Add remote drive" dialog, browsing with SFTP,
//! downloads, and the TB-Profiler jobs submitted to a Slurm cluster.
//!
//! This module holds the backend-neutral side: the [`Connector`] trait the app talks to,
//! the messages a connector sends back ([`ClientMessage`]), and the registry of connectors
//! ([`CLIENTS`]). The only implementation is the private `client` module (`client::Russh`),
//! compiled with the `russh` Cargo feature (on by default). Without the feature
//! [`CLIENTS`] is empty and the app hides everything remote.
//!
//! A remote location is an `ssh://[user@]host[:port]/path` URI (`Location::Remote`). The
//! user's OpenSSH setup is reused: `~/.ssh/config`, the keys in `~/.ssh`, ssh-agent (not on
//! Windows) and `~/.ssh/known_hosts`. See `docs/SSH.md` for the user-facing behaviour and
//! the TB-Profiler workflow.
//!
//! This is unrelated to the SFTP download in `sequencing::microsynth`, which opens its own
//! non-interactive session with a stored password.

use cosmic::{Task, iced::Subscription, widget};
use std::{
    collections::BTreeMap,
    fmt,
    path::PathBuf,
    sync::{Arc, LazyLock},
};
use tokio::sync::mpsc;

#[cfg(feature = "russh")]
use crate::russh::client::RemoteFile;
use crate::{config::IconSizes, config::TBConfig};

#[cfg(feature = "russh")]
mod client;

/// Whether two `ssh://` (or `sftp://`) URIs are on the same server: same host, user and
/// port. The paths may differ. If either doesn't parse, whether the two strings are equal
/// (a connection refused for its address reports the address as typed). Always `false`
/// without the `russh` feature.
#[cfg(feature = "russh")]
pub fn same_uri(a: &str, b: &str) -> bool {
    let (Ok(a_file), Ok(b_file)) = (a.parse::<RemoteFile>(), b.parse::<RemoteFile>()) else {
        return a == b;
    };

    a_file.host == b_file.host && a_file.username == b_file.username && a_file.port == b_file.port
}

#[cfg(not(feature = "russh"))]
pub fn same_uri(_a: &str, _b: &str) -> bool {
    false
}

/// The contents of the remote-authentication dialog, sent to the app with
/// [`ClientMessage::RemoteAuth`] and returned, filled in, over its channel.
///
/// The SSH client only uses it to ask for a key's passphrase: `password_opt` is
/// `Some("")` and the other `_opt` fields are `None` (a `None` field is not shown).
/// The [`fmt::Debug`] output masks the password.
#[derive(Clone)]
pub struct ClientAuth {
    /// Dialog title and body, separated by the first newline.
    pub message: String,
    pub username_opt: Option<String>,
    pub domain_opt: Option<String>,
    /// The password or passphrase field; the answer comes back here.
    pub password_opt: Option<String>,
    pub remember_opt: Option<bool>,
    pub anonymous_opt: Option<bool>,
}

// Custom debug for ClientAuth to hide password
impl fmt::Debug for ClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientAuth")
            .field("username_opt", &self.username_opt)
            .field("domain_opt", &self.domain_opt)
            .field(
                "password_opt",
                if self.password_opt.is_some() {
                    &"Some(*)"
                } else {
                    &"None"
                },
            )
            .field("remember_opt", &self.remember_opt)
            .field("anonymous_opt", &self.anonymous_opt)
            .finish()
    }
}

/// One server in the sidebar's remote section. `None` only exists so the enum isn't empty
/// without the `russh` feature; it is never constructed, and its accessors are
/// `unreachable!()`.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum ClientItem {
    #[cfg(feature = "russh")]
    Russh(client::Item),
    #[allow(dead_code)]
    None,
}

impl ClientItem {
    /// Label in the sidebar (the host name).
    pub fn name(&self) -> String {
        match self {
            #[cfg(feature = "russh")]
            Self::Russh(item) => item.name(),
            Self::None => unreachable!(),
        }
    }

    /// The normalised `ssh://` URI the server was added with.
    pub fn uri(&self) -> String {
        match self {
            #[cfg(feature = "russh")]
            Self::Russh(item) => item.uri(),
            Self::None => unreachable!(),
        }
    }

    pub fn host(&self) -> String {
        match self {
            #[cfg(feature = "russh")]
            Self::Russh(item) => item.host(),
            Self::None => unreachable!(),
        }
    }

    pub fn is_connected(&self) -> bool {
        match self {
            #[cfg(feature = "russh")]
            Self::Russh(item) => item.is_connected(),
            Self::None => unreachable!(),
        }
    }

    pub fn icon(&self, symbolic: bool) -> Option<widget::icon::Handle> {
        match self {
            #[cfg(feature = "russh")]
            Self::Russh(item) => item.icon(symbolic),
            Self::None => unreachable!(),
        }
    }

    /// The remote directory the server was added with, opened when the item is clicked.
    pub fn path(&self) -> Option<PathBuf> {
        match self {
            #[cfg(feature = "russh")]
            Self::Russh(item) => item.path(),
            Self::None => unreachable!(),
        }
    }
}

pub type ClientItems = Vec<ClientItem>;

/// A submitted TB-Profiler Slurm array job (one task per sample).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Deserialize, serde::Serialize)]
pub struct SlurmJobId {
    /// The job id `sbatch --parsable` printed.
    pub array_id: usize,
    /// Number of array tasks, i.e. samples.
    pub tasks: usize,
    /// Tasks not finished yet (pending or running). Starts at `tasks`; the app updates it
    /// from [`ClientMessage::JobStatusUpdate`].
    pub running_tasks: usize,
}

/// The host key of a server that isn't in `~/.ssh/known_hosts` yet, shown to the user before
/// it is trusted.
#[derive(Clone, Debug)]
pub struct HostKeyPrompt {
    /// `host`, or `host:port` for a port other than 22.
    pub host: String,
    /// Key type, e.g. `ssh-ed25519`.
    pub algorithm: String,
    /// `SHA256:…`, as `ssh` and `ssh-keygen -lf` print it.
    pub fingerprint: String,
}

/// What a connector reports to the app, through [`Connector::subscription`]. A `String`
/// field is the URI the message belongs to.
#[derive(Clone, Debug)]
pub enum ClientMessage {
    /// The full list of sidebar servers; sent when the subscription starts and after every
    /// change.
    Items(ClientItems),
    /// Outcome of [`Connector::connect`] for a sidebar item.
    ClientResult(ClientItem, Result<bool, String>),
    /// Asks for a passphrase with the remote-auth dialog. Send the filled-in [`ClientAuth`]
    /// back; dropping the sender cancels. The connector stops waiting after 5 minutes.
    RemoteAuth(String, ClientAuth, mpsc::Sender<ClientAuth>),
    /// Asks whether to trust an unknown server's host key; send `true` to trust it. Dropping
    /// the sender rejects it.
    RemoteHostKey(HostKeyPrompt, mpsc::Sender<bool>),
    /// Outcome of [`Connector::remote_drive`], of a listing that had to open a session, or
    /// of a failed listing (so a failure isn't shown as an empty folder). The URI is
    /// normalised.
    RemoteResult(String, Result<bool, String>),
    /// Outcome of [`Connector::run_tb_profiler`]: the submitted job, or why it failed.
    RunTbProfilerResult(String, Result<SlurmJobId, String>),
    /// Outcome of [`Connector::delete_remote_files`]: the deleted file names, one per line.
    DeleteRemoteFilesResult(String, Result<String, String>),
    /// `(uri, array_id, unfinished_tasks)` from [`Connector::poll_job_status`], every 30 s.
    /// `0` means the job is done or is no longer tracked.
    JobStatusUpdate(String, usize, usize),
}

/// Events emitted during a download operation.
#[derive(Clone, Debug)]
pub enum DownloadEvent {
    /// One file has finished downloading.
    FileCompleted,
    /// The entire download batch is done.
    Complete(Result<(), String>),
}

/// A remote backend, as the app sees it.
///
/// Methods that return a [`Task`] only start the work; results arrive as
/// [`ClientMessage`]s on [`Connector::subscription`]. Methods that return a plain value
/// **block the calling thread** until the backend answers, and some are called on the UI
/// thread; the SSH client answers them without waiting behind other operations.
///
/// All `uris` of one call must be on the same session (user, host and port). `paths` are
/// the matching remote paths.
pub trait Connector: Send + Sync {
    /// The sidebar servers (blocking). `None` if the backend has stopped.
    fn items(&self, sizes: IconSizes) -> Option<ClientItems>;
    /// Reconnects a sidebar item with the login it was added with.
    fn connect(&self, item: ClientItem) -> Task<()>;
    /// Connects to a URI typed into "Add remote drive", asking to trust a new host key and
    /// for key passphrases as needed, and adds the server to the sidebar.
    fn remote_drive(&self, uri: String) -> Task<()>;
    /// Lists a remote directory (blocking), opening a session if there is none.
    /// TB-Profiler results are read and also grouped per sample (see `docs/SSH.md`).
    fn remote_scan(
        &self,
        uri: &str,
        sizes: IconSizes,
    ) -> Option<Result<Vec<crate::item::Item>, String>>;
    /// The item for the location itself (blocking).
    fn remote_parent_item(
        &self,
        uri: &str,
        sizes: IconSizes,
    ) -> Option<Result<crate::item::Item, String>>;
    /// `(normalised uri, display name, remote path)` of a location (blocking). Never opens a
    /// new session, only reopens a dropped one. `None` on any failure.
    fn dir_info(&self, uri: &str) -> Option<(String, String, Option<PathBuf>)>;
    /// Closes the session and removes the server from the sidebar.
    fn disconnect(&self, item: ClientItem) -> Task<()>;
    /// Downloads `paths` into the local directory `to`. Emits one
    /// [`DownloadEvent::FileCompleted`] per file or folder, then [`DownloadEvent::Complete`].
    /// Folders are zipped on the server into one archive, saved at `zip_output` if given.
    /// Existing local files are never overwritten.
    fn download_file(
        &self,
        paths: Box<[PathBuf]>,
        uris: Vec<String>,
        to: PathBuf,
        zip_output: Option<PathBuf>,
    ) -> Task<DownloadEvent>;
    /// Submits a Slurm array job that runs the configured TB-Profiler script on the paired
    /// FASTQ files `paths`. Answered by [`ClientMessage::RunTbProfilerResult`].
    fn run_tb_profiler(
        &self,
        paths: Box<[PathBuf]>,
        uris: Vec<String>,
        tb_config: TBConfig,
    ) -> Task<()>;
    /// Permanently deletes `paths` (`rm -rf`, no trash). Answered by
    /// [`ClientMessage::DeleteRemoteFilesResult`].
    fn delete_remote_files(&self, paths: Box<[PathBuf]>, uris: Vec<String>) -> Task<()>;
    /// Permanently deletes everything in the TB-Profiler results folder `uri`. Refused
    /// unless `uri`'s path is `<out_dir>/results` ([`tbprofiler_results_dir`]).
    fn delete_tb_profiler_results(&self, uri: String, tb_config: TBConfig) -> Task<()>;
    /// Polls Slurm for array job `job_id` until it finishes, sending
    /// [`ClientMessage::JobStatusUpdate`]s.
    fn poll_job_status(&self, job_id: usize, uri: String) -> Task<()>;
    /// The stream of [`ClientMessage`]s. Only one subscription receives events at a time.
    fn subscription(&self) -> Subscription<ClientMessage>;
    /// The remote home directory (`$HOME`) of the session for `uri`, if one has been opened.
    /// Never blocks, so the view may call it.
    fn home_dir(&self, uri: &str) -> Option<String>;
}

/// Name of a connector in [`CLIENTS`] (`"russh"`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ClientKey(pub &'static str);
pub type ClientMap = BTreeMap<ClientKey, Box<dyn Connector>>;
pub type Clients = Arc<ClientMap>;

/// The absolute remote path of the TB-Profiler results folder, `<out_dir>/results`, on the
/// server of `uri`. An `out_dir` starting with `~` or not starting with `/` is relative to the
/// remote home directory, as in the shell commands that create and fill it, and resolving it
/// needs the session's home, known once a session to that server is open. `None` if
/// `out_dir` is unset or the filesystem root, or the home directory isn't known.
pub fn tbprofiler_results_dir(uri: &str, out_dir: &str) -> Option<String> {
    let out_dir = out_dir.trim();
    let home = if out_dir.starts_with('/') {
        None
    } else {
        Some(CLIENTS.values().find_map(|client| client.home_dir(uri))?)
    };
    results_dir_in(out_dir, home.as_deref())
}

/// `<out_dir>/results` as an absolute path, with a relative or `~` `out_dir` resolved
/// against `home`. Repeated and trailing slashes are dropped. `None` if `out_dir` is empty
/// or the root, or is relative and `home` is `None` or not absolute.
pub fn results_dir_in(out_dir: &str, home: Option<&str>) -> Option<String> {
    let out_dir = out_dir.trim();
    if out_dir.is_empty() {
        return None;
    }
    let absolute = if out_dir.starts_with('/') {
        out_dir.to_string()
    } else {
        let home = home.filter(|home| home.starts_with('/'))?;
        let rest = if out_dir == "~" {
            ""
        } else {
            out_dir.strip_prefix("~/").unwrap_or(out_dir)
        };
        // `~user` would be another user's home; not supported.
        if rest.starts_with('~') {
            return None;
        }
        format!("{home}/{rest}")
    };
    let parts: Vec<&str> = absolute
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect();
    if parts.is_empty() || parts.contains(&"..") {
        return None;
    }
    Some(format!("/{}/results", parts.join("/")))
}

/// Builds the connector registry: `"russh"` with the `russh` feature, otherwise empty.
pub fn clients() -> Clients {
    #[allow(unused_mut)]
    let mut clients = ClientMap::new();

    #[cfg(feature = "russh")]
    {
        clients.insert(ClientKey("russh"), Box::new(client::Russh::new()));
    }

    Clients::new(clients)
}

/// The app's connectors, created on first use (which starts the SSH worker thread).
pub static CLIENTS: LazyLock<Clients> = LazyLock::new(clients);

#[cfg(test)]
mod tests {
    use super::results_dir_in;

    #[test]
    fn results_dir_resolves_home_relative_out_dirs() {
        let home = Some("/home/alice");
        assert_eq!(
            results_dir_in("/data/tb/", home).as_deref(),
            Some("/data/tb/results")
        );
        assert_eq!(
            results_dir_in("/data//tb", None).as_deref(),
            Some("/data/tb/results")
        );
        assert_eq!(
            results_dir_in("~/tb out", home).as_deref(),
            Some("/home/alice/tb out/results")
        );
        assert_eq!(
            results_dir_in("~", home).as_deref(),
            Some("/home/alice/results")
        );
        assert_eq!(
            results_dir_in("tb", home).as_deref(),
            Some("/home/alice/tb/results")
        );
        assert_eq!(results_dir_in("~/tb", None), None);
        assert_eq!(results_dir_in("~bob/tb", home), None);
        assert_eq!(results_dir_in("", home), None);
        assert_eq!(results_dir_in(" / ", home), None);
        assert_eq!(results_dir_in("/data/../etc", home), None);
    }
}
