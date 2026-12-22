// SPDX-License-Identifier: GPL-3.0-only

use std::any::TypeId;
use std::num::NonZeroU16;
use std::path::PathBuf;

use cosmic::cosmic_config::cosmic_config_derive::CosmicConfigEntry;
use cosmic::cosmic_config::{self, CosmicConfigEntry};
use cosmic::iced::Subscription;
use cosmic::{Application, theme};
use serde::{Deserialize, Serialize};

use crate::FxOrderMap;
use crate::app::App;
use crate::location::Location;
use crate::sequencing::ab1_filename::Ab1GeneSet;
use crate::tab::{HeadingOptions, View};

pub use crate::context_action::{ContextActionPreset, ContextActionSelection};

pub const CONFIG_VERSION: u64 = 1;

/// App ID this fork used before it became `io.github.michaelmeuli.TbExplorer`.
const LEGACY_APP_ID: &str = "com.system76.CosmicFiles";

/// Copies the settings stored under [`LEGACY_APP_ID`] in `base/cosmic` to the
/// current [`App::APP_ID`] the first time the renamed app starts, so the
/// config (paths, SMTP, …) and state survive the ID change. Does nothing once
/// the new directory exists, so later upstream COSMIC Files settings are
/// never picked up again.
fn migrate_legacy_app_id(base: Option<PathBuf>) {
    let Some(base) = base else { return };
    let cosmic = base.join("cosmic");
    let old = cosmic.join(LEGACY_APP_ID);
    let new = cosmic.join(App::APP_ID);
    if new.exists() || !old.is_dir() {
        return;
    }
    match copy_dir_recursive(&old, &new) {
        Ok(()) => log::info!(
            "migrated settings from {} to {}",
            old.display(),
            new.display()
        ),
        Err(err) => {
            log::warn!("failed to migrate settings from {}: {err}", old.display());
            // Leave no half-copied directory behind, so the next start retries.
            let _ = std::fs::remove_dir_all(&new);
        }
    }
}

fn copy_dir_recursive(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

// Default icon sizes
pub const ICON_SIZE_LIST: u16 = 32;
pub const ICON_SIZE_LIST_CONDENSED: u16 = 48;
pub const ICON_SIZE_GRID: u16 = 64;
// TODO: 5 is an arbitrary number. Maybe there's a better icon size max
pub const ICON_SCALE_MAX: u16 = 5;

macro_rules! percent {
    ($perc:expr, $pixel:ident) => {
        (($perc.get() as f32 * $pixel as f32) / 100.).clamp(1., ($pixel * ICON_SCALE_MAX) as _)
    };
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum AppTheme {
    Dark,
    Light,
    System,
}

impl AppTheme {
    pub fn theme(&self) -> theme::Theme {
        match self {
            Self::Dark => {
                let mut t = theme::system_dark();
                t.theme_type.prefer_dark(Some(true));
                t
            }
            Self::Light => {
                let mut t = theme::system_light();
                t.theme_type.prefer_dark(Some(false));
                t
            }
            Self::System => theme::system_preference(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Favorite {
    Home,
    Documents,
    Downloads,
    Music,
    Pictures,
    Videos,
    Path(PathBuf),
    Network {
        uri: String,
        name: String,
        path: PathBuf,
    },
    Remote {
        uri: String,
        name: String,
        path: PathBuf,
    },
    /// A path with a custom name chosen by the user
    Named {
        path: PathBuf,
        name: String,
    },
}

impl Favorite {
    pub fn from_path(path: PathBuf) -> Self {
        // Ensure that special folders are handled properly
        [
            Self::Home,
            Self::Documents,
            Self::Downloads,
            Self::Music,
            Self::Pictures,
            Self::Videos,
        ]
        .into_iter()
        .find(|fav| fav.path_opt().as_ref() == Some(&path))
        .unwrap_or(Self::Path(path))
    }

    pub fn path_opt(&self) -> Option<PathBuf> {
        match self {
            Self::Home => dirs::home_dir(),
            Self::Documents => dirs::document_dir(),
            Self::Downloads => dirs::download_dir(),
            Self::Music => dirs::audio_dir(),
            Self::Pictures => dirs::picture_dir(),
            Self::Videos => dirs::video_dir(),
            Self::Path(path) => Some(path.clone()),
            Self::Network { path, .. } => Some(path.clone()),
            Self::Remote { path, .. } => Some(path.clone()),
            Self::Named { path, .. } => Some(path.clone()),
        }
    }

    /// Name shown in the sidebar, or `None` if the path has no usable file name
    pub fn display_name(&self) -> Option<String> {
        match self {
            Self::Home => Some(crate::fl!("home")),
            Self::Named { name, .. } | Self::Network { name, .. } | Self::Remote { name, .. } => {
                Some(name.clone())
            }
            _ => self
                .path_opt()?
                .file_name()
                .and_then(|x| x.to_str())
                .map(ToString::to_string),
        }
    }

    /// Return this favorite with a custom sidebar label chosen by the user
    pub fn with_label(&self, name: &str) -> Self {
        match self {
            Self::Network { uri, path, .. } => Self::Network {
                uri: uri.clone(),
                name: name.to_string(),
                path: path.clone(),
            },
            Self::Remote { uri, path, .. } => Self::Remote {
                uri: uri.clone(),
                name: name.to_string(),
                path: path.clone(),
            },
            other => match other.path_opt() {
                Some(path) => Self::Named {
                    path,
                    name: name.to_string(),
                },
                None => other.clone(),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TypeToSearch {
    Recursive,
    EnterPath,
    SelectByPrefix,
}

#[derive(Clone, CosmicConfigEntry, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct State {
    pub sort_names: FxOrderMap<String, (HeadingOptions, bool)>,
    pub dialog_sort_name: (HeadingOptions, bool),
    /// Last local folder shown in the active tab; startup fallback when
    /// `ab1_scan_path` is unset or missing.
    pub last_location: Option<PathBuf>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            sort_names: FxOrderMap::from_iter(dirs::download_dir().into_iter().map(|dir| {
                (
                    Location::Path(dir).normalize().to_string(),
                    (HeadingOptions::Modified, false),
                )
            })),
            dialog_sort_name: (HeadingOptions::Modified, false),
            last_location: None,
        }
    }
}

impl State {
    pub fn load() -> (Option<cosmic_config::Config>, Self) {
        migrate_legacy_app_id(cosmic_config::get_state_dir());
        match cosmic_config::Config::new_state(App::APP_ID, CONFIG_VERSION) {
            Ok(config_handler) => {
                let config = match Self::get_entry(&config_handler) {
                    Ok(ok) => ok,
                    Err((errs, config)) => {
                        log::info!("errors loading config: {errs:?}");
                        config
                    }
                };
                (Some(config_handler), config)
            }
            Err(err) => {
                log::error!("failed to create config handler: {err}");
                (None, Self::default())
            }
        }
    }

    pub fn subscription() -> Subscription<cosmic_config::Update<Self>> {
        struct ConfigSubscription;
        cosmic_config::config_state_subscription(
            TypeId::of::<ConfigSubscription>(),
            App::APP_ID.into(),
            CONFIG_VERSION,
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, CosmicConfigEntry, Deserialize, Serialize)]
#[serde(default)]
pub struct TBConfig {
    pub script_path: String,
    pub out_dir: String,
    pub docx_template_path: String,
    pub pair1_suffix: String,
    pub pair2_suffix: String,
    pub ab1_scan_path: String,
    pub ab1_cache_path: String,
    pub ab1_out_dir_csv: String,
    pub ab1_out_dir_pdf: String,
    pub ab1_scan_path_2: String,
    pub ab1_cache_path_2: String,
    pub ab1_out_dir_csv_2: String,
    pub ab1_out_dir_pdf_2: String,
    /// Folder for the alignment PDFs of resistance reads (erm41, 23S, pncA, Mtb rrs and rpoB);
    /// a subfolder per year is added. Empty = no automatic export.
    pub ab1_out_dir_align_resistance: String,
    /// The same for identification reads (hsp65, NTM rpoB, 16S).
    pub ab1_out_dir_align_id: String,
    pub ntfy_topic: String,
    /// Microsynth webshop username for SFTP download of AB1 files into
    /// `ab1_scan_path`. The password is kept in the OS keyring, not here.
    pub microsynth_username: String,
    /// Maximum age in days of the AB1 files in `ab1_scan_path` that are downloaded from
    /// Microsynth, scanned and reported (`0` = no limit).
    pub report_max_age_days: u32,
    /// Maximum age in days of the AB1 files in `ab1_scan_path_2` that are scanned and
    /// reported (`0` = no limit).
    pub report_max_age_days_2: u32,
    /// SMTP server for the "new Microsynth files" email (empty = no email). The SMTP password
    /// is kept in the OS keyring, not here.
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_username: String,
    /// Sender address of the email.
    pub email_from: String,
    /// Recipient addresses, comma separated.
    pub email_to: String,
    /// Open `ab1_new_files_report.pdf` in the default PDF viewer after it is written.
    pub open_new_files_report: bool,
    /// Start with the main window minimized, so the app runs in the background (Microsynth
    /// sync, AB1 scans, reports). Closing the window still quits.
    pub start_minimized: bool,
    /// Align AB1 reads IUPAC-aware: mixed basecalls and the references' ambiguity codes count
    /// by how far their bases agree (`tb_sequencing::base_agreement`), in the identity too.
    /// Off: every ambiguity code is a mismatch. Toggling re-analyses the cached files.
    pub iupac_alignment: bool,
}

/// Default cutoff for [`TBConfig::report_max_age_days`] and
/// [`TBConfig::report_max_age_days_2`]: samples older than this are excluded from the
/// generated reports.
const DEFAULT_REPORT_MAX_AGE_DAYS: u32 = 60;

/// Default for [`TBConfig::smtp_port`] (STARTTLS submission).
const DEFAULT_SMTP_PORT: u16 = 587;

impl Default for TBConfig {
    fn default() -> Self {
        Self {
            script_path: String::new(),
            out_dir: String::new(),
            docx_template_path: String::new(),
            pair1_suffix: String::new(),
            pair2_suffix: String::new(),
            ab1_scan_path: String::new(),
            ab1_cache_path: String::new(),
            ab1_out_dir_csv: String::new(),
            ab1_out_dir_pdf: String::new(),
            ab1_scan_path_2: String::new(),
            ab1_cache_path_2: String::new(),
            ab1_out_dir_csv_2: String::new(),
            ab1_out_dir_pdf_2: String::new(),
            ab1_out_dir_align_resistance: String::new(),
            ab1_out_dir_align_id: String::new(),
            ntfy_topic: String::new(),
            microsynth_username: String::new(),
            report_max_age_days: DEFAULT_REPORT_MAX_AGE_DAYS,
            report_max_age_days_2: DEFAULT_REPORT_MAX_AGE_DAYS,
            smtp_host: String::new(),
            smtp_port: DEFAULT_SMTP_PORT,
            smtp_username: String::new(),
            email_from: String::new(),
            email_to: String::new(),
            open_new_files_report: false,
            start_minimized: false,
            iupac_alignment: false,
        }
    }
}

#[derive(Clone, CosmicConfigEntry, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub struct Config {
    pub app_theme: AppTheme,
    pub dialog: DialogConfig,
    pub desktop: DesktopConfig,
    pub context_actions: Vec<ContextActionPreset>,
    pub thumb_cfg: ThumbCfg,
    pub favorites: Vec<Favorite>,
    pub show_details: bool,
    /// The sequence analysis page (AB1 reads, TB-Profiler JSON) is open.
    pub show_sequence_analysis: bool,
    pub show_recents: bool,
    pub tab: TabConfig,
    pub type_to_search: TypeToSearch,
    pub tb_config: TBConfig,
}

impl Config {
    pub fn load() -> (Option<cosmic_config::Config>, Self) {
        migrate_legacy_app_id(cosmic_config::get_config_dir());
        match cosmic_config::Config::new(App::APP_ID, CONFIG_VERSION) {
            Ok(config_handler) => {
                let config = match Self::get_entry(&config_handler) {
                    Ok(ok) => ok,
                    Err((errs, config)) => {
                        log::info!("errors loading config: {errs:?}");
                        config
                    }
                };
                (Some(config_handler), config)
            }
            Err(err) => {
                log::error!("failed to create config handler: {err}");
                (None, Self::default())
            }
        }
    }

    pub fn subscription() -> Subscription<cosmic_config::Update<Self>> {
        struct ConfigSubscription;
        cosmic_config::config_subscription(
            TypeId::of::<ConfigSubscription>(),
            App::APP_ID.into(),
            CONFIG_VERSION,
        )
    }

    /// Construct tab config for dialog
    pub const fn dialog_tab(&self) -> TabConfig {
        TabConfig {
            folders_first: self.dialog.folders_first,
            icon_sizes: self.dialog.icon_sizes,
            military_time: self.tab.military_time,
            show_hidden: self.dialog.show_hidden,
            single_click: false,
            view: self.dialog.view,
            show_as_samples: false,
            show_susceptible: self.dialog.show_susceptible,
            only_lab_genes: false,
            lab_genes: Ab1GeneSet::ALL,
        }
    }

    /// Construct tab config for dialog
    pub fn tb_config(&self) -> TBConfig {
        self.tb_config.clone()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            app_theme: AppTheme::System,
            desktop: DesktopConfig::default(),
            dialog: DialogConfig::default(),
            context_actions: Vec::new(),
            thumb_cfg: ThumbCfg::default(),
            favorites: vec![
                Favorite::Home,
                Favorite::Documents,
                Favorite::Downloads,
                Favorite::Music,
                Favorite::Pictures,
                Favorite::Videos,
            ],
            show_details: false,
            show_sequence_analysis: false,
            show_recents: true,
            tab: TabConfig::default(),
            type_to_search: TypeToSearch::Recursive,
            tb_config: TBConfig::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, CosmicConfigEntry, Deserialize, Serialize)]
#[serde(default)]
pub struct DesktopConfig {
    pub grid_spacing: NonZeroU16,
    pub icon_size: NonZeroU16,
    pub show_content: bool,
    pub show_mounted_drives: bool,
    pub show_connected_drives: bool,
    pub show_trash: bool,
}

impl Default for DesktopConfig {
    fn default() -> Self {
        Self {
            grid_spacing: 100.try_into().unwrap(),
            icon_size: 100.try_into().unwrap(),
            show_content: true,
            show_mounted_drives: false,
            show_connected_drives: false,
            show_trash: false,
        }
    }
}

impl DesktopConfig {
    pub fn grid_spacing_for(&self, space: u16) -> u16 {
        percent!(self.grid_spacing, space) as _
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, CosmicConfigEntry, Deserialize, Serialize)]
#[serde(default)]
pub struct DialogConfig {
    /// Show folders before files
    pub folders_first: bool,
    /// Icon zoom
    pub icon_sizes: IconSizes,
    /// Show details sidebar
    pub show_details: bool,
    /// Show hidden files and folders
    pub show_hidden: bool,
    /// Selected view, grid or list
    pub view: View,
    /// Show susceptible samples
    pub show_susceptible: bool,
}

impl Default for DialogConfig {
    fn default() -> Self {
        Self {
            folders_first: false,
            icon_sizes: IconSizes::default(),
            show_details: true,
            show_hidden: false,
            view: View::List,
            show_susceptible: true,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, CosmicConfigEntry, Deserialize, Serialize)]
#[serde(default)]
pub struct ThumbCfg {
    pub jobs: NonZeroU16,
    pub max_mem_mb: NonZeroU16,
    pub max_size_mb: NonZeroU16,
}

impl Default for ThumbCfg {
    fn default() -> Self {
        Self {
            jobs: 4.try_into().unwrap(),
            max_mem_mb: 2000.try_into().unwrap(),
            max_size_mb: 64.try_into().unwrap(),
        }
    }
}

/// Global and local [`crate::tab::Tab`] config.
///
/// [`TabConfig`] contains options that are passed to each instance of [`crate::tab::Tab`].
/// These options are set globally through the main config, but each tab may change options
/// locally. Local changes aren't saved to the main config.
#[derive(Clone, Copy, Debug, Eq, PartialEq, CosmicConfigEntry, Deserialize, Serialize)]
#[serde(default)]
pub struct TabConfig {
    /// Show folders before files
    pub folders_first: bool,
    /// Icon zoom
    pub icon_sizes: IconSizes,
    #[serde(skip)]
    /// 24 hour clock; this is neither serialized nor deserialized because we use the user's global
    /// preference rather than save it
    pub military_time: bool,
    /// Show hidden files and folders
    pub show_hidden: bool,
    /// Single click to open
    pub single_click: bool,
    /// Selected view, grid or list
    pub view: View,
    /// Show samples instead of files
    pub show_as_samples: bool,
    /// Show susceptible samples
    pub show_susceptible: bool,
    /// Show only folders and the AB1 files of the genes in `lab_genes`
    pub only_lab_genes: bool,
    /// Genes selected for `only_lab_genes`
    pub lab_genes: Ab1GeneSet,
}

impl Default for TabConfig {
    fn default() -> Self {
        Self {
            folders_first: true,
            icon_sizes: IconSizes::default(),
            military_time: false,
            show_hidden: false,
            single_click: false,
            view: View::List,
            show_as_samples: false,
            show_susceptible: true,
            only_lab_genes: false,
            lab_genes: Ab1GeneSet::ALL,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, CosmicConfigEntry, Deserialize, Serialize)]
#[serde(default)]
pub struct IconSizes {
    pub list: NonZeroU16,
    pub grid: NonZeroU16,
}

impl Default for IconSizes {
    fn default() -> Self {
        Self {
            list: 100.try_into().unwrap(),
            grid: 100.try_into().unwrap(),
        }
    }
}

impl IconSizes {
    pub fn list(&self) -> u16 {
        percent!(self.list, ICON_SIZE_LIST) as _
    }

    pub fn list_condensed(&self) -> u16 {
        percent!(self.list, ICON_SIZE_LIST_CONDENSED) as _
    }

    pub fn grid(&self) -> u16 {
        percent!(self.grid, ICON_SIZE_GRID) as _
    }
}

pub const TIME_CONFIG_ID: &str = "com.system76.CosmicAppletTime";

#[derive(Debug, Default, Clone, CosmicConfigEntry, PartialEq, Eq)]
#[version = 1]
pub struct TimeConfig {
    pub military_time: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_app_id_settings_are_copied_once() {
        let base = tempfile::tempdir().unwrap();
        let old = base.path().join("cosmic").join(LEGACY_APP_ID).join("v1");
        std::fs::create_dir_all(&old).unwrap();
        std::fs::write(old.join("tb_config"), "old").unwrap();

        migrate_legacy_app_id(Some(base.path().to_path_buf()));
        let new = base.path().join("cosmic").join(App::APP_ID).join("v1");
        assert_eq!(
            std::fs::read_to_string(new.join("tb_config")).unwrap(),
            "old"
        );
        // The legacy settings stay in place for upstream COSMIC Files.
        assert!(old.join("tb_config").exists());

        // Once the new directory exists, later legacy changes are not copied.
        std::fs::write(old.join("tb_config"), "changed").unwrap();
        std::fs::write(new.join("tb_config"), "new").unwrap();
        migrate_legacy_app_id(Some(base.path().to_path_buf()));
        assert_eq!(
            std::fs::read_to_string(new.join("tb_config")).unwrap(),
            "new"
        );
    }

    #[test]
    fn favorite_with_label_converts_path_to_named() {
        let favorite = Favorite::Path(PathBuf::from("/some/dir"));
        assert_eq!(
            favorite.with_label("Custom"),
            Favorite::Named {
                path: PathBuf::from("/some/dir"),
                name: "Custom".to_string(),
            }
        );
    }

    #[test]
    fn favorite_with_label_updates_network_in_place() {
        let favorite = Favorite::Network {
            uri: "sftp://example.com/".to_string(),
            name: "example.com".to_string(),
            path: PathBuf::from("/run/mount/example"),
        };
        assert_eq!(
            favorite.with_label("Custom"),
            Favorite::Network {
                uri: "sftp://example.com/".to_string(),
                name: "Custom".to_string(),
                path: PathBuf::from("/run/mount/example"),
            }
        );
    }

    #[test]
    fn favorite_with_label_converts_special_folder_to_named() {
        let home = dirs::home_dir().unwrap();
        assert_eq!(
            Favorite::Home.with_label("Custom"),
            Favorite::Named {
                path: home,
                name: "Custom".to_string(),
            }
        );
    }

    #[test]
    fn favorite_display_name() {
        assert_eq!(
            Favorite::Path(PathBuf::from("/some/dir")).display_name(),
            Some("dir".to_string())
        );
        assert_eq!(Favorite::Path(PathBuf::from("/")).display_name(), None);
        assert_eq!(
            Favorite::Named {
                path: PathBuf::from("/some/dir"),
                name: "Custom".to_string(),
            }
            .display_name(),
            Some("Custom".to_string())
        );
    }
}
