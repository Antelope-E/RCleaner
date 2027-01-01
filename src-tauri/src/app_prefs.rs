//! Lightweight desktop UI preferences persisted atomically in `app_paths.root_dir`.

use std::fs;
use std::path::{Path, PathBuf};

use rcleaner_core::{atomic_write_bytes, CoreResult};
use serde::{Deserialize, Serialize};

/// Preferences JSON filename stored inside `app_paths.root_dir`.
pub const APP_PREFERENCES_FILENAME: &str = "app_preferences.json";

/// Action taken when the user clicks the main window's close button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseBehavior {
    #[default]
    Exit,
    MinimizeToTray,
    Ask,
}

/// Persisted desktop application preferences (all fields serde-defaulted for forward compatibility).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppPreferences {
    pub close_behavior: CloseBehavior,
    pub close_prompt_remembered: bool,
    pub auto_check_updates: bool,
    pub last_update_check_unix_secs: u64,
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            close_behavior: CloseBehavior::Exit,
            close_prompt_remembered: false,
            auto_check_updates: true,
            last_update_check_unix_secs: 0,
        }
    }
}

/// Returns the canonical path to `app_preferences.json` under `root_dir`.
pub fn app_preferences_path(root_dir: &Path) -> PathBuf {
    root_dir.join(APP_PREFERENCES_FILENAME)
}

/// Loads preferences from disk, falling back cleanly to `Default` if missing or corrupted.
pub fn load_app_preferences(path: &Path) -> AppPreferences {
    let Ok(bytes) = fs::read(path) else {
        return AppPreferences::default();
    };
    serde_json::from_slice::<AppPreferences>(&bytes).unwrap_or_default()
}

/// Atomically writes preferences to disk using `rcleaner_core::atomic_write_bytes`.
pub fn save_app_preferences_atomic(
    path: &Path,
    prefs: &AppPreferences,
) -> CoreResult<AppPreferences> {
    let payload = serde_json::to_vec_pretty(prefs)?;
    atomic_write_bytes(path, &payload)?;
    Ok(prefs.clone())
}
