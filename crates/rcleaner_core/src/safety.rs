use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{CoreError, CoreResult};

/// Windows Reparse Tag for Windows Overlay Filter (WOF) compressed files — allowed read/delete.
pub const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;

/// Windows Reparse Tag for `AF_UNIX` domain socket files — allowed ONLY on non-directory entries
/// so stale app sockets do not block leftover directory removal.
pub const IO_REPARSE_TAG_AF_UNIX: u32 = 0x8000_0023;

pub(crate) fn is_allowed_file_reparse_tag(tag: u32, is_dir: bool) -> bool {
    !is_dir && (tag == IO_REPARSE_TAG_WOF || tag == IO_REPARSE_TAG_AF_UNIX)
}

/// Strict whitelist of environment variables allowed inside declarative rule paths.
pub const ALLOWED_ENV_VARS: &[&str] = &[
    "LOCALAPPDATA",
    "APPDATA",
    "TEMP",
    "TMP",
    "WINDIR",
    "SYSTEMROOT",
    "PROGRAMDATA",
    "USERPROFILE",
    "PUBLIC",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
];

/// Windows core, security, network, audio/video, and kernel anti-cheat service names (lowercase).
const PROTECTED_SERVICES: &[&str] = &[
    // Core Windows OS & RPC / identity / servicing
    "rpcss",
    "dcomlaunch",
    "rpceptmapper",
    "eventlog",
    "eventsystem",
    "plugplay",
    "power",
    "profsvc",
    "schedule",
    "cryptsvc",
    "trustedinstaller",
    "wuauserv",
    "bits",
    "winmgmt",
    "mpssvc",
    "bfe",
    "msiserver",
    "samss",
    "lsm",
    "brokerinfrastructure",
    "systemeventsbroker",
    "coremessagingregistrar",
    "staterepository",
    "themes",
    "usermanager",
    "fontcache",
    "gpsvc",
    "appinfo",
    "sppsvc",
    "keyiso",
    "vaultsvc",
    "cdpusersvc",
    "cbdhsvc",
    "wsearch",
    "sysmain",
    "w32time",
    "winrm",
    "dps",
    "diagtrack",
    // Defender & security center
    "windefend",
    "wdnisdrv",
    "wdnissvc",
    "wdfilter",
    "wdboot",
    "sense",
    "securityhealthservice",
    "wscsvc",
    "mdcoresvc",
    "mpsdrv",
    "sgrmbroker",
    "sgrmagent",
    // Base networking
    "dhcp",
    "dnscache",
    "nlasvc",
    "netprofm",
    "nsi",
    "lanmanworkstation",
    "lanmanserver",
    "wlansvc",
    "wwansvc",
    "netman",
    "rasman",
    "ikeext",
    "iphlpsvc",
    "netlogon",
    "winhttpautoproxysvc",
    "tcpsv",
    // Audio & media infrastructure
    "audiosrv",
    "audioendpointbuilder",
    "mmcss",
    "avrt",
    "frameserver",
    "wmpnetworksvc",
    // Graphics & input essentials
    "dwm",
    "uxsms",
    "hidserv",
    "bthserv",
    "tabletinputservice",
    // Kernel anti-cheat & game protection drivers/services
    "vgk",
    "vgc",
    "beservice",
    "bedaisy",
    "easyanticheat",
    "easyanticheat_eos",
    "faceit",
    "faceitservice",
    "pnkbstra",
    "pnkbstrb",
    "xhunter1",
    "mhyprot2",
    "hoyokprotect",
    "ace-base",
    "ace-game",
    "anticheatexpert",
    "sguard64",
    "sguardsvc64",
    "ricochet",
    "randgrid",
    "zksvc",
    "navagio",
];

/// Startup entry names or executable fragments that must never be disabled automatically.
const PROTECTED_STARTUP_TOKENS: &[&str] = &[
    "securityhealth",
    "securityhealthsystray",
    "windows defender",
    "windefend",
    "vgtray",
    "vgk",
    "vgc",
    "vanguard",
    "beservice",
    "battleye",
    "easyanticheat",
    "faceit",
    "ctfmon",
    "explorer.exe",
    "sihost.exe",
    "dwm.exe",
    "nvcontainer",
    "nvdisplay.container",
    "wetype",
    "微信输入法",
    "sogouinput",
    "sogouime",
    "搜狗输入法",
    "qqpinyin",
    "baiduime",
    "textinputhost",
];

/// Scheduled task path prefixes that belong to OS internals or security/anti-cheat software.
const PROTECTED_TASK_PREFIXES: &[&str] = &[
    "\\microsoft\\windows\\",
    "\\microsoft\\windowsdefender\\",
    "\\microsoft\\xblgamesave\\",
    "\\workfolders",
    "\\actioncenter",
];

/// Abstraction for environment variable and known-folder lookups (`Send + Sync` for IPC async tasks).
pub trait EnvProvider: Send + Sync {
    fn get_var(&self, name: &str) -> Option<String>;

    /// Returns additional redirected user shell roots (e.g., from `SHGetKnownFolderPath`).
    fn known_user_folders(&self) -> Vec<PathBuf> {
        Vec::new()
    }

    /// Returns the redirected Documents folder path when explicitly known (`FOLDERID_Documents`).
    fn documents_folder(&self) -> Option<PathBuf> {
        self.known_user_folders().into_iter().find(|p| {
            comparison_key(&normalize_windows_like_path(&p.to_string_lossy()))
                .ends_with("\\documents")
        })
    }
}

/// Real process environment provider backed by OS env vars and Windows Known Folders.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemEnvProvider;

impl EnvProvider for SystemEnvProvider {
    fn get_var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().or_else(|| {
            let target = name.to_ascii_uppercase();
            std::env::vars()
                .find(|(k, _)| k.to_ascii_uppercase() == target)
                .map(|(_, v)| v)
        })
    }

    fn known_user_folders(&self) -> Vec<PathBuf> {
        windows_known_user_folders()
            .iter()
            .map(|(p, _)| p.clone())
            .collect()
    }

    fn documents_folder(&self) -> Option<PathBuf> {
        windows_known_user_folders()
            .iter()
            .find_map(|(p, is_docs)| is_docs.then(|| p.clone()))
    }
}

#[cfg(windows)]
fn windows_known_user_folders() -> &'static [(PathBuf, bool)] {
    use std::sync::OnceLock;
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{
        SHGetKnownFolderPath, FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads,
        FOLDERID_Music, FOLDERID_Pictures, FOLDERID_Videos, KF_FLAG_DEFAULT,
    };

    static CACHE: OnceLock<Vec<(PathBuf, bool)>> = OnceLock::new();
    CACHE.get_or_init(|| {
        let mut dirs = Vec::new();
        let ids = [
            (FOLDERID_Desktop, false),
            (FOLDERID_Documents, true),
            (FOLDERID_Downloads, false),
            (FOLDERID_Pictures, false),
            (FOLDERID_Videos, false),
            (FOLDERID_Music, false),
        ];
        for (id, is_docs) in ids {
            // SAFETY: `SHGetKnownFolderPath` allocates a wide string freed via `CoTaskMemFree`.
            if let Ok(pwstr) = unsafe { SHGetKnownFolderPath(&id, KF_FLAG_DEFAULT, None) } {
                let s = unsafe { pwstr.to_string().unwrap_or_default() };
                unsafe {
                    CoTaskMemFree(Some(pwstr.0 as *const core::ffi::c_void));
                }
                if !s.trim().is_empty() {
                    dirs.push((PathBuf::from(s), is_docs));
                }
            }
        }
        dirs
    })
}

#[cfg(not(windows))]
fn windows_known_user_folders() -> &'static [(PathBuf, bool)] {
    &[]
}

/// Case-insensitive in-memory environment provider for unit and integration tests.
#[derive(Debug, Default, Clone)]
pub struct MapEnvProvider {
    vars: HashMap<String, String>,
    known_folders: Vec<PathBuf>,
    documents_folder: Option<PathBuf>,
}

impl MapEnvProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.vars.insert(key.into().to_ascii_uppercase(), value.into());
        self
    }

    pub fn add_known_folder(&mut self, path: PathBuf) -> &mut Self {
        self.known_folders.push(path);
        self
    }

    pub fn set_documents_folder(&mut self, path: PathBuf) -> &mut Self {
        if !self.known_folders.contains(&path) {
            self.known_folders.push(path.clone());
        }
        self.documents_folder = Some(path);
        self
    }
}

impl EnvProvider for MapEnvProvider {
    fn get_var(&self, name: &str) -> Option<String> {
        self.vars.get(&name.to_ascii_uppercase()).cloned()
    }

    fn known_user_folders(&self) -> Vec<PathBuf> {
        self.known_folders.clone()
    }

    fn documents_folder(&self) -> Option<PathBuf> {
        self.documents_folder.clone().or_else(|| {
            self.known_folders.iter().find(|p| {
                comparison_key(&normalize_windows_like_path(&p.to_string_lossy()))
                    .ends_with("\\documents")
            }).cloned()
        })
    }
}

const EXACT_ENV_ROOT_VARS: &[&str] = &[
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "WINDIR",
    "SYSTEMROOT",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PUBLIC",
];

/// Precomputed, lock-free safety context shared across parallel scanning and deletion hot paths.
///
/// Captures whitelisted environment variables, exact env-root keys, dynamic system/security
/// prefixes, and redirected Windows Known Folders once instead of querying OS env per file.
#[derive(Debug, Clone)]
pub struct SafetyContext {
    env_vars: HashMap<String, String>,
    exact_env_roots: Vec<(&'static str, String)>,
    dynamic_system_prefixes: Vec<String>,
    /// `(comparison_key, is_documents_root)`
    protected_user_roots: Vec<(String, bool)>,
}

fn canonical_comparison_key(path: &Path) -> Option<String> {
    let canonical = fs::canonicalize(path).ok()?;
    let norm = normalize_windows_like_path(&canonical.to_string_lossy());
    let key = comparison_key(&norm);
    (!key.is_empty()).then_some(key)
}

fn push_unique_exact_root(
    out: &mut Vec<(&'static str, String)>,
    var: &'static str,
    raw_path: &str,
) {
    let norm = normalize_windows_like_path(raw_path);
    let key = comparison_key(&norm);
    if !key.is_empty() && !out.iter().any(|(_, existing)| existing == &key) {
        out.push((var, key));
    }
    if let Some(canon_key) = canonical_comparison_key(Path::new(&norm)) {
        if !out.iter().any(|(_, existing)| existing == &canon_key) {
            out.push((var, canon_key));
        }
    }
}

fn push_unique_prefix(out: &mut Vec<String>, raw_prefix: &str) {
    let key = comparison_key(&normalize_windows_like_path(raw_prefix));
    if !key.is_empty() && !out.contains(&key) {
        out.push(key);
    }
}

fn push_unique_user_root(out: &mut Vec<(String, bool)>, raw_path: &str, is_docs: bool) {
    let norm = normalize_windows_like_path(raw_path);
    let key = comparison_key(&norm);
    if !key.is_empty() {
        if let Some((_, existing_docs)) = out.iter_mut().find(|(k, _)| k == &key) {
            *existing_docs |= is_docs;
        } else {
            out.push((key, is_docs));
        }
    }
    if let Some(canon_key) = canonical_comparison_key(Path::new(&norm)) {
        if let Some((_, existing_docs)) = out.iter_mut().find(|(k, _)| k == &canon_key) {
            *existing_docs |= is_docs;
        } else {
            out.push((canon_key, is_docs));
        }
    }
}

impl SafetyContext {
    /// Builds a reusable `SafetyContext` from `env` with a single pass of lookups.
    pub fn from_env(env: &dyn EnvProvider) -> Self {
        let mut env_vars = HashMap::with_capacity(ALLOWED_ENV_VARS.len());
        for &var in ALLOWED_ENV_VARS {
            if let Some(val) = env.get_var(var) {
                env_vars.insert(var.to_string(), val);
            }
        }

        let mut exact_env_roots = Vec::with_capacity(EXACT_ENV_ROOT_VARS.len() * 2 + 2);
        for &var in EXACT_ENV_ROOT_VARS {
            if let Some(val) = env_vars.get(var) {
                push_unique_exact_root(&mut exact_env_roots, var, val);
            }
        }

        let mut dynamic_system_prefixes = Vec::new();
        for var in ["WINDIR", "SYSTEMROOT"] {
            if let Some(w) = env_vars.get(var) {
                let mut base_keys = Vec::new();
                let wk = comparison_key(&normalize_windows_like_path(w));
                if !wk.is_empty() {
                    base_keys.push(wk);
                }
                if let Some(canon_wk) =
                    canonical_comparison_key(Path::new(&normalize_windows_like_path(w)))
                {
                    if !base_keys.contains(&canon_wk) {
                        base_keys.push(canon_wk);
                    }
                }
                for bk in base_keys {
                    for sub in [
                        "\\system32",
                        "\\syswow64",
                        "\\sysarm32",
                        "\\security",
                        "\\winsxs",
                        "\\boot",
                        "\\servicing",
                        "\\drivers",
                        "\\systemapps",
                        "\\fonts",
                        "\\inf",
                        "\\installer",
                    ] {
                        push_unique_prefix(&mut dynamic_system_prefixes, &format!("{bk}{sub}"));
                    }
                    push_unique_prefix(
                        &mut dynamic_system_prefixes,
                        &format!("{bk}\\softwaredistribution\\database"),
                    );
                    push_unique_exact_root(
                        &mut exact_env_roots,
                        "WINDIR\\Logs",
                        &format!("{bk}\\logs"),
                    );
                    push_unique_exact_root(
                        &mut exact_env_roots,
                        "WINDIR\\SoftwareDistribution",
                        &format!("{bk}\\softwaredistribution"),
                    );
                    push_unique_exact_root(
                        &mut exact_env_roots,
                        "WINDIR\\ServiceProfiles",
                        &format!("{bk}\\serviceprofiles"),
                    );
                }
            }
        }
        for var in ["PROGRAMFILES", "PROGRAMFILES(X86)"] {
            if let Some(pf) = env_vars.get(var) {
                let mut base_keys = Vec::new();
                let pfk = comparison_key(&normalize_windows_like_path(pf));
                if !pfk.is_empty() {
                    base_keys.push(pfk);
                }
                if let Some(canon_pfk) =
                    canonical_comparison_key(Path::new(&normalize_windows_like_path(pf)))
                {
                    if !base_keys.contains(&canon_pfk) {
                        base_keys.push(canon_pfk);
                    }
                }
                for bk in base_keys {
                    push_unique_prefix(&mut dynamic_system_prefixes, &bk);
                    for sub in ["\\windows defender", "\\windowsapps"] {
                        push_unique_prefix(&mut dynamic_system_prefixes, &format!("{bk}{sub}"));
                    }
                }
            }
        }
        if let Some(ollama_models) = env.get_var("OLLAMA_MODELS") {
            let trimmed = ollama_models.trim();
            if !trimmed.is_empty() {
                let norm = normalize_windows_like_path(trimmed);
                push_unique_prefix(&mut dynamic_system_prefixes, &norm);
                if let Some(canon_om) = canonical_comparison_key(Path::new(&norm)) {
                    push_unique_prefix(&mut dynamic_system_prefixes, &canon_om);
                }
            }
        }
        if let Some(pd) = env_vars.get("PROGRAMDATA") {
            let mut base_keys = Vec::new();
            let pdk = comparison_key(&normalize_windows_like_path(pd));
            if !pdk.is_empty() {
                base_keys.push(pdk);
            }
            if let Some(canon_pdk) =
                canonical_comparison_key(Path::new(&normalize_windows_like_path(pd)))
            {
                if !base_keys.contains(&canon_pdk) {
                    base_keys.push(canon_pdk);
                }
            }
            for bk in base_keys {
                for sub in [
                    "\\microsoft\\windows defender",
                    "\\microsoft\\windows defender advanced threat protection",
                    "\\microsoft\\crypto",
                    "\\microsoft\\protect",
                    "\\package cache",
                ] {
                    push_unique_prefix(&mut dynamic_system_prefixes, &format!("{bk}{sub}"));
                }
            }
        }

        let mut docs_keys: Vec<String> = Vec::new();
        if let Some(docs_path) = env.documents_folder() {
            let norm = normalize_windows_like_path(&docs_path.to_string_lossy());
            let key = comparison_key(&norm);
            if !key.is_empty() && !docs_keys.contains(&key) {
                docs_keys.push(key);
            }
            if let Some(ck) = canonical_comparison_key(&docs_path) {
                if !docs_keys.contains(&ck) {
                    docs_keys.push(ck);
                }
            }
        }

        let mut protected_user_roots: Vec<(String, bool)> = Vec::new();
        if let Some(user_profile) = env_vars.get("USERPROFILE") {
            let up_norm = normalize_windows_like_path(user_profile);
            let up = comparison_key(&up_norm);
            if !up.is_empty() {
                for sub in [
                    "\\desktop",
                    "\\documents",
                    "\\downloads",
                    "\\pictures",
                    "\\videos",
                    "\\music",
                    "\\onedrive",
                    "\\iclouddrive",
                    "\\icloudphotos",
                    "\\dropbox",
                    "\\saved games",
                    "\\favorites",
                    "\\contacts",
                    "\\.ssh",
                    "\\.gnupg",
                    "\\.aws",
                    "\\.kube",
                    "\\.docker",
                ] {
                    let candidate = format!("{up}{sub}");
                    let is_docs = sub == "\\documents";
                    push_unique_user_root(&mut protected_user_roots, &candidate, is_docs);
                }
            }
        }
        for kf in env.known_user_folders() {
            let kf_norm = normalize_windows_like_path(&kf.to_string_lossy());
            let kf_key = comparison_key(&kf_norm);
            let is_docs = docs_keys.iter().any(|dk| dk == &kf_key)
                || canonical_comparison_key(&kf)
                    .map(|ck| docs_keys.iter().any(|dk| dk == &ck))
                    .unwrap_or(false);
            push_unique_user_root(&mut protected_user_roots, &kf_norm, is_docs);
        }
        if let Some(docs_path) = env.documents_folder() {
            let norm = normalize_windows_like_path(&docs_path.to_string_lossy());
            push_unique_user_root(&mut protected_user_roots, &norm, true);
        }
        for od_var in ["OneDrive", "OneDriveConsumer", "OneDriveCommercial"] {
            if let Some(od_val) = env.get_var(od_var) {
                let norm = normalize_windows_like_path(&od_val);
                if !norm.trim().is_empty() {
                    push_unique_user_root(&mut protected_user_roots, &norm, false);
                }
            }
        }

        Self {
            env_vars,
            exact_env_roots,
            dynamic_system_prefixes,
            protected_user_roots,
        }
    }

    /// Builds a reusable `SafetyContext` from the process environment and Windows Known Folders.
    pub fn from_system() -> Self {
        Self::from_env(&SystemEnvProvider)
    }

    /// Case-insensitive lookup inside the cached whitelisted environment variables.
    pub fn get_var(&self, name: &str) -> Option<&str> {
        self.env_vars
            .get(&name.to_ascii_uppercase())
            .map(String::as_str)
    }

    /// Expands whitelisted `%VAR%` placeholders using cached environment entries (zero OS locks).
    pub fn expand_env_path(&self, raw: &str) -> CoreResult<PathBuf> {
        expand_env_path_lookup(raw, |upper| self.env_vars.get(upper).map(String::as_str))
    }

    /// Returns `true` only for strict descendants inside allowlisted rebuildable system caches.
    pub fn is_allowlisted_system_cache_path(&self, path: &Path) -> bool {
        is_allowlisted_system_cache_path(path)
    }

    /// Lock-free check against drive roots, exact env roots, protected OS trees,
    /// IM chat DBs, AI model weights, and user roots.
    pub fn is_protected_path(&self, path: &Path) -> bool {
        let raw = path.to_string_lossy();
        let normalized = normalize_windows_like_path(&raw);
        let cmp = comparison_key(&normalized);
        is_drive_or_fs_root(&cmp)
            || self.exact_env_roots.iter().any(|(_, root)| cmp == *root)
            || is_protected_chat_database_cmp(&cmp)
            || is_protected_ai_model_weight_cmp(&cmp)
            || is_protected_browser_credential_cmp(&cmp)
            || self.is_protected_cmp(&cmp)
    }

    /// Lock-free lexical validation for cleanup target paths.
    pub fn validate_deletable_target(&self, path: &Path) -> CoreResult<PathBuf> {
        let raw = path.to_string_lossy();
        if raw.chars().any(|c| c == '\0' || (c as u32) < 0x20) {
            return Err(CoreError::UnsafePath {
                path: raw.into_owned(),
                reason: "target path contains NUL or ASCII control characters".to_string(),
            });
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CoreError::UnsafePath {
                path: raw.into_owned(),
                reason: "target path is empty".to_string(),
            });
        }
        if trimmed.contains('%') {
            return Err(CoreError::UnsafePath {
                path: raw.into_owned(),
                reason: "target path contains unexpanded '%'".to_string(),
            });
        }
        if contains_traversal_segment(trimmed) {
            return Err(CoreError::UnsafePath {
                path: raw.into_owned(),
                reason: "target path contains parent directory traversal ('..')".to_string(),
            });
        }
        if is_disallowed_unc_or_device_path(trimmed) {
            return Err(CoreError::UnsafePath {
                path: raw.into_owned(),
                reason: "UNC or device paths are not allowed as cleanup targets".to_string(),
            });
        }
        if has_trailing_dot_or_space_segment(&strip_extended_drive_prefix(
            &raw.trim_start().replace('/', "\\"),
        )) {
            return Err(CoreError::UnsafePath {
                path: raw.into_owned(),
                reason: "path segment ending in '.' or space is disallowed".to_string(),
            });
        }

        let normalized = normalize_windows_like_path(trimmed);
        if has_ads_or_non_drive_colon(&normalized) {
            return Err(CoreError::UnsafePath {
                path: raw.into_owned(),
                reason: "NTFS alternate data stream or unexpected ':' is disallowed".to_string(),
            });
        }
        if !is_absolute_windows_or_unix_path(&normalized) {
            return Err(CoreError::UnsafePath {
                path: raw.into_owned(),
                reason: "target path must be absolute".to_string(),
            });
        }

        let cmp = comparison_key(&normalized);
        if is_drive_or_fs_root(&cmp) {
            return Err(CoreError::ProtectedTarget {
                target: normalized,
                reason: "drive or filesystem root cannot be cleaned directly".to_string(),
            });
        }

        for &(var, ref root_cmp) in &self.exact_env_roots {
            if cmp == *root_cmp {
                return Err(CoreError::ProtectedTarget {
                    target: normalized,
                    reason: format!("exact root directory for %{var}% is protected"),
                });
            }
        }

        if is_protected_chat_database_cmp(&cmp) {
            return Err(CoreError::ProtectedTarget {
                target: normalized,
                reason: "IM chat history or core account database is permanently protected"
                    .to_string(),
            });
        }

        if is_protected_ai_model_weight_cmp(&cmp) {
            return Err(CoreError::ProtectedTarget {
                target: normalized,
                reason: "local AI model weight or blob file is permanently protected".to_string(),
            });
        }

        if is_protected_browser_credential_cmp(&cmp) {
            return Err(CoreError::ProtectedTarget {
                target: normalized,
                reason: "browser credentials, cookies, bookmarks, or history database is permanently protected".to_string(),
            });
        }

        if self.is_protected_cmp(&cmp) {
            return Err(CoreError::ProtectedTarget {
                target: normalized,
                reason: "path matches a protected system or user document directory".to_string(),
            });
        }

        Ok(PathBuf::from(normalized))
    }

    /// Validates an existing regular file (or non-directory `AF_UNIX` socket file) against lexical
    /// rules, symlinks/junctions, and canonicalized physical target rules using this cached context.
    pub fn validate_existing_file_for_deletion(&self, path: &Path) -> CoreResult<PathBuf> {
        let lex_clean = self.validate_deletable_target(path)?;
        let meta_path = to_fs_path_for_long_io(&lex_clean);
        let meta = fs::symlink_metadata(&meta_path)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const CLOUD_MASK: u32 = 0x0000_1000 | 0x0004_0000 | 0x0040_0000;
            if (meta.file_attributes() & CLOUD_MASK) != 0 {
                return Err(CoreError::ProtectedTarget {
                    target: lex_clean.to_string_lossy().into_owned(),
                    reason: "offline or cloud placeholder file is protected from deletion"
                        .to_string(),
                });
            }
        }
        if meta.file_type().is_symlink() {
            return Err(CoreError::ProtectedTarget {
                target: lex_clean.to_string_lossy().into_owned(),
                reason: "symbolic links cannot be deleted as cleanup targets".to_string(),
            });
        }
        let is_af_unix = is_af_unix_socket_file(&lex_clean);
        if !meta.file_type().is_file() && !is_af_unix {
            return Err(CoreError::UnsafePath {
                path: lex_clean.to_string_lossy().into_owned(),
                reason: "target is not a regular file".to_string(),
            });
        }

        let mut cursor = Some(lex_clean.as_path());
        while let Some(cur) = cursor {
            if is_drive_or_fs_root(&comparison_key(&normalize_windows_like_path(
                &cur.to_string_lossy(),
            ))) {
                break;
            }
            if is_disallowed_reparse_point(cur)? {
                return Err(CoreError::ProtectedTarget {
                    target: lex_clean.to_string_lossy().into_owned(),
                    reason: format!(
                        "disallowed reparse point / junction detected at '{}'",
                        cur.display()
                    ),
                });
            }
            cursor = cur.parent();
        }

        // Windows cannot open `AF_UNIX` sockets for `canonicalize()` without `OPEN_REPARSE_POINT`,
        // so resolve the canonical parent directory and rejoin the socket filename.
        let canonical = if is_af_unix {
            let parent = lex_clean.parent().ok_or_else(|| CoreError::UnsafePath {
                path: lex_clean.to_string_lossy().into_owned(),
                reason: "socket file has no parent directory".to_string(),
            })?;
            let fname = lex_clean.file_name().ok_or_else(|| CoreError::UnsafePath {
                path: lex_clean.to_string_lossy().into_owned(),
                reason: "socket file has no file name".to_string(),
            })?;
            fs::canonicalize(to_fs_path_for_long_io(parent))?.join(fname)
        } else {
            fs::canonicalize(&meta_path)?
        };
        let canonical_norm = normalize_windows_like_path(&canonical.to_string_lossy());
        self.validate_deletable_target(Path::new(&canonical_norm))?;
        #[cfg(windows)]
        {
            if canonical_norm.len() >= 260 {
                let bytes = canonical_norm.as_bytes();
                if bytes.len() >= 3
                    && bytes[0].is_ascii_alphabetic()
                    && bytes[1] == b':'
                    && bytes[2] == b'\\'
                {
                    return Ok(PathBuf::from(format!(r"\\?\{canonical_norm}")));
                }
            }
        }
        Ok(PathBuf::from(canonical_norm))
    }

    fn is_protected_cmp(&self, cmp: &str) -> bool {
        if is_allowlisted_system_cache_cmp(cmp) {
            return false;
        }

        if let Some(rest) = strip_drive_prefix(cmp) {
            const SYSTEM_TREES: &[&str] = &[
                "\\windows\\system32",
                "\\windows\\syswow64",
                "\\windows\\sysarm32",
                "\\windows\\security",
                "\\windows\\winsxs",
                "\\windows\\boot",
                "\\windows\\servicing",
                "\\windows\\drivers",
                "\\windows\\systemapps",
                "\\windows\\fonts",
                "\\windows\\inf",
                "\\windows\\installer",
                "\\program files",
                "\\program files (x86)",
                "\\program files\\windows defender",
                "\\program files\\windowsapps",
                "\\programdata\\microsoft\\windows defender",
                "\\programdata\\microsoft\\windows defender advanced threat protection",
                "\\programdata\\microsoft\\crypto",
                "\\programdata\\microsoft\\protect",
                "\\programdata\\package cache",
                "\\windows\\softwaredistribution",
                "\\windows\\softwaredistribution\\database",
                "\\windows\\serviceprofiles",
                "\\system volume information",
                "\\$recycle.bin",
                "\\$extend",
                "\\recovery",
                "\\boot",
                "\\efi",
            ];
            if SYSTEM_TREES.iter().any(|p| path_eq_or_under(rest, p)) {
                return true;
            }

            const EXACT_ROOTS: &[&str] = &[
                "\\windows",
                "\\windows\\logs",
                "\\windows\\softwaredistribution",
                "\\windows\\serviceprofiles",
                "\\program files",
                "\\program files (x86)",
                "\\programdata",
                "\\users",
            ];
            if EXACT_ROOTS.contains(&rest) {
                return true;
            }
        }

        if self
            .dynamic_system_prefixes
            .iter()
            .any(|prefix| path_eq_or_under(cmp, prefix))
        {
            return true;
        }

        for (target, is_docs) in &self.protected_user_roots {
            if path_eq_or_under(cmp, target) {
                if *is_docs && is_allowlisted_social_media_subdir(cmp, target) {
                    return false;
                }
                return true;
            }
        }

        false
    }
}

/// Expands whitelisted `%VAR%` placeholders using the process environment and blocks traversal.
pub fn expand_env_path(raw: &str) -> CoreResult<PathBuf> {
    expand_env_path_with(raw, &SystemEnvProvider)
}

/// Expands whitelisted `%VAR%` placeholders via `env` and rejects unsafe/relative/traversal paths.
pub fn expand_env_path_with(raw: &str, env: &dyn EnvProvider) -> CoreResult<PathBuf> {
    SafetyContext::from_env(env).expand_env_path(raw)
}

fn expand_env_path_lookup<'a, F>(raw: &str, lookup: F) -> CoreResult<PathBuf>
where
    F: Fn(&str) -> Option<&'a str>,
{
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::UnsafePath {
            path: raw.to_string(),
            reason: "path is empty".to_string(),
        });
    }
    if trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::UnsafePath {
            path: raw.to_string(),
            reason: "path contains NUL or control characters".to_string(),
        });
    }
    if contains_traversal_segment(trimmed) {
        return Err(CoreError::UnsafePath {
            path: raw.to_string(),
            reason: "path contains parent directory traversal ('..')".to_string(),
        });
    }
    if is_disallowed_unc_or_device_path(trimmed) {
        return Err(CoreError::UnsafePath {
            path: raw.to_string(),
            reason: "UNC or device paths are not allowed".to_string(),
        });
    }

    let mut expanded = String::with_capacity(trimmed.len() + 32);
    let chars: Vec<char> = trimmed.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            let start = i + 1;
            let mut end = start;
            while end < chars.len() && chars[end] != '%' {
                end += 1;
            }
            if end >= chars.len() {
                return Err(CoreError::UnsafePath {
                    path: raw.to_string(),
                    reason: "unclosed '%' environment variable placeholder".to_string(),
                });
            }
            let var_name: String = chars[start..end].iter().collect();
            let upper = var_name.to_ascii_uppercase();
            if var_name.is_empty() {
                return Err(CoreError::UnsafePath {
                    path: raw.to_string(),
                    reason: "empty environment variable placeholder '%%'".to_string(),
                });
            }
            if !ALLOWED_ENV_VARS.contains(&upper.as_str()) {
                return Err(CoreError::UnsafePath {
                    path: raw.to_string(),
                    reason: format!("environment variable '%{var_name}%' is not in whitelist"),
                });
            }
            let value = lookup(&upper).ok_or_else(|| CoreError::UnsafePath {
                path: raw.to_string(),
                reason: format!("environment variable '%{var_name}%' is undefined"),
            })?;
            let value = value.trim();
            if value.is_empty() {
                return Err(CoreError::UnsafePath {
                    path: raw.to_string(),
                    reason: format!("environment variable '%{var_name}%' resolved to empty value"),
                });
            }
            if value.contains('%') {
                return Err(CoreError::UnsafePath {
                    path: raw.to_string(),
                    reason: format!("environment variable '%{var_name}%' contains unexpanded '%'"),
                });
            }
            if value.chars().any(|c| c == '\0' || c.is_control()) {
                return Err(CoreError::UnsafePath {
                    path: raw.to_string(),
                    reason: format!("environment variable '%{var_name}%' contains control chars"),
                });
            }
            expanded.push_str(value);
            i = end + 1;
        } else {
            expanded.push(chars[i]);
            i += 1;
        }
    }

    if expanded.contains('%') {
        return Err(CoreError::UnsafePath {
            path: raw.to_string(),
            reason: "residual '%' found after expansion".to_string(),
        });
    }
    if contains_traversal_segment(&expanded) {
        return Err(CoreError::UnsafePath {
            path: raw.to_string(),
            reason: "expanded path contains parent directory traversal ('..')".to_string(),
        });
    }
    if is_disallowed_unc_or_device_path(&expanded) {
        return Err(CoreError::UnsafePath {
            path: raw.to_string(),
            reason: "expanded UNC or device path is not allowed".to_string(),
        });
    }

    let normalized = normalize_windows_like_path(&expanded);
    if has_ads_or_non_drive_colon(&normalized) {
        return Err(CoreError::UnsafePath {
            path: raw.to_string(),
            reason: "alternate data stream or unexpected ':' in path".to_string(),
        });
    }
    if has_trailing_dot_or_space_segment(&normalized) {
        return Err(CoreError::UnsafePath {
            path: raw.to_string(),
            reason: "path segment ending in '.' or space is not allowed".to_string(),
        });
    }
    if !is_absolute_windows_or_unix_path(&normalized) {
        return Err(CoreError::UnsafePath {
            path: raw.to_string(),
            reason: format!("expanded path '{normalized}' is not absolute"),
        });
    }

    Ok(PathBuf::from(normalized))
}

/// Validates that a cleanup target path is safe to scan/delete as a directory root or file.
pub fn validate_deletable_target(path: &Path) -> CoreResult<PathBuf> {
    validate_deletable_target_with(path, &SystemEnvProvider)
}

/// Validates that a cleanup target path is not a drive root, core OS directory, ADS,
/// trailing-dot/space spoof, IM chat database, or protected user root.
pub fn validate_deletable_target_with(path: &Path, env: &dyn EnvProvider) -> CoreResult<PathBuf> {
    SafetyContext::from_env(env).validate_deletable_target(path)
}

/// Validates an **existing** regular file immediately prior to deletion:
/// 1) lexical `validate_deletable_target_with`;
/// 2) checks `path` and every ancestor for disallowed reparse points (allowing `IO_REPARSE_TAG_WOF`
///    only on regular files, blocking directory junctions and symlinks);
/// 3) ensures target is a regular file (not directory);
/// 4) resolves `fs::canonicalize(path)` and re-validates the real physical path.
pub fn validate_existing_file_for_deletion_with(
    path: &Path,
    env: &dyn EnvProvider,
) -> CoreResult<PathBuf> {
    SafetyContext::from_env(env).validate_existing_file_for_deletion(path)
}

/// Converts a path into a NUL-terminated UTF-16 buffer with `\\?\` extended prefix
/// for drive-letter absolute paths so Win32 APIs handle paths longer than 260 characters.
#[cfg(windows)]
pub(crate) fn to_extended_wide_path(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let raw = path.to_string_lossy();
    if raw.starts_with(r"\\?\") || raw.starts_with(r"\\.\") {
        return path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
    }
    let replaced = raw.replace('/', "\\");
    let bytes = replaced.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
    {
        let mut s = replaced;
        while s.len() > 3 && s.ends_with('\\') {
            s.pop();
        }
        let extended = format!(r"\\?\{s}");
        return extended.encode_utf16().chain(std::iter::once(0)).collect();
    }
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

pub(crate) fn to_fs_path_for_long_io(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if raw.len() > 260 && !raw.starts_with(r"\\?\") && !raw.starts_with(r"\\.\") {
            let replaced = raw.replace('/', "\\");
            let bytes = replaced.as_bytes();
            if bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && bytes[2] == b'\\'
            {
                return PathBuf::from(format!(r"\\?\{replaced}"));
            }
        }
    }
    path.to_path_buf()
}

/// Checks `path` and every ancestor directory up to the drive/filesystem root for
/// disallowed reparse points or junctions.
pub(crate) fn has_disallowed_reparse_in_ancestor_chain(path: &Path) -> CoreResult<bool> {
    let mut cursor = Some(path);
    while let Some(cur) = cursor {
        let cmp = comparison_key(&normalize_windows_like_path(&cur.to_string_lossy()));
        if cmp.is_empty() || is_drive_or_fs_root(&cmp) {
            break;
        }
        if is_disallowed_reparse_point(cur)? {
            return Ok(true);
        }
        cursor = cur.parent();
    }
    Ok(false)
}

/// Returns `true` when Windows file attributes mark an offline/cloud placeholder or
/// a disallowed (non-WOF) reparse point.
#[cfg(windows)]
pub(crate) fn is_cloud_or_disallowed_reparse_file(path: &Path, file_attrs: u32) -> bool {
    const CLOUD_MASK: u32 = 0x0000_1000 | 0x0004_0000 | 0x0040_0000;
    const REPARSE_POINT: u32 = 0x0000_0400;
    if (file_attrs & CLOUD_MASK) != 0 {
        return true;
    }
    if (file_attrs & REPARSE_POINT) != 0 {
        return is_disallowed_reparse_point(path).unwrap_or(true);
    }
    false
}

#[cfg(not(windows))]
pub(crate) fn is_cloud_or_disallowed_reparse_file(_path: &Path, _file_attrs: u32) -> bool {
    false
}

/// Returns `true` if `path` is a non-directory Windows `AF_UNIX` domain socket reparse point.
#[cfg(windows)]
pub fn is_af_unix_socket_file(path: &Path) -> bool {
    use core::mem::size_of;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, FindClose, FindFirstFileW, GetFileAttributesW,
        GetFileInformationByHandleEx, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES,
        OPEN_EXISTING, WIN32_FIND_DATAW,
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    let wide = to_extended_wide_path(path);
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES
        || (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0
        || (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0
    {
        return false;
    }

    if let Ok(handle) = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    } {
        let guard = HandleGuard(handle);
        let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
        let ok = unsafe {
            GetFileInformationByHandleEx(
                guard.0,
                FileAttributeTagInfo,
                (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .is_ok();
        if ok {
            return (tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0
                && (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
                && tag_info.ReparseTag == IO_REPARSE_TAG_AF_UNIX;
        }
    }

    let mut data = WIN32_FIND_DATAW::default();
    let Ok(handle) = (unsafe { FindFirstFileW(PCWSTR(wide.as_ptr()), &mut data) }) else {
        return false;
    };
    unsafe {
        let _ = FindClose(handle);
    }
    (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0
        && (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
        && data.dwReserved0 == IO_REPARSE_TAG_AF_UNIX
}

#[cfg(not(windows))]
pub fn is_af_unix_socket_file(_path: &Path) -> bool {
    false
}

/// Returns `true` if `path` is a symlink or a disallowed Windows reparse point.
/// Allows `IO_REPARSE_TAG_WOF` (`0x80000017`) and `IO_REPARSE_TAG_AF_UNIX` (`0x80000023`)
/// ONLY on non-directory files (never directories).
/// Fails closed (`Ok(true)`) on errors other than `ERROR_FILE_NOT_FOUND` / `ERROR_PATH_NOT_FOUND`.
#[cfg(windows)]
pub fn is_disallowed_reparse_point(path: &Path) -> CoreResult<bool> {
    use core::mem::size_of;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, HANDLE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, FindClose, FindFirstFileW, GetFileAttributesW,
        GetFileInformationByHandleEx, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, INVALID_FILE_ATTRIBUTES,
        OPEN_EXISTING, WIN32_FIND_DATAW,
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: owned handle closed exactly once.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    let wide = to_extended_wide_path(path);
    let raw_has_extended = {
        let s = path.to_string_lossy();
        s.starts_with(r"\\?\") || s.starts_with(r"\\.\")
    };
    let wide_has_extended = wide.starts_with(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]);

    // SAFETY: NUL-terminated UTF-16 path stays alive during synchronous call.
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let err = unsafe { GetLastError() };
        let path_len_ok = wide.len().saturating_sub(1) <= 32_767
            && (wide_has_extended || raw_has_extended || path.to_string_lossy().len() < 260);
        if path_len_ok && (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return Ok(false);
        }
        // Fail closed for ERROR_ACCESS_DENIED, ERROR_FILENAME_EXCED_RANGE, etc.
        return Ok(true);
    }
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0 {
        return Ok(false);
    }
    // Directories with reparse flag (Junctions / Directory Symlinks) are always disallowed.
    if (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        return Ok(true);
    }

    // Prefer handle-based FileAttributeTagInfo to avoid TOCTOU with FindFirstFileW.
    if let Ok(handle) = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    } {
        let guard = HandleGuard(handle);
        let mut tag_info = FILE_ATTRIBUTE_TAG_INFO::default();
        let ok = unsafe {
            GetFileInformationByHandleEx(
                guard.0,
                FileAttributeTagInfo,
                (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .is_ok();
        if ok {
            if (tag_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
                return Ok(true);
            }
            if (tag_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) == 0 {
                return Ok(false);
            }
            return Ok(!is_allowed_file_reparse_tag(tag_info.ReparseTag, false));
        }
    }

    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: `wide` is NUL-terminated and `data` is initialized.
    let Ok(handle) = (unsafe { FindFirstFileW(PCWSTR(wide.as_ptr()), &mut data) }) else {
        return Ok(true);
    };
    unsafe {
        let _ = FindClose(handle);
    }
    if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        return Ok(true);
    }
    // Allow WOF compressed files and non-directory AF_UNIX socket files only.
    Ok(!is_allowed_file_reparse_tag(data.dwReserved0, false))
}

#[cfg(not(windows))]
pub fn is_disallowed_reparse_point(path: &Path) -> CoreResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(m.file_type().is_symlink()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Ok(true),
    }
}

/// Returns `true` if `path` is a protected root, OS directory, IM chat database, or user document directory.
pub fn is_protected_path(path: &Path) -> bool {
    is_protected_path_with(path, &SystemEnvProvider)
}

/// Returns `true` if `path` is protected according to `env` and built-in rules.
pub fn is_protected_path_with(path: &Path, env: &dyn EnvProvider) -> bool {
    SafetyContext::from_env(env).is_protected_path(path)
}

/// Returns `true` only for **strict descendants** inside explicitly allowlisted rebuildable cache
/// subdirectories of Windows Defender or System32/SysWOW64. Never matches the cache roots themselves.
pub fn is_allowlisted_system_cache_path(path: &Path) -> bool {
    let normalized = normalize_windows_like_path(&path.to_string_lossy());
    let cmp = comparison_key(&normalized);
    is_allowlisted_system_cache_cmp(&cmp)
}

/// Strict descendant allowlist of OS-managed, rebuildable cache and diagnostic roots.
///
/// Each entry maps to documented public platform specifications:
/// - Windows Defender (`LocalCopy`, `Support`, `Scans\History\Service`): non-quarantine,
///   non-signature rebuildable directories; quarantine and definition stores remain protected.
/// - Direct3D / GPU shader caches (`D3DSCache`, `NVIDIA\DXCache`, `AMD\DxCache`, `NV_Cache`):
///   per-driver compiled shader stores re-generated on demand.
/// - Windows Update & Delivery Optimization (`SoftwareDistribution\Download`,
///   `DeliveryOptimization`, `HKLM\...\Explorer\VolumeCaches` conventions, Microsoft Learn).
/// - System/service scratch directories (`SystemTemp`, `LocalService\...\Temp`).
/// - Windows Error Reporting (`WER\ReportArchive`, `WER\ReportQueue`), `LiveKernelReports`,
///   `Logs\WindowsUpdate`, and `USOShared\Logs` diagnostic stores.
/// - NVIDIA Downloader and UpdateFramework `ota-artifacts` installer staging caches.
const ALLOWLISTED_SYSTEM_CACHES: &[&str] = &[
    "\\programdata\\microsoft\\windows defender\\localcopy",
    "\\programdata\\microsoft\\windows defender\\support",
    "\\programdata\\microsoft\\windows defender\\scans\\history\\service",
    "\\windows\\system32\\config\\systemprofile\\appdata\\local\\d3dscache",
    "\\windows\\system32\\config\\systemprofile\\appdata\\local\\nvidia\\dxcache",
    "\\windows\\system32\\config\\systemprofile\\appdata\\local\\amd\\dxcache",
    "\\windows\\syswow64\\config\\systemprofile\\appdata\\local\\d3dscache",
    "\\windows\\syswow64\\config\\systemprofile\\appdata\\local\\nvidia\\dxcache",
    "\\windows\\syswow64\\config\\systemprofile\\appdata\\local\\amd\\dxcache",
    "\\windows\\softwaredistribution\\download",
    "\\windows\\softwaredistribution\\deliveryoptimization",
    "\\windows\\serviceprofiles\\networkservice\\appdata\\local\\microsoft\\windows\\deliveryoptimization\\cache",
    "\\windows\\systemtemp",
    "\\windows\\serviceprofiles\\localservice\\appdata\\local\\temp",
    "\\programdata\\microsoft\\windows\\wer\\reportarchive",
    "\\programdata\\microsoft\\windows\\wer\\reportqueue",
    "\\programdata\\nvidia corporation\\nv_cache",
    "\\programdata\\nvidia corporation\\downloader",
    "\\programdata\\nvidia corporation\\nvidia app\\updateframework\\ota-artifacts",
    "\\windows\\livekernelreports",
    "\\windows\\logs\\windowsupdate",
    "\\programdata\\usoshared\\logs",
];

fn current_system_drive_prefix_lower() -> &'static str {
    static SYS_DRIVE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SYS_DRIVE
        .get_or_init(|| {
            if let Ok(raw) = std::env::var("SystemDrive") {
                let trimmed = raw.trim().trim_end_matches(['\\', '/']);
                let bytes = trimmed.as_bytes();
                if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
                    return trimmed.to_ascii_lowercase();
                }
            }
            "c:".to_string()
        })
        .as_str()
}

fn strip_system_drive_prefix<'a>(cmp: &'a str, sys_drive_lower: &str) -> Option<&'a str> {
    let bytes = cmp.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && cmp[..2] == *sys_drive_lower
    {
        Some(&cmp[2..])
    } else {
        None
    }
}

fn is_allowlisted_system_cache_cmp_for_drive(cmp: &str, sys_drive_lower: &str) -> bool {
    let Some(rest) = strip_system_drive_prefix(cmp, sys_drive_lower) else {
        return false;
    };
    if rest == "\\windows\\memory.dmp" {
        return true;
    }
    ALLOWLISTED_SYSTEM_CACHES.iter().any(|prefix| {
        rest.strip_prefix(prefix)
            .map(|tail| tail.starts_with('\\') && tail.len() > 1)
            .unwrap_or(false)
    })
}

fn is_allowlisted_system_cache_cmp(cmp: &str) -> bool {
    is_allowlisted_system_cache_cmp_for_drive(cmp, current_system_drive_prefix_lower())
}

/// Returns `true` only when `path` equals one of the exact allowlisted rebuildable cache roots
/// (used by the rule scanner to descend into protected parents without unlocking the root itself).
pub(crate) fn is_allowlisted_system_cache_root(path: &Path) -> bool {
    let normalized = normalize_windows_like_path(&path.to_string_lossy());
    let cmp = comparison_key(&normalized);
    let Some(rest) = strip_system_drive_prefix(&cmp, current_system_drive_prefix_lower()) else {
        return false;
    };
    ALLOWLISTED_SYSTEM_CACHES.contains(&rest)
}

/// Permanently protects instant-messaging chat history and core account databases across disk
/// (WeChat 3.x & 4.0 `db_storage`, QQ/NTQQ, Telegram `tdata` default-locked, DingTalk,
/// Feishu/`LarkShell`, WeCom/`WXWork`). Strips NTFS ADS suffixes before matching extensions.
pub fn is_protected_chat_database(path: &Path) -> bool {
    let normalized = normalize_windows_like_path(&path.to_string_lossy());
    let cmp = comparison_key(&normalized);
    is_protected_chat_database_cmp(&cmp)
}

/// Permanently protects local AI model weight files and Ollama/LM Studio model stores.
pub fn is_protected_ai_model_weight(path: &Path) -> bool {
    let normalized = normalize_windows_like_path(&path.to_string_lossy());
    let cmp = comparison_key(&normalized);
    is_protected_ai_model_weight_cmp(&cmp)
}

fn is_protected_ai_model_weight_cmp(cmp: &str) -> bool {
    if cmp.is_empty() {
        return false;
    }
    let raw_file_name = cmp.rsplit('\\').next().unwrap_or(cmp);
    let file_name = raw_file_name
        .split(':')
        .next()
        .unwrap_or(raw_file_name)
        .trim_end_matches([' ', '.']);

    let segs: Vec<&str> = cmp.split('\\').filter(|s| !s.is_empty()).collect();
    if segs.windows(2).any(|w| {
        matches!(w, [".ollama", "models"] | [".lmstudio", "models"])
            || (w[0] == "blobs" && w[1].starts_with("sha256-"))
            || (w[0].starts_with("models--")
                && w[0].len() > "models--".len()
                && matches!(w[1], "blobs" | "snapshots" | "refs"))
    }) {
        return true;
    }
    if segs
        .windows(3)
        .any(|w| w == [".cache", "lm-studio", "models"])
    {
        return true;
    }
    if let Some(m) = segs.iter().position(|&s| s == "manifests") {
        if m > 0 {
            let is_ollama_manifest = segs.get(m + 1) == Some(&"registry.ollama.ai")
                || segs[..m].iter().any(|&anc| {
                    anc == "models"
                        || anc.contains("ollama")
                        || matches!(anc, ".lmstudio" | "lmstudio" | "lm-studio")
                });
            if is_ollama_manifest {
                return true;
            }
            if let Some((parent, _)) = cmp.split_once("\\manifests") {
                if Path::new(&format!("{parent}\\blobs")).is_dir() {
                    return true;
                }
            }
        }
    }

    if file_name.ends_with(".gguf") {
        return true;
    }

    const WEIGHT_EXTS: &[&str] = &[
        ".safetensors",
        ".onnx",
        ".ckpt",
        ".pt",
        ".pth",
        ".bin",
        ".sft",
    ];
    if !WEIGHT_EXTS.iter().any(|ext| file_name.ends_with(ext)) {
        return false;
    }
    if segs.len() < 2 {
        return false;
    }
    const MODEL_DIR_SEGS: &[&str] = &[
        "models",
        "model",
        "weights",
        "checkpoints",
        "checkpoint",
        "loras",
        "lora",
        "vae",
        "controlnet",
        "unet",
        "clip",
        "embeddings",
        "diffusers",
        "ollama",
        ".ollama",
        "lmstudio",
        ".lmstudio",
        "lm-studio",
        "comfyui",
        "stable-diffusion",
        "huggingface",
        "torch",
        "diffusion_models",
        "text_encoders",
        "upscale_models",
    ];
    segs[..segs.len() - 1]
        .iter()
        .any(|seg| MODEL_DIR_SEGS.contains(seg) || seg.starts_with("models--"))
}

fn is_protected_browser_credential_cmp(cmp: &str) -> bool {
    if cmp.is_empty() {
        return false;
    }
    let raw_file_name = cmp.rsplit('\\').next().unwrap_or(cmp);
    let file_name = raw_file_name
        .split(':')
        .next()
        .unwrap_or(raw_file_name)
        .trim_end_matches([' ', '.']);
    matches!(
        file_name,
        "cookies"
            | "cookies-journal"
            | "cookies-wal"
            | "cookies-shm"
            | "login data"
            | "login data-journal"
            | "login data-wal"
            | "login data-shm"
            | "login data for account"
            | "login data for account-journal"
            | "web data"
            | "web data-journal"
            | "web data-wal"
            | "web data-shm"
            | "bookmarks"
            | "bookmarks.bak"
            | "history"
            | "history-journal"
            | "history-wal"
            | "history-shm"
            | "extension cookies"
            | "extension cookies-journal"
            | "places.sqlite"
            | "places.sqlite-wal"
            | "places.sqlite-shm"
            | "places.sqlite-journal"
            | "cookies.sqlite"
            | "cookies.sqlite-wal"
            | "cookies.sqlite-shm"
            | "cookies.sqlite-journal"
            | "key4.db"
            | "key3.db"
            | "cert9.db"
            | "logins.json"
            | "logins-backup.json"
    )
}

fn is_protected_chat_database_cmp(cmp: &str) -> bool {
    if cmp.is_empty() {
        return false;
    }
    let raw_file_name = cmp.rsplit('\\').next().unwrap_or(cmp);
    // Strip NTFS alternate data stream suffix and trailing spaces/dots (e.g., `MicroMsg.db :ads`).
    let file_name = raw_file_name
        .split(':')
        .next()
        .unwrap_or(raw_file_name)
        .trim_end_matches([' ', '.']);
    let is_db_file = has_protected_db_extension(file_name);

    // WeChat 3.x legacy databases & account metadata (`AccInfo.dat`, `config.data`).
    let in_wechat_msg = has_path_segment(cmp, "msg");
    let in_wechat_root =
        has_path_segment(cmp, "wechat files") || has_path_segment(cmp, "xwechat_files");
    if file_name == "accinfo.dat" || (in_wechat_root && file_name == "config.data") {
        return true;
    }

    // WeChat 4.0 `db_storage\` is permanently locked regardless of parent root name.
    if has_path_segment(cmp, "db_storage") {
        return true;
    }

    // NTQQ login state & MMKV key-value stores are permanently locked.
    let segs: Vec<&str> = cmp.split('\\').filter(|s| !s.is_empty()).collect();
    if segs
        .windows(2)
        .any(|w| matches!(w, ["nt_data", "login"] | ["nt_data", "mmkv"]))
    {
        return true;
    }

    // LevelDB / IndexedDB / Local Storage WAL & metadata files used by Electron/IM clients.
    if (has_path_segment(cmp, "leveldb")
        || has_path_segment(cmp, "indexeddb")
        || has_path_segment(cmp, "local storage"))
        && (file_name == "current"
            || file_name == "lock"
            || file_name.starts_with("manifest-")
            || file_name.ends_with(".ldb")
            || file_name.ends_with(".log"))
    {
        return true;
    }

    if (in_wechat_msg && (is_db_file || has_path_segment(cmp, "wechat files")))
        || file_name.starts_with("micromsg.db")
        || (file_name.starts_with("fts") && is_db_file)
        || (has_path_segment(cmp, "multi") && file_name.starts_with("msg") && is_db_file)
        || file_name.starts_with("mediamsg.db")
        || file_name.starts_with("publicmsg.db")
        || file_name.starts_with("openimmsg.db")
        || file_name.starts_with("bizchatmsg.db")
        || file_name.starts_with("favorite.db")
        || file_name.starts_with("sns.db")
    {
        return true;
    }

    // QQ / NTQQ message and account databases (`nt_db\`, `nt_msg.db`, `Msg3.0.db`, `Registry.db`, `MsgEx.db`).
    if has_path_segment(cmp, "nt_db")
        || (has_path_segment(cmp, "nt_qq") && is_db_file)
        || (segs.windows(2).any(|w| w == ["tencent", "qq"]) && is_db_file)
        || file_name.starts_with("nt_msg.db")
        || file_name.starts_with("msg3.0.db")
        || file_name.starts_with("msg2.0.db")
        || file_name.starts_with("registry.db")
        || file_name.starts_with("msgex.db")
        || (has_path_segment(cmp, "tencent files") && is_db_file)
    {
        return true;
    }

    // Telegram `tdata`: use `rsplit_once` to prevent nested `\tdata\temp\tdata\key_datas` bypass.
    if has_path_segment(cmp, "tdata") {
        if is_db_file {
            return true;
        }
        let after_tdata = cmp.rsplit_once("\\tdata\\").map(|(_, tail)| tail).unwrap_or("");
        let is_tg_cache_allowlisted = after_tdata.starts_with("user_data\\cache\\")
            || after_tdata.starts_with("user_data\\media_cache\\")
            || after_tdata.starts_with("temp\\")
            || after_tdata.starts_with("dumps\\");
        if !is_tg_cache_allowlisted {
            return true;
        }
    }

    // DingTalk / Feishu / Lark / LarkShell / WeCom (`WXWork` including `data\` & `global\`).
    if has_path_segment(cmp, "wxwork")
        && (has_path_segment(cmp, "data") || has_path_segment(cmp, "global"))
        && is_db_file
    {
        return true;
    }
    const ENTERPRISE_IM_SEGMENTS: &[&str] = &[
        "dingtalk",
        "feishu",
        "lark",
        "larksuite",
        "larkshell",
        "wxwork",
        "wecom",
    ];
    is_db_file && ENTERPRISE_IM_SEGMENTS.iter().any(|seg| has_path_segment(cmp, seg))
}

fn has_protected_db_extension(file_name: &str) -> bool {
    const EXTS: &[&str] = &[
        ".db",
        ".db-wal",
        ".db-shm",
        ".db-journal",
        ".sqlite",
        ".sqlite-wal",
        ".sqlite-shm",
        ".sqlite-journal",
        ".sqlite3",
        ".sqlite3-wal",
        ".sqlite3-shm",
        ".sqlite3-journal",
        ".ldb",
        ".sst",
        ".mmkv",
        ".sqlcipher",
    ];
    EXTS.iter().any(|ext| file_name.ends_with(ext))
}

fn has_path_segment(cmp: &str, seg: &str) -> bool {
    cmp.split('\\').any(|part| part == seg)
}

/// Returns `true` if a directory should be pruned during duplicate file traversal.
pub fn is_protected_system_dir(path: &Path) -> bool {
    let normalized = normalize_windows_like_path(&path.to_string_lossy());
    let cmp = comparison_key(&normalized);
    let Some(rest) = strip_drive_prefix(&cmp) else {
        return false;
    };
    const SYSTEM_DIR_PREFIXES: &[&str] = &[
        "\\windows",
        "\\program files",
        "\\program files (x86)",
        "\\programdata",
        "\\$recycle.bin",
        "\\system volume information",
        "\\recovery",
        "\\boot",
        "\\efi",
        "\\perflogs",
    ];
    SYSTEM_DIR_PREFIXES
        .iter()
        .any(|prefix| path_eq_or_under(rest, prefix))
}

/// Returns `true` if a Windows service name is protected (OS core, security, network, media, anti-cheat).
pub fn is_protected_service(service_name: &str) -> bool {
    let normalized = service_name.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return true;
    }
    if PROTECTED_SERVICES
        .iter()
        .any(|p| p.eq_ignore_ascii_case(&normalized))
    {
        return true;
    }
    if let Some((prefix, _)) = normalized.split_once('_') {
        if PROTECTED_SERVICES
            .iter()
            .any(|p| p.eq_ignore_ascii_case(prefix))
        {
            return true;
        }
    }
    normalized.starts_with("wdf")
        || normalized.starts_with("nvcontainer")
        || normalized.starts_with("nvdisplay.container")
        || normalized.starts_with("amd external events")
        || normalized.starts_with("igfx")
        || normalized.starts_with("wetype")
        || normalized.starts_with("wxime")
        || normalized.starts_with("sogouime")
        || normalized.starts_with("sogoupy")
        || normalized.starts_with("qqpinyin")
        || normalized.starts_with("baiduime")
        || matches!(
            normalized.as_str(),
            "atiesrxx"
                | "atieclxx"
                | "amd crash defender service"
                | "igccservice"
                | "rtkauduservice64"
                | "rltkapolloapiservice"
                | "cphs"
                | "cplspcon"
                | "textinputmanagementservice"
        )
        || normalized.contains("defender")
        || normalized.contains("anticheat")
        || normalized.contains("battleye")
        || normalized.contains("vanguard")
}

/// Returns `true` if a startup entry should be protected from disabling/removal.
pub fn is_protected_startup(name: &str, command_or_path: Option<&str>) -> bool {
    let name_lower = name.trim().to_ascii_lowercase();
    if name_lower.is_empty() {
        return true;
    }
    if PROTECTED_STARTUP_TOKENS
        .iter()
        .any(|tok| name_lower.contains(tok))
    {
        return true;
    }
    if let Some(cmd) = command_or_path {
        let cmd_lower = cmd.replace('/', "\\").to_ascii_lowercase();
        if PROTECTED_STARTUP_TOKENS
            .iter()
            .any(|tok| cmd_lower.contains(tok))
        {
            return true;
        }
        if cmd_lower.contains("\\windows defender\\")
            || cmd_lower.contains("\\riot vanguard\\")
            || cmd_lower.contains("\\easyanticheat")
            || cmd_lower.contains("\\battleye\\")
        {
            return true;
        }
    }
    false
}

/// Returns `true` if a scheduled task path belongs to OS internals, security, or anti-cheat.
pub fn is_protected_task(task_path: &str) -> bool {
    let normalized = task_path.trim().replace('/', "\\").to_ascii_lowercase();
    if normalized.is_empty() {
        return true;
    }
    let with_leading = if normalized.starts_with('\\') {
        normalized
    } else {
        format!("\\{normalized}")
    };
    if PROTECTED_TASK_PREFIXES
        .iter()
        .any(|prefix| with_leading.starts_with(prefix))
    {
        return true;
    }
    let leaf = with_leading.rsplit('\\').next().unwrap_or(&with_leading);
    if leaf.starts_with("workfolders")
        || leaf.starts_with("actioncenter")
        || leaf.starts_with("softlanding")
        || with_leading.contains("\\softlanding")
    {
        return true;
    }
    with_leading.contains("defender")
        || with_leading.contains("vanguard")
        || with_leading.contains("easyanticheat")
        || with_leading.contains("battleye")
}

/// Checks whether a scheduled task is protected either by its path or because it invokes a core
/// Windows System32/SysWOW64 utility (`svchost`, `rundll32`, `sc`, `schtasks`, `cmd`).
pub fn is_protected_task_with_command(
    task_path: &str,
    exec_cmd: Option<&str>,
    env: &dyn EnvProvider,
) -> bool {
    if is_protected_task(task_path) {
        return true;
    }
    let Some(cmd) = exec_cmd else {
        return false;
    };
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return false;
    }
    let exe_token = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    let sys_root = env
        .get_var("SystemRoot")
        .or_else(|| env.get_var("WINDIR"))
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let mut expanded = exe_token.trim().replace('/', "\\");
    for pat in ["%systemroot%", "%windir%"] {
        let low = expanded.to_ascii_lowercase();
        if let Some(idx) = low.find(pat) {
            let mut next = String::with_capacity(expanded.len() + sys_root.len());
            next.push_str(&expanded[..idx]);
            next.push_str(sys_root.trim_end_matches('\\'));
            next.push_str(&expanded[idx + pat.len()..]);
            expanded = next;
        }
    }
    let norm = normalize_windows_like_path(&expanded).to_ascii_lowercase();
    let file_name = norm.rsplit('\\').next().unwrap_or(&norm);
    let is_os_host_exe = matches!(
        file_name,
        "svchost"
            | "svchost.exe"
            | "rundll32"
            | "rundll32.exe"
            | "sc"
            | "sc.exe"
            | "schtasks"
            | "schtasks.exe"
            | "cmd"
            | "cmd.exe"
    );
    if !is_os_host_exe {
        return false;
    }
    let is_bare_name = !norm.contains('\\');
    let sys_prefix = format!("{}\\", sys_root.trim_end_matches('\\').to_ascii_lowercase());
    is_bare_name
        || norm.starts_with(&format!("{sys_prefix}system32\\"))
        || norm.starts_with(&format!("{sys_prefix}syswow64\\"))
        || norm.contains("\\windows\\system32\\")
        || norm.contains("\\windows\\syswow64\\")
}

/// Normalizes slashes, strips `\\?\X:\` extended drive prefix, collapses `.` segments,
/// and collapses duplicate backslashes without touching disk.
pub fn normalize_windows_like_path(input: &str) -> String {
    let replaced = strip_extended_drive_prefix(&input.trim().replace('/', "\\"));
    let mut collapsed = String::with_capacity(replaced.len());
    let mut prev_slash = false;
    for ch in replaced.chars() {
        if ch == '\\' {
            if !prev_slash {
                collapsed.push('\\');
                prev_slash = true;
            }
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }

    // Collapse standalone "." segments (preserving drive prefix `C:` and absolute leading `\`).
    let bytes = collapsed.as_bytes();
    let (prefix, tail) = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
    {
        (&collapsed[..3], &collapsed[3..])
    } else if let Some(rest) = collapsed.strip_prefix('\\') {
        ("\\", rest)
    } else {
        ("", collapsed.as_str())
    };

    let mut segs: Vec<&str> = Vec::new();
    for seg in tail.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        segs.push(seg);
    }

    let mut out = String::with_capacity(collapsed.len());
    out.push_str(prefix);
    out.push_str(&segs.join("\\"));

    if out.ends_with('\\') && (out.len() > 3 || (out.len() > 1 && out.starts_with('\\'))) {
        out.pop();
    }
    out
}

fn strip_extended_drive_prefix(replaced: &str) -> String {
    if let Some(rest) = replaced.strip_prefix(r"\\?\") {
        let rb = rest.as_bytes();
        if rb.len() >= 3 && rb[0].is_ascii_alphabetic() && rb[1] == b':' && rb[2] == b'\\' {
            return rest.to_string();
        }
    }
    replaced.to_string()
}

fn comparison_key(normalized: &str) -> String {
    // Strip trailing dots/spaces per segment in the comparison key so spoofed names still match protected rules.
    let lower = normalized.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let (prefix, tail) = if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\'
    {
        (&lower[..3], &lower[3..])
    } else if let Some(rest) = lower.strip_prefix('\\') {
        ("\\", rest)
    } else {
        ("", lower.as_str())
    };

    let mut segs = Vec::new();
    for seg in tail.split('\\') {
        let trimmed = seg.trim_end_matches([' ', '.']);
        if !trimmed.is_empty() {
            segs.push(trimmed);
        }
    }
    format!("{prefix}{}", segs.join("\\"))
}

fn contains_traversal_segment(raw: &str) -> bool {
    raw.split(['\\', '/']).any(|seg| seg.trim_end_matches(' ') == "..")
}

fn is_disallowed_unc_or_device_path(raw: &str) -> bool {
    let norm = raw.trim().replace('/', "\\");
    if let Some(rest) = norm.strip_prefix(r"\\?\") {
        let rb = rest.as_bytes();
        let is_drive_long =
            rb.len() >= 3 && rb[0].is_ascii_alphabetic() && rb[1] == b':' && rb[2] == b'\\';
        return !is_drive_long;
    }
    norm.starts_with(r"\\") || norm.starts_with(r"\??\")
}

fn has_ads_or_non_drive_colon(normalized: &str) -> bool {
    let bytes = normalized.as_bytes();
    let start = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        2
    } else {
        0
    };
    normalized[start..].contains(':')
}

fn has_trailing_dot_or_space_segment(normalized: &str) -> bool {
    normalized.split('\\').enumerate().any(|(i, seg)| {
        if i == 0 && seg.len() == 2 && seg.ends_with(':') {
            return false;
        }
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        seg.ends_with(' ') || seg.ends_with('.')
    })
}

fn is_absolute_windows_or_unix_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    let is_windows_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\';
    let is_unix_abs = cfg!(not(windows)) && path.starts_with('/');
    let is_leading_backslash = cfg!(not(windows)) && path.starts_with('\\');
    is_windows_abs || is_unix_abs || is_leading_backslash
}

fn is_drive_or_fs_root(cmp: &str) -> bool {
    let bytes = cmp.as_bytes();
    (bytes.len() == 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\')
        || (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || cmp == "\\"
        || cmp == "/"
}

fn strip_drive_prefix(cmp: &str) -> Option<&str> {
    let bytes = cmp.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        Some(&cmp[2..])
    } else {
        None
    }
}

fn path_eq_or_under(candidate: &str, prefix: &str) -> bool {
    if candidate == prefix {
        return true;
    }
    if let Some(rest) = candidate.strip_prefix(prefix) {
        rest.starts_with('\\')
    } else {
        false
    }
}

fn is_allowlisted_social_media_subdir(cmp: &str, docs_root: &str) -> bool {
    let Some(rel) = cmp.strip_prefix(docs_root) else {
        return false;
    };
    if !rel.starts_with('\\') || is_protected_chat_database_cmp(cmp) {
        return false;
    }
    let segs: Vec<&str> = rel[1..].split('\\').collect();
    if segs.len() < 4 {
        return false;
    }

    match segs[0] {
        // `WeChat Files\<acct>\FileStorage\{Cache|Video|Image|File|Temp|Sns|VideoCache|Web}\<item>`
        // plus `Business\{Sns|XWeb|XEditor}`, `Temp`, `WMPF`, `Applet`, `WeChatAppEx`.
        "wechat files" => {
            (segs.len() >= 5
                && segs[2] == "filestorage"
                && matches!(
                    segs[3],
                    "cache" | "video" | "image" | "file" | "temp" | "sns" | "videocache" | "web"
                ))
                || (segs.len() >= 5
                    && segs[2] == "business"
                    && matches!(segs[3], "sns" | "xweb" | "xeditor"))
                || (segs.len() >= 4 && segs[2] == "temp")
                || (segs.len() >= 3 && matches!(segs[1], "wmpf" | "applet" | "wechatappex"))
                || (segs.len() >= 4 && matches!(segs[2], "wmpf" | "applet" | "wechatappex"))
        }
        // `xwechat_files\<acct>\{cache|temp|msg\video|msg\file|msg\attach|...}\<item>`
        "xwechat_files" => {
            (segs[2] == "cache" && segs.len() >= 4)
                || (segs[2] == "temp" && segs.len() >= 4)
                || (segs.len() >= 5
                    && segs[2] == "msg"
                    && matches!(segs[3], "video" | "file" | "attach"))
                || (segs.len() >= 5
                    && segs[2] == "business"
                    && matches!(segs[3], "sns" | "xweb" | "xeditor"))
                || (segs.len() >= 5
                    && segs[2] == "filestorage"
                    && matches!(segs[3], "sns" | "videocache" | "web" | "cache"))
                || (segs.len() >= 3 && matches!(segs[1], "wmpf" | "applet" | "wechatappex"))
                || (segs.len() >= 4 && matches!(segs[2], "wmpf" | "applet" | "wechatappex"))
        }
        // `Tencent Files\<acct>\nt_qq\nt_data\{Pic|Video|File|Log|Cache}\<item>`, `<acct>\nt_data\...`,
        // or classic QQ `<acct>\{Image|Video|FileRecv}\<item>`.
        "tencent files" => {
            (segs.len() >= 5
                && segs[2] == "nt_data"
                && matches!(segs[3], "pic" | "video" | "file" | "log" | "cache"))
                || (segs.len() >= 6
                    && segs[2] == "nt_qq"
                    && segs[3] == "nt_data"
                    && matches!(segs[4], "pic" | "video" | "file" | "log" | "cache"))
                || (segs.len() >= 4 && matches!(segs[2], "image" | "video" | "filerecv"))
        }
        // `WXWork\<acct>\Cache\<item>` or `WXWork\<acct>\Logs\<item>`
        "wxwork" => segs.len() >= 4 && matches!(segs[2], "cache" | "logs"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_env() -> MapEnvProvider {
        let mut env = MapEnvProvider::new();
        env.insert("LOCALAPPDATA", r"C:\TestProfile\AppData\Local")
            .insert("APPDATA", r"C:\TestProfile\AppData\Roaming")
            .insert("TEMP", r"C:\TestTemp")
            .insert("WINDIR", r"C:\Windows")
            .insert("PROGRAMDATA", r"C:\ProgramData")
            .insert("USERPROFILE", r"C:\TestProfile");
        env
    }

    #[test]
    fn expands_whitelisted_env_vars_and_blocks_bypasses() {
        let env = test_env();
        assert_eq!(
            expand_env_path_with(r"%LOCALAPPDATA%\SampleApp\Cache", &env).unwrap(),
            PathBuf::from(r"C:\TestProfile\AppData\Local\SampleApp\Cache")
        );
        assert!(matches!(
            expand_env_path_with(r"%FAKE%\Temp", &env),
            Err(CoreError::UnsafePath { .. })
        ));
        assert!(matches!(
            expand_env_path_with(r"%TEMP%\..\Windows\System32", &env),
            Err(CoreError::UnsafePath { .. })
        ));
        assert!(expand_env_path_with(r"%TEMP\sub", &env).is_err());
        assert!(expand_env_path_with(r"C:\A\%%\B", &env).is_err());
    }

    #[test]
    fn blocks_dot_trailing_dot_extended_prefix_and_ads_bypasses() {
        let env = test_env();
        for p in [
            r"C:\Windows\.\System32\cmd.exe",
            r"C:\Windows\System32.\drivers\x.sys",
            r"C:\Windows\System32 \drivers\x.sys",
            r"\\?\C:\Windows\System32\cmd.exe",
            r"\\?\UNC\server\share\file.tmp",
            r"D:\WeChat Files\acct\Msg\MicroMsg.db:ads",
            r"C:\TestProfile\Documents\WeChat Files\acct\FileStorage\FileImportant\a.pdf",
            r"C:\TestProfile\Documents\WeChat Files\acct\FileStorage\CacheBackup\b.tmp",
        ] {
            assert!(
                validate_deletable_target_with(Path::new(p), &env).is_err(),
                "expected rejection for {p}"
            );
        }
        assert!(is_protected_path_with(
            Path::new(r"\\?\C:\Windows\System32\cmd.exe"),
            &env
        ));
        assert!(is_protected_path_with(
            Path::new(r"C:\Windows\.\System32\cmd.exe"),
            &env
        ));
        assert!(is_protected_path_with(
            Path::new(r"C:\ProgramData\Microsoft\Crypto\RSA"),
            &env
        ));
        assert!(is_protected_path_with(
            Path::new(r"C:\ProgramData\Microsoft\Protect\S-1-5"),
            &env
        ));
        assert!(is_protected_path_with(
            Path::new(r"C:\Windows\SysArm32\kernel32.dll"),
            &env
        ));
    }

    #[test]
    fn enforces_strict_child_system_cache_allowlist() {
        let env = test_env();
        for blocked in [
            r"C:\ProgramData\Microsoft\Windows Defender",
            r"C:\ProgramData\Microsoft\Windows Defender\Quarantine",
            r"C:\ProgramData\Microsoft\Windows Defender\LocalCopy",
            r"C:\ProgramData\Microsoft\Windows Defender\Support",
            r"C:\Windows\System32\config\systemprofile\AppData\Local\D3DSCache",
            r"C:\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\x",
        ] {
            assert!(
                matches!(
                    validate_deletable_target_with(Path::new(blocked), &env),
                    Err(CoreError::ProtectedTarget { .. })
                ),
                "expected ProtectedTarget for {blocked}"
            );
        }
        for allowed in [
            r"C:\ProgramData\Microsoft\Windows Defender\LocalCopy\item.bin",
            r"C:\ProgramData\Microsoft\Windows Defender\Support\old.log",
            r"C:\Windows\System32\config\systemprofile\AppData\Local\D3DSCache\shader.bin",
        ] {
            assert!(
                validate_deletable_target_with(Path::new(allowed), &env).is_ok(),
                "expected allowlisted child {allowed} to pass"
            );
        }
    }

    #[test]
    fn permanently_locks_wechat4_feishu_ads_and_telegram_default_lock() {
        let env = test_env();
        let locked_paths = [
            r"D:\WeChatData\Msg\MicroMsg.db",
            r"D:\WeChatData\Msg\MicroMsg.db:ads",
            r"D:\WeChatData\Msg\Multi\MSG0.db",
            r"D:\xwechat_files\wx1\db_storage\message\message_0.db",
            r"D:\xwechat_files\wx1\db_storage\contact\contact.db-wal",
            r"D:\WeChat Files\wx1\config\AccInfo.dat",
            r"D:\QQData\nt_db\nt_msg.db",
            r"D:\Telegram\tdata\key_datas",
            r"D:\Telegram\tdata\custom_unknown_file.dat",
            r"D:\LarkShell\aha\users\msg.db",
            r"D:\LarkShell\aha\users\index.ldb",
            r"D:\WXWork\Data\session.sqlite-wal",
            r"D:\WXWork\Global\store.mmkv",
            r"D:\DingTalk\storage\chat.sqlcipher",
        ];
        for p in locked_paths {
            assert!(is_protected_chat_database(Path::new(p)), "should lock {p}");
            assert!(validate_deletable_target_with(Path::new(p), &env).is_err());
        }
        // Telegram cache & WeChat 4.0 media remain cleanable.
        assert!(!is_protected_chat_database(Path::new(
            r"D:\Telegram\tdata\user_data\cache\thumb.bin"
        )));
        assert!(!is_protected_chat_database(Path::new(
            r"D:\xwechat_files\wx1\msg\video\clip.mp4"
        )));
    }

    #[test]
    fn identifies_protected_services_and_anticheat() {
        assert!(is_protected_service("vgk"));
        assert!(is_protected_service("BEService"));
        assert!(is_protected_service("EasyAntiCheat_EOS"));
        assert!(is_protected_service("WinDefend"));
        assert!(is_protected_service("RpcSs"));
        assert!(!is_protected_service("SampleUpdaterSvc"));
    }

    #[test]
    fn blocks_directory_reparse_point_escape_in_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        let target_dir = dir.path().join("outside");
        fs::create_dir_all(&target_dir).unwrap();
        let secret = target_dir.join("keep.txt");
        fs::write(&secret, b"do not delete").unwrap();

        let link_dir = dir.path().join("junction_link");
        #[cfg(windows)]
        {
            // Try creating a Windows directory symlink or NTFS junction via `mklink /J`.
            let status = std::process::Command::new("cmd")
                .args([
                    "/c",
                    "mklink",
                    "/J",
                    &link_dir.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .output();
            if status.map(|o| o.status.success()).unwrap_or(false) {
                let via_junction = link_dir.join("keep.txt");
                let env = test_env();
                let res = validate_existing_file_for_deletion_with(&via_junction, &env);
                assert!(matches!(res, Err(CoreError::ProtectedTarget { .. })));
            }
        }
        assert!(secret.is_file());
    }

    #[test]
    fn safety_context_matches_env_helpers_across_all_categories() {
        let mut env = test_env();
        env.add_known_folder(PathBuf::from(r"E:\RedirectedDocs\Documents"));
        let ctx = SafetyContext::from_env(&env);

        let samples = [
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\config\systemprofile\AppData\Local\D3DSCache\a.bin",
            r"C:\ProgramData\Microsoft\Windows Defender\Quarantine\q.dat",
            r"C:\ProgramData\Microsoft\Windows Defender\LocalCopy\item.bin",
            r"D:\xwechat_files\wx1\db_storage\message\message_0.db",
            r"D:\xwechat_files\wx1\msg\video\clip.mp4",
            r"C:\TestProfile\Documents\WeChat Files\acct\FileStorage\Cache\a.tmp",
            r"C:\TestProfile\Documents\secret.docx",
            r"E:\RedirectedDocs\Documents\notes.txt",
            r"C:\TestTemp\scratch.tmp",
            r"C:\",
        ];
        for sample in samples {
            let p = Path::new(sample);
            assert_eq!(
                ctx.is_protected_path(p),
                is_protected_path_with(p, &env),
                "is_protected_path mismatch for {sample}"
            );
            assert_eq!(
                ctx.validate_deletable_target(p).is_ok(),
                validate_deletable_target_with(p, &env).is_ok(),
                "validate_deletable_target mismatch for {sample}"
            );
            assert_eq!(
                ctx.is_allowlisted_system_cache_path(p),
                is_allowlisted_system_cache_path(p),
                "allowlist mismatch for {sample}"
            );
        }
    }

    #[test]
    fn protects_gpu_ime_and_os_native_tasks() {
        let env = test_env();
        assert!(is_protected_service("nvcontainer"));
        assert!(is_protected_service("NVDisplay.ContainerLocalSystem"));
        assert!(is_protected_service("AMD External Events Utility"));
        assert!(is_protected_service("TextInputManagementService"));
        assert!(is_protected_service("WeTypeService"));
        assert!(is_protected_startup("WeType", Some(r"C:\Program Files\Tencent\WeType\wetype.exe")));
        assert!(is_protected_task(r"\WorkFoldersLogonSynchronization"));
        assert!(is_protected_task(
            r"\ActionCenterRefreshForExpirationTask-{ABCD}"
        ));
        assert!(is_protected_task_with_command(
            r"\AnyOsScript",
            Some(r"%SystemRoot%\System32\schtasks.exe /query"),
            &env
        ));
        assert!(!is_protected_task(r"\Microsoft\Office\Office ClickToRun Service Monitor"));
        assert!(!is_protected_service("OneDrive Updater Service"));
    }

    #[test]
    fn blocks_control_chars_leading_tab_nt_ai_weights_and_migrated_chat_dbs() {
        let mut env = test_env();
        env.insert("WINDIR", r"C:\CustomWin");
        let ctx = SafetyContext::from_env(&env);

        for bad in [
            "C:\\TestTemp\\bad\0file.tmp",
            "C:\\TestTemp\\bad\x07file.tmp",
            "\t\\??\\C:\\TestTemp\\a.tmp",
            "\t\\\\server\\share\\a.tmp",
        ] {
            assert!(
                matches!(ctx.validate_deletable_target(Path::new(bad)), Err(CoreError::UnsafePath { .. })),
                "expected UnsafePath for {bad:?}"
            );
        }

        for ai in [
            r"C:\TestProfile\.ollama\models\blobs\sha256-1234",
            r"C:\TestProfile\.lmstudio\models\org\repo\model.bin",
            r"D:\AnyDir\llama.gguf",
            r"D:\models\ckpt\weights.safetensors",
            r"D:\models\demo.onnx",
        ] {
            assert!(is_protected_ai_model_weight(Path::new(ai)), "expected AI lock for {ai}");
            assert!(
                matches!(
                    ctx.validate_deletable_target(Path::new(ai)),
                    Err(CoreError::ProtectedTarget { .. })
                ),
                "expected ProtectedTarget for AI file {ai}"
            );
        }

        for db in [
            r"D:\MigratedWeChat\acct\db_storage\message_0.db",
            r"D:\MigratedWeChat\acct\db_storage\contact.db-wal",
            r"D:\MigratedQQ\Registry.db",
            r"D:\MigratedQQ\MsgEx.db",
            r"D:\WeChatData\Msg\MicroMsg.db :ads",
            r"D:\Telegram\tdata\temp\tdata\key_datas",
        ] {
            assert!(is_protected_chat_database(Path::new(db)), "expected DB lock for {db}");
            assert!(ctx.validate_deletable_target(Path::new(db)).is_err());
        }

        assert!(ctx.is_protected_path(Path::new(r"C:\CustomWin\Drivers\test.sys")));
        assert!(ctx.is_protected_path(Path::new(r"C:\CustomWin\Logs")));
        assert!(ctx.is_protected_path(Path::new(r"C:\TestProfile")));
        assert!(!ctx.is_protected_path(Path::new(r"C:\CustomWin\Logs\CBS\cbs.log")));
    }

    #[test]
    fn reparse_tag_allows_only_nondir_wof_and_af_unix_and_blocks_softlanding_tasks() {
        assert!(is_allowed_file_reparse_tag(IO_REPARSE_TAG_AF_UNIX, false));
        assert!(!is_allowed_file_reparse_tag(IO_REPARSE_TAG_AF_UNIX, true));
        assert!(is_allowed_file_reparse_tag(IO_REPARSE_TAG_WOF, false));
        assert!(!is_allowed_file_reparse_tag(IO_REPARSE_TAG_WOF, true));
        assert!(!is_allowed_file_reparse_tag(0xA000_0003, false)); // IO_REPARSE_TAG_MOUNT_POINT
        assert!(!is_allowed_file_reparse_tag(0xA000_0003, true));
        assert!(!is_allowed_file_reparse_tag(0xA000_000C, false)); // IO_REPARSE_TAG_SYMLINK
        assert!(!is_allowed_file_reparse_tag(0xA000_000C, true));

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("plain.tmp");
        std::fs::write(&file, b"ok").unwrap();
        assert!(!is_af_unix_socket_file(&file));
        assert!(!is_af_unix_socket_file(dir.path()));

        assert!(is_protected_task("SoftLandingCreativeManagementTask"));
        assert!(is_protected_task(r"\SoftLandingCreativeManagementTask"));
        assert!(is_protected_task(
            r"\SoftLandingRefreshForExpirationTask-{12345678-1234-1234-1234-1234567890AB}"
        ));
        assert!(!is_protected_task(r"\DemoVendor\Updater"));
    }

    #[test]
    fn locks_leveldb_wal_migrated_db_storage_onedrive_and_tightens_nt_data() {
        let mut env = test_env();
        env.insert("OneDrive", r"D:\CloudSync\OneDrive")
            .insert("OneDriveConsumer", r"D:\CloudSync\Personal")
            .insert("OneDriveCommercial", r"D:\CloudSync\Work");
        env.set_documents_folder(PathBuf::from(r"C:\TestProfile\Documents"));
        let ctx = SafetyContext::from_env(&env);

        for db in [
            r"D:\Feishu\LarkShell\Local Storage\leveldb\000003.log",
            r"D:\DingTalk\IndexedDB\000005.ldb",
            r"D:\NTQQ\Local Storage\leveldb\MANIFEST-000001",
            r"D:\NTQQ\Local Storage\leveldb\CURRENT",
            r"D:\NTQQ\Local Storage\leveldb\LOCK",
            r"D:\MyWeChat\wx1\db_storage\message\0001.log",
            r"D:\MyWeChat\wx1\db_storage\cache\anything.bin",
        ] {
            assert!(
                is_protected_chat_database(Path::new(db)),
                "expected chat DB / WAL lock for {db}"
            );
            assert!(ctx.validate_deletable_target(Path::new(db)).is_err());
        }

        // System additions.
        for sys in [
            r"C:\Program Files\Windows Defender\MpCmdRun.exe",
            r"C:\Program Files\WindowsApps\AppPkg\app.exe",
            r"C:\Windows\Installer\12345.msi",
            r"D:\CloudSync\OneDrive\notes.txt",
            r"D:\CloudSync\Personal\photo.jpg",
            r"D:\CloudSync\Work\report.docx",
        ] {
            assert!(ctx.is_protected_path(Path::new(sys)), "expected protected: {sys}");
        }

        // Deep nested `nt_data` must NOT bypass Documents protection.
        let deep_spoof =
            r"c:\testprofile\documents\tencent files\acct\foo\bar\nt_data\pic\keep.jpg";
        assert!(!is_allowlisted_social_media_subdir(
            deep_spoof,
            r"c:\testprofile\documents"
        ));
        let legit_ntqq =
            r"c:\testprofile\documents\tencent files\acct\nt_qq\nt_data\pic\sample.jpg";
        assert!(is_allowlisted_social_media_subdir(
            legit_ntqq,
            r"c:\testprofile\documents"
        ));

        #[cfg(windows)]
        {
            let dir = tempfile::tempdir().unwrap();
            let mut target = dir.path().to_path_buf();
            while target.to_string_lossy().len() < 252 {
                target.push("segment_pad_123456");
            }
            std::fs::create_dir_all(&target).unwrap();
            let file_name_len = 260usize.saturating_sub(target.to_string_lossy().len() + 1);
            let file = target.join("a".repeat(file_name_len.max(1)));
            std::fs::write(&file, b"ok").unwrap();
            if normalize_windows_like_path(&std::fs::canonicalize(&file).unwrap().to_string_lossy())
                .len()
                >= 260
            {
                let validated = ctx.validate_existing_file_for_deletion(&file).unwrap();
                assert!(validated.to_string_lossy().starts_with(r"\\?\"));
            }
        }
    }

    #[test]
    fn locks_package_cache_wu_db_ntqq_login_mmkv_and_allows_exact_v101_caches() {
        let env = test_env();
        let ctx = SafetyContext::from_env(&env);

        for blocked in [
            r"C:\ProgramData\Package Cache",
            r"C:\ProgramData\Package Cache\{1234}\installer.msi",
            r"C:\Windows\SoftwareDistribution",
            r"C:\Windows\SoftwareDistribution\Database",
            r"C:\Windows\SoftwareDistribution\Database\DataStore.edb",
            r"C:\Windows\ServiceProfiles",
            r"C:\Windows\SoftwareDistribution\Download",
            r"C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service",
            r"D:\Tencent Files\12345\nt_qq\nt_data\Login\token.dat",
            r"D:\Tencent Files\12345\nt_qq\nt_data\mmkv\store.bin",
        ] {
            assert!(
                matches!(
                    ctx.validate_deletable_target(Path::new(blocked)),
                    Err(CoreError::ProtectedTarget { .. })
                ),
                "expected ProtectedTarget for {blocked}"
            );
        }

        for allowed in [
            r"C:\Windows\SoftwareDistribution\Download\patch.cab",
            r"C:\Windows\SoftwareDistribution\DeliveryOptimization\item.bin",
            r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache\c.bin",
            r"C:\Windows\SystemTemp\tmp1.bin",
            r"C:\Windows\ServiceProfiles\LocalService\AppData\Local\Temp\tmp2.bin",
            r"C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service\hist.bin",
            r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive\r.wer",
            r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue\q.wer",
            r"C:\ProgramData\NVIDIA Corporation\NV_Cache\shader.bin",
            r"C:\ProgramData\NVIDIA Corporation\Downloader\pkg.exe",
            r"C:\Windows\MEMORY.DMP",
            r"C:\Windows\LiveKernelReports\lk.dmp",
            r"C:\Windows\Logs\WindowsUpdate\wu.etl",
            r"C:\ProgramData\USOShared\Logs\uso.etl",
        ] {
            assert!(
                ctx.validate_deletable_target(Path::new(allowed)).is_ok(),
                "expected allowlisted path to pass: {allowed}"
            );
        }
        assert!(is_allowlisted_system_cache_root(Path::new(
            r"C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service"
        )));
        assert!(!is_allowlisted_system_cache_root(Path::new(
            r"C:\ProgramData\Microsoft\Windows Defender\Quarantine"
        )));
    }

    #[test]
    fn allowlisted_system_cache_matches_only_current_system_drive() {
        assert!(!is_allowlisted_system_cache_path(Path::new(
            r"D:\Windows\MEMORY.DMP"
        )));
        assert!(!is_allowlisted_system_cache_path(Path::new(
            r"D:\ProgramData\Microsoft\Windows Defender\LocalCopy\item.bin"
        )));
        assert!(!is_allowlisted_system_cache_path(Path::new(
            r"D:\Windows\System32\config\systemprofile\AppData\Local\D3DSCache\a.bin"
        )));
        assert!(!is_allowlisted_system_cache_root(Path::new(
            r"D:\ProgramData\Microsoft\Windows Defender\Scans\History\Service"
        )));

        assert!(is_allowlisted_system_cache_cmp_for_drive(
            r"c:\windows\memory.dmp",
            "c:"
        ));
        assert!(!is_allowlisted_system_cache_cmp_for_drive(
            r"d:\windows\memory.dmp",
            "c:"
        ));
        assert!(is_allowlisted_system_cache_cmp_for_drive(
            r"e:\windows\memory.dmp",
            "e:"
        ));
        assert!(!is_allowlisted_system_cache_cmp_for_drive(
            r"c:\windows\memory.dmp",
            "e:"
        ));
    }

    #[test]
    fn protects_hf_hub_ollama_custom_ai_weights_system_trees_credentials_and_nt_qq_db() {
        let dir = tempfile::tempdir().unwrap();
        let custom_ollama = dir.path().join("custom_store");
        fs::create_dir_all(custom_ollama.join("blobs")).unwrap();
        let manifest_file = custom_ollama.join("manifests").join("custom").join("latest");
        fs::create_dir_all(manifest_file.parent().unwrap()).unwrap();
        fs::write(&manifest_file, b"{}").unwrap();

        let mut env = test_env();
        env.insert("PROGRAMFILES", r"C:\Program Files")
            .insert("PROGRAMFILES(X86)", r"C:\Program Files (x86)")
            .insert("OLLAMA_MODELS", r"D:\MyCustomOllama");
        let ctx = SafetyContext::from_env(&env);

        for ai in [
            r"C:\TestProfile\.cache\huggingface\hub\models--org--repo\blobs\abc123",
            r"C:\TestProfile\.cache\huggingface\hub\models--org--repo\snapshots\main\config.json",
            r"C:\TestProfile\.cache\huggingface\hub\models--org--repo\refs\main",
            r"D:\CustomStore\blobs\sha256-deadbeef",
            r"D:\CustomStore\manifests\registry.ollama.ai\library\qwen\latest",
            r"D:\MyCustomOllama\anything.dat",
            r"D:\ComfyUI\models\checkpoints\model.bin",
            r"D:\ComfyUI\models\vae\ae.sft",
            r"D:\loras\style.bin",
            r"D:\controlnet\canny.sft",
            r"D:\unet\flux.bin",
            r"D:\clip\t5.bin",
            r"C:\TestProfile\.cache\torch\hub\weights.bin",
            r"C:\TestProfile\.cache\huggingface\hub\pytorch_model.bin",
        ] {
            assert!(
                ctx.is_protected_path(Path::new(ai)),
                "expected AI protection for {ai}"
            );
            assert!(
                ctx.validate_deletable_target(Path::new(ai)).is_err(),
                "expected validate rejection for AI path {ai}"
            );
        }
        assert!(is_protected_ai_model_weight(&manifest_file));
        assert!(!is_protected_ai_model_weight(Path::new(
            r"C:\TestTemp\cache\data.bin"
        )));
        assert!(!is_protected_ai_model_weight(Path::new(
            r"C:\TestProfile\AppData\Roaming\Cursor\Cache\item.bin"
        )));

        for sys in [
            r"C:\Program Files\App\a.dll",
            r"C:\Program Files (x86)\App\b.dll",
            r"C:\Program Files (x86)\Windows Defender\x.dll",
            r"C:\$Extend\$UsnJrnl",
            r"C:\TestProfile\iCloudDrive\doc.pdf",
            r"C:\TestProfile\iCloudPhotos\img.jpg",
            r"C:\TestProfile\Dropbox\notes.md",
            r"C:\TestProfile\Saved Games\save.dat",
            r"C:\TestProfile\Favorites\link.url",
            r"C:\TestProfile\Contacts\c.contact",
            r"C:\TestProfile\.aws\credentials",
            r"C:\TestProfile\.kube\config",
            r"C:\TestProfile\.docker\config.json",
        ] {
            assert!(
                ctx.is_protected_path(Path::new(sys)),
                "expected system/user protection for {sys}"
            );
        }

        for cred in [
            r"C:\TestProfile\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies",
            r"C:\TestProfile\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies-journal",
            r"C:\TestProfile\AppData\Local\Google\Chrome\User Data\Default\Login Data",
            r"C:\TestProfile\AppData\Local\Google\Chrome\User Data\Default\Web Data",
            r"C:\TestProfile\AppData\Local\Google\Chrome\User Data\Default\Bookmarks",
            r"C:\TestProfile\AppData\Local\Google\Chrome\User Data\Default\History",
            r"C:\TestProfile\AppData\Local\Google\Chrome\User Data\Default\Extension Cookies",
            r"C:\TestProfile\AppData\Roaming\Mozilla\Firefox\Profiles\abc\places.sqlite",
            r"C:\TestProfile\AppData\Roaming\Mozilla\Firefox\Profiles\abc\cookies.sqlite",
            r"C:\TestProfile\AppData\Roaming\Mozilla\Firefox\Profiles\abc\key4.db",
            r"C:\TestProfile\AppData\Roaming\Mozilla\Firefox\Profiles\abc\logins.json",
        ] {
            assert!(
                ctx.is_protected_path(Path::new(cred)),
                "expected browser credential protection for {cred}"
            );
            assert!(ctx.validate_deletable_target(Path::new(cred)).is_err());
        }
        assert!(ctx
            .validate_deletable_target(Path::new(
                r"C:\ProgramData\Microsoft\Windows Defender\Scans\History\Service\hist.bin"
            ))
            .is_ok());

        let nt_qq_db = r"C:\TestProfile\AppData\Local\Tencent\QQ\nt_qq\global\config.db";
        assert!(is_protected_chat_database(Path::new(nt_qq_db)));
        assert!(ctx.validate_deletable_target(Path::new(nt_qq_db)).is_err());
    }
}
