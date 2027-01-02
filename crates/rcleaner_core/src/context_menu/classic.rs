//! Classic Explorer context menu engine covering 7 scopes (`*`, `Directory`, `Folder`,
//! `Directory\Background`, `DesktopBackground`, `Drive`, `AllFilesystemObjects`), 42 physical
//! HKLM/HKCU containers, multi-factor enable/disable detection, dual-Hive logical deduplication,
//! 5-chain host-module tracing, strict system built-in protection, and transactional toggling
//! with full preflight permission checks and in-memory rollback.

use std::collections::HashSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::context_menu::metadata::{
    complete_bare_system_filename, is_microsoft_system_pe_with, is_system_binary_path_with,
    parse_icon_location_with, score_display_name_candidate, select_best_display_name,
    DisplayNameSource, PeVersionMeta, MIN_TRUSTED_DISPLAY_NAME_SCORE,
};
use crate::error::{CoreError, CoreResult};
use crate::models::{serialize_opt_path_lossy, RegistryHive};
use crate::safety::EnvProvider;
use crate::startup::extract_executable_from_command_with;
use crate::system_tools::is_valid_braced_guid;

/// Velocity ID DWORD value that Windows treats as hiding a classic shell verb.
pub const VELOCITY_HIDE_VALUE: u32 = 0x0063_9BC8;

/// All 7 classic Explorer context menu target scopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextMenuScope {
    File,
    Directory,
    Folder,
    DirectoryBackground,
    DesktopBackground,
    Drive,
    AllFilesystemObjects,
}

impl ContextMenuScope {
    pub fn as_id_segment(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Folder => "folder",
            Self::DirectoryBackground => "directory_background",
            Self::DesktopBackground => "desktop_background",
            Self::Drive => "drive",
            Self::AllFilesystemObjects => "all_filesystem_objects",
        }
    }

    pub fn registry_root_segment(self) -> &'static str {
        match self {
            Self::File => "*",
            Self::Directory => "Directory",
            Self::Folder => "Folder",
            Self::DirectoryBackground => r"Directory\Background",
            Self::DesktopBackground => "DesktopBackground",
            Self::Drive => "Drive",
            Self::AllFilesystemObjects => "AllFilesystemObjects",
        }
    }
}

/// Entry mechanism for a classic context menu item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassicEntryKind {
    ShellVerb,
    ShellExHandler,
}

impl ClassicEntryKind {
    pub fn as_id_segment(self) -> &'static str {
        match self {
            Self::ShellVerb => "shell_verb",
            Self::ShellExHandler => "shellex_handler",
        }
    }
}

/// Whether a referenced COM CLSID appears in `Shell Extensions\Blocked`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GlobalBlockState {
    #[default]
    None,
    User,
    Machine,
    Both,
}

/// Physical registry hive coverage of a deduplicated logical context menu item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextMenuHiveScope {
    User,
    Machine,
    Both,
}

/// Single physical registry subkey backing a logical `ContextMenuClassicItem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextMenuPhysicalTarget {
    pub hive: RegistryHive,
    pub subkey: String,
    pub in_disabled_container: bool,
    pub has_pao: bool,
    pub has_legacy_disable: bool,
    pub has_velocity_hide: bool,
    pub enabled: bool,
    pub original_clsid_raw: Option<String>,
}

/// Logical deduplicated classic Explorer context menu entry (spanning HKCU/HKLM).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextMenuClassicItem {
    pub id: String,
    pub scope: ContextMenuScope,
    pub entry_kind: ClassicEntryKind,
    pub key_name: String,
    pub display_name: String,
    pub command: Option<String>,
    pub clsid: Option<String>,
    #[serde(default, serialize_with = "serialize_opt_path_lossy")]
    pub executable_path: Option<PathBuf>,
    #[serde(default, serialize_with = "serialize_opt_path_lossy")]
    pub icon_path: Option<PathBuf>,
    #[serde(default)]
    pub icon_index: Option<i32>,
    pub publisher: Option<String>,
    pub enabled: bool,
    pub shift_only: bool,
    pub disable_reasons: Vec<String>,
    pub global_block_state: GlobalBlockState,
    pub protected: bool,
    pub requires_admin: bool,
    pub hive_scope: ContextMenuHiveScope,
    pub physical_targets: Vec<ContextMenuPhysicalTarget>,
}

/// Canonical 7-scope roots in matching order (with `Directory\Background` checked before `Directory`).
const CLASSIC_SCOPE_ROOTS: &[(ContextMenuScope, &str)] = &[
    (ContextMenuScope::DirectoryBackground, r"directory\background"),
    (ContextMenuScope::DesktopBackground, "desktopbackground"),
    (ContextMenuScope::AllFilesystemObjects, "allfilesystemobjects"),
    (ContextMenuScope::File, "*"),
    (ContextMenuScope::Directory, "directory"),
    (ContextMenuScope::Folder, "folder"),
    (ContextMenuScope::Drive, "drive"),
];

/// Typed container descriptor replacing raw suffix tuples.
/// `LegacyDisabledShellEx` is strictly for read-only detection and one-time restoration of
/// keys previously moved to `-ContextMenuHandlers` by third-party tools; RCleaner never writes to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ClassicContainerKind {
    ShellVerb,
    ActiveShellEx,
    LegacyDisabledShellEx,
}

impl ClassicContainerKind {
    pub(crate) const ACTIVE_CONTAINERS: [Self; 2] = [Self::ShellVerb, Self::ActiveShellEx];
    pub(crate) const ALL_READ_ORDER: [Self; 3] = [
        Self::ShellVerb,
        Self::ActiveShellEx,
        Self::LegacyDisabledShellEx,
    ];

    pub(crate) fn suffix(self) -> &'static str {
        match self {
            Self::ShellVerb => "shell",
            Self::ActiveShellEx => r"shellex\ContextMenuHandlers",
            Self::LegacyDisabledShellEx => r"shellex\-ContextMenuHandlers",
        }
    }

    pub(crate) fn entry_kind(self) -> ClassicEntryKind {
        match self {
            Self::ShellVerb => ClassicEntryKind::ShellVerb,
            Self::ActiveShellEx | Self::LegacyDisabledShellEx => ClassicEntryKind::ShellExHandler,
        }
    }

    pub(crate) fn is_legacy_disabled(self) -> bool {
        matches!(self, Self::LegacyDisabledShellEx)
    }

    pub(crate) fn build_container_subkey(self, classes_prefix: &str, root_seg: &str) -> String {
        format!(r"{classes_prefix}\{root_seg}\{}", self.suffix())
    }
}

/// Strongly typed activation mechanism backing a classic `ShellVerb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerbActivationTarget {
    DirectCommand { command: String },
    DelegateExecute { clsid: String },
    DropTarget { clsid: String },
    ExplorerCommand { clsid: String },
    CascadingSubCommands { subcommands: Vec<String> },
}

/// Classifies all activation targets present on a classic `ShellVerb` in deterministic order.
pub fn classify_verb_activation_targets(
    command: Option<&str>,
    delegate_execute: Option<&str>,
    drop_target: Option<&str>,
    explorer_command: Option<&str>,
    subcommands: Option<&str>,
) -> Vec<VerbActivationTarget> {
    let mut targets = Vec::new();
    if let Some(cmd) = command.map(str::trim).filter(|s| !s.is_empty()) {
        targets.push(VerbActivationTarget::DirectCommand {
            command: cmd.to_string(),
        });
    }
    if let Some(raw) = delegate_execute.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = raw.trim_start_matches('-');
        if is_valid_braced_guid(clean) {
            targets.push(VerbActivationTarget::DelegateExecute {
                clsid: clean.to_ascii_uppercase(),
            });
        }
    }
    if let Some(raw) = drop_target.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = raw.trim_start_matches('-');
        if is_valid_braced_guid(clean) {
            targets.push(VerbActivationTarget::DropTarget {
                clsid: clean.to_ascii_uppercase(),
            });
        }
    }
    if let Some(raw) = explorer_command.map(str::trim).filter(|s| !s.is_empty()) {
        let clean = raw.trim_start_matches('-');
        if is_valid_braced_guid(clean) {
            targets.push(VerbActivationTarget::ExplorerCommand {
                clsid: clean.to_ascii_uppercase(),
            });
        }
    }
    if let Some(raw) = subcommands.map(str::trim).filter(|s| !s.is_empty()) {
        let parsed: Vec<String> = raw
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if !parsed.is_empty() {
            targets.push(VerbActivationTarget::CascadingSubCommands {
                subcommands: parsed,
            });
        }
    }
    targets
}

/// Distinguishes user disabling (`ProgrammaticAccessOnly`), external legacy disabling
/// (`LegacyDisable`), and read-only Windows feature gating (`HideBasedOnVelocityId`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerbDisableState {
    Enabled,
    UserDisabledProgrammaticAccessOnly,
    ExternalLegacyDisabled,
    SystemVelocityGated,
}

/// Structured visibility evaluation separating mutable disable markers from read-only Velocity gates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerbVisibilityEvaluation {
    pub enabled: bool,
    pub primary_state: VerbDisableState,
    pub has_pao: bool,
    pub has_legacy_disable: bool,
    pub has_velocity_hide: bool,
    pub shift_only: bool,
    pub disable_reasons: Vec<String>,
}

/// Hard-locked core Windows shell verbs (case-insensitive).
const PROTECTED_CLASSIC_VERBS: &[&str] = &[
    "open",
    "opennew",
    "opennewprocess",
    "opennewtab",
    "openinnewtab",
    "opennewwindow",
    "explore",
    "find",
    "properties",
    "removeproperties",
    "runas",
    "runasuser",
    "format",
    "eject",
    "manage",
    "new",
    "sendto",
    "pintohome",
    "pintohomefile",
    "pintostartscreen",
    "pintotaskbar",
    "updateencryptionsettings",
    "updateencryptionsettingswork",
    "encrypt-bde",
    "encrypt-bde-elev",
    "unlock-bde",
    "manage-bde",
    "resume-bde",
    "resume-bde-elev",
    "print",
    "printto",
    "edit",
    "play",
    "preview",
];

/// Hard-locked built-in Windows shell context menu CLSIDs (case-insensitive).
const PROTECTED_CLASSIC_CLSIDS: &[&str] = &[
    "{00021401-0000-0000-c000-000000000046}", // LNK shortcut handler
    "{fbeb8a05-beee-4442-804e-409d6c4515e9}", // ShellFolder for CD Burning
    "{90aa3a4e-1cba-4233-b8bb-535773d48449}", // Pin to Taskbar
    "{a2a9545d-a0c2-42b4-9708-a0b2badd77c8}", // Pin to Start Menu
    "{596ab062-b4d2-4215-9f74-e9109b0a8153}", // Previous Versions
    "{09a47860-11b0-4da5-afa5-26d86198a780}", // Windows Defender EPP
    "{b455f46e-e4af-4035-b0a4-cf18d2f6f28e}", // Pin to Home
    "{09a28848-0e97-4cef-b950-cea037161155}", // Remove Properties
    "{f81e9010-6ea4-11ce-a7ff-00aa003ca9f6}", // Sharing
    "{7e9df00a-478e-4810-965f-755679b47171}", // ModernSharing
    "{e2bf9676-5f8f-435c-97eb-11607a5bedf7}", // ModernSharing alias
    "{474c98ee-cf3d-41f5-80e3-4aab0ab04301}", // Offline Files
    "{d969a300-e7ff-11d0-a93b-00a0c90f2719}", // New menu handler
    "{7ba4c740-9e81-11cf-99d3-00aa004ae837}", // Send To handler
    "{3dad6c5d-2167-4cae-9914-f99e41c12cfa}", // Library Location
    "{a470f8cf-a1e8-4f65-8335-227475aa5c46}", // EncryptionMenu
    "{1d27f844-3a1f-4410-85ac-14651078412d}", // Compatibility
    "{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}", // Win11 classic context menu switch CLSID
];

/// Builds the canonical Hive-independent logical ID for a classic entry.
pub fn make_classic_item_id(
    scope: ContextMenuScope,
    entry_kind: ClassicEntryKind,
    key_name: &str,
) -> String {
    format!(
        "classic:{}:{}:{}",
        scope.as_id_segment(),
        entry_kind.as_id_segment(),
        key_name.trim().to_ascii_lowercase()
    )
}

/// Strict write-time subkey whitelist allowing ONLY single-child keys beneath the 42 physical
/// containers (`SOFTWARE\Classes\<7 roots>\{shell|shellex\ContextMenuHandlers|shellex\-ContextMenuHandlers}\<leaf>`).
pub fn is_allowlisted_classic_subkey(subkey: &str) -> bool {
    let trimmed = subkey.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\0') {
        return false;
    }
    let norm = trimmed.trim_matches('\\');
    if norm.split('\\').any(|s| s.is_empty() || s == "." || s == "..") {
        return false;
    }
    let lower = norm.to_ascii_lowercase();
    let Some(after_classes) = lower.strip_prefix(r"software\classes\") else {
        return false;
    };
    for &(_, root_seg) in CLASSIC_SCOPE_ROOTS {
        for kind in ClassicContainerKind::ALL_READ_ORDER {
            let prefix = format!(r"{root_seg}\{}\", kind.suffix().to_ascii_lowercase());
            if let Some(child) = after_classes.strip_prefix(&prefix) {
                return !child.is_empty() && !child.contains('\\');
            }
        }
    }
    false
}

/// Returns `true` when `key_name` is a protected core Windows Explorer shell verb.
pub fn is_protected_classic_verb(key_name: &str) -> bool {
    let lower = key_name.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower.starts_with("windows.")
        || lower.starts_with("opennew")
        || PROTECTED_CLASSIC_VERBS.contains(&lower.as_str())
}

/// Returns `true` when `clsid` (optionally prefixed with `-`) is a protected core Windows CLSID.
pub fn is_protected_classic_clsid(clsid: &str) -> bool {
    let lower = clsid.trim().to_ascii_lowercase();
    let clean = lower.strip_prefix('-').unwrap_or(&lower);
    PROTECTED_CLASSIC_CLSIDS.contains(&clean)
}

/// Evaluates classic `shell` verb visibility with explicit separation between user disable
/// (`ProgrammaticAccessOnly`), external legacy disable (`LegacyDisable`), and read-only
/// Windows feature gating (`HideBasedOnVelocityId`).
pub fn evaluate_shell_verb_visibility(
    has_pao: bool,
    has_legacy_disable: bool,
    velocity_id: Option<u32>,
    has_extended: bool,
) -> VerbVisibilityEvaluation {
    let has_velocity_hide = velocity_id == Some(VELOCITY_HIDE_VALUE);
    let mut reasons = Vec::new();
    if has_pao {
        reasons.push("ProgrammaticAccessOnly".to_string());
    }
    if has_legacy_disable {
        reasons.push("LegacyDisable".to_string());
    }
    if has_velocity_hide {
        reasons.push("系统默认隐藏（只读门控）".to_string());
    }
    let primary_state = if has_pao {
        VerbDisableState::UserDisabledProgrammaticAccessOnly
    } else if has_legacy_disable {
        VerbDisableState::ExternalLegacyDisabled
    } else if has_velocity_hide {
        VerbDisableState::SystemVelocityGated
    } else {
        VerbDisableState::Enabled
    };
    let enabled = matches!(primary_state, VerbDisableState::Enabled);
    VerbVisibilityEvaluation {
        enabled,
        primary_state,
        has_pao,
        has_legacy_disable,
        has_velocity_hide,
        shift_only: has_extended,
        disable_reasons: reasons,
    }
}

/// Evaluates classic `shell` verb visibility from its hiding factors plus `Extended` (Shift-only).
/// Returns `(enabled, has_velocity_hide, shift_only, disable_reasons)`.
pub fn evaluate_shell_verb_state(
    has_pao: bool,
    has_legacy_disable: bool,
    velocity_id: Option<u32>,
    has_extended: bool,
) -> (bool, bool, bool, Vec<String>) {
    let eval = evaluate_shell_verb_visibility(has_pao, has_legacy_disable, velocity_id, has_extended);
    (
        eval.enabled,
        eval.has_velocity_hide,
        eval.shift_only,
        eval.disable_reasons,
    )
}

/// Evaluates classic `shellex` handler state and effective CLSID from `(Default)` / key name / container.
/// Returns `(enabled, normalized_clsid, original_clsid_raw, disable_reasons)`.
pub fn evaluate_shellex_state(
    key_name: &str,
    default_val: Option<&str>,
    in_disabled_container: bool,
) -> (bool, Option<String>, Option<String>, Vec<String>) {
    let raw_default = default_val.map(str::trim).filter(|s| !s.is_empty());
    let key_trimmed = key_name.trim();
    let key_clean = key_trimmed.strip_prefix('-').unwrap_or(key_trimmed);
    let key_is_guid = is_valid_braced_guid(key_clean);
    let key_has_dash = key_trimmed.starts_with('-');
    let default_has_dash = raw_default.is_some_and(|d| d.starts_with('-'));
    let default_is_guid = raw_default.is_some_and(|d| {
        let stripped = d.strip_prefix('-').unwrap_or(d);
        is_valid_braced_guid(stripped)
    });

    let clsid_raw = if let Some(def) = raw_default {
        if default_is_guid || !key_is_guid {
            Some(def.to_string())
        } else {
            Some(key_trimmed.to_string())
        }
    } else if key_is_guid {
        Some(key_trimmed.to_string())
    } else {
        None
    };

    let normalized_clsid = clsid_raw.as_deref().and_then(|s| {
        let stripped = s.trim().strip_prefix('-').unwrap_or(s.trim());
        is_valid_braced_guid(stripped).then(|| stripped.to_ascii_uppercase())
    });

    let mut reasons = Vec::new();
    if in_disabled_container {
        reasons.push("位于禁用容器".to_string());
    }
    if default_has_dash || key_has_dash {
        reasons.push("CLSID 已前置减号禁用".to_string());
    }
    let enabled = !(in_disabled_container || default_has_dash || key_has_dash);
    (enabled, normalized_clsid, clsid_raw, reasons)
}

/// Combines user and machine `Blocked` sets across all CLSIDs associated with a menu item.
pub fn compute_global_block_state(
    clsids: &[String],
    user_blocked: &HashSet<String>,
    machine_blocked: &HashSet<String>,
) -> GlobalBlockState {
    let mut user_hit = false;
    let mut machine_hit = false;
    for clsid in clsids {
        let key = clsid.trim().trim_start_matches('-').to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        if user_blocked.contains(&key) {
            user_hit = true;
        }
        if machine_blocked.contains(&key) {
            machine_hit = true;
        }
    }
    match (user_hit, machine_hit) {
        (false, false) => GlobalBlockState::None,
        (true, false) => GlobalBlockState::User,
        (false, true) => GlobalBlockState::Machine,
        (true, true) => GlobalBlockState::Both,
    }
}

/// Extracts the effective host binary from a shell `command` string, unwrapping common
/// host interpreters (`rundll32.exe`, `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`,
/// `cscript.exe`, `mshta.exe`) so protection checks evaluate the target DLL/script.
pub(crate) fn extract_host_target_from_command_with(
    cmd: &str,
    env: &dyn EnvProvider,
) -> Option<PathBuf> {
    let exe = extract_executable_from_command_with(cmd, env)?;
    let leaf = exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(
        leaf.as_str(),
        "rundll32.exe"
            | "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
    ) {
        if let Some(arg_target) = extract_interpreter_target_with(cmd, &leaf, env) {
            return Some(arg_target);
        }
    }
    Some(exe)
}

fn extract_interpreter_target_with(
    cmd: &str,
    interpreter_leaf: &str,
    env: &dyn EnvProvider,
) -> Option<PathBuf> {
    let trimmed = cmd.trim();
    let rest = if let Some(after_q) = trimmed.strip_prefix('"') {
        let end_q = after_q.find('"')?;
        after_q[end_q + 1..].trim()
    } else {
        let lower = trimmed.to_ascii_lowercase();
        let pos = lower.find(interpreter_leaf)?;
        trimmed[pos + interpreter_leaf.len()..].trim()
    };
    if rest.is_empty() {
        return None;
    }

    let candidate = if let Some(after_q) = rest.strip_prefix('"') {
        let end_q = after_q.find('"')?;
        after_q[..end_q].trim()
    } else if interpreter_leaf == "rundll32.exe" {
        rest.split(',').next()?.trim()
    } else {
        let mut chosen = None;
        let mut skip_start_title = false;
        let mut seen_start = false;
        let mut tokens = rest.split_whitespace();
        while let Some(token) = tokens.next() {
            let t = token.trim_matches('"');
            if t.is_empty() {
                if seen_start && !skip_start_title {
                    skip_start_title = true;
                }
                continue;
            }
            if t.starts_with('/') || t.starts_with('-') || t.eq_ignore_ascii_case("call") {
                continue;
            }
            if interpreter_leaf == "cmd.exe" && t.eq_ignore_ascii_case("start") && !seen_start {
                seen_start = true;
                continue;
            }
            if seen_start && !skip_start_title {
                let lower_t = t.to_ascii_lowercase();
                let looks_like_target = lower_t.contains('\\')
                    || lower_t.contains('/')
                    || lower_t.contains(':')
                    || lower_t.ends_with(".exe")
                    || lower_t.ends_with(".dll")
                    || lower_t.ends_with(".bat")
                    || lower_t.ends_with(".cmd");
                if !looks_like_target {
                    skip_start_title = true;
                    continue;
                }
            }
            // Handle quoted path containing spaces after `/c start "" "C:\Apps\Demo\app.exe"`.
            if let Some(after_start_q) = token.strip_prefix('"') {
                if !after_start_q.ends_with('"') {
                    let mut buf = after_start_q.to_string();
                    for part in tokens.by_ref() {
                        buf.push(' ');
                        if let Some(end_part) = part.strip_suffix('"') {
                            buf.push_str(end_part);
                            break;
                        }
                        buf.push_str(part);
                    }
                    let expanded = crate::context_menu::metadata::expand_env_vars_with(&buf, env);
                    let lower = expanded.to_ascii_lowercase();
                    if lower.ends_with(".dll")
                        || lower.ends_with(".exe")
                        || lower.ends_with(".cpl")
                        || lower.ends_with(".ocx")
                        || lower.ends_with(".ps1")
                        || lower.ends_with(".vbs")
                        || lower.ends_with(".js")
                        || lower.ends_with(".bat")
                        || lower.ends_with(".cmd")
                        || lower.ends_with(".hta")
                    {
                        return Some(complete_bare_system_filename(&expanded, env));
                    }
                    return None;
                }
            }
            chosen = Some(t);
            break;
        }
        chosen?
    };

    if candidate.is_empty() {
        return None;
    }
    let expanded = crate::context_menu::metadata::expand_env_vars_with(candidate, env);
    let lower = expanded.to_ascii_lowercase();
    if lower.ends_with(".dll")
        || lower.ends_with(".exe")
        || lower.ends_with(".cpl")
        || lower.ends_with(".ocx")
        || lower.ends_with(".ps1")
        || lower.ends_with(".vbs")
        || lower.ends_with(".js")
        || lower.ends_with(".bat")
        || lower.ends_with(".cmd")
        || lower.ends_with(".hta")
    {
        Some(complete_bare_system_filename(&expanded, env))
    } else {
        None
    }
}

/// Evaluates whether a classic entry must be locked as protected based on verb name,
/// referenced CLSIDs, host binary paths, MUIVerb module, and PE company metadata.
/// Zero exemptions for `shell32.dll`, `windows.storage.dll`, `shdocvw.dll`, or `explorerframe.dll`.
pub(crate) fn is_classic_item_protected_with(
    entry_kind: ClassicEntryKind,
    key_name: &str,
    referenced_clsids: &[String],
    host_paths: &[PathBuf],
    mui_module: Option<&PathBuf>,
    pe_for_path: &mut dyn FnMut(&PathBuf) -> Option<PeVersionMeta>,
    env: &dyn EnvProvider,
) -> bool {
    if entry_kind == ClassicEntryKind::ShellVerb && is_protected_classic_verb(key_name) {
        return true;
    }
    if is_protected_classic_clsid(key_name) {
        return true;
    }
    if referenced_clsids.iter().any(|c| is_protected_classic_clsid(c)) {
        return true;
    }
    if mui_module.is_some_and(|m| is_system_binary_path_with(m, env)) {
        return true;
    }
    for p in host_paths {
        if is_system_binary_path_with(p, env) {
            return true;
        }
        let pe = pe_for_path(p);
        if is_microsoft_system_pe_with(p, pe.as_ref(), env) {
            return true;
        }
    }
    false
}

pub(crate) fn resolve_shell_verb_display_name_with_clsid(
    key_name: &str,
    mui_verb: Option<&str>,
    default_val: Option<&str>,
    clsid_localized: Option<&str>,
    clsid_default: Option<&str>,
    pe: Option<&PeVersionMeta>,
) -> String {
    let mut candidates = Vec::new();
    for (source, raw) in [
        (DisplayNameSource::MuiVerb, mui_verb),
        (DisplayNameSource::HandlerDefault, default_val),
        (DisplayNameSource::ClsidLocalizedString, clsid_localized),
        (DisplayNameSource::ClsidDefault, clsid_default),
    ] {
        if let Some(scored) = raw.and_then(|s| score_display_name_candidate(s, source, key_name)) {
            candidates.push(scored);
        }
    }
    if let Some(meta) = pe {
        if let Some(scored) = meta
            .product_name
            .as_deref()
            .and_then(|s| score_display_name_candidate(s, DisplayNameSource::PeProductName, key_name))
        {
            candidates.push(scored);
        }
        if let Some(scored) = meta.file_description.as_deref().and_then(|s| {
            score_display_name_candidate(s, DisplayNameSource::PeFileDescription, key_name)
        }) {
            candidates.push(scored);
        }
    }
    if let Some(best) = select_best_display_name(candidates, Some(MIN_TRUSTED_DISPLAY_NAME_SCORE)) {
        return best.text;
    }
    let clean = crate::context_menu::metadata::strip_mnemonic_markers(key_name);
    if clean.is_empty() {
        key_name.to_string()
    } else {
        clean
    }
}

/// Resolves display name for a classic `shellex` handler using structured candidate scoring
/// across CLSID metadata, handler `(Default)`, PE `ProductName`/`FileDescription`, and key fallback.
pub(crate) fn resolve_shellex_display_name(
    key_name: &str,
    clsid_localized: Option<&str>,
    clsid_infotip: Option<&str>,
    clsid_default: Option<&str>,
    handler_default: Option<&str>,
    pe: Option<&PeVersionMeta>,
) -> String {
    let mut candidates = Vec::new();
    for (source, raw) in [
        (DisplayNameSource::ClsidLocalizedString, clsid_localized),
        (DisplayNameSource::ClsidInfoTip, clsid_infotip),
        (DisplayNameSource::ClsidDefault, clsid_default),
        (DisplayNameSource::HandlerDefault, handler_default),
    ] {
        if let Some(scored) = raw.and_then(|s| score_display_name_candidate(s, source, key_name)) {
            candidates.push(scored);
        }
    }
    if let Some(meta) = pe {
        if let Some(scored) = meta
            .product_name
            .as_deref()
            .and_then(|s| score_display_name_candidate(s, DisplayNameSource::PeProductName, key_name))
        {
            candidates.push(scored);
        }
        if let Some(scored) = meta.file_description.as_deref().and_then(|s| {
            score_display_name_candidate(s, DisplayNameSource::PeFileDescription, key_name)
        }) {
            candidates.push(scored);
        }
    }
    if let Some(best) = select_best_display_name(candidates, Some(MIN_TRUSTED_DISPLAY_NAME_SCORE)) {
        return best.text;
    }
    let clean_key = key_name.trim().trim_start_matches('-');
    if is_valid_braced_guid(clean_key) {
        if let Some(fallback) = clsid_default.and_then(|s| {
            score_display_name_candidate(s, DisplayNameSource::ClsidDefault, key_name)
        }) {
            return fallback.text;
        }
    }
    let stripped = crate::context_menu::metadata::strip_mnemonic_markers(clean_key);
    if stripped.is_empty() {
        key_name.to_string()
    } else {
        stripped
    }
}

#[cfg(windows)]
fn pe_has_embedded_icons(path: &std::path::Path) -> bool {
    if !crate::context_menu::metadata::is_safe_local_pe_or_icon_path(path) {
        return false;
    }
    #[link(name = "shell32")]
    extern "system" {
        fn ExtractIconExW(
            lpsz_file: *const u16,
            n_icon_index: i32,
            phicon_large: *mut core::ffi::c_void,
            phicon_small: *mut core::ffi::c_void,
            n_icons: u32,
        ) -> u32;
    }
    let wide = crate::context_menu::metadata::to_wide_nul(&path.to_string_lossy());
    // SAFETY: `n_icon_index == -1` with null icon arrays only counts icons without allocating handles.
    let count = unsafe {
        ExtractIconExW(
            wide.as_ptr(),
            -1,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
        )
    };
    count > 0
}

#[cfg(not(windows))]
fn pe_has_embedded_icons(path: &std::path::Path) -> bool {
    crate::context_menu::metadata::is_safe_local_pe_or_icon_path(path)
}

fn find_companion_exe_for_dll(dll_path: &std::path::Path) -> Option<PathBuf> {
    if !crate::context_menu::metadata::is_safe_local_pe_or_icon_path(dll_path) {
        return None;
    }
    let ext = dll_path.extension()?.to_str()?;
    if !ext.eq_ignore_ascii_case("dll") {
        return None;
    }
    let dll_stem = dll_path.file_stem()?.to_string_lossy().to_ascii_lowercase();
    for dir_opt in [dll_path.parent(), dll_path.parent().and_then(|p| p.parent())] {
        let Some(dir) = dir_opt else { continue };
        if crate::context_menu::metadata::is_unc_or_device_path(dir)
            || crate::safety::is_disallowed_reparse_point(dir).unwrap_or(true)
        {
            continue;
        }
        let dir_name = dir
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut exes: Vec<(u8, String, PathBuf)> = rd
            .flatten()
            .map(|e| e.path())
            .filter_map(|p| {
                if !crate::context_menu::metadata::is_safe_local_pe_or_icon_path(&p)
                    || !p
                        .extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                {
                    return None;
                }
                let fname = p.file_name()?.to_string_lossy().to_ascii_lowercase();
                if fname.contains("unins") || fname.contains("crash") || fname.contains("update") {
                    return None;
                }
                let exe_stem = p.file_stem()?.to_string_lossy().to_ascii_lowercase();
                let rank = if !dir_name.is_empty() && exe_stem == dir_name {
                    0u8
                } else if exe_stem == dll_stem {
                    1u8
                } else if (dll_stem.len() >= 2
                    && (exe_stem.contains(&dll_stem) || dll_stem.contains(&exe_stem)))
                    || (dir_name.len() >= 2
                        && (exe_stem.contains(&dir_name) || dir_name.contains(&exe_stem)))
                {
                    2u8
                } else {
                    3u8
                };
                Some((rank, fname, p))
            })
            .collect();
        exes.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        if let Some((_, _, first)) = exes.into_iter().next() {
            return Some(first);
        }
    }
    None
}

/// Resolves icon `(path, index)` priority: `Icon` -> `CLSID\DefaultIcon` -> `executable_path` -> `MUIVerb` module,
/// skipping nonexistent paths and falling back to a sibling app `.exe` when a pure COM DLL has no icons.
pub(crate) fn resolve_classic_icon(
    icon_val: Option<&str>,
    clsid_default_icon: Option<&str>,
    executable_path: Option<&PathBuf>,
    mui_module: Option<&PathBuf>,
    env: &dyn EnvProvider,
) -> (Option<PathBuf>, Option<i32>) {
    if let Some((p, idx)) = icon_val.and_then(|s| parse_icon_location_with(s, env)) {
        if crate::context_menu::metadata::is_safe_local_pe_or_icon_path(&p) {
            return (Some(p), idx);
        }
    }
    if let Some((p, idx)) = clsid_default_icon.and_then(|s| parse_icon_location_with(s, env)) {
        if crate::context_menu::metadata::is_safe_local_pe_or_icon_path(&p) {
            return (Some(p), idx);
        }
    }
    if let Some(exe) = executable_path {
        if crate::context_menu::metadata::is_safe_local_pe_or_icon_path(exe) {
            let is_dll = exe
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("dll"));
            if is_dll && !pe_has_embedded_icons(exe) {
                if let Some(app_exe) = find_companion_exe_for_dll(exe) {
                    return (Some(app_exe), Some(0));
                }
            }
            return (Some(exe.clone()), None);
        }
    }
    if let Some(m) = mui_module {
        if crate::context_menu::metadata::is_safe_local_pe_or_icon_path(m) {
            return (Some(m.clone()), None);
        }
    }
    (None, None)
}

/// Read-only legacy compatibility helper: maps an externally created `-ContextMenuHandlers\<leaf>`
/// path back to its standard `ContextMenuHandlers\<leaf>` destination for one-time restoration.
/// RCleaner itself never creates or writes `-ContextMenuHandlers`.
pub(crate) fn legacy_disabled_handler_to_active_subkey(subkey: &str) -> Option<String> {
    let norm = subkey.trim().trim_matches('\\');
    let lower = norm.to_ascii_lowercase();
    let needle = r"\shellex\-contextmenuhandlers\";
    let pos = lower.find(needle)?;
    let prefix = &norm[..pos];
    let leaf = &norm[pos + needle.len()..];
    if leaf.is_empty() || leaf.contains('\\') {
        return None;
    }
    Some(format!(r"{prefix}\shellex\ContextMenuHandlers\{leaf}"))
}

// ---------------------------------------------------------------------------
// Transactional toggle abstraction (shared by Windows impl and unit tests)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct RawValSnap {
    pub vtype: u32,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub(crate) enum TargetRollbackRecord {
    Verb {
        target: ContextMenuPhysicalTarget,
        pao: Option<RawValSnap>,
        legacy: Option<RawValSnap>,
        velocity: Option<RawValSnap>,
    },
    ExInPlace {
        target: ContextMenuPhysicalTarget,
        default_val: Option<RawValSnap>,
    },
    ExMigrated {
        source: ContextMenuPhysicalTarget,
        dest_subkey: String,
        source_snapshot: Option<crate::context_menu::metadata::RegKeySnapshot>,
        dest_existed_before: bool,
        dest_created_new: bool,
        dest_default_before: Option<RawValSnap>,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct ShellexApplyPlan {
    pub migrate_to: Option<String>,
    pub effective_guid: String,
    pub delete_default_on_enable: bool,
}

pub(crate) trait ClassicTxOps {
    fn preflight_shell_verb(&self, target: &ContextMenuPhysicalTarget) -> CoreResult<()>;
    fn preflight_shellex(
        &self,
        target: &ContextMenuPhysicalTarget,
        key_name: &str,
        enabled: bool,
        fallback_clsid: Option<&str>,
    ) -> CoreResult<ShellexApplyPlan>;
    fn snapshot_and_apply_shell_verb(
        &self,
        target: &ContextMenuPhysicalTarget,
        enabled: bool,
    ) -> CoreResult<TargetRollbackRecord>;
    fn snapshot_and_apply_shellex(
        &self,
        target: &ContextMenuPhysicalTarget,
        plan: &ShellexApplyPlan,
        enabled: bool,
    ) -> CoreResult<TargetRollbackRecord>;
    fn rollback(&self, record: &TargetRollbackRecord);
    fn notify_shell_changed(&self);
}

pub(crate) fn apply_classic_toggle_tx(
    ops: &dyn ClassicTxOps,
    item: &ContextMenuClassicItem,
    enabled: bool,
) -> CoreResult<ContextMenuClassicItem> {
    if item.protected
        || (item.entry_kind == ClassicEntryKind::ShellVerb
            && is_protected_classic_verb(&item.key_name))
        || is_protected_classic_clsid(&item.key_name)
        || item.clsid.as_deref().is_some_and(is_protected_classic_clsid)
    {
        return Err(CoreError::ProtectedTarget {
            target: item.id.clone(),
            reason: "受保护的系统内置右键菜单项禁止修改".to_string(),
        });
    }
    if item.physical_targets.is_empty() {
        return Err(CoreError::NotFound(format!(
            "右键菜单项 '{}' 无可用注册表物理目标",
            item.id
        )));
    }
    for target in &item.physical_targets {
        if target.hive == RegistryHive::Hkcr {
            return Err(CoreError::ProtectedTarget {
                target: target.subkey.clone(),
                reason: "严禁直接写入合并视图根键".to_string(),
            });
        }
        if !is_allowlisted_classic_subkey(&target.subkey) {
            return Err(CoreError::ProtectedTarget {
                target: target.subkey.clone(),
                reason: "目标子键不在受支持的右键菜单位置内".to_string(),
            });
        }
    }

    // Phase 1: Preflight ALL physical targets before ANY write occurs (prevents half-applied states).
    let mut shellex_plans: Vec<ShellexApplyPlan> = Vec::new();
    match item.entry_kind {
        ClassicEntryKind::ShellVerb => {
            for target in &item.physical_targets {
                ops.preflight_shell_verb(target)?;
            }
        }
        ClassicEntryKind::ShellExHandler => {
            for target in &item.physical_targets {
                let plan = ops.preflight_shellex(
                    target,
                    &item.key_name,
                    enabled,
                    item.clsid.as_deref(),
                )?;
                shellex_plans.push(plan);
            }
        }
    }

    // Phase 2: Snapshot & apply sequentially, rolling back in reverse order on any error.
    let mut rollback_stack: Vec<TargetRollbackRecord> = Vec::with_capacity(item.physical_targets.len());
    let mut updated_targets: Vec<ContextMenuPhysicalTarget> = Vec::with_capacity(item.physical_targets.len());

    for (idx, target) in item.physical_targets.iter().enumerate() {
        let apply_res = match item.entry_kind {
            ClassicEntryKind::ShellVerb => ops.snapshot_and_apply_shell_verb(target, enabled),
            ClassicEntryKind::ShellExHandler => {
                ops.snapshot_and_apply_shellex(target, &shellex_plans[idx], enabled)
            }
        };
        match apply_res {
            Ok(snap) => {
                let mut next = target.clone();
                match item.entry_kind {
                    ClassicEntryKind::ShellVerb => {
                        if enabled {
                            next.has_pao = false;
                            next.has_legacy_disable = false;
                            // Preserve Windows read-only Velocity feature gating; never clear it blindly.
                            next.has_velocity_hide = target.has_velocity_hide;
                            next.enabled = !next.has_velocity_hide;
                        } else {
                            next.has_pao = true;
                            next.enabled = false;
                        }
                    }
                    ClassicEntryKind::ShellExHandler => {
                        let plan = &shellex_plans[idx];
                        if let Some(ref dest) = plan.migrate_to {
                            next.subkey = dest.clone();
                            next.in_disabled_container = false;
                        }
                        if enabled {
                            next.original_clsid_raw = if plan.delete_default_on_enable {
                                None
                            } else {
                                Some(plan.effective_guid.clone())
                            };
                            next.enabled = !next.in_disabled_container;
                        } else {
                            next.original_clsid_raw = Some(format!("-{}", plan.effective_guid));
                            next.enabled = false;
                        }
                    }
                }
                updated_targets.push(next);
                rollback_stack.push(snap);
            }
            Err(err) => {
                for rec in rollback_stack.iter().rev() {
                    ops.rollback(rec);
                }
                return Err(err);
            }
        }
    }

    ops.notify_shell_changed();

    let mut updated = item.clone();
    updated.physical_targets = updated_targets;
    updated.enabled = updated.physical_targets.iter().any(|t| t.enabled);
    updated.disable_reasons = if updated.enabled {
        Vec::new()
    } else {
        match updated.entry_kind {
            ClassicEntryKind::ShellVerb => {
                let mut reasons = Vec::new();
                if updated.physical_targets.iter().any(|t| t.has_pao) {
                    reasons.push("ProgrammaticAccessOnly".to_string());
                }
                if updated.physical_targets.iter().any(|t| t.has_legacy_disable) {
                    reasons.push("LegacyDisable".to_string());
                }
                if updated.physical_targets.iter().any(|t| t.has_velocity_hide) {
                    reasons.push("系统默认隐藏（只读门控）".to_string());
                }
                reasons
            }
            ClassicEntryKind::ShellExHandler => vec!["CLSID 已前置减号禁用".to_string()],
        }
    };
    Ok(updated)
}

// ---------------------------------------------------------------------------
// Windows classic enumeration & write engine
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_classic {
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::path::PathBuf;

    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        HKEY, KEY_CREATE_SUB_KEY, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_DWORD,
        REG_SAM_FLAGS, REG_VALUE_TYPE,
    };

    const DELETE_RIGHT: REG_SAM_FLAGS = REG_SAM_FLAGS(0x0001_0000);

    use super::{
        apply_classic_toggle_tx, classify_verb_activation_targets, compute_global_block_state,
        evaluate_shell_verb_visibility, evaluate_shellex_state,
        extract_host_target_from_command_with, find_companion_exe_for_dll,
        is_classic_item_protected_with, legacy_disabled_handler_to_active_subkey,
        make_classic_item_id, resolve_classic_icon, resolve_shell_verb_display_name_with_clsid,
        resolve_shellex_display_name, ClassicContainerKind, ClassicEntryKind, ClassicTxOps,
        ContextMenuClassicItem, ContextMenuHiveScope, ContextMenuPhysicalTarget, ContextMenuScope,
        RawValSnap, ShellexApplyPlan, TargetRollbackRecord,
    };
    use crate::context_menu::metadata::win_reg::{
        create_reg_key, delete_reg_tree, delete_reg_value, enum_reg_subkeys, hkey_for_hive,
        lookup_clsid_meta_cached, open_reg_key, query_reg_dword, query_reg_raw_value,
        query_reg_string, reg_value_exists, set_reg_raw_value, set_reg_sz,
        snapshot_reg_key_tree, write_reg_key_tree, write_reg_key_tree_with_disposition, ClsidMeta,
    };
    use crate::context_menu::metadata::{
        extract_indirect_module_path_with, notify_shell_assoc_changed, parse_icon_location_with,
        read_pe_meta_cached, score_display_name_candidate, DisplayNameSource, PeVersionMeta,
        MIN_TRUSTED_DISPLAY_NAME_SCORE,
    };
    use crate::error::{CoreError, CoreResult};
    use crate::models::RegistryHive;
    use crate::safety::SystemEnvProvider;
    use crate::system_tools::is_valid_braced_guid;

    struct PendingClassicCandidate {
        scope: ContextMenuScope,
        entry_kind: ClassicEntryKind,
        key_name: String,
        display_name: String,
        command: Option<String>,
        clsid: Option<String>,
        executable_path: Option<PathBuf>,
        icon_path: Option<PathBuf>,
        icon_index: Option<i32>,
        publisher: Option<String>,
        shift_only: bool,
        disable_reasons: Vec<String>,
        referenced_clsids: Vec<String>,
        protected: bool,
        target: ContextMenuPhysicalTarget,
    }

    struct VerbClsidChain {
        clsids: Vec<String>,
        delegate_execute: Option<String>,
        drop_target: Option<String>,
        explorer_command: Option<String>,
    }

    fn resolve_verb_clsid_chain(
        root: HKEY,
        entry_subkey: &str,
        command_key_subkey: &str,
    ) -> VerbClsidChain {
        let mut clsids = Vec::new();
        let mut explorer_command = None;
        let mut delegate_execute = None;
        let mut drop_target = None;
        let flags = KEY_READ | KEY_WOW64_64KEY;

        // 1. command\DelegateExecute
        if let Ok(cmd_guard) = open_reg_key(root, command_key_subkey, flags) {
            if let Some(val) = query_reg_string(cmd_guard.0, Some("DelegateExecute")) {
                let clean = val.trim().trim_start_matches('-');
                if is_valid_braced_guid(clean) {
                    let up = clean.to_ascii_uppercase();
                    delegate_execute = Some(up.clone());
                    clsids.push(up);
                }
            }
        }
        // 2. DropTarget\CLSID
        if let Ok(dt_guard) = open_reg_key(root, &format!(r"{entry_subkey}\DropTarget"), flags) {
            if let Some(val) = query_reg_string(dt_guard.0, Some("CLSID")) {
                let clean = val.trim().trim_start_matches('-');
                if is_valid_braced_guid(clean) {
                    let up = clean.to_ascii_uppercase();
                    drop_target = Some(up.clone());
                    clsids.push(up);
                }
            }
        }
        // 3 & 4. ExplorerCommandHandler & CommandStateHandler
        if let Ok(verb_guard) = open_reg_key(root, entry_subkey, flags) {
            for val_name in ["ExplorerCommandHandler", "CommandStateHandler"] {
                if let Some(val) = query_reg_string(verb_guard.0, Some(val_name)) {
                    let clean = val.trim().trim_start_matches('-');
                    if is_valid_braced_guid(clean) {
                        let up = clean.to_ascii_uppercase();
                        if val_name == "ExplorerCommandHandler" {
                            explorer_command = Some(up.clone());
                        }
                        clsids.push(up);
                    }
                }
            }
        }

        let mut dedup = Vec::new();
        for c in clsids {
            if !dedup.contains(&c) {
                dedup.push(c);
            }
        }
        VerbClsidChain {
            clsids: dedup,
            delegate_execute,
            drop_target,
            explorer_command,
        }
    }

    pub(crate) fn enumerate_classic_items(
        user_blocked: &HashSet<String>,
        machine_blocked: &HashSet<String>,
    ) -> CoreResult<Vec<ContextMenuClassicItem>> {
        let env = SystemEnvProvider;
        let mut clsid_cache: HashMap<String, ClsidMeta> = HashMap::new();
        let mut pe_cache: HashMap<PathBuf, Option<PeVersionMeta>> = HashMap::new();
        let mut merged: BTreeMap<String, Vec<PendingClassicCandidate>> = BTreeMap::new();

        let scopes = [
            ContextMenuScope::File,
            ContextMenuScope::Directory,
            ContextMenuScope::Folder,
            ContextMenuScope::DirectoryBackground,
            ContextMenuScope::DesktopBackground,
            ContextMenuScope::Drive,
            ContextMenuScope::AllFilesystemObjects,
        ];
        // Scan HKCU first so user-level metadata takes precedence over HKLM on merge.
        let hives = [
            (RegistryHive::Hkcu, r"Software\Classes"),
            (RegistryHive::Hklm, r"SOFTWARE\Classes"),
        ];

        for (hive, classes_prefix) in hives {
            let Some(root) = hkey_for_hive(hive) else {
                continue;
            };
            for scope in scopes {
                let root_seg = scope.registry_root_segment();
                let _ = ClassicContainerKind::ACTIVE_CONTAINERS;
                for container_kind in ClassicContainerKind::ALL_READ_ORDER {
                    let entry_kind = container_kind.entry_kind();
                    let in_disabled_container = container_kind.is_legacy_disabled();
                    let container_subkey =
                        container_kind.build_container_subkey(classes_prefix, root_seg);
                    let Ok(container_guard) =
                        open_reg_key(root, &container_subkey, KEY_READ | KEY_WOW64_64KEY)
                    else {
                        continue;
                    };

                    for key_name in enum_reg_subkeys(container_guard.0) {
                        if key_name.trim().is_empty() {
                            continue;
                        }
                        let entry_subkey = format!(r"{container_subkey}\{key_name}");
                        let Ok(entry_guard) =
                            open_reg_key(root, &entry_subkey, KEY_READ | KEY_WOW64_64KEY)
                        else {
                            continue;
                        };

                        let candidate = match entry_kind {
                            ClassicEntryKind::ShellVerb => {
                                let has_pao =
                                    reg_value_exists(entry_guard.0, Some("ProgrammaticAccessOnly"));
                                let has_legacy =
                                    reg_value_exists(entry_guard.0, Some("LegacyDisable"));
                                let velocity_id =
                                    query_reg_dword(entry_guard.0, Some("HideBasedOnVelocityId"));
                                let has_extended =
                                    reg_value_exists(entry_guard.0, Some("Extended"));
                                let vis = evaluate_shell_verb_visibility(
                                    has_pao,
                                    has_legacy,
                                    velocity_id,
                                    has_extended,
                                );
                                let enabled = vis.enabled;
                                let has_velocity_hide = vis.has_velocity_hide;
                                let shift_only = vis.shift_only;
                                let disable_reasons = vis.disable_reasons;

                                let mui_verb = query_reg_string(entry_guard.0, Some("MUIVerb"));
                                let default_val = query_reg_string(entry_guard.0, None);
                                let mut icon_val = query_reg_string(entry_guard.0, Some("Icon"));

                                let cmd_subkey = format!(r"{entry_subkey}\command");
                                let mut command_str = open_reg_key(
                                    root,
                                    &cmd_subkey,
                                    KEY_READ | KEY_WOW64_64KEY,
                                )
                                .ok()
                                .and_then(|g| query_reg_string(g.0, None))
                                .filter(|s| !s.trim().is_empty());

                                // 5-chain host-module tracing + MUIVerb @module.dll extraction.
                                let clsid_chain =
                                    resolve_verb_clsid_chain(root, &entry_subkey, &cmd_subkey);
                                let mut referenced_clsids = clsid_chain.clsids;
                                let delegate_exec = clsid_chain.delegate_execute;
                                let drop_target_clsid = clsid_chain.drop_target;
                                let explorer_cmd_handler = clsid_chain.explorer_command;
                                let raw_sub_cmds =
                                    query_reg_string(entry_guard.0, Some("SubCommands"));
                                let _activation_targets = classify_verb_activation_targets(
                                    command_str.as_deref(),
                                    delegate_exec.as_deref(),
                                    drop_target_clsid.as_deref(),
                                    explorer_cmd_handler.as_deref(),
                                    raw_sub_cmds.as_deref(),
                                );
                                let mut host_paths: Vec<PathBuf> = Vec::new();
                                let mut clsid_default_icon: Option<String> = None;
                                let mut clsid_localized: Option<String> = None;
                                let mut clsid_default_name: Option<String> = None;

                                // Probe cascading subcommands (`SubCommands`, `ExtendedSubCommandsKey`, nested `shell\*`)
                                // so cascading verbs (e.g., cloud storage / archiver menus) resolve host exe, icon & name.
                                let mut sub_cmd_keys: Vec<(HKEY, String)> = Vec::new();
                                if let Some(ref sub_cmds) = raw_sub_cmds {
                                    for name in sub_cmds.split(';').map(str::trim).filter(|s| !s.is_empty()).take(8) {
                                        if name.contains('\\') || name.contains('/') || name == ".." {
                                            continue;
                                        }
                                        if let Some(lm) = hkey_for_hive(RegistryHive::Hklm) {
                                            sub_cmd_keys.push((
                                                lm,
                                                format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\CommandStore\shell\{name}"),
                                            ));
                                        }
                                        if let Some(cu) = hkey_for_hive(RegistryHive::Hkcu) {
                                            sub_cmd_keys.push((
                                                cu,
                                                format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\CommandStore\shell\{name}"),
                                            ));
                                        }
                                    }
                                }
                                if let Some(ext_sub) = query_reg_string(entry_guard.0, Some("ExtendedSubCommandsKey")) {
                                    let ext_trim = ext_sub.trim().trim_matches('\\');
                                    if !ext_trim.is_empty() && !ext_trim.contains("..") {
                                        let ext_shell = format!(r"{classes_prefix}\{ext_trim}\shell");
                                        if let Ok(sg) = open_reg_key(root, &ext_shell, KEY_READ | KEY_WOW64_64KEY) {
                                            for sub in enum_reg_subkeys(sg.0).into_iter().take(8) {
                                                sub_cmd_keys.push((root, format!(r"{ext_shell}\{sub}")));
                                            }
                                        }
                                    }
                                }
                                let nested_shell = format!(r"{entry_subkey}\shell");
                                if let Ok(nsg) = open_reg_key(root, &nested_shell, KEY_READ | KEY_WOW64_64KEY) {
                                    for sub in enum_reg_subkeys(nsg.0).into_iter().take(8) {
                                        sub_cmd_keys.push((root, format!(r"{nested_shell}\{sub}")));
                                    }
                                }
                                for (sroot, skey) in sub_cmd_keys {
                                    let Ok(sg) = open_reg_key(sroot, &skey, KEY_READ | KEY_WOW64_64KEY) else {
                                        continue;
                                    };
                                    if icon_val.is_none() {
                                        icon_val = query_reg_string(sg.0, Some("Icon"));
                                    }
                                    let scmd_key = format!(r"{skey}\command");
                                    if command_str.is_none() {
                                        command_str = open_reg_key(sroot, &scmd_key, KEY_READ | KEY_WOW64_64KEY)
                                            .ok()
                                            .and_then(|cg| query_reg_string(cg.0, None))
                                            .filter(|s| !s.trim().is_empty());
                                    }
                                    let sub_chain = resolve_verb_clsid_chain(sroot, &skey, &scmd_key);
                                    for c in sub_chain.clsids {
                                        if !referenced_clsids.contains(&c) {
                                            referenced_clsids.push(c);
                                        }
                                    }
                                }

                                for cid in &referenced_clsids {
                                    let meta = lookup_clsid_meta_cached(cid, &mut clsid_cache);
                                    if clsid_default_icon.is_none() {
                                        clsid_default_icon = meta.default_icon.clone();
                                    }
                                    if clsid_localized.is_none() {
                                        clsid_localized = meta
                                            .localized_string
                                            .clone()
                                            .or_else(|| meta.info_tip.clone());
                                    }
                                    if clsid_default_name.is_none() {
                                        clsid_default_name = meta.default_name.clone();
                                    }
                                    if let Some(ref srv) = meta.inproc_server {
                                        if let Some((p, _)) = parse_icon_location_with(srv, &env) {
                                            host_paths.push(p);
                                        }
                                    }
                                    if let Some(ref srv) = meta.local_server {
                                        if let Some(p) =
                                            extract_host_target_from_command_with(srv, &env)
                                        {
                                            host_paths.push(p);
                                        }
                                    }
                                }

                                let cmd_host_path = command_str
                                    .as_deref()
                                    .and_then(|c| extract_host_target_from_command_with(c, &env));
                                if let Some(ref p) = cmd_host_path {
                                    host_paths.push(p.clone());
                                }

                                let mui_module = mui_verb
                                    .as_deref()
                                    .and_then(|m| extract_indirect_module_path_with(m, &env));
                                let primary_exe =
                                    cmd_host_path.or_else(|| host_paths.first().cloned());

                                let primary_pe = primary_exe
                                    .as_deref()
                                    .and_then(|p| read_pe_meta_cached(p, &mut pe_cache));

                                let protected = is_classic_item_protected_with(
                                    ClassicEntryKind::ShellVerb,
                                    &key_name,
                                    &referenced_clsids,
                                    &host_paths,
                                    mui_module.as_ref(),
                                    &mut |p| read_pe_meta_cached(p, &mut pe_cache),
                                    &env,
                                );

                                let display_name = resolve_shell_verb_display_name_with_clsid(
                                    &key_name,
                                    mui_verb.as_deref(),
                                    default_val.as_deref(),
                                    clsid_localized.as_deref(),
                                    clsid_default_name.as_deref(),
                                    primary_pe.as_ref(),
                                );

                                let (icon_path, icon_index) = resolve_classic_icon(
                                    icon_val.as_deref(),
                                    clsid_default_icon.as_deref(),
                                    primary_exe.as_ref(),
                                    mui_module.as_ref(),
                                    &env,
                                );

                                let publisher =
                                    primary_pe.and_then(|m| m.company_name);
                                let primary_clsid = explorer_cmd_handler
                                    .or(delegate_exec)
                                    .or_else(|| referenced_clsids.first().cloned());

                                PendingClassicCandidate {
                                    scope,
                                    entry_kind,
                                    key_name: key_name.clone(),
                                    display_name,
                                    command: command_str,
                                    clsid: primary_clsid,
                                    executable_path: primary_exe,
                                    icon_path,
                                    icon_index,
                                    publisher,
                                    shift_only,
                                    disable_reasons,
                                    referenced_clsids,
                                    protected,
                                    target: ContextMenuPhysicalTarget {
                                        hive,
                                        subkey: entry_subkey,
                                        in_disabled_container: false,
                                        has_pao,
                                        has_legacy_disable: has_legacy,
                                        has_velocity_hide,
                                        enabled,
                                        original_clsid_raw: None,
                                    },
                                }
                            }
                            ClassicEntryKind::ShellExHandler => {
                                let default_val = query_reg_string(entry_guard.0, None);
                                let (enabled, norm_clsid, clsid_raw, disable_reasons) =
                                    evaluate_shellex_state(
                                        &key_name,
                                        default_val.as_deref(),
                                        in_disabled_container,
                                    );
                                let referenced_clsids: Vec<String> =
                                    norm_clsid.iter().cloned().collect();
                                let clsid_meta = norm_clsid
                                    .as_deref()
                                    .map(|c| lookup_clsid_meta_cached(c, &mut clsid_cache));

                                let mut host_paths = Vec::new();
                                if let Some(ref meta) = clsid_meta {
                                    if let Some(ref srv) = meta.inproc_server {
                                        if let Some((p, _)) = parse_icon_location_with(srv, &env) {
                                            host_paths.push(p);
                                        }
                                    }
                                    if let Some(ref srv) = meta.local_server {
                                        if let Some(p) =
                                            extract_host_target_from_command_with(srv, &env)
                                        {
                                            host_paths.push(p);
                                        }
                                    }
                                }

                                let primary_exe = host_paths.first().cloned();
                                let mut primary_pe = primary_exe
                                    .as_deref()
                                    .and_then(|p| read_pe_meta_cached(p, &mut pe_cache));
                                let primary_pe_score = primary_pe
                                    .as_ref()
                                    .and_then(|m| m.product_name.as_deref())
                                    .and_then(|s| {
                                        score_display_name_candidate(
                                            s,
                                            DisplayNameSource::PeProductName,
                                            &key_name,
                                        )
                                    })
                                    .map(|c| c.quality_score)
                                    .unwrap_or(i32::MIN);
                                if primary_pe_score < MIN_TRUSTED_DISPLAY_NAME_SCORE {
                                    if let Some(comp_exe) =
                                        primary_exe.as_deref().and_then(find_companion_exe_for_dll)
                                    {
                                        if let Some(comp_pe) =
                                            read_pe_meta_cached(&comp_exe, &mut pe_cache)
                                        {
                                            let comp_prod_score = comp_pe
                                                .product_name
                                                .as_deref()
                                                .and_then(|s| {
                                                    score_display_name_candidate(
                                                        s,
                                                        DisplayNameSource::CompanionPeProductName,
                                                        &key_name,
                                                    )
                                                })
                                                .map(|c| c.quality_score)
                                                .unwrap_or(i32::MIN);
                                            let comp_desc_score = comp_pe
                                                .file_description
                                                .as_deref()
                                                .and_then(|s| {
                                                    score_display_name_candidate(
                                                        s,
                                                        DisplayNameSource::CompanionPeFileDescription,
                                                        &key_name,
                                                    )
                                                })
                                                .map(|c| c.quality_score)
                                                .unwrap_or(i32::MIN);
                                            if comp_prod_score.max(comp_desc_score)
                                                >= MIN_TRUSTED_DISPLAY_NAME_SCORE
                                            {
                                                let fallback_pub = primary_pe
                                                    .as_ref()
                                                    .and_then(|m| m.company_name.clone());
                                                let mut merged_pe = comp_pe;
                                                if merged_pe.company_name.is_none() {
                                                    merged_pe.company_name = fallback_pub;
                                                }
                                                primary_pe = Some(merged_pe);
                                            }
                                        }
                                    }
                                }

                                let protected = is_classic_item_protected_with(
                                    ClassicEntryKind::ShellExHandler,
                                    &key_name,
                                    &referenced_clsids,
                                    &host_paths,
                                    None,
                                    &mut |p| read_pe_meta_cached(p, &mut pe_cache),
                                    &env,
                                );

                                let display_name = resolve_shellex_display_name(
                                    &key_name,
                                    clsid_meta.as_ref().and_then(|m| m.localized_string.as_deref()),
                                    clsid_meta.as_ref().and_then(|m| m.info_tip.as_deref()),
                                    clsid_meta.as_ref().and_then(|m| m.default_name.as_deref()),
                                    default_val.as_deref(),
                                    primary_pe.as_ref(),
                                );

                                let (icon_path, icon_index) = resolve_classic_icon(
                                    None,
                                    clsid_meta.as_ref().and_then(|m| m.default_icon.as_deref()),
                                    primary_exe.as_ref(),
                                    None,
                                    &env,
                                );

                                let publisher = primary_pe.and_then(|m| m.company_name);

                                PendingClassicCandidate {
                                    scope,
                                    entry_kind,
                                    key_name: key_name.clone(),
                                    display_name,
                                    command: clsid_raw.clone(),
                                    clsid: norm_clsid,
                                    executable_path: primary_exe,
                                    icon_path,
                                    icon_index,
                                    publisher,
                                    shift_only: false,
                                    disable_reasons,
                                    referenced_clsids,
                                    protected,
                                    target: ContextMenuPhysicalTarget {
                                        hive,
                                        subkey: entry_subkey,
                                        in_disabled_container,
                                        has_pao: false,
                                        has_legacy_disable: false,
                                        has_velocity_hide: false,
                                        enabled,
                                        original_clsid_raw: clsid_raw,
                                    },
                                }
                            }
                        };

                        let logical_id = make_classic_item_id(scope, entry_kind, &key_name);
                        merged.entry(logical_id).or_default().push(candidate);
                    }
                }
            }
        }

        let mut items = Vec::with_capacity(merged.len());
        for (logical_id, group) in merged {
            let Some(first) = group.first() else {
                continue;
            };
            let has_user = group.iter().any(|c| c.target.hive == RegistryHive::Hkcu);
            let has_machine = group.iter().any(|c| c.target.hive == RegistryHive::Hklm);
            let hive_scope = match (has_user, has_machine) {
                (true, true) => ContextMenuHiveScope::Both,
                (true, false) => ContextMenuHiveScope::User,
                (false, true) => ContextMenuHiveScope::Machine,
                (false, false) => ContextMenuHiveScope::User,
            };
            let requires_admin = has_machine;
            let enabled = group.iter().any(|c| c.target.enabled);
            let shift_only = group.iter().any(|c| c.shift_only);
            let protected = group.iter().any(|c| c.protected);

            let first_scope = first.scope;
            let first_entry_kind = first.entry_kind;
            let first_key_name = first.key_name.clone();
            let mut all_clsids = Vec::new();
            let mut reasons = Vec::new();
            let mut physical_targets = Vec::with_capacity(group.len());
            let mut display_name = first.display_name.clone();
            let mut command = first.command.clone();
            let mut clsid = first.clsid.clone();
            let mut executable_path = first.executable_path.clone();
            let mut icon_path = first.icon_path.clone();
            let mut icon_index = first.icon_index;
            let mut publisher = first.publisher.clone();

            for cand in group {
                if display_name.eq_ignore_ascii_case(&first_key_name)
                    && !cand.display_name.eq_ignore_ascii_case(&cand.key_name)
                {
                    display_name = cand.display_name.clone();
                }
                if command.is_none() {
                    command = cand.command.clone();
                }
                if clsid.is_none() {
                    clsid = cand.clsid.clone();
                }
                if executable_path.is_none() {
                    executable_path = cand.executable_path.clone();
                }
                if icon_path.is_none() {
                    icon_path = cand.icon_path.clone();
                    icon_index = cand.icon_index;
                }
                if publisher.is_none() {
                    publisher = cand.publisher.clone();
                }
                for cid in cand.referenced_clsids {
                    if !all_clsids.contains(&cid) {
                        all_clsids.push(cid);
                    }
                }
                for r in cand.disable_reasons {
                    if !reasons.contains(&r) {
                        reasons.push(r);
                    }
                }
                physical_targets.push(cand.target);
            }

            let global_block_state =
                compute_global_block_state(&all_clsids, user_blocked, machine_blocked);
            let disable_reasons = if enabled { Vec::new() } else { reasons };

            items.push(ContextMenuClassicItem {
                id: logical_id,
                scope: first_scope,
                entry_kind: first_entry_kind,
                key_name: first_key_name,
                display_name,
                command,
                clsid,
                executable_path,
                icon_path,
                icon_index,
                publisher,
                enabled,
                shift_only,
                disable_reasons,
                global_block_state,
                protected,
                requires_admin,
                hive_scope,
                physical_targets,
            });
        }

        items.sort_by(|a, b| {
            a.scope
                .cmp(&b.scope)
                .then_with(|| a.entry_kind.cmp(&b.entry_kind))
                .then_with(|| {
                    a.display_name
                        .to_ascii_lowercase()
                        .cmp(&b.display_name.to_ascii_lowercase())
                })
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(items)
    }

    struct WindowsClassicTxOps;

    impl WindowsClassicTxOps {
        fn classic_win32_msg(code: u32, fallback: &str) -> String {
            if matches!(code, 5 | 740) {
                "没有权限修改此右键菜单项，请以管理员身份运行后重试".to_string()
            } else {
                fallback.to_string()
            }
        }

        fn query_snap(hkey: HKEY, name: Option<&str>) -> CoreResult<Option<RawValSnap>> {
            match query_reg_raw_value(hkey, name) {
                Ok(Some((vtype, bytes))) => Ok(Some(RawValSnap {
                    vtype: vtype.0,
                    bytes,
                })),
                Ok(None) => Ok(None),
                Err(code) => Err(CoreError::Win32 {
                    api: "RegQueryValueExW",
                    code,
                    message: Self::classic_win32_msg(code, "读取右键菜单配置失败，请重试"),
                }),
            }
        }

        fn restore_snap(hkey: HKEY, name: Option<&str>, snap: &Option<RawValSnap>) {
            match snap {
                Some(s) => {
                    let _ = set_reg_raw_value(hkey, name, REG_VALUE_TYPE(s.vtype), &s.bytes);
                }
                None => {
                    let _ = delete_reg_value(hkey, name);
                }
            }
        }

        fn split_parent_leaf(subkey: &str) -> CoreResult<(&str, &str)> {
            let trimmed = subkey.trim().trim_matches('\\');
            trimmed.rsplit_once('\\').ok_or_else(|| {
                CoreError::UnsafePath {
                    path: subkey.to_string(),
                    reason: "无法拆分注册表父键与子键".to_string(),
                }
            })
        }

        fn extract_effective_guid(
            hkey: HKEY,
            leaf: &str,
            fallback_clsid: Option<&str>,
        ) -> CoreResult<(Option<String>, String)> {
            let cur_default = query_reg_string(hkey, None).map(|s| s.trim().to_string());
            if let Some(ref cur) = cur_default {
                let clean = cur.strip_prefix('-').unwrap_or(cur);
                if is_valid_braced_guid(clean) {
                    return Ok((cur_default.clone(), clean.to_ascii_uppercase()));
                }
            }
            let clean_leaf = leaf.trim().strip_prefix('-').unwrap_or(leaf.trim());
            if is_valid_braced_guid(clean_leaf) {
                return Ok((cur_default, clean_leaf.to_ascii_uppercase()));
            }
            if let Some(fb) = fallback_clsid {
                let clean_fb = fb.trim().strip_prefix('-').unwrap_or(fb.trim());
                if is_valid_braced_guid(clean_fb) {
                    return Ok((cur_default, clean_fb.to_ascii_uppercase()));
                }
            }
            Err(CoreError::Other(
                "该右键扩展缺少有效标识，无法切换状态".to_string(),
            ))
        }
    }

    impl ClassicTxOps for WindowsClassicTxOps {
        fn preflight_shell_verb(&self, target: &ContextMenuPhysicalTarget) -> CoreResult<()> {
            let root = hkey_for_hive(target.hive).ok_or_else(|| CoreError::ProtectedTarget {
                target: target.subkey.clone(),
                reason: "不支持的注册表根键".to_string(),
            })?;
            open_reg_key(root, &target.subkey, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)
                .map(|_| ())
                .map_err(|code| CoreError::Win32 {
                    api: "RegOpenKeyExW(preflight_shell_verb)",
                    code,
                    message: Self::classic_win32_msg(
                        code,
                        "无法打开该右键菜单项，请稍后重试",
                    ),
                })
        }

        fn preflight_shellex(
            &self,
            target: &ContextMenuPhysicalTarget,
            key_name: &str,
            enabled: bool,
            fallback_clsid: Option<&str>,
        ) -> CoreResult<ShellexApplyPlan> {
            let root = hkey_for_hive(target.hive).ok_or_else(|| CoreError::ProtectedTarget {
                target: target.subkey.clone(),
                reason: "不支持的注册表根键".to_string(),
            })?;
            let (_, leaf) = Self::split_parent_leaf(&target.subkey)?;

            if enabled && target.in_disabled_container {
                let dest_subkey =
                    legacy_disabled_handler_to_active_subkey(&target.subkey).ok_or_else(|| {
                        CoreError::ProtectedTarget {
                            target: target.subkey.clone(),
                            reason: "无法计算启用容器目标路径".to_string(),
                        }
                    })?;
                let (src_parent, _src_leaf) = Self::split_parent_leaf(&target.subkey)?;
                let (dst_parent, _dst_leaf) = Self::split_parent_leaf(&dest_subkey)?;

                // Check DELETE permission on source key and parent container.
                let src_guard = open_reg_key(
                    root,
                    &target.subkey,
                    KEY_READ | KEY_SET_VALUE | DELETE_RIGHT | KEY_WOW64_64KEY,
                )
                .map_err(|code| CoreError::Win32 {
                    api: "RegOpenKeyExW(preflight_shellex_src)",
                    code,
                    message: Self::classic_win32_msg(
                        code,
                        "无法调整该右键菜单项状态，请稍后重试",
                    ),
                })?;
                let _ = open_reg_key(
                    root,
                    src_parent,
                    KEY_READ | DELETE_RIGHT | KEY_WOW64_64KEY,
                )
                .map_err(|code| CoreError::Win32 {
                    api: "RegOpenKeyExW(preflight_shellex_src_parent)",
                    code,
                    message: Self::classic_win32_msg(
                        code,
                        "没有权限移除原停用的右键菜单项，请以管理员身份运行后重试",
                    ),
                })?;
                let (cur_default, effective_guid) =
                    Self::extract_effective_guid(src_guard.0, key_name, fallback_clsid)?;

                // Verify dest parent creation permission (allowing missing ContextMenuHandlers if `shellex` is writable).
                match open_reg_key(
                    root,
                    dst_parent,
                    KEY_READ | KEY_CREATE_SUB_KEY | KEY_SET_VALUE | KEY_WOW64_64KEY,
                ) {
                    Ok(_) => {}
                    Err(code) if code == ERROR_FILE_NOT_FOUND.0 => {
                        let (grandparent, _) = Self::split_parent_leaf(dst_parent)?;
                        let _ = open_reg_key(
                            root,
                            grandparent,
                            KEY_READ | KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY,
                        )
                        .map_err(|gcode| CoreError::Win32 {
                            api: "RegOpenKeyExW(preflight_shellex_grandparent)",
                            code: gcode,
                            message: Self::classic_win32_msg(
                                gcode,
                                "没有权限启用该右键菜单项，请以管理员身份运行后重试",
                            ),
                        })?;
                    }
                    Err(code) => {
                        return Err(CoreError::Win32 {
                            api: "RegOpenKeyExW(preflight_shellex_dst_parent)",
                            code,
                            message: Self::classic_win32_msg(
                                code,
                                "没有权限启用该右键菜单项，请以管理员身份运行后重试",
                            ),
                        });
                    }
                }

                match open_reg_key(
                    root,
                    &dest_subkey,
                    KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
                ) {
                    Ok(dst_guard) => {
                        let (_, dst_guid) =
                            Self::extract_effective_guid(dst_guard.0, key_name, None)?;
                        if !dst_guid.eq_ignore_ascii_case(&effective_guid) {
                            return Err(CoreError::Other(
                                "目标右键菜单项已存在且与当前扩展不一致，已取消操作以避免覆盖"
                                    .to_string(),
                            ));
                        }
                    }
                    Err(code) if code == ERROR_FILE_NOT_FOUND.0 => {}
                    Err(code) => {
                        return Err(CoreError::Win32 {
                            api: "RegOpenKeyExW(preflight_shellex_dst)",
                            code,
                            message: Self::classic_win32_msg(
                                code,
                                "无法检查目标右键菜单项，请稍后重试",
                            ),
                        });
                    }
                }

                let delete_default_on_enable = leaf.eq_ignore_ascii_case(&effective_guid)
                    && cur_default
                        .as_deref()
                        .is_some_and(|d| d.eq_ignore_ascii_case(&format!("-{effective_guid}")));
                Ok(ShellexApplyPlan {
                    migrate_to: Some(dest_subkey),
                    effective_guid,
                    delete_default_on_enable,
                })
            } else {
                let guard =
                    open_reg_key(root, &target.subkey, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)
                        .map_err(|code| CoreError::Win32 {
                            api: "RegOpenKeyExW(preflight_shellex)",
                            code,
                            message: Self::classic_win32_msg(
                                code,
                                "无法打开该右键扩展，请稍后重试",
                            ),
                        })?;
                let (cur_default, effective_guid) =
                    Self::extract_effective_guid(guard.0, key_name, fallback_clsid)?;
                let delete_default_on_enable = !target.in_disabled_container
                    && leaf.eq_ignore_ascii_case(&effective_guid)
                    && cur_default
                        .as_deref()
                        .is_some_and(|d| d.eq_ignore_ascii_case(&format!("-{effective_guid}")));
                Ok(ShellexApplyPlan {
                    migrate_to: None,
                    effective_guid,
                    delete_default_on_enable,
                })
            }
        }

        fn snapshot_and_apply_shell_verb(
            &self,
            target: &ContextMenuPhysicalTarget,
            enabled: bool,
        ) -> CoreResult<TargetRollbackRecord> {
            let root = hkey_for_hive(target.hive).ok_or_else(|| CoreError::ProtectedTarget {
                target: target.subkey.clone(),
                reason: "不支持的注册表根键".to_string(),
            })?;
            let guard =
                open_reg_key(root, &target.subkey, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)
                    .map_err(|code| CoreError::Win32 {
                        api: "RegOpenKeyExW(shell_verb)",
                        code,
                        message: Self::classic_win32_msg(code, "无法打开该右键菜单项，请稍后重试"),
                    })?;

            let pao = Self::query_snap(guard.0, Some("ProgrammaticAccessOnly"))?;
            let legacy = Self::query_snap(guard.0, Some("LegacyDisable"))?;
            let velocity = Self::query_snap(guard.0, Some("HideBasedOnVelocityId"))?;
            // Windows Velocity gating (`HideBasedOnVelocityId`) is strictly read-only diagnostic state:
            // re-enabling a verb must never delete system-written Velocity values.
            let _ = query_reg_dword(guard.0, Some("HideBasedOnVelocityId"));

            let res: CoreResult<()> = (|| {
                if enabled {
                    if let Err(code) = delete_reg_value(guard.0, Some("ProgrammaticAccessOnly")) {
                        return Err(CoreError::Win32 {
                            api: "RegDeleteValueW(ProgrammaticAccessOnly)",
                            code,
                            message: Self::classic_win32_msg(
                                code,
                                "切换右键菜单状态失败，已自动恢复原状",
                            ),
                        });
                    }
                    if let Err(code) = delete_reg_value(guard.0, Some("LegacyDisable")) {
                        return Err(CoreError::Win32 {
                            api: "RegDeleteValueW(LegacyDisable)",
                            code,
                            message: Self::classic_win32_msg(
                                code,
                                "切换右键菜单状态失败，已自动恢复原状",
                            ),
                        });
                    }
                } else if let Err(code) = set_reg_sz(guard.0, Some("ProgrammaticAccessOnly"), "") {
                    return Err(CoreError::Win32 {
                        api: "RegSetValueExW(ProgrammaticAccessOnly)",
                        code,
                        message: Self::classic_win32_msg(
                            code,
                            "切换右键菜单状态失败，已自动恢复原状",
                        ),
                    });
                }
                Ok(())
            })();

            let snap = TargetRollbackRecord::Verb {
                target: target.clone(),
                pao,
                legacy,
                velocity,
            };
            if let Err(err) = res {
                self.rollback(&snap);
                return Err(err);
            }
            Ok(snap)
        }

        fn snapshot_and_apply_shellex(
            &self,
            target: &ContextMenuPhysicalTarget,
            plan: &ShellexApplyPlan,
            enabled: bool,
        ) -> CoreResult<TargetRollbackRecord> {
            let root = hkey_for_hive(target.hive).ok_or_else(|| CoreError::ProtectedTarget {
                target: target.subkey.clone(),
                reason: "不支持的注册表根键".to_string(),
            })?;

            if let Some(ref dest_subkey) = plan.migrate_to {
                let (dst_parent, dst_leaf) = Self::split_parent_leaf(dest_subkey)?;
                let src_guard = open_reg_key(
                    root,
                    &target.subkey,
                    KEY_READ | KEY_WOW64_64KEY,
                )
                .map_err(|code| CoreError::Win32 {
                    api: "RegOpenKeyExW(migrate_src)",
                    code,
                    message: Self::classic_win32_msg(code, "读取原右键菜单项失败，请稍后重试"),
                })?;
                let src_tree = snapshot_reg_key_tree(src_guard.0, 4).map_err(|code| {
                    CoreError::Win32 {
                        api: "snapshot_reg_key_tree",
                        code,
                        message: Self::classic_win32_msg(
                            code,
                            "备份原右键菜单项失败，已中止切换",
                        ),
                    }
                })?;
                drop(src_guard);

                let (dest_existed_before, dest_default_before) = match open_reg_key(
                    root,
                    dest_subkey,
                    KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
                ) {
                    Ok(dg) => (true, Self::query_snap(dg.0, None)?),
                    Err(code) if code == ERROR_FILE_NOT_FOUND.0 => (false, None),
                    Err(code) => {
                        return Err(CoreError::Win32 {
                            api: "RegOpenKeyExW(migrate_dst_check)",
                            code,
                            message: Self::classic_win32_msg(
                                code,
                                "检查目标右键菜单项失败，请稍后重试",
                            ),
                        });
                    }
                };

                let mut dest_created_new = false;
                if !dest_existed_before {
                    let parent_guard = create_reg_key(
                        root,
                        dst_parent,
                        KEY_READ | KEY_CREATE_SUB_KEY | KEY_SET_VALUE | KEY_WOW64_64KEY,
                    )
                    .map_err(|code| CoreError::Win32 {
                        api: "RegCreateKeyExW(migrate_dst_parent)",
                        code,
                        message: Self::classic_win32_msg(
                            code,
                            "打开或创建目标右键菜单位置失败，请稍后重试",
                        ),
                    })?;
                    match write_reg_key_tree_with_disposition(
                        parent_guard.0,
                        dst_leaf,
                        &src_tree,
                        KEY_READ | KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY,
                    ) {
                        Ok(created_new) => {
                            if !created_new {
                                return Err(CoreError::Other(
                                    "目标菜单项已被其他程序同时创建，已中止迁回以免覆盖".to_string(),
                                ));
                            }
                            dest_created_new = true;
                        }
                        Err(err) => {
                            drop(parent_guard);
                            if err.created_new {
                                let _ = delete_reg_tree(root, Some(dest_subkey));
                            }
                            return Err(CoreError::Win32 {
                                api: "write_reg_key_tree",
                                code: err.code,
                                message: Self::classic_win32_msg(
                                    err.code,
                                    "切换右键菜单状态失败，已自动恢复原状",
                                ),
                            });
                        }
                    }
                }

                // Ensure destination default value is cleanly enabled.
                let dst_guard = open_reg_key(
                    root,
                    dest_subkey,
                    KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
                )
                .map_err(|code| {
                    if dest_created_new {
                        let _ = delete_reg_tree(root, Some(dest_subkey));
                    }
                    CoreError::Win32 {
                        api: "RegOpenKeyExW(migrate_dst_verify)",
                        code,
                        message: Self::classic_win32_msg(
                            code,
                            "切换右键菜单状态失败，已自动恢复原状",
                        ),
                    }
                })?;

                let enable_res = if plan.delete_default_on_enable {
                    delete_reg_value(dst_guard.0, None)
                } else {
                    set_reg_sz(dst_guard.0, None, &plan.effective_guid)
                };
                if let Err(code) = enable_res {
                    if dest_existed_before {
                        Self::restore_snap(dst_guard.0, None, &dest_default_before);
                    } else if dest_created_new {
                        drop(dst_guard);
                        let _ = delete_reg_tree(root, Some(dest_subkey));
                    }
                    return Err(CoreError::Win32 {
                        api: "RegSetValueExW(migrate_dst_default)",
                        code,
                        message: Self::classic_win32_msg(
                            code,
                            "切换右键菜单状态失败，已自动恢复原状",
                        ),
                    });
                }
                drop(dst_guard);

                // Delete redundant `-ContextMenuHandlers\<leaf>` only after destination is confirmed.
                if let Err(code) = delete_reg_tree(root, Some(&target.subkey)) {
                    if dest_created_new {
                        let _ = delete_reg_tree(root, Some(dest_subkey));
                    } else if dest_existed_before {
                        if let Ok(dg) = open_reg_key(
                            root,
                            dest_subkey,
                            KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
                        ) {
                            Self::restore_snap(dg.0, None, &dest_default_before);
                        }
                    }
                    return Err(CoreError::Win32 {
                        api: "RegDeleteTreeW(migrate_src)",
                        code,
                        message: Self::classic_win32_msg(
                            code,
                            "清理原停用的右键菜单项失败，已自动恢复原状",
                        ),
                    });
                }

                Ok(TargetRollbackRecord::ExMigrated {
                    source: target.clone(),
                    dest_subkey: dest_subkey.clone(),
                    source_snapshot: Some(src_tree),
                    dest_existed_before,
                    dest_created_new,
                    dest_default_before,
                })
            } else {
                let guard = open_reg_key(
                    root,
                    &target.subkey,
                    KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
                )
                .map_err(|code| CoreError::Win32 {
                    api: "RegOpenKeyExW(shellex)",
                    code,
                    message: Self::classic_win32_msg(
                        code,
                        "无法打开该右键扩展，请稍后重试",
                    ),
                })?;
                let default_val = Self::query_snap(guard.0, None)?;
                let write_res = if enabled {
                    if plan.delete_default_on_enable {
                        delete_reg_value(guard.0, None)
                    } else {
                        set_reg_sz(guard.0, None, &plan.effective_guid)
                    }
                } else {
                    set_reg_sz(guard.0, None, &format!("-{}", plan.effective_guid))
                };
                if let Err(code) = write_res {
                    Self::restore_snap(guard.0, None, &default_val);
                    return Err(CoreError::Win32 {
                        api: "RegSetValueExW(shellex)",
                        code,
                        message: Self::classic_win32_msg(
                            code,
                            "切换右键菜单状态失败，已自动恢复原状",
                        ),
                    });
                }
                Ok(TargetRollbackRecord::ExInPlace {
                    target: target.clone(),
                    default_val,
                })
            }
        }

        fn rollback(&self, record: &TargetRollbackRecord) {
            match record {
                TargetRollbackRecord::Verb {
                    target,
                    pao,
                    legacy,
                    velocity,
                } => {
                    let Some(root) = hkey_for_hive(target.hive) else {
                        return;
                    };
                    if let Ok(guard) =
                        open_reg_key(root, &target.subkey, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)
                    {
                        Self::restore_snap(guard.0, Some("ProgrammaticAccessOnly"), pao);
                        Self::restore_snap(guard.0, Some("LegacyDisable"), legacy);
                        Self::restore_snap(guard.0, Some("HideBasedOnVelocityId"), velocity);
                    }
                }
                TargetRollbackRecord::ExInPlace {
                    target,
                    default_val,
                } => {
                    let Some(root) = hkey_for_hive(target.hive) else {
                        return;
                    };
                    if let Ok(guard) =
                        open_reg_key(root, &target.subkey, KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY)
                    {
                        Self::restore_snap(guard.0, None, default_val);
                    }
                }
                TargetRollbackRecord::ExMigrated {
                    source,
                    dest_subkey,
                    source_snapshot,
                    dest_existed_before,
                    dest_created_new,
                    dest_default_before,
                } => {
                    let Some(root) = hkey_for_hive(source.hive) else {
                        return;
                    };
                    // Restore exact pre-migration disabled snapshot (never re-snapshot modified destination).
                    if let Some(snap) = source_snapshot {
                        if let Ok((src_parent, src_leaf)) = Self::split_parent_leaf(&source.subkey)
                        {
                            if let Ok(parent_guard) = create_reg_key(
                                root,
                                src_parent,
                                KEY_READ | KEY_CREATE_SUB_KEY | KEY_SET_VALUE | KEY_WOW64_64KEY,
                            ) {
                                let _ = write_reg_key_tree(
                                    parent_guard.0,
                                    src_leaf,
                                    snap,
                                    KEY_READ | KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY,
                                );
                            }
                        }
                    }
                    if *dest_existed_before {
                        if let Ok(dg) = open_reg_key(
                            root,
                            dest_subkey,
                            KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
                        ) {
                            Self::restore_snap(dg.0, None, dest_default_before);
                        }
                    } else if *dest_created_new {
                        let _ = delete_reg_tree(root, Some(dest_subkey));
                    }
                }
            }
        }

        fn notify_shell_changed(&self) {
            notify_shell_assoc_changed();
        }
    }

    pub(crate) fn set_classic_item_enabled_win32(
        item: &ContextMenuClassicItem,
        enabled: bool,
    ) -> CoreResult<ContextMenuClassicItem> {
        let _ = (ERROR_SUCCESS, REG_DWORD);
        apply_classic_toggle_tx(&WindowsClassicTxOps, item, enabled)
    }
}

#[cfg(windows)]
pub(crate) use win_classic::{enumerate_classic_items, set_classic_item_enabled_win32};

#[cfg(not(windows))]
pub(crate) fn enumerate_classic_items(
    _user_blocked: &HashSet<String>,
    _machine_blocked: &HashSet<String>,
) -> CoreResult<Vec<ContextMenuClassicItem>> {
    Ok(Vec::new())
}

#[cfg(not(windows))]
pub(crate) fn set_classic_item_enabled_win32(
    _item: &ContextMenuClassicItem,
    _enabled: bool,
) -> CoreResult<ContextMenuClassicItem> {
    Err(CoreError::UnsupportedPlatform("classic context menu"))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;
    use crate::safety::MapEnvProvider;

    #[test]
    fn evaluates_all_three_shell_verb_hide_factors_and_extended_non_disable() {
        let (en, vel, shift, reasons) = evaluate_shell_verb_state(false, false, None, true);
        assert!(en);
        assert!(!vel);
        assert!(shift);
        assert!(reasons.is_empty());

        let (en, vel, shift, reasons) =
            evaluate_shell_verb_state(true, false, None, false);
        assert!(!en);
        assert!(!vel);
        assert!(!shift);
        assert!(reasons.contains(&"ProgrammaticAccessOnly".to_string()));

        let (en, _, _, reasons) = evaluate_shell_verb_state(false, true, None, false);
        assert!(!en);
        assert!(reasons.contains(&"LegacyDisable".to_string()));

        let (en, vel, _, reasons) =
            evaluate_shell_verb_state(false, false, Some(VELOCITY_HIDE_VALUE), false);
        assert!(!en);
        assert!(vel);
        assert!(reasons.iter().any(|r| r.contains("系统默认隐藏")));

        let (en, vel, _, _) = evaluate_shell_verb_state(false, false, Some(0x1234), false);
        assert!(en);
        assert!(!vel);
    }

    #[test]
    fn allowlist_and_system_builtin_protection_have_zero_proxy_exemptions() {
        assert!(is_allowlisted_classic_subkey(
            r"SOFTWARE\Classes\*\shell\SampleVerb"
        ));
        assert!(is_allowlisted_classic_subkey(
            r"Software\Classes\Directory\Background\shellex\ContextMenuHandlers\SampleBg"
        ));
        assert!(is_allowlisted_classic_subkey(
            r"SOFTWARE\Classes\DesktopBackground\shellex\-ContextMenuHandlers\SampleDesk"
        ));
        assert!(is_allowlisted_classic_subkey(
            r"SOFTWARE\Classes\AllFilesystemObjects\shellex\ContextMenuHandlers\{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}"
        ));
        assert!(!is_allowlisted_classic_subkey(
            r"SOFTWARE\Classes\*\shell\Sub\Nested"
        ));
        assert!(!is_allowlisted_classic_subkey(
            r"SOFTWARE\Classes\*\shell\..\Run"
        ));
        assert!(!is_allowlisted_classic_subkey(
            r"SOFTWARE\RCleanerTest\Forbidden\Key"
        ));

        for verb in [
            "open",
            "opennewtab",
            "properties",
            "removeproperties",
            "pintohome",
            "pintohomefile",
            "UpdateEncryptionSettingsWork",
            "encrypt-bde",
            "Windows.ModernShare",
            "print",
            "edit",
        ] {
            assert!(is_protected_classic_verb(verb), "must protect verb: {verb}");
        }
        for clsid in [
            "{00021401-0000-0000-c000-000000000046}",
            "{fbeb8a05-beee-4442-804e-409d6c4515e9}",
            "{90aa3a4e-1cba-4233-b8bb-535773d48449}",
            "{a2a9545d-a0c2-42b4-9708-a0b2badd77c8}",
            "{596ab062-b4d2-4215-9f74-e9109b0a8153}",
            "{09a47860-11b0-4da5-afa5-26d86198a780}",
            "{b455f46e-e4af-4035-b0a4-cf18d2f6f28e}",
            "{09a28848-0e97-4cef-b950-cea037161155}",
        ] {
            assert!(
                is_protected_classic_clsid(clsid),
                "must protect clsid: {clsid}"
            );
        }

        let mut env = MapEnvProvider::new();
        env.insert("SystemRoot", r"C:\Windows");
        // Previously exempted proxy DLLs MUST now lock the item as protected = true.
        for dll in [
            r"C:\Windows\System32\shell32.dll",
            r"C:\Windows\System32\windows.storage.dll",
            r"C:\Windows\SysWOW64\shdocvw.dll",
            r"C:\Windows\System32\explorerframe.dll",
        ] {
            assert!(is_classic_item_protected_with(
                ClassicEntryKind::ShellExHandler,
                "SomeHandler",
                &["{11111111-2222-3333-4444-555555555555}".to_string()],
                &[PathBuf::from(dll)],
                None,
                &mut |_| None,
                &env
            ));
        }
        assert!(!is_classic_item_protected_with(
            ClassicEntryKind::ShellExHandler,
            "SampleThirdParty",
            &["{11111111-2222-3333-4444-555555555555}".to_string()],
            &[PathBuf::from(r"C:\Apps\SampleSuite\ctx.dll")],
            None,
            &mut |_| None,
            &env
        ));
    }

    #[test]
    fn preflight_aborts_on_hklm_denied_without_touching_hkcu_and_restores_guid_key() {
        #[derive(Default)]
        struct MockTx {
            writes: Mutex<Vec<String>>,
            default_vals: Mutex<HashMap<String, Option<String>>>,
            deny_hklm: bool,
            notified: Mutex<u32>,
        }
        impl ClassicTxOps for MockTx {
            fn preflight_shell_verb(&self, target: &ContextMenuPhysicalTarget) -> CoreResult<()> {
                if self.deny_hklm && target.hive == RegistryHive::Hklm {
                    return Err(CoreError::Win32 {
                        api: "RegOpenKeyExW",
                        code: 5,
                        message: "Access is denied".to_string(),
                    });
                }
                Ok(())
            }
            fn preflight_shellex(
                &self,
                target: &ContextMenuPhysicalTarget,
                key_name: &str,
                _enabled: bool,
                fallback_clsid: Option<&str>,
            ) -> CoreResult<ShellexApplyPlan> {
                if self.deny_hklm && target.hive == RegistryHive::Hklm {
                    return Err(CoreError::Win32 {
                        api: "RegOpenKeyExW",
                        code: 5,
                        message: "Access is denied".to_string(),
                    });
                }
                let guid = fallback_clsid
                    .unwrap_or(key_name)
                    .trim_start_matches('-')
                    .to_ascii_uppercase();
                let cur = self
                    .default_vals
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&target.subkey)
                    .cloned()
                    .flatten();
                let delete_default_on_enable = key_name.eq_ignore_ascii_case(&guid)
                    && cur
                        .as_deref()
                        .is_some_and(|d| d.eq_ignore_ascii_case(&format!("-{guid}")));
                Ok(ShellexApplyPlan {
                    migrate_to: None,
                    effective_guid: guid,
                    delete_default_on_enable,
                })
            }
            fn snapshot_and_apply_shell_verb(
                &self,
                target: &ContextMenuPhysicalTarget,
                enabled: bool,
            ) -> CoreResult<TargetRollbackRecord> {
                self.writes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(format!("{:?}:{}:{enabled}", target.hive, target.subkey));
                Ok(TargetRollbackRecord::Verb {
                    target: target.clone(),
                    pao: None,
                    legacy: None,
                    velocity: None,
                })
            }
            fn snapshot_and_apply_shellex(
                &self,
                target: &ContextMenuPhysicalTarget,
                plan: &ShellexApplyPlan,
                enabled: bool,
            ) -> CoreResult<TargetRollbackRecord> {
                let next_val = if enabled {
                    if plan.delete_default_on_enable {
                        None
                    } else {
                        Some(plan.effective_guid.clone())
                    }
                } else {
                    Some(format!("-{}", plan.effective_guid))
                };
                self.default_vals
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(target.subkey.clone(), next_val);
                Ok(TargetRollbackRecord::ExInPlace {
                    target: target.clone(),
                    default_val: None,
                })
            }
            fn rollback(&self, _record: &TargetRollbackRecord) {}
            fn notify_shell_changed(&self) {
                *self.notified.lock().unwrap_or_else(|e| e.into_inner()) += 1;
            }
        }

        // 1. HKCU + HKLM verb where HKLM returns Win32 5 => ZERO writes to HKCU!
        let dual_item = ContextMenuClassicItem {
            id: make_classic_item_id(ContextMenuScope::File, ClassicEntryKind::ShellVerb, "DemoVerb"),
            scope: ContextMenuScope::File,
            entry_kind: ClassicEntryKind::ShellVerb,
            key_name: "DemoVerb".to_string(),
            display_name: "Demo Verb".to_string(),
            command: Some(r"C:\Apps\Demo\demo.exe %1".to_string()),
            clsid: None,
            executable_path: Some(PathBuf::from(r"C:\Apps\Demo\demo.exe")),
            icon_path: None,
            icon_index: None,
            publisher: None,
            enabled: true,
            shift_only: false,
            disable_reasons: Vec::new(),
            global_block_state: GlobalBlockState::None,
            protected: false,
            requires_admin: true,
            hive_scope: ContextMenuHiveScope::Both,
            physical_targets: vec![
                ContextMenuPhysicalTarget {
                    hive: RegistryHive::Hkcu,
                    subkey: r"Software\Classes\*\shell\DemoVerb".to_string(),
                    in_disabled_container: false,
                    has_pao: false,
                    has_legacy_disable: false,
                    has_velocity_hide: false,
                    enabled: true,
                    original_clsid_raw: None,
                },
                ContextMenuPhysicalTarget {
                    hive: RegistryHive::Hklm,
                    subkey: r"SOFTWARE\Classes\*\shell\DemoVerb".to_string(),
                    in_disabled_container: false,
                    has_pao: false,
                    has_legacy_disable: false,
                    has_velocity_hide: false,
                    enabled: true,
                    original_clsid_raw: None,
                },
            ],
        };
        let tx_denied = MockTx {
            deny_hklm: true,
            ..Default::default()
        };
        let err = match apply_classic_toggle_tx(&tx_denied, &dual_item, false) {
            Err(e) => e,
            Ok(_) => panic!("expected Win32 5 permission error"),
        };
        assert_eq!(err.code(), "PERMISSION_DENIED");
        assert!(tx_denied.writes.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
        assert_eq!(*tx_denied.notified.lock().unwrap_or_else(|e| e.into_inner()), 0);

        // 2. Key-name-is-{GUID} handler disabled with `-{GUID}` restores to EMPTY default (`None`).
        let guid = "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}";
        let subkey = format!(r"Software\Classes\*\shellex\ContextMenuHandlers\{guid}");
        let guid_item = ContextMenuClassicItem {
            id: make_classic_item_id(ContextMenuScope::File, ClassicEntryKind::ShellExHandler, guid),
            scope: ContextMenuScope::File,
            entry_kind: ClassicEntryKind::ShellExHandler,
            key_name: guid.to_string(),
            display_name: "Demo Extension".to_string(),
            command: Some(format!("-{guid}")),
            clsid: Some(guid.to_string()),
            executable_path: Some(PathBuf::from(r"C:\Apps\Demo\ext.dll")),
            icon_path: None,
            icon_index: None,
            publisher: None,
            enabled: false,
            shift_only: false,
            disable_reasons: vec!["CLSID 已前置减号禁用".to_string()],
            global_block_state: GlobalBlockState::None,
            protected: false,
            requires_admin: false,
            hive_scope: ContextMenuHiveScope::User,
            physical_targets: vec![ContextMenuPhysicalTarget {
                hive: RegistryHive::Hkcu,
                subkey: subkey.clone(),
                in_disabled_container: false,
                has_pao: false,
                has_legacy_disable: false,
                has_velocity_hide: false,
                enabled: false,
                original_clsid_raw: Some(format!("-{guid}")),
            }],
        };
        let tx_ok = MockTx::default();
        tx_ok
            .default_vals
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(subkey.clone(), Some(format!("-{guid}")));
        let re_enabled = apply_classic_toggle_tx(&tx_ok, &guid_item, true).unwrap();
        assert!(re_enabled.enabled);
        assert!(re_enabled.physical_targets[0].original_clsid_raw.is_none());
        assert_eq!(
            tx_ok
                .default_vals
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&subkey)
                .cloned()
                .flatten(),
            None
        );
        assert_eq!(*tx_ok.notified.lock().unwrap_or_else(|e| e.into_inner()), 1);
    }

    #[test]
    fn evaluates_global_block_state_and_interpreter_host_targets() {
        let mut user_b = HashSet::new();
        let mut machine_b = HashSet::new();
        let c1 = "{11111111-2222-3333-4444-555555555555}".to_string();
        user_b.insert(c1.clone());
        assert_eq!(
            compute_global_block_state(std::slice::from_ref(&c1), &user_b, &machine_b),
            GlobalBlockState::User
        );
        machine_b.insert(c1.clone());
        assert_eq!(
            compute_global_block_state(std::slice::from_ref(&c1), &user_b, &machine_b),
            GlobalBlockState::Both
        );
        user_b.clear();
        assert_eq!(
            compute_global_block_state(&[c1], &user_b, &machine_b),
            GlobalBlockState::Machine
        );

        let mut env = MapEnvProvider::new();
        env.insert("SystemRoot", r"C:\Windows");
        assert_eq!(
            extract_host_target_from_command_with(
                r#"rundll32.exe "C:\Apps\DemoSuite\handler.dll",RunEntry"#,
                &env
            ),
            Some(PathBuf::from(r"C:\Apps\DemoSuite\handler.dll"))
        );
        assert_eq!(
            extract_host_target_from_command_with("rundll32.exe shell32.dll,Control_RunDLL", &env),
            Some(PathBuf::from(r"C:\Windows\System32\shell32.dll"))
        );
        // `cmd.exe /c start "" "C:\Apps\Demo\app.exe"` penetrates `start` to resolve the real binary.
        assert_eq!(
            extract_host_target_from_command_with(
                r#"cmd.exe /c start "" "C:\Apps\Demo App\app.exe""#,
                &env
            ),
            Some(PathBuf::from(r"C:\Apps\Demo App\app.exe"))
        );
        assert_eq!(
            resolve_shell_verb_display_name_with_clsid(
                "MyVerb",
                None,
                None,
                Some("云盘分享"),
                None,
                None
            ),
            "云盘分享"
        );
    }

    #[test]
    fn companion_exe_prefers_directory_named_main_binary_over_aux_exe() {
        let dir = tempfile::tempdir().unwrap();
        let app_dir = dir.path().join("DemoArchiver");
        std::fs::create_dir_all(&app_dir).unwrap();
        let dll = app_dir.join("demoshl.x64.dll");
        let aux = app_dir.join("AuxViewer.exe");
        let main_exe = app_dir.join("DemoArchiver.exe");
        let unins = app_dir.join("Uninstall.exe");
        for p in [&dll, &aux, &main_exe, &unins] {
            std::fs::write(p, b"stub").unwrap();
        }
        assert_eq!(find_companion_exe_for_dll(&dll), Some(main_exe));
    }

    #[test]
    fn shellex_falls_back_to_guid_key_name_when_default_is_description_text() {
        let guid = "{F81E9010-6EA4-11CE-A7FF-00AA003CA9F6}";
        let (enabled, norm, raw, reasons) =
            evaluate_shellex_state(guid, Some("Sharing"), false);
        assert!(enabled);
        assert_eq!(norm.as_deref(), Some(guid));
        assert_eq!(raw.as_deref(), Some(guid));
        assert!(reasons.is_empty());

        let (enabled_d, norm_d, raw_d, reasons_d) =
            evaluate_shellex_state(&format!("-{guid}"), Some("Sharing"), false);
        assert!(!enabled_d);
        assert_eq!(norm_d.as_deref(), Some(guid));
        assert_eq!(raw_d.as_deref(), Some(&*format!("-{guid}")));
        assert!(reasons_d.iter().any(|r| r.contains("减号")));

        // UNC icon/DLL paths are rejected without touching the network.
        let unc = PathBuf::from(r"\\server\share\ext.dll");
        assert!(find_companion_exe_for_dll(&unc).is_none());
        let (icon_p, icon_idx) = resolve_classic_icon(
            Some(r"\\server\share\icon.dll,0"),
            None,
            Some(&unc),
            None,
            &MapEnvProvider::new(),
        );
        assert!(icon_p.is_none());
        assert!(icon_idx.is_none());
    }

    #[test]
    fn classifies_verb_activation_targets_and_legacy_container_migration() {
        let targets = classify_verb_activation_targets(
            Some(r#"C:\Apps\Demo\demo.exe "%1""#),
            Some("{11111111-2222-3333-4444-555555555555}"),
            Some("-{22222222-3333-4444-5555-666666666666}"),
            Some("{33333333-4444-5555-6666-777777777777}"),
            Some("Demo.SubA; Demo.SubB; "),
        );
        assert_eq!(targets.len(), 5);
        assert!(matches!(
            &targets[0],
            VerbActivationTarget::DirectCommand { .. }
        ));
        assert!(matches!(
            &targets[1],
            VerbActivationTarget::DelegateExecute { clsid }
                if clsid == "{11111111-2222-3333-4444-555555555555}"
        ));
        assert!(matches!(
            &targets[2],
            VerbActivationTarget::DropTarget { clsid }
                if clsid == "{22222222-3333-4444-5555-666666666666}"
        ));
        assert!(matches!(
            &targets[3],
            VerbActivationTarget::ExplorerCommand { clsid }
                if clsid == "{33333333-4444-5555-6666-777777777777}"
        ));
        assert!(matches!(
            &targets[4],
            VerbActivationTarget::CascadingSubCommands { subcommands }
                if subcommands == &vec!["Demo.SubA".to_string(), "Demo.SubB".to_string()]
        ));

        assert_eq!(
            legacy_disabled_handler_to_active_subkey(
                r"SOFTWARE\Classes\*\shellex\-ContextMenuHandlers\LegacyExt"
            ),
            Some(r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers\LegacyExt".to_string())
        );
        assert_eq!(
            legacy_disabled_handler_to_active_subkey(
                r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers\ActiveExt"
            ),
            None
        );
        assert_eq!(
            ClassicContainerKind::ACTIVE_CONTAINERS.len(),
            2
        );
    }

    #[test]
    fn velocity_gate_remains_read_only_on_reenable() {
        let eval_vel = evaluate_shell_verb_visibility(false, false, Some(VELOCITY_HIDE_VALUE), false);
        assert!(!eval_vel.enabled);
        assert_eq!(eval_vel.primary_state, VerbDisableState::SystemVelocityGated);
        assert!(eval_vel.has_velocity_hide);

        let eval_pao = evaluate_shell_verb_visibility(true, false, None, false);
        assert_eq!(
            eval_pao.primary_state,
            VerbDisableState::UserDisabledProgrammaticAccessOnly
        );
        let eval_legacy = evaluate_shell_verb_visibility(false, true, None, false);
        assert_eq!(
            eval_legacy.primary_state,
            VerbDisableState::ExternalLegacyDisabled
        );

        struct VelocityCheckingTx {
            touched_velocity: Mutex<bool>,
        }
        impl ClassicTxOps for VelocityCheckingTx {
            fn preflight_shell_verb(&self, _target: &ContextMenuPhysicalTarget) -> CoreResult<()> {
                Ok(())
            }
            fn preflight_shellex(
                &self,
                _target: &ContextMenuPhysicalTarget,
                _key_name: &str,
                _enabled: bool,
                _fallback_clsid: Option<&str>,
            ) -> CoreResult<ShellexApplyPlan> {
                Err(CoreError::Other("unexpected shellex call".to_string()))
            }
            fn snapshot_and_apply_shell_verb(
                &self,
                target: &ContextMenuPhysicalTarget,
                _enabled: bool,
            ) -> CoreResult<TargetRollbackRecord> {
                Ok(TargetRollbackRecord::Verb {
                    target: target.clone(),
                    pao: None,
                    legacy: None,
                    velocity: Some(RawValSnap {
                        vtype: 4,
                        bytes: VELOCITY_HIDE_VALUE.to_le_bytes().to_vec(),
                    }),
                })
            }
            fn snapshot_and_apply_shellex(
                &self,
                _target: &ContextMenuPhysicalTarget,
                _plan: &ShellexApplyPlan,
                _enabled: bool,
            ) -> CoreResult<TargetRollbackRecord> {
                Err(CoreError::Other("unexpected shellex call".to_string()))
            }
            fn rollback(&self, _record: &TargetRollbackRecord) {}
            fn notify_shell_changed(&self) {
                *self.touched_velocity.lock().unwrap_or_else(|e| e.into_inner()) = true;
            }
        }

        let gated_item = ContextMenuClassicItem {
            id: make_classic_item_id(ContextMenuScope::File, ClassicEntryKind::ShellVerb, "GatedVerb"),
            scope: ContextMenuScope::File,
            entry_kind: ClassicEntryKind::ShellVerb,
            key_name: "GatedVerb".to_string(),
            display_name: "Gated Verb".to_string(),
            command: Some(r"C:\Apps\Demo\demo.exe %1".to_string()),
            clsid: None,
            executable_path: Some(PathBuf::from(r"C:\Apps\Demo\demo.exe")),
            icon_path: None,
            icon_index: None,
            publisher: None,
            enabled: false,
            shift_only: false,
            disable_reasons: vec![
                "ProgrammaticAccessOnly".to_string(),
                "系统默认隐藏（只读门控）".to_string(),
            ],
            global_block_state: GlobalBlockState::None,
            protected: false,
            requires_admin: false,
            hive_scope: ContextMenuHiveScope::User,
            physical_targets: vec![ContextMenuPhysicalTarget {
                hive: RegistryHive::Hkcu,
                subkey: r"Software\Classes\*\shell\GatedVerb".to_string(),
                in_disabled_container: false,
                has_pao: true,
                has_legacy_disable: false,
                has_velocity_hide: true,
                enabled: false,
                original_clsid_raw: None,
            }],
        };

        let tx = VelocityCheckingTx {
            touched_velocity: Mutex::new(false),
        };
        let after = apply_classic_toggle_tx(&tx, &gated_item, true).unwrap();
        assert!(!after.physical_targets[0].has_pao);
        assert!(after.physical_targets[0].has_velocity_hide);
        assert!(!after.enabled);
        assert!(after
            .disable_reasons
            .iter()
            .any(|r| r.contains("只读门控")));
    }
}
