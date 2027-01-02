//! `ShellNew` ("New" submenu) enumeration and reversible toggling via RCleaner-managed snapshots.
//!
//! Disabling persists a UTF-16LE `.reg` backup and a lossless JSON subtree snapshot under
//! `<data_dir>\reg_backups\shell_new_disabled\` before removing the active `ShellNew` key.
//! RCleaner never creates or writes `-ShellNew` keys; third-party legacy `-ShellNew` keys are
//! detected read-only and may be migrated back to standard `ShellNew` on one-time re-enable.
//! Only scans top-level extension keys starting with `.` under `HKCU`/`HKLM\SOFTWARE\Classes`
//! and never modifies ordering locks or system-critical entries (`Folder`, `.lnk`, `lnkfile`).

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cleaner::{
    encode_reg_backup_utf16le_bom, format_reg_backup_value_line, format_reg_export_key_path,
    RegistryBackupValue,
};
use crate::context_menu::metadata::RegKeySnapshot;
use crate::error::{CoreError, CoreResult};
use crate::models::{serialize_opt_path_lossy, unix_timestamp_secs, RegistryHive, RegistryView};
use crate::storage::atomic_write_bytes;

/// Subdirectory under `<data_dir>\reg_backups` holding managed disabled `ShellNew` snapshots.
pub(crate) const SHELL_NEW_DISABLED_DIR_NAME: &str = "shell_new_disabled";

/// Valid registry value names that declare an actionable Explorer `ShellNew` template.
pub const SHELL_NEW_TRIGGER_VALUES: &[&str] = &[
    "NullFile",
    "FileName",
    "Data",
    "Command",
    "Handler",
    "Directory",
];

/// Represents one logical Explorer "New" context menu entry (active, snapshot-disabled, or
/// read-only legacy third-party `-ShellNew`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellNewItem {
    pub id: String,
    pub extension: String,
    pub prog_id: Option<String>,
    pub display_name: String,
    #[serde(default, serialize_with = "serialize_opt_path_lossy")]
    pub icon_path: Option<PathBuf>,
    #[serde(default)]
    pub icon_index: Option<i32>,
    pub enabled: bool,
    pub protected: bool,
    pub requires_admin: bool,
    pub hive: RegistryHive,
    pub active_subkey: String,
    pub disabled_subkey: String,
    pub trigger_kind: String,
}

/// Lossless RCleaner-managed snapshot record for a disabled `ShellNew` registry subtree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ShellNewDisabledSnapshot {
    pub id: String,
    pub extension: String,
    pub prog_id: Option<String>,
    pub display_name: String,
    #[serde(default, serialize_with = "serialize_opt_path_lossy")]
    pub icon_path: Option<PathBuf>,
    #[serde(default)]
    pub icon_index: Option<i32>,
    pub requires_admin: bool,
    pub hive: RegistryHive,
    pub active_subkey: String,
    pub trigger_kind: String,
    pub disabled_at_unix: u64,
    pub reg_backup_file: String,
    pub tree: RegKeySnapshot,
}

pub(crate) fn shell_new_disabled_dir(reg_backups_dir: &Path) -> PathBuf {
    reg_backups_dir.join(SHELL_NEW_DISABLED_DIR_NAME)
}

fn snapshot_stem_for_id(id: &str) -> String {
    let mut slug = String::with_capacity(id.len());
    for ch in id.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
        } else {
            slug.push('_');
        }
    }
    let slug = slug.trim_matches('_');
    let prefix = if slug.is_empty() {
        "shell_new"
    } else if slug.len() > 64 {
        &slug[..64]
    } else {
        slug
    };
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in id.trim().to_ascii_lowercase().bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{prefix}_{hash:016x}")
}

fn snapshot_json_path(disabled_dir: &Path, id: &str) -> PathBuf {
    disabled_dir.join(format!("{}.json", snapshot_stem_for_id(id)))
}

fn snapshot_reg_path(disabled_dir: &Path, id: &str) -> PathBuf {
    disabled_dir.join(format!("{}.reg", snapshot_stem_for_id(id)))
}

fn decode_utf16_sz_bytes(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_utf16_multi_sz_bytes(bytes: &[u8]) -> Vec<String> {
    let mut items = Vec::new();
    let mut cur = Vec::new();
    for chunk in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(*chunk);
        if u == 0 {
            if cur.is_empty() {
                break;
            }
            items.push(String::from_utf16_lossy(&cur));
            cur.clear();
        } else {
            cur.push(u);
        }
    }
    if !cur.is_empty() {
        items.push(String::from_utf16_lossy(&cur));
    }
    items
}

fn raw_value_to_backup_value(vtype: u32, bytes: &[u8]) -> RegistryBackupValue {
    match vtype {
        1 => RegistryBackupValue::String(decode_utf16_sz_bytes(bytes)),
        2 => RegistryBackupValue::ExpandString(decode_utf16_sz_bytes(bytes)),
        4 if bytes.len() >= 4 => {
            RegistryBackupValue::Dword(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        7 => RegistryBackupValue::MultiString(decode_utf16_multi_sz_bytes(bytes)),
        11 if bytes.len() >= 8 => RegistryBackupValue::Qword(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])),
        _ => RegistryBackupValue::Binary(bytes.to_vec()),
    }
}

fn append_reg_tree_section(
    out: &mut String,
    hive: RegistryHive,
    subkey: &str,
    tree: &RegKeySnapshot,
) {
    let header = format_reg_export_key_path(hive, RegistryView::Wow64_64, subkey);
    out.push_str(&format!("\r\n[{header}]\r\n"));
    for (name_opt, vtype, bytes) in &tree.values {
        let bval = raw_value_to_backup_value(*vtype, bytes);
        out.push_str(&format_reg_backup_value_line(name_opt.as_deref(), &bval));
    }
    for (child_name, child_tree) in &tree.subkeys {
        let child_subkey = format!(r"{subkey}\{child_name}");
        append_reg_tree_section(out, hive, &child_subkey, child_tree);
    }
}

/// Exports a `ShellNew` subtree snapshot as Windows Registry Editor 5.00 UTF-16LE bytes with BOM.
pub(crate) fn export_shell_new_reg_backup(
    hive: RegistryHive,
    active_subkey: &str,
    tree: &RegKeySnapshot,
) -> Vec<u8> {
    let mut text = String::from("Windows Registry Editor Version 5.00\r\n");
    append_reg_tree_section(&mut text, hive, active_subkey, tree);
    encode_reg_backup_utf16le_bom(&text)
}

pub(crate) fn save_disabled_snapshot(
    disabled_dir: &Path,
    snap: &ShellNewDisabledSnapshot,
) -> CoreResult<PathBuf> {
    fs::create_dir_all(disabled_dir)?;
    let reg_path = disabled_dir.join(&snap.reg_backup_file);
    let reg_bytes = export_shell_new_reg_backup(snap.hive, &snap.active_subkey, &snap.tree);
    atomic_write_bytes(&reg_path, &reg_bytes)?;
    let reg_meta = fs::metadata(&reg_path).map_err(|_| CoreError::Snapshot {
        path: reg_path.clone(),
        reason: "保存新建菜单备份失败，请稍后重试".to_string(),
    })?;
    if reg_meta.len() < 4 {
        return Err(CoreError::Snapshot {
            path: reg_path,
            reason: "生成的新建菜单备份内容为空".to_string(),
        });
    }

    let json_path = snapshot_json_path(disabled_dir, &snap.id);
    let json_bytes = serde_json::to_vec_pretty(snap).map_err(|_| CoreError::Snapshot {
        path: json_path.clone(),
        reason: "保存新建菜单备份记录失败，请稍后重试".to_string(),
    })?;
    atomic_write_bytes(&json_path, &json_bytes)?;

    let verify_bytes = fs::read(&json_path).map_err(|_| CoreError::Snapshot {
        path: json_path.clone(),
        reason: "校验新建菜单备份记录失败，请稍后重试".to_string(),
    })?;
    let _: ShellNewDisabledSnapshot =
        serde_json::from_slice(&verify_bytes).map_err(|_| CoreError::Snapshot {
            path: json_path.clone(),
            reason: "新建菜单备份记录格式异常，已中止操作".to_string(),
        })?;
    Ok(json_path)
}

pub(crate) fn load_disabled_snapshots(disabled_dir: &Path) -> Vec<ShellNewDisabledSnapshot> {
    let Ok(rd) = fs::read_dir(disabled_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let is_json = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        if !is_json {
            continue;
        }
        let Ok(bytes) = fs::read(&p) else {
            continue;
        };
        let Ok(snap) = serde_json::from_slice::<ShellNewDisabledSnapshot>(&bytes) else {
            continue;
        };
        if is_allowlisted_shell_new_subkey(&snap.active_subkey) && snap.hive != RegistryHive::Hkcr {
            out.push(snap);
        }
    }
    out
}

pub(crate) fn find_disabled_snapshot(
    disabled_dir: &Path,
    id: &str,
) -> Option<ShellNewDisabledSnapshot> {
    let direct = snapshot_json_path(disabled_dir, id);
    if direct.is_file() {
        if let Ok(bytes) = fs::read(&direct) {
            if let Ok(snap) = serde_json::from_slice::<ShellNewDisabledSnapshot>(&bytes) {
                if snap.id.eq_ignore_ascii_case(id) {
                    return Some(snap);
                }
            }
        }
    }
    load_disabled_snapshots(disabled_dir)
        .into_iter()
        .find(|s| s.id.eq_ignore_ascii_case(id))
}

pub(crate) fn remove_disabled_snapshot_record(disabled_dir: &Path, id: &str) -> CoreResult<()> {
    let json_path = snapshot_json_path(disabled_dir, id);
    if json_path.is_file() {
        fs::remove_file(&json_path)?;
        return Ok(());
    }
    if let Ok(rd) = fs::read_dir(disabled_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension()
                .and_then(|e| e.to_str())
                .is_none_or(|e| !e.eq_ignore_ascii_case("json"))
            {
                continue;
            }
            if let Ok(bytes) = fs::read(&p) {
                if let Ok(snap) = serde_json::from_slice::<ShellNewDisabledSnapshot>(&bytes) {
                    if snap.id.eq_ignore_ascii_case(id) {
                        fs::remove_file(&p)?;
                        break;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Normalizes a `RegKeySnapshot` so value/subkey ordering differences do not cause false mismatches.
fn canonicalize_snapshot(snap: &RegKeySnapshot) -> RegKeySnapshot {
    let mut values = snap.values.clone();
    values.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)).then_with(|| a.2.cmp(&b.2)));
    let mut subkeys: Vec<(String, RegKeySnapshot)> = snap
        .subkeys
        .iter()
        .map(|(k, v)| (k.clone(), canonicalize_snapshot(v)))
        .collect();
    subkeys.sort_by_key(|a| a.0.to_ascii_lowercase());
    RegKeySnapshot { values, subkeys }
}

pub(crate) fn snapshots_match(expected: &RegKeySnapshot, actual: &RegKeySnapshot) -> bool {
    canonicalize_snapshot(expected) == canonicalize_snapshot(actual)
}

/// Read-only helper that derives the third-party legacy `-ShellNew` sibling key path for
/// compatibility detection and one-time restoration back to standard `ShellNew`.
/// RCleaner never creates or writes to this path.
pub(crate) fn legacy_third_party_dash_subkey(active_subkey: &str) -> Option<String> {
    let norm = active_subkey.trim().trim_matches('\\');
    let (parent, leaf) = norm.rsplit_once('\\')?;
    if !leaf.eq_ignore_ascii_case("shellnew") {
        return None;
    }
    Some(format!(r"{parent}\-ShellNew"))
}

/// Hard-locks core Windows "New" submenu entries (`Folder`, `.lnk`, `lnkfile`).
pub fn is_protected_shell_new(extension: &str, prog_id: Option<&str>) -> bool {
    let ext = extension.trim().to_ascii_lowercase();
    if matches!(ext.as_str(), ".lnk" | "lnkfile" | "folder") {
        return true;
    }
    if let Some(pid) = prog_id {
        let low = pid.trim().to_ascii_lowercase();
        if matches!(low.as_str(), "folder" | "lnkfile" | ".lnk") {
            return true;
        }
    }
    false
}

/// Strict write-time subkey whitelist allowing ONLY:
/// - `SOFTWARE\Classes\<ext_or_progid>\{ShellNew|-ShellNew}`
/// - `SOFTWARE\Classes\.<ext>\<progid>\{ShellNew|-ShellNew}`
pub fn is_allowlisted_shell_new_subkey(subkey: &str) -> bool {
    let trimmed = subkey.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('\0') {
        return false;
    }
    let norm = trimmed.trim_matches('\\');
    let parts: Vec<&str> = norm.split('\\').collect();
    if parts.iter().any(|s| s.is_empty() || *s == "." || *s == "..") {
        return false;
    }
    if parts.len() < 4 || parts.len() > 5 {
        return false;
    }
    if !parts[0].eq_ignore_ascii_case("software") || !parts[1].eq_ignore_ascii_case("classes") {
        return false;
    }
    let last = parts[parts.len() - 1];
    if !last.eq_ignore_ascii_case("shellnew") && !last.eq_ignore_ascii_case("-shellnew") {
        return false;
    }
    if parts.len() == 5 && !parts[2].starts_with('.') {
        return false;
    }
    true
}

pub(crate) trait ShellNewTxOps {
    fn key_exists(&self, hive: RegistryHive, subkey: &str) -> CoreResult<bool>;
    fn preflight_delete(&self, hive: RegistryHive, subkey: &str) -> CoreResult<()>;
    fn preflight_create(&self, hive: RegistryHive, subkey: &str) -> CoreResult<()>;
    fn snapshot_tree(&self, hive: RegistryHive, subkey: &str) -> CoreResult<RegKeySnapshot>;
    fn write_tree_new(
        &self,
        hive: RegistryHive,
        subkey: &str,
        tree: &RegKeySnapshot,
    ) -> CoreResult<()>;
    fn delete_tree(&self, hive: RegistryHive, subkey: &str) -> CoreResult<()>;
    fn notify_shell_changed(&self);
}

pub(crate) fn apply_shell_new_toggle_tx(
    ops: &dyn ShellNewTxOps,
    disabled_dir: &Path,
    item: &ShellNewItem,
    enabled: bool,
) -> CoreResult<ShellNewItem> {
    if item.protected || is_protected_shell_new(&item.extension, item.prog_id.as_deref()) {
        return Err(CoreError::ProtectedTarget {
            target: item.id.clone(),
            reason: "受保护的系统内置新建菜单项禁止关闭".to_string(),
        });
    }
    if item.hive == RegistryHive::Hkcr {
        return Err(CoreError::ProtectedTarget {
            target: item.active_subkey.clone(),
            reason: "严禁直接写入合并视图根键".to_string(),
        });
    }
    if !is_allowlisted_shell_new_subkey(&item.active_subkey) {
        return Err(CoreError::ProtectedTarget {
            target: item.active_subkey.clone(),
            reason: "目标新建菜单项不在受支持的配置范围内".to_string(),
        });
    }
    if !item.disabled_subkey.is_empty() && !is_allowlisted_shell_new_subkey(&item.disabled_subkey) {
        return Err(CoreError::ProtectedTarget {
            target: item.disabled_subkey.clone(),
            reason: "目标新建菜单兼容路径不在受支持的配置范围内".to_string(),
        });
    }

    if enabled {
        // Priority 1: Restore from RCleaner-managed lossless snapshot.
        if let Some(snap) = find_disabled_snapshot(disabled_dir, &item.id) {
            if ops.key_exists(snap.hive, &snap.active_subkey)? {
                return Err(CoreError::Other(format!(
                    "目标键 '{}' 已存在，为防止冲突拒绝覆盖",
                    snap.active_subkey
                )));
            }
            ops.preflight_create(snap.hive, &snap.active_subkey)?;
            ops.write_tree_new(snap.hive, &snap.active_subkey, &snap.tree)?;

            let verified = match ops.snapshot_tree(snap.hive, &snap.active_subkey) {
                Ok(actual) => snapshots_match(&snap.tree, &actual),
                Err(_) => false,
            };
            if !verified {
                let _ = ops.delete_tree(snap.hive, &snap.active_subkey);
                return Err(CoreError::Other(
                    "恢复新建菜单项校验失败，已自动恢复原状并保留备份".to_string(),
                ));
            }
            remove_disabled_snapshot_record(disabled_dir, &snap.id)?;
            ops.notify_shell_changed();

            let mut updated = item.clone();
            updated.enabled = true;
            updated.disabled_subkey = String::new();
            return Ok(updated);
        }

        // Priority 2: One-time compatibility restore for externally created `-ShellNew` leftovers.
        let legacy_src = if !item.disabled_subkey.is_empty()
            && item
                .disabled_subkey
                .trim_matches('\\')
                .to_ascii_lowercase()
                .ends_with(r"\-shellnew")
        {
            Some(item.disabled_subkey.clone())
        } else {
            legacy_third_party_dash_subkey(&item.active_subkey)
        };
        if let Some(src) = legacy_src {
            let legacy_exists = ops.key_exists(item.hive, &src)?;
            let active_exists = ops.key_exists(item.hive, &item.active_subkey)?;
            if !legacy_exists && active_exists {
                let mut updated = item.clone();
                updated.enabled = true;
                updated.disabled_subkey = String::new();
                return Ok(updated);
            }
            if legacy_exists {
                if active_exists {
                    return Err(CoreError::Other(format!(
                        "目标键 '{}' 已存在，为防止冲突拒绝覆盖",
                        item.active_subkey
                    )));
                }
                return restore_legacy_third_party_dash_shell_new(ops, item, &src);
            }
        }

        if ops.key_exists(item.hive, &item.active_subkey)? {
            let mut updated = item.clone();
            updated.enabled = true;
            updated.disabled_subkey = String::new();
            return Ok(updated);
        }
        return Err(CoreError::NotFound(format!(
            "未找到 '{}' 的托管快照或活动键",
            item.id
        )));
    }

    // Disabling: persist UTF-16LE `.reg` backup + JSON subtree snapshot, then remove active key.
    // Never create or write `-ShellNew`.
    let active_exists = ops.key_exists(item.hive, &item.active_subkey)?;
    if !active_exists {
        if find_disabled_snapshot(disabled_dir, &item.id).is_some() {
            let mut updated = item.clone();
            updated.enabled = false;
            updated.disabled_subkey = String::new();
            return Ok(updated);
        }
        return Err(CoreError::NotFound(format!(
            "未找到源键 '{}'",
            item.active_subkey
        )));
    }

    ops.preflight_delete(item.hive, &item.active_subkey)?;
    let tree = ops.snapshot_tree(item.hive, &item.active_subkey)?;
    let reg_backup_file = snapshot_reg_path(disabled_dir, &item.id)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "shell_new_backup.reg".to_string());
    let snap = ShellNewDisabledSnapshot {
        id: item.id.clone(),
        extension: item.extension.clone(),
        prog_id: item.prog_id.clone(),
        display_name: item.display_name.clone(),
        icon_path: item.icon_path.clone(),
        icon_index: item.icon_index,
        requires_admin: item.requires_admin,
        hive: item.hive,
        active_subkey: item.active_subkey.clone(),
        trigger_kind: item.trigger_kind.clone(),
        disabled_at_unix: unix_timestamp_secs(),
        reg_backup_file,
        tree,
    };
    save_disabled_snapshot(disabled_dir, &snap)?;

    if let Err(err) = ops.delete_tree(item.hive, &item.active_subkey) {
        let _ = remove_disabled_snapshot_record(disabled_dir, &item.id);
        return Err(err);
    }

    ops.notify_shell_changed();

    let mut updated = item.clone();
    updated.enabled = false;
    updated.disabled_subkey = String::new();
    Ok(updated)
}

/// One-time compatibility migration moving a third-party legacy `-ShellNew` key back to
/// standard `ShellNew`. Never used for disabling.
fn restore_legacy_third_party_dash_shell_new(
    ops: &dyn ShellNewTxOps,
    item: &ShellNewItem,
    legacy_src: &str,
) -> CoreResult<ShellNewItem> {
    ops.preflight_delete(item.hive, legacy_src)?;
    ops.preflight_create(item.hive, &item.active_subkey)?;
    let tree = ops.snapshot_tree(item.hive, legacy_src)?;
    ops.write_tree_new(item.hive, &item.active_subkey, &tree)?;

    let verified = match ops.snapshot_tree(item.hive, &item.active_subkey) {
        Ok(actual) => snapshots_match(&tree, &actual),
        Err(_) => false,
    };
    if !verified {
        let _ = ops.delete_tree(item.hive, &item.active_subkey);
        return Err(CoreError::Other(
            "迁回遗留新建菜单项校验失败，已保留原设置".to_string(),
        ));
    }
    if let Err(err) = ops.delete_tree(item.hive, legacy_src) {
        let _ = ops.delete_tree(item.hive, &item.active_subkey);
        return Err(err);
    }
    ops.notify_shell_changed();

    let mut updated = item.clone();
    updated.enabled = true;
    updated.disabled_subkey = String::new();
    Ok(updated)
}

/// Builds ordered candidate `(hive, active_subkey)` pairs for one extension:
/// `<ext>`, `<ext>\<child>` (covers `.txt\txtfilelegacy\ShellNew` and `.bmp\Paint.Picture\ShellNew`),
/// and cross-hive `<ProgId>` from default value, `UserChoice\ProgId`, and `OpenWithProgids`.
#[cfg(any(windows, test))]
pub(crate) fn build_shell_new_candidates(
    ext_hive: RegistryHive,
    ext_name: &str,
    sub_children: &[String],
    prog_ids: &[String],
) -> Vec<(RegistryHive, String)> {
    let prefix_for = |h: RegistryHive| match h {
        RegistryHive::Hkcu => r"Software\Classes",
        RegistryHive::Hklm => r"SOFTWARE\Classes",
        RegistryHive::Hkcr => r"SOFTWARE\Classes",
    };
    let mut out: Vec<(RegistryHive, String)> = Vec::new();
    let mut push_unique = |h: RegistryHive, active: String| {
        if !out
            .iter()
            .any(|(eh, ea)| *eh == h && ea.eq_ignore_ascii_case(&active))
        {
            out.push((h, active));
        }
    };
    let ext_prefix = prefix_for(ext_hive);
    let ext_sub = format!(r"{ext_prefix}\{ext_name}");
    push_unique(ext_hive, format!(r"{ext_sub}\ShellNew"));
    for child in sub_children {
        let c = child.trim();
        if c.is_empty()
            || c.eq_ignore_ascii_case("shellnew")
            || c.eq_ignore_ascii_case("-shellnew")
            || c.contains('\\')
            || c.contains('/')
            || c == ".."
            || c == "."
        {
            continue;
        }
        push_unique(ext_hive, format!(r"{ext_sub}\{c}\ShellNew"));
    }
    for pid in prog_ids {
        let p = pid.trim();
        if p.is_empty() || p.contains('\\') || p.contains('/') || p == ".." || p == "." {
            continue;
        }
        // Probe HKCU first, then HKLM for cross-hive `<ProgId>\ShellNew`.
        for h in [RegistryHive::Hkcu, RegistryHive::Hklm] {
            let hp = prefix_for(h);
            push_unique(h, format!(r"{hp}\{p}\ShellNew"));
        }
    }
    out
}

/// Merges managed disabled snapshots into an enumerated active/legacy list without duplicating
/// extensions that already have an active `ShellNew` entry.
#[cfg(any(windows, test))]
pub(crate) fn merge_managed_disabled_snapshots(
    items: &mut Vec<ShellNewItem>,
    disabled_dir: &Path,
) {
    for snap in load_disabled_snapshots(disabled_dir) {
        let ext_low = snap.extension.to_ascii_lowercase();
        let already_present = items
            .iter()
            .any(|it| it.extension.to_ascii_lowercase() == ext_low || it.id.eq_ignore_ascii_case(&snap.id));
        if already_present {
            continue;
        }
        let protected = is_protected_shell_new(&snap.extension, snap.prog_id.as_deref());
        items.push(ShellNewItem {
            id: snap.id,
            extension: snap.extension,
            prog_id: snap.prog_id,
            display_name: snap.display_name,
            icon_path: snap.icon_path,
            icon_index: snap.icon_index,
            enabled: false,
            protected,
            requires_admin: snap.requires_admin,
            hive: snap.hive,
            active_subkey: snap.active_subkey,
            disabled_subkey: String::new(),
            trigger_kind: snap.trigger_kind,
        });
    }
    items.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
            .then_with(|| a.extension.to_ascii_lowercase().cmp(&b.extension.to_ascii_lowercase()))
    });
}

#[cfg(windows)]
mod win_shell_new {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::PathBuf;

    use windows::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows::Win32::System::Registry::{
        KEY_CREATE_SUB_KEY, KEY_READ, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_SAM_FLAGS,
    };

    const DELETE_RIGHT: REG_SAM_FLAGS = REG_SAM_FLAGS(0x0001_0000);

    use super::{
        apply_shell_new_toggle_tx, build_shell_new_candidates, is_protected_shell_new,
        legacy_third_party_dash_subkey, merge_managed_disabled_snapshots, shell_new_disabled_dir,
        ShellNewItem, ShellNewTxOps, SHELL_NEW_TRIGGER_VALUES,
    };
    use crate::context_menu::classic::VELOCITY_HIDE_VALUE;
    use crate::context_menu::metadata::win_reg::{
        create_reg_key, delete_reg_tree, enum_reg_subkeys, enum_reg_value_names, hkey_for_hive,
        open_reg_key, query_reg_dword, query_reg_string, reg_value_exists, snapshot_reg_key_tree,
        write_reg_key_tree_with_disposition,
    };
    use crate::context_menu::metadata::{
        notify_shell_assoc_changed, parse_icon_location_with, resolve_indirect_string,
        RegKeySnapshot,
    };
    use crate::error::{CoreError, CoreResult};
    use crate::models::RegistryHive;
    use crate::safety::SystemEnvProvider;
    use crate::startup::extract_executable_from_command_with;
    use crate::storage::resolve_current_app_paths;

    fn resolve_shell_new_disabled_dir() -> CoreResult<PathBuf> {
        let paths = resolve_current_app_paths()?;
        Ok(shell_new_disabled_dir(&paths.reg_backups_dir))
    }

    fn split_parent_leaf(subkey: &str) -> CoreResult<(&str, &str)> {
        let trimmed = subkey.trim().trim_matches('\\');
        trimmed.rsplit_once('\\').ok_or_else(|| CoreError::UnsafePath {
            path: subkey.to_string(),
            reason: "无法拆分目标菜单项的父级路径".to_string(),
        })
    }

    fn detect_trigger_value(hkey: windows::Win32::System::Registry::HKEY) -> Option<&'static str> {
        SHELL_NEW_TRIGGER_VALUES
            .iter()
            .copied()
            .find(|&val| reg_value_exists(hkey, Some(val)))
    }

    fn is_shell_new_hidden(hkey: windows::Win32::System::Registry::HKEY) -> bool {
        if query_reg_dword(hkey, Some("HideBasedOnVelocityId")) == Some(VELOCITY_HIDE_VALUE) {
            return true;
        }
        if let Ok(cfg) = open_reg_key(hkey, "Config", KEY_READ | KEY_WOW64_64KEY) {
            if reg_value_exists(cfg.0, Some("NoExtension")) {
                return false;
            }
            if query_reg_dword(cfg.0, Some("Hide")).is_some_and(|v| v != 0)
                || reg_value_exists(cfg.0, Some("Hidden"))
            {
                return true;
            }
        }
        false
    }

    fn lookup_prog_id_info(
        prog_id: &str,
        env: &SystemEnvProvider,
    ) -> (Option<String>, Option<PathBuf>, Option<i32>) {
        let mut friendly = None;
        let mut icon_path = None;
        let mut icon_index = None;

        for (hive, prefix) in [
            (RegistryHive::Hkcu, r"Software\Classes"),
            (RegistryHive::Hklm, r"SOFTWARE\Classes"),
        ] {
            let Some(root) = hkey_for_hive(hive) else {
                continue;
            };
            let base = format!(r"{prefix}\{prog_id}");
            if let Ok(g) = open_reg_key(root, &base, KEY_READ | KEY_WOW64_64KEY) {
                if friendly.is_none() {
                    friendly = query_reg_string(g.0, Some("FriendlyTypeName"))
                        .and_then(|s| resolve_indirect_string(&s))
                        .or_else(|| {
                            query_reg_string(g.0, None).and_then(|s| resolve_indirect_string(&s))
                        });
                }
            }
            if icon_path.is_none() {
                if let Ok(g) =
                    open_reg_key(root, &format!(r"{base}\DefaultIcon"), KEY_READ | KEY_WOW64_64KEY)
                {
                    if let Some((p, idx)) = query_reg_string(g.0, None)
                        .and_then(|s| parse_icon_location_with(&s, env))
                    {
                        icon_path = Some(p);
                        icon_index = idx;
                    }
                }
            }
            if icon_path.is_none() {
                if let Ok(g) = open_reg_key(
                    root,
                    &format!(r"{base}\shell\open\command"),
                    KEY_READ | KEY_WOW64_64KEY,
                ) {
                    if let Some(p) = query_reg_string(g.0, None)
                        .and_then(|cmd| extract_executable_from_command_with(&cmd, env))
                    {
                        icon_path = Some(p);
                    }
                }
            }
        }
        (friendly, icon_path, icon_index)
    }

    pub(crate) fn enumerate_shell_new_items() -> CoreResult<Vec<ShellNewItem>> {
        let env = SystemEnvProvider;
        let mut by_ext: BTreeMap<String, ShellNewItem> = BTreeMap::new();
        let mut all_exts: BTreeSet<String> = BTreeSet::new();

        for (hive, classes_prefix) in [
            (RegistryHive::Hkcu, r"Software\Classes"),
            (RegistryHive::Hklm, r"SOFTWARE\Classes"),
        ] {
            let Some(root) = hkey_for_hive(hive) else {
                continue;
            };
            let Ok(classes_guard) = open_reg_key(root, classes_prefix, KEY_READ | KEY_WOW64_64KEY)
            else {
                continue;
            };
            for ext_name in enum_reg_subkeys(classes_guard.0) {
                if ext_name.starts_with('.') && ext_name.len() >= 2 {
                    all_exts.insert(ext_name);
                }
            }
        }

        for ext_name in all_exts {
            let ext_key = ext_name.to_ascii_lowercase();
            if by_ext.contains_key(&ext_key) {
                continue;
            }

            let mut prog_ids: Vec<String> = Vec::new();
            fn push_unique_prog_id(prog_ids: &mut Vec<String>, pid: String) {
                let p = pid.trim().to_string();
                if !p.is_empty() && !prog_ids.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                    prog_ids.push(p);
                }
            }

            // Check Explorer FileExts `<ext>\UserChoice\ProgId`.
            if let Some(cu_root) = hkey_for_hive(RegistryHive::Hkcu) {
                let uc_key = format!(
                    r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{ext_name}\UserChoice"
                );
                if let Ok(uc) = open_reg_key(cu_root, &uc_key, KEY_READ | KEY_WOW64_64KEY) {
                    if let Some(pid) = query_reg_string(uc.0, Some("ProgId")) {
                        push_unique_prog_id(&mut prog_ids, pid);
                    }
                }
            }

            let mut candidates: Vec<(RegistryHive, String)> = Vec::new();
            for (hive, classes_prefix) in [
                (RegistryHive::Hkcu, r"Software\Classes"),
                (RegistryHive::Hklm, r"SOFTWARE\Classes"),
            ] {
                let Some(root) = hkey_for_hive(hive) else {
                    continue;
                };
                let ext_subkey = format!(r"{classes_prefix}\{ext_name}");
                let Ok(ext_guard) = open_reg_key(root, &ext_subkey, KEY_READ | KEY_WOW64_64KEY)
                else {
                    continue;
                };
                if let Some(def_pid) = query_reg_string(ext_guard.0, None) {
                    push_unique_prog_id(&mut prog_ids, def_pid);
                }
                let sub_children = enum_reg_subkeys(ext_guard.0);
                if let Ok(ow_guard) = open_reg_key(
                    root,
                    &format!(r"{ext_subkey}\OpenWithProgids"),
                    KEY_READ | KEY_WOW64_64KEY,
                ) {
                    for name in enum_reg_value_names(ow_guard.0) {
                        if !name.is_empty() {
                            push_unique_prog_id(&mut prog_ids, name);
                        }
                    }
                }
                for c in build_shell_new_candidates(hive, &ext_name, &sub_children, &prog_ids) {
                    if !candidates
                        .iter()
                        .any(|(eh, ea)| *eh == c.0 && ea.eq_ignore_ascii_case(&c.1))
                    {
                        candidates.push(c);
                    }
                }
            }

            let primary_prog_id = prog_ids.first().cloned();
            for (cand_hive, active_subkey) in candidates {
                let Some(cand_root) = hkey_for_hive(cand_hive) else {
                    continue;
                };
                let legacy_dash = legacy_third_party_dash_subkey(&active_subkey);
                // Do not let an empty leftover `ShellNew` shadow a valid legacy `-ShellNew`.
                let mut found: Option<(bool, String, &'static str, Option<String>)> = None;
                let probe_targets: Vec<(bool, String)> = match legacy_dash {
                    Some(ld) => vec![(true, active_subkey.clone()), (false, ld)],
                    None => vec![(true, active_subkey.clone())],
                };
                for (is_enabled, sub) in probe_targets {
                    let Ok(sn_guard) = open_reg_key(cand_root, &sub, KEY_READ | KEY_WOW64_64KEY)
                    else {
                        continue;
                    };
                    let Some(trigger) = detect_trigger_value(sn_guard.0) else {
                        continue;
                    };
                    if is_shell_new_hidden(sn_guard.0) {
                        continue;
                    }
                    let item_name_resolved = query_reg_string(sn_guard.0, Some("ItemName"))
                        .as_deref()
                        .and_then(resolve_indirect_string);
                    let found_legacy_subkey = if is_enabled {
                        String::new()
                    } else {
                        sub
                    };
                    found = Some((is_enabled, found_legacy_subkey, trigger, item_name_resolved));
                    break;
                }
                let Some((found_enabled, disabled_subkey, trigger, item_name_resolved)) = found
                else {
                    continue;
                };

                // Prefer ProgId extracted from `<ext>\<child>` or `<ProgId>` when present.
                let inferred_pid = active_subkey
                    .trim_matches('\\')
                    .split('\\')
                    .nth_back(1)
                    .filter(|s| !s.starts_with('.'))
                    .map(str::to_string)
                    .or_else(|| primary_prog_id.clone());

                let (mut prog_friendly, mut icon_path, mut icon_index) = inferred_pid
                    .as_deref()
                    .map(|pid| lookup_prog_id_info(pid, &env))
                    .unwrap_or((None, None, None));
                if prog_friendly.is_none() || icon_path.is_none() {
                    if let Some(ref pid0) = primary_prog_id {
                        let (f2, i2, x2) = lookup_prog_id_info(pid0, &env);
                        if prog_friendly.is_none() {
                            prog_friendly = f2;
                        }
                        if icon_path.is_none() {
                            icon_path = i2;
                            icon_index = x2;
                        }
                    }
                }

                let display_name = item_name_resolved
                    .or(prog_friendly)
                    .unwrap_or_else(|| {
                        if ext_key == ".contact" {
                            "联系人".to_string()
                        } else {
                            format!("{} 文件", ext_name.to_ascii_uppercase())
                        }
                    });

                let protected = is_protected_shell_new(&ext_name, inferred_pid.as_deref());
                by_ext.insert(
                    ext_key,
                    ShellNewItem {
                        id: format!("shell_new:{}", ext_name.to_ascii_lowercase()),
                        extension: ext_name,
                        prog_id: inferred_pid,
                        display_name,
                        icon_path,
                        icon_index,
                        enabled: found_enabled,
                        protected,
                        requires_admin: cand_hive == RegistryHive::Hklm,
                        hive: cand_hive,
                        active_subkey,
                        disabled_subkey,
                        trigger_kind: trigger.to_string(),
                    },
                );
                break;
            }
        }

        let mut items: Vec<ShellNewItem> = by_ext.into_values().collect();
        if let Ok(disabled_dir) = resolve_shell_new_disabled_dir() {
            merge_managed_disabled_snapshots(&mut items, &disabled_dir);
        } else {
            items.sort_by(|a, b| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
                    .then_with(|| {
                        a.extension
                            .to_ascii_lowercase()
                            .cmp(&b.extension.to_ascii_lowercase())
                    })
            });
        }
        Ok(items)
    }

    struct WindowsShellNewTxOps;

    fn shell_new_win32_msg(code: u32, fallback: &str) -> String {
        if matches!(code, 5 | 740) {
            "没有权限修改此新建菜单项，请以管理员身份运行后重试".to_string()
        } else {
            fallback.to_string()
        }
    }

    impl ShellNewTxOps for WindowsShellNewTxOps {
        fn key_exists(&self, hive: RegistryHive, subkey: &str) -> CoreResult<bool> {
            let root = hkey_for_hive(hive).ok_or_else(|| CoreError::ProtectedTarget {
                target: subkey.to_string(),
                reason: "不支持的注册表根键".to_string(),
            })?;
            match open_reg_key(root, subkey, KEY_READ | KEY_WOW64_64KEY) {
                Ok(_) => Ok(true),
                Err(code) if code == ERROR_FILE_NOT_FOUND.0 => Ok(false),
                Err(code) => Err(CoreError::Win32 {
                    api: "RegOpenKeyExW(shell_new_exists)",
                    code,
                    message: shell_new_win32_msg(code, "无法检查该新建菜单项，请稍后重试"),
                }),
            }
        }

        fn preflight_delete(&self, hive: RegistryHive, subkey: &str) -> CoreResult<()> {
            let root = hkey_for_hive(hive).ok_or_else(|| CoreError::ProtectedTarget {
                target: subkey.to_string(),
                reason: "不支持的注册表根键".to_string(),
            })?;
            let (parent, _) = split_parent_leaf(subkey)?;
            let _ = open_reg_key(root, subkey, KEY_READ | DELETE_RIGHT | KEY_WOW64_64KEY).map_err(
                |code| CoreError::Win32 {
                    api: "RegOpenKeyExW(shell_new_src)",
                    code,
                    message: shell_new_win32_msg(
                        code,
                        "没有权限修改此新建菜单项，请以管理员身份运行后重试",
                    ),
                },
            )?;
            let _ = open_reg_key(root, parent, KEY_READ | DELETE_RIGHT | KEY_WOW64_64KEY).map_err(
                |code| CoreError::Win32 {
                    api: "RegOpenKeyExW(shell_new_src_parent)",
                    code,
                    message: shell_new_win32_msg(
                        code,
                        "没有权限调整此新建菜单项，请以管理员身份运行后重试",
                    ),
                },
            )?;
            Ok(())
        }

        fn preflight_create(&self, hive: RegistryHive, subkey: &str) -> CoreResult<()> {
            let root = hkey_for_hive(hive).ok_or_else(|| CoreError::ProtectedTarget {
                target: subkey.to_string(),
                reason: "不支持的注册表根键".to_string(),
            })?;
            let (parent, _) = split_parent_leaf(subkey)?;
            let _ = open_reg_key(
                root,
                parent,
                KEY_READ | KEY_CREATE_SUB_KEY | KEY_SET_VALUE | KEY_WOW64_64KEY,
            )
            .map_err(|code| CoreError::Win32 {
                api: "RegOpenKeyExW(shell_new_dst_parent)",
                code,
                message: shell_new_win32_msg(
                    code,
                    "没有权限恢复此新建菜单项，请以管理员身份运行后重试",
                ),
            })?;
            Ok(())
        }

        fn snapshot_tree(&self, hive: RegistryHive, subkey: &str) -> CoreResult<RegKeySnapshot> {
            let root = hkey_for_hive(hive).ok_or_else(|| CoreError::ProtectedTarget {
                target: subkey.to_string(),
                reason: "不支持的注册表根键".to_string(),
            })?;
            let guard = open_reg_key(root, subkey, KEY_READ | KEY_WOW64_64KEY).map_err(|code| {
                CoreError::Win32 {
                    api: "RegOpenKeyExW(shell_new_read)",
                    code,
                    message: shell_new_win32_msg(code, "读取原新建菜单项失败，请稍后重试"),
                }
            })?;
            snapshot_reg_key_tree(guard.0, 4).map_err(|code| CoreError::Win32 {
                api: "snapshot_reg_key_tree(shell_new)",
                code,
                message: shell_new_win32_msg(code, "备份原新建菜单项失败，已中止切换"),
            })
        }

        fn write_tree_new(
            &self,
            hive: RegistryHive,
            subkey: &str,
            tree: &RegKeySnapshot,
        ) -> CoreResult<()> {
            let root = hkey_for_hive(hive).ok_or_else(|| CoreError::ProtectedTarget {
                target: subkey.to_string(),
                reason: "不支持的注册表根键".to_string(),
            })?;
            let (dst_parent, dst_leaf) = split_parent_leaf(subkey)?;
            let parent_guard = create_reg_key(
                root,
                dst_parent,
                KEY_READ | KEY_CREATE_SUB_KEY | KEY_SET_VALUE | KEY_WOW64_64KEY,
            )
            .map_err(|code| CoreError::Win32 {
                api: "RegCreateKeyExW(shell_new_parent)",
                code,
                message: shell_new_win32_msg(code, "打开新建菜单配置位置失败，请稍后重试"),
            })?;

            let created_new = match write_reg_key_tree_with_disposition(
                parent_guard.0,
                dst_leaf,
                tree,
                KEY_READ | KEY_CREATE_SUB_KEY | KEY_SET_VALUE | KEY_WOW64_64KEY,
            ) {
                Ok(c) => c,
                Err(err) => {
                    drop(parent_guard);
                    if err.created_new {
                        let _ = delete_reg_tree(root, Some(subkey));
                    }
                    return Err(CoreError::Win32 {
                        api: "write_reg_key_tree(shell_new)",
                        code: err.code,
                        message: shell_new_win32_msg(
                            err.code,
                            "写入新建菜单项失败，请稍后重试",
                        ),
                    });
                }
            };
            if !created_new {
                return Err(CoreError::Other(
                    "目标新建菜单项已被其他程序创建，已中止恢复以免覆盖".to_string(),
                ));
            }
            Ok(())
        }

        fn delete_tree(&self, hive: RegistryHive, subkey: &str) -> CoreResult<()> {
            let root = hkey_for_hive(hive).ok_or_else(|| CoreError::ProtectedTarget {
                target: subkey.to_string(),
                reason: "不支持的注册表根键".to_string(),
            })?;
            delete_reg_tree(root, Some(subkey)).map_err(|code| CoreError::Win32 {
                api: "RegDeleteTreeW(shell_new)",
                code,
                message: shell_new_win32_msg(code, "移除原新建菜单项失败，请稍后重试"),
            })
        }

        fn notify_shell_changed(&self) {
            notify_shell_assoc_changed();
        }
    }

    pub(crate) fn set_shell_new_enabled_win32(
        item: &ShellNewItem,
        enabled: bool,
    ) -> CoreResult<ShellNewItem> {
        let disabled_dir = resolve_shell_new_disabled_dir()?;
        apply_shell_new_toggle_tx(&WindowsShellNewTxOps, &disabled_dir, item, enabled)
    }
}

#[cfg(windows)]
pub(crate) use win_shell_new::{enumerate_shell_new_items, set_shell_new_enabled_win32};

#[cfg(not(windows))]
pub(crate) fn enumerate_shell_new_items() -> CoreResult<Vec<ShellNewItem>> {
    Ok(Vec::new())
}

#[cfg(not(windows))]
pub(crate) fn set_shell_new_enabled_win32(
    _item: &ShellNewItem,
    _enabled: bool,
) -> CoreResult<ShellNewItem> {
    Err(CoreError::UnsupportedPlatform("ShellNew context menu"))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::*;

    struct MockShellNewOps {
        trees: Mutex<HashMap<String, RegKeySnapshot>>,
        deny: bool,
        notified: Mutex<u32>,
    }

    impl ShellNewTxOps for MockShellNewOps {
        fn key_exists(&self, _hive: RegistryHive, subkey: &str) -> CoreResult<bool> {
            Ok(self
                .trees
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(subkey))
        }
        fn preflight_delete(&self, _hive: RegistryHive, _subkey: &str) -> CoreResult<()> {
            if self.deny {
                return Err(CoreError::Win32 {
                    api: "RegOpenKeyExW",
                    code: 5,
                    message: "Access is denied".to_string(),
                });
            }
            Ok(())
        }
        fn preflight_create(&self, _hive: RegistryHive, _subkey: &str) -> CoreResult<()> {
            if self.deny {
                return Err(CoreError::Win32 {
                    api: "RegOpenKeyExW",
                    code: 5,
                    message: "Access is denied".to_string(),
                });
            }
            Ok(())
        }
        fn snapshot_tree(&self, _hive: RegistryHive, subkey: &str) -> CoreResult<RegKeySnapshot> {
            self.trees
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(subkey)
                .cloned()
                .ok_or_else(|| CoreError::NotFound(subkey.to_string()))
        }
        fn write_tree_new(
            &self,
            _hive: RegistryHive,
            subkey: &str,
            tree: &RegKeySnapshot,
        ) -> CoreResult<()> {
            let mut map = self.trees.lock().unwrap_or_else(|e| e.into_inner());
            if map.contains_key(subkey) {
                return Err(CoreError::Other("key already exists".to_string()));
            }
            map.insert(subkey.to_string(), tree.clone());
            Ok(())
        }
        fn delete_tree(&self, _hive: RegistryHive, subkey: &str) -> CoreResult<()> {
            self.trees
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(subkey);
            Ok(())
        }
        fn notify_shell_changed(&self) {
            *self.notified.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        }
    }

    fn sample_shell_new_tree() -> RegKeySnapshot {
        RegKeySnapshot {
            values: vec![
                (Some("NullFile".to_string()), 1, vec![0, 0]),
                (
                    Some("ItemName".to_string()),
                    1,
                    "示例文档\0".encode_utf16().flat_map(u16::to_le_bytes).collect(),
                ),
                (Some("Flags".to_string()), 4, 7u32.to_le_bytes().to_vec()),
                (Some("Data".to_string()), 3, vec![0xDE, 0xAD, 0xBE, 0xEF]),
            ],
            subkeys: vec![(
                "Config".to_string(),
                RegKeySnapshot {
                    values: vec![(Some("NoExtension".to_string()), 4, 1u32.to_le_bytes().to_vec())],
                    subkeys: Vec::new(),
                },
            )],
        }
    }

    #[test]
    fn protects_folder_and_lnk_and_validates_allowlist() {
        assert!(is_protected_shell_new(".lnk", Some("lnkfile")));
        assert!(is_protected_shell_new("Folder", None));
        assert!(is_protected_shell_new(".custom", Some("Folder")));
        assert!(is_protected_shell_new(".custom", Some("lnkfile")));
        assert!(!is_protected_shell_new(".txt", Some("txtfile")));

        assert!(is_allowlisted_shell_new_subkey(
            r"SOFTWARE\Classes\.txt\ShellNew"
        ));
        assert!(is_allowlisted_shell_new_subkey(
            r"SOFTWARE\Classes\.md\DemoMdFile\ShellNew"
        ));
        assert!(!is_allowlisted_shell_new_subkey(
            r"SOFTWARE\Classes\.txt\ShellNew\Extra"
        ));
        assert!(!is_allowlisted_shell_new_subkey(
            r"SOFTWARE\Classes\..\ShellNew"
        ));
    }

    #[test]
    fn managed_snapshot_disable_list_reenable_roundtrip_never_creates_dash_key() {
        let tmp = tempfile::tempdir().unwrap();
        let disabled_dir = shell_new_disabled_dir(tmp.path());
        let active_key = r"Software\Classes\.demo\ShellNew".to_string();
        let orig_tree = sample_shell_new_tree();

        let protected = ShellNewItem {
            id: "shell_new:.lnk".to_string(),
            extension: ".lnk".to_string(),
            prog_id: Some("lnkfile".to_string()),
            display_name: "快捷方式".to_string(),
            icon_path: None,
            icon_index: None,
            enabled: true,
            protected: true,
            requires_admin: true,
            hive: RegistryHive::Hklm,
            active_subkey: r"SOFTWARE\Classes\.lnk\ShellNew".to_string(),
            disabled_subkey: String::new(),
            trigger_kind: "Command".to_string(),
        };
        let ops = MockShellNewOps {
            trees: Mutex::new(HashMap::from([(active_key.clone(), orig_tree.clone())])),
            deny: false,
            notified: Mutex::new(0),
        };
        assert!(matches!(
            apply_shell_new_toggle_tx(&ops, &disabled_dir, &protected, false),
            Err(CoreError::ProtectedTarget { .. })
        ));

        let demo = ShellNewItem {
            id: "shell_new:.demo".to_string(),
            extension: ".demo".to_string(),
            prog_id: Some("DemoFile".to_string()),
            display_name: "示例文档".to_string(),
            icon_path: None,
            icon_index: None,
            enabled: true,
            protected: false,
            requires_admin: false,
            hive: RegistryHive::Hkcu,
            active_subkey: active_key.clone(),
            disabled_subkey: String::new(),
            trigger_kind: "NullFile".to_string(),
        };

        // 1. Disable writes UTF-16LE .reg + JSON snapshot, removes active key, NEVER writes `-ShellNew`.
        let disabled = apply_shell_new_toggle_tx(&ops, &disabled_dir, &demo, false).unwrap();
        assert!(!disabled.enabled);
        assert!(disabled.disabled_subkey.is_empty());
        {
            let map = ops.trees.lock().unwrap_or_else(|e| e.into_inner());
            assert!(!map.contains_key(&active_key));
            assert!(!map
                .keys()
                .any(|k| k.to_ascii_lowercase().contains("-shellnew")));
        }
        let snap_path = snapshot_json_path(&disabled_dir, &demo.id);
        let reg_path = snapshot_reg_path(&disabled_dir, &demo.id);
        assert!(snap_path.is_file());
        assert!(reg_path.is_file());
        let reg_bytes = fs::read(&reg_path).unwrap();
        assert_eq!(&reg_bytes[..2], &[0xFF, 0xFE]);

        // 2. Listing merges disabled snapshot with `enabled: false`.
        let mut merged = Vec::new();
        merge_managed_disabled_snapshots(&mut merged, &disabled_dir);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].id, demo.id);
        assert!(!merged[0].enabled);

        // 3. Re-enable replays exact values, types, raw bytes, and subkeys, then removes JSON snapshot.
        let re_enabled = apply_shell_new_toggle_tx(&ops, &disabled_dir, &merged[0], true).unwrap();
        assert!(re_enabled.enabled);
        assert!(!snap_path.exists());
        let restored = ops
            .trees
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&active_key)
            .cloned()
            .unwrap();
        assert!(snapshots_match(&orig_tree, &restored));

        // 4. Permission denied propagates cleanly without creating snapshots.
        let ops_denied = MockShellNewOps {
            trees: Mutex::new(HashMap::from([(active_key.clone(), orig_tree)])),
            deny: true,
            notified: Mutex::new(0),
        };
        let err = match apply_shell_new_toggle_tx(&ops_denied, &disabled_dir, &demo, false) {
            Err(e) => e,
            Ok(_) => panic!("expected permission denied"),
        };
        assert_eq!(err.code(), "PERMISSION_DENIED");
        assert!(!snap_path.exists());
    }

    #[test]
    fn restores_legacy_third_party_dash_shell_new_one_time() {
        let tmp = tempfile::tempdir().unwrap();
        let disabled_dir = shell_new_disabled_dir(tmp.path());
        let active_key = r"Software\Classes\.old\ShellNew".to_string();
        let legacy_key = r"Software\Classes\.old\-ShellNew".to_string();
        let tree = sample_shell_new_tree();

        let ops = MockShellNewOps {
            trees: Mutex::new(HashMap::from([(legacy_key.clone(), tree.clone())])),
            deny: false,
            notified: Mutex::new(0),
        };
        let item = ShellNewItem {
            id: "shell_new:.old".to_string(),
            extension: ".old".to_string(),
            prog_id: None,
            display_name: "Legacy Entry".to_string(),
            icon_path: None,
            icon_index: None,
            enabled: false,
            protected: false,
            requires_admin: false,
            hive: RegistryHive::Hkcu,
            active_subkey: active_key.clone(),
            disabled_subkey: legacy_key.clone(),
            trigger_kind: "NullFile".to_string(),
        };

        let restored = apply_shell_new_toggle_tx(&ops, &disabled_dir, &item, true).unwrap();
        assert!(restored.enabled);
        assert!(restored.disabled_subkey.is_empty());
        let map = ops.trees.lock().unwrap_or_else(|e| e.into_inner());
        assert!(!map.contains_key(&legacy_key));
        assert!(snapshots_match(&tree, map.get(&active_key).unwrap()));
    }

    #[test]
    fn builds_nested_shell_new_candidates_and_updates_triggers() {
        assert!(!SHELL_NEW_TRIGGER_VALUES.contains(&"ItemName"));
        assert!(SHELL_NEW_TRIGGER_VALUES.contains(&"Directory"));

        let txt_cands = build_shell_new_candidates(
            RegistryHive::Hklm,
            ".txt",
            &["txtfilelegacy".to_string(), "ShellNew".to_string()],
            &["txtfile".to_string()],
        );
        assert!(txt_cands
            .iter()
            .any(|(h, a)| *h == RegistryHive::Hklm
                && a == r"SOFTWARE\Classes\.txt\txtfilelegacy\ShellNew"));
        assert!(txt_cands
            .iter()
            .any(|(h, a)| *h == RegistryHive::Hkcu && a == r"Software\Classes\txtfile\ShellNew"));

        let bmp_cands = build_shell_new_candidates(
            RegistryHive::Hklm,
            ".bmp",
            &["Paint.Picture".to_string()],
            &[],
        );
        assert!(bmp_cands
            .iter()
            .any(|(_, a)| a == r"SOFTWARE\Classes\.bmp\Paint.Picture\ShellNew"));
    }
}
