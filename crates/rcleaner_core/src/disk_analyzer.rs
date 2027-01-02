//! Dual-engine disk space analyzer combining a pure-Rust NTFS `$MFT` parser (with full
//! signed Data Runs decoding and sector-aligned reads) and a high-speed unprivileged
//! `FindFirstFileExW` + `rayon` fallback engine, plus atomic snapshot diffing.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::models::{format_utc_iso8601, serialize_path_lossy, unix_timestamp_secs, RiskTier};
use crate::progress::{CancelToken, NoopProgressReporter, ProgressEvent, ProgressReporter, ProgressStage};
use crate::safety::{
    has_disallowed_reparse_in_ancestor_chain, is_protected_ai_model_weight,
    is_protected_chat_database, normalize_windows_like_path, to_fs_path_for_long_io, SafetyContext,
    IO_REPARSE_TAG_WOF,
};
use crate::storage::atomic_write_bytes;

const NTFS_USA_STRIDE: usize = 512;
const MAX_NTFS_RECORD_OR_SECTOR_SIZE: usize = 65_536;
const MAX_MFT_PATH_DEPTH: usize = 512;
const NTFS_FILE_ATTR_REPARSE_POINT: u32 = 0x0000_0400;
const NTFS_FILE_ATTR_OFFLINE: u32 = 0x0000_1000;
const NTFS_FILE_ATTR_RECALL_ON_OPEN: u32 = 0x0004_0000;
const NTFS_FILE_ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
const NTFS_CLOUD_ATTR_MASK: u32 =
    NTFS_FILE_ATTR_OFFLINE | NTFS_FILE_ATTR_RECALL_ON_OPEN | NTFS_FILE_ATTR_RECALL_ON_DATA_ACCESS;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_CLOUD_BASE: u32 = 0x9000_001A;
const IO_REPARSE_TAG_CLOUD_VARIANT_MASK: u32 = 0xFFFF_0FFF;
const GIB: u64 = 1024 * 1024 * 1024;

/// Bounded min-heap retaining at most `limit` largest files without unbounded RAM growth.
/// Ties break deterministically by keeping the lexicographically smaller path.
struct TopFilesHeap {
    limit: usize,
    heap: BinaryHeap<Reverse<(u64, Reverse<PathBuf>)>>,
}

impl TopFilesHeap {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            heap: BinaryHeap::with_capacity(limit.min(1024)),
        }
    }

    fn push(&mut self, size_bytes: u64, path: PathBuf) {
        if self.limit == 0 {
            return;
        }
        if self.heap.len() < self.limit {
            self.heap.push(Reverse((size_bytes, Reverse(path))));
            return;
        }
        if let Some(Reverse((min_size, Reverse(worst_path)))) = self.heap.peek() {
            if size_bytes > *min_size || (size_bytes == *min_size && path < *worst_path) {
                let _ = self.heap.pop();
                self.heap.push(Reverse((size_bytes, Reverse(path))));
            }
        }
    }

    fn push_summary(&mut self, summary: DiskFileSummary) {
        self.push(summary.size_bytes, summary.path);
    }

    fn into_sorted_vec(self) -> Vec<DiskFileSummary> {
        let mut out: Vec<DiskFileSummary> = self
            .heap
            .into_iter()
            .map(|Reverse((size_bytes, Reverse(path)))| DiskFileSummary {
                path,
                size_bytes,
                file_category: default_top_file_category(),
                risk_tier: default_top_file_risk_tier(),
                deletable: false,
                protected_reason: None,
            })
            .collect();
        out.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes).then_with(|| a.path.cmp(&b.path)));
        out
    }
}

/// Snapshot schema version for serialized `DiskSnapshot` JSON documents.
pub const DISK_SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Real local drive metadata returned by `list_local_drives`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalDriveInfo {
    pub root_path: String,
    pub volume_label: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub used_percent: f32,
    pub is_ntfs: bool,
    pub is_fixed: bool,
}

/// Enumerates ready local fixed and accessible removable drives without failing on unready media.
#[cfg(windows)]
pub fn list_local_drives() -> CoreResult<Vec<LocalDriveInfo>> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;

    // SAFETY: `GetLogicalDrives` takes no pointers and returns a 26-bit mask.
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for i in 0..26u8 {
        if (mask & (1u32 << i)) == 0 {
            continue;
        }
        let letter = (b'A' + i) as char;
        let root_path = format!("{letter}:\\");
        let root_w: Vec<u16> = root_path.encode_utf16().chain(std::iter::once(0)).collect();
        let dtype = unsafe { GetDriveTypeW(PCWSTR(root_w.as_ptr())) };
        if dtype != DRIVE_FIXED && dtype != DRIVE_REMOVABLE {
            continue;
        }

        let mut free_avail = 0u64;
        let mut total_bytes = 0u64;
        let mut total_free = 0u64;
        if unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(root_w.as_ptr()),
                Some(&mut free_avail),
                Some(&mut total_bytes),
                Some(&mut total_free),
            )
        }
        .is_err()
            || total_bytes == 0
        {
            continue;
        }

        let mut label_buf = [0u16; 128];
        let mut fs_buf = [0u16; 64];
        let _ = unsafe {
            GetVolumeInformationW(
                PCWSTR(root_w.as_ptr()),
                Some(&mut label_buf),
                None,
                None,
                None,
                Some(&mut fs_buf),
            )
        };
        let label_len = label_buf
            .iter()
            .position(|&u| u == 0)
            .unwrap_or(label_buf.len());
        let fs_len = fs_buf.iter().position(|&u| u == 0).unwrap_or(fs_buf.len());
        let volume_label = String::from_utf16_lossy(&label_buf[..label_len]);
        let file_system = String::from_utf16_lossy(&fs_buf[..fs_len]);
        let used_bytes = total_bytes.saturating_sub(total_free);
        let used_percent = ((used_bytes as f64 / total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32;
        drives.push(LocalDriveInfo {
            root_path,
            volume_label,
            is_ntfs: file_system.eq_ignore_ascii_case("NTFS"),
            file_system,
            total_bytes,
            free_bytes: total_free,
            used_bytes,
            used_percent,
            is_fixed: dtype == DRIVE_FIXED,
        });
    }

    drives.sort_by(|a, b| {
        b.is_fixed
            .cmp(&a.is_fixed)
            .then_with(|| a.root_path.cmp(&b.root_path))
    });
    Ok(drives)
}

#[cfg(not(windows))]
pub fn list_local_drives() -> CoreResult<Vec<LocalDriveInfo>> {
    Ok(Vec::new())
}

/// Single child node returned by `DiskTreeSession::get_children`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskTreeNode {
    #[serde(serialize_with = "serialize_path_lossy")]
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub total_bytes: u64,
    pub self_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub share_percent: f32,
    pub has_children: bool,
    pub is_protected: bool,
}

/// Paginated drill-down slice returned by `DiskTreeSession::get_children`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskTreeChildrenPage {
    pub current_path: String,
    pub parent_path: Option<String>,
    /// `(label, full_path)` entries ordered from scan root down to `current_path`.
    pub breadcrumbs: Vec<(String, String)>,
    pub total_children: usize,
    pub nodes: Vec<DiskTreeNode>,
}

#[derive(Debug, Clone)]
struct DirTreeRecord {
    path: PathBuf,
    total_bytes: u64,
    self_bytes: u64,
    file_count: u64,
    dir_count: u64,
    child_dirs: Vec<String>,
    direct_files: Vec<(String, u64)>,
}

/// Thread-safe in-memory directory tree built alongside a disk scan for instant drill-down.
#[derive(Debug, Clone)]
pub struct DiskTreeSession {
    root_path: PathBuf,
    root_key: String,
    nodes: HashMap<String, DirTreeRecord>,
    safety: SafetyContext,
}

fn tree_path_key(path: &Path) -> String {
    normalize_windows_like_path(&path.to_string_lossy()).to_ascii_lowercase()
}

fn display_node_name(path: &Path) -> String {
    if let Some(name) = path.file_name().filter(|n| !n.is_empty()) {
        name.to_string_lossy().into_owned()
    } else {
        path.to_string_lossy().into_owned()
    }
}

impl DiskTreeSession {
    #[cfg(test)]
    fn from_scan(
        root_path: PathBuf,
        dir_nodes: &HashMap<PathBuf, DiskNodeSummary>,
        direct_files_by_dir: HashMap<PathBuf, Vec<(String, u64)>>,
    ) -> Self {
        let cancel = CancelToken::new();
        Self::from_scan_with_cancel(root_path, dir_nodes, direct_files_by_dir, &cancel)
            .unwrap_or_else(|_| Self {
                root_path: PathBuf::new(),
                root_key: String::new(),
                nodes: HashMap::new(),
                safety: SafetyContext::from_system(),
            })
    }

    fn from_scan_with_cancel(
        root_path: PathBuf,
        dir_nodes: &HashMap<PathBuf, DiskNodeSummary>,
        mut direct_files_by_dir: HashMap<PathBuf, Vec<(String, u64)>>,
        cancel: &CancelToken,
    ) -> CoreResult<Self> {
        let root_norm = PathBuf::from(normalize_windows_like_path(&root_path.to_string_lossy()));
        let root_key = tree_path_key(&root_norm);
        let mut nodes: HashMap<String, DirTreeRecord> = HashMap::with_capacity(dir_nodes.len() + 1);

        for (idx, summary) in dir_nodes.values().enumerate() {
            if idx.is_multiple_of(512) {
                cancel.check()?;
            }
            let norm_p = PathBuf::from(normalize_windows_like_path(&summary.path.to_string_lossy()));
            let key = tree_path_key(&norm_p);
            let files = direct_files_by_dir.remove(&summary.path).unwrap_or_default();
            if let Some(existing) = nodes.get_mut(&key) {
                existing.total_bytes = existing.total_bytes.saturating_add(summary.total_bytes);
                existing.self_bytes = existing.self_bytes.saturating_add(summary.own_file_bytes);
                existing.file_count = existing.file_count.saturating_add(summary.file_count);
                existing.dir_count = existing.dir_count.saturating_add(summary.dir_count);
                existing.direct_files.extend(files);
            } else {
                nodes.insert(
                    key,
                    DirTreeRecord {
                        path: norm_p,
                        total_bytes: summary.total_bytes,
                        self_bytes: summary.own_file_bytes,
                        file_count: summary.file_count,
                        dir_count: summary.dir_count,
                        child_dirs: Vec::new(),
                        direct_files: files,
                    },
                );
            }
        }

        // Attach any directories that only appeared in `direct_files_by_dir`.
        for (idx, (dir_p, files)) in direct_files_by_dir.into_iter().enumerate() {
            if idx.is_multiple_of(512) {
                cancel.check()?;
            }
            let norm_p = PathBuf::from(normalize_windows_like_path(&dir_p.to_string_lossy()));
            let key = tree_path_key(&norm_p);
            let batch_bytes: u64 = files
                .iter()
                .fold(0u64, |acc, (_, s)| acc.saturating_add(*s));
            let batch_count = files.len() as u64;
            if let Some(existing) = nodes.get_mut(&key) {
                existing.direct_files.extend(files);
            } else {
                nodes.insert(
                    key,
                    DirTreeRecord {
                        path: norm_p,
                        total_bytes: batch_bytes,
                        self_bytes: batch_bytes,
                        file_count: batch_count,
                        dir_count: 0,
                        child_dirs: Vec::new(),
                        direct_files: files,
                    },
                );
            }
        }

        nodes.entry(root_key.clone()).or_insert_with(|| DirTreeRecord {
            path: root_norm.clone(),
            total_bytes: 0,
            self_bytes: 0,
            file_count: 0,
            dir_count: 0,
            child_dirs: Vec::new(),
            direct_files: Vec::new(),
        });

        let all_keys: Vec<(String, PathBuf)> = nodes
            .iter()
            .map(|(k, v)| (k.clone(), v.path.clone()))
            .collect();
        let mut child_sets: HashMap<String, HashSet<String>> = HashMap::new();
        for (idx, (child_key, child_path)) in all_keys.into_iter().enumerate() {
            if idx.is_multiple_of(512) {
                cancel.check()?;
            }
            if child_key == root_key {
                continue;
            }
            if let Some(parent) = child_path.parent() {
                let pkey = tree_path_key(parent);
                if pkey != child_key && nodes.contains_key(&pkey) {
                    child_sets.entry(pkey).or_default().insert(child_key);
                }
            }
        }
        for (pkey, set) in child_sets {
            if let Some(parent_rec) = nodes.get_mut(&pkey) {
                parent_rec.child_dirs = set.into_iter().collect();
            }
        }

        Ok(Self {
            root_path: root_norm,
            root_key,
            nodes,
            safety: SafetyContext::from_system(),
        })
    }

    /// Returns the root path associated with this in-memory session.
    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    /// Returns paginated direct child directories and files ordered by `total_bytes` descending.
    /// `limit == 0` returns all remaining children after `offset`.
    pub fn get_children(
        &self,
        dir_path: &str,
        offset: usize,
        limit: usize,
    ) -> CoreResult<DiskTreeChildrenPage> {
        let target_key = if dir_path.trim().is_empty() {
            self.root_key.clone()
        } else {
            tree_path_key(Path::new(dir_path))
        };
        let cur = self.nodes.get(&target_key).ok_or_else(|| {
            CoreError::NotFound("该目录不在当前扫描结果中".to_string())
        })?;

        let parent_path = if target_key == self.root_key {
            None
        } else {
            cur.path.parent().and_then(|p| {
                let pk = tree_path_key(p);
                self.nodes
                    .contains_key(&pk)
                    .then(|| p.to_string_lossy().into_owned())
            })
        };

        let mut crumbs = Vec::new();
        let mut cursor = Some(cur.path.as_path());
        while let Some(p) = cursor {
            let pk = tree_path_key(p);
            crumbs.push((display_node_name(p), p.to_string_lossy().into_owned()));
            if pk == self.root_key {
                break;
            }
            cursor = p.parent();
        }
        crumbs.reverse();

        let denom = cur.total_bytes.max(1) as f64;
        let mut children: Vec<DiskTreeNode> =
            Vec::with_capacity(cur.child_dirs.len() + cur.direct_files.len());

        for ck in &cur.child_dirs {
            if let Some(child) = self.nodes.get(ck) {
                let share = ((child.total_bytes as f64 / denom) * 100.0).clamp(0.0, 100.0) as f32;
                children.push(DiskTreeNode {
                    path: child.path.clone(),
                    name: display_node_name(&child.path),
                    is_dir: true,
                    total_bytes: child.total_bytes,
                    self_bytes: child.self_bytes,
                    file_count: child.file_count,
                    dir_count: child.dir_count,
                    share_percent: share,
                    has_children: !child.child_dirs.is_empty() || !child.direct_files.is_empty(),
                    is_protected: self.safety.is_protected_path(&child.path),
                });
            }
        }

        for (fname, fsize) in &cur.direct_files {
            let full = cur.path.join(fname);
            let share = ((*fsize as f64 / denom) * 100.0).clamp(0.0, 100.0) as f32;
            children.push(DiskTreeNode {
                is_protected: self.safety.is_protected_path(&full),
                path: full,
                name: fname.clone(),
                is_dir: false,
                total_bytes: *fsize,
                self_bytes: *fsize,
                file_count: 1,
                dir_count: 0,
                share_percent: share,
                has_children: false,
            });
        }

        children.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| b.is_dir.cmp(&a.is_dir))
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });

        let total_children = children.len();
        let sliced = if offset >= total_children {
            Vec::new()
        } else if limit == 0 {
            children.into_iter().skip(offset).collect()
        } else {
            children.into_iter().skip(offset).take(limit).collect()
        };

        Ok(DiskTreeChildrenPage {
            current_path: cur.path.to_string_lossy().into_owned(),
            parent_path,
            breadcrumbs: crumbs,
            total_children,
            nodes: sliced,
        })
    }
}

/// Execution engine selected for a disk scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskScanEngineKind {
    NtfsMft,
    FastParallelWalk,
}

/// Configuration options controlling disk analysis, bounds, and snapshot generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskScanOptions {
    pub root: PathBuf,
    pub prefer_mft: bool,
    pub top_dirs: usize,
    pub top_files: usize,
    pub snapshot_depth: usize,
    pub max_depth: Option<usize>,
    pub max_entries: Option<usize>,
}

impl DiskScanOptions {
    pub fn for_root(root: PathBuf) -> Self {
        Self {
            root,
            prefer_mft: true,
            top_dirs: 20,
            top_files: 50,
            snapshot_depth: 3,
            max_depth: None,
            max_entries: None,
        }
    }
}

/// Directory size summary node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskNodeSummary {
    #[serde(serialize_with = "serialize_path_lossy")]
    pub path: PathBuf,
    pub own_file_bytes: u64,
    pub total_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
}

fn default_top_file_category() -> String {
    "普通文件".to_string()
}

fn default_top_file_risk_tier() -> RiskTier {
    RiskTier::Caution
}

/// Largest-file summary entry with read-only source category and controlled deletability metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskFileSummary {
    #[serde(serialize_with = "serialize_path_lossy")]
    pub path: PathBuf,
    pub size_bytes: u64,
    #[serde(default = "default_top_file_category")]
    pub file_category: String,
    #[serde(default = "default_top_file_risk_tier")]
    pub risk_tier: RiskTier,
    #[serde(default)]
    pub deletable: bool,
    #[serde(default)]
    pub protected_reason: Option<String>,
}

/// Convenience alias for `DiskFileSummary` used in top-large-file views.
pub type DiskFileEntry = DiskFileSummary;

fn classify_file_category(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "exe" | "msi" | "msix" | "msixbundle" | "appx" | "appxbundle" | "msp" | "cab" => "安装包",
        "zip" | "7z" | "rar" | "tar" | "gz" | "xz" | "bz2" | "zst" | "tgz" => "压缩包",
        "mp4" | "mkv" | "avi" | "mov" | "wmv" | "flv" | "webm" | "m4v" | "ts" | "rmvb" => {
            "视频媒体"
        }
        "iso" | "img" | "vhd" | "vhdx" | "vmdk" | "qcow2" | "wim" | "esd" | "dmg" => "磁盘镜像",
        "dmp" | "mdmp" | "hdmp" => "崩溃转储",
        "bak" | "old" | "backup" | "gho" | "tib" | "bkp" => "备份文件",
        "log" | "etl" | "evtx" | "tmp" | "temp" | "cache" => "日志缓存",
        _ => "普通文件",
    }
}

fn is_system_core_top_file(path: &Path, safety: &SafetyContext) -> bool {
    if safety.is_allowlisted_system_cache_path(path) {
        return false;
    }
    let norm = normalize_windows_like_path(&path.to_string_lossy()).to_ascii_lowercase();
    let bytes = norm.as_bytes();
    let rest = if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        &norm[2..]
    } else {
        return false;
    };
    const ROOT_OS_FILES: &[&str] = &[
        "\\hiberfil.sys",
        "\\pagefile.sys",
        "\\swapfile.sys",
        "\\dumpstack.log",
        "\\dumpstack.log.tmp",
        "\\bootmgr",
        "\\bootnxt",
    ];
    if ROOT_OS_FILES.contains(&rest) {
        return true;
    }
    const SYSTEM_CORE_TREES: &[&str] = &[
        "\\windows",
        "\\program files",
        "\\program files (x86)",
        "\\programdata\\package cache",
        "\\system volume information",
        "\\$recycle.bin",
        "\\$extend",
        "\\recovery",
        "\\boot",
        "\\efi",
    ];
    SYSTEM_CORE_TREES.iter().any(|prefix| {
        rest == *prefix
            || rest
                .strip_prefix(prefix)
                .is_some_and(|tail| tail.starts_with('\\'))
    })
}

/// Classifies a top-large-file entry strictly read-only into `(file_category, risk_tier, deletable, protected_reason)`.
pub fn classify_top_file_entry(
    path: &Path,
    _size_bytes: u64,
    safety: &SafetyContext,
) -> (String, RiskTier, bool, Option<String>) {
    let category = classify_file_category(path).to_string();
    let risk_tier = RiskTier::Caution;

    if is_protected_chat_database(path) {
        return (
            category,
            risk_tier,
            false,
            Some("受保护的聊天数据库".to_string()),
        );
    }
    if is_protected_ai_model_weight(path) {
        return (
            category,
            risk_tier,
            false,
            Some("本地 AI 模型权重".to_string()),
        );
    }
    if is_system_core_top_file(path, safety) {
        return (category, risk_tier, false, Some("系统核心目录".to_string()));
    }
    if let Err(err) = safety.validate_deletable_target(path) {
        let reason = match err {
            CoreError::ProtectedTarget { .. } => "受保护的系统或用户目录",
            _ => "路径不符合安全删除规范",
        };
        return (category, risk_tier, false, Some(reason.to_string()));
    }

    let fs_path = to_fs_path_for_long_io(path);
    match fs::symlink_metadata(&fs_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return (
                    category,
                    risk_tier,
                    false,
                    Some("快捷链接或特殊系统映射".to_string()),
                );
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                let attrs = meta.file_attributes();
                if (attrs & NTFS_CLOUD_ATTR_MASK) != 0 {
                    return (category, risk_tier, false, Some("云端未下载文件".to_string()));
                }
            }
            if has_disallowed_reparse_in_ancestor_chain(path).unwrap_or(true) {
                return (
                    category,
                    risk_tier,
                    false,
                    Some("快捷链接或特殊系统映射".to_string()),
                );
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (
                category,
                risk_tier,
                false,
                Some("文件已不存在".to_string()),
            );
        }
        Err(_) => {
            return (
                category,
                risk_tier,
                false,
                Some("无法验证文件属性".to_string()),
            );
        }
    }

    (category, risk_tier, true, None)
}

/// Persisted snapshot of directory sizes for temporal disk usage diffing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSnapshot {
    pub schema_version: u32,
    pub volume_root: String,
    pub captured_at_unix_secs: u64,
    pub captured_at_utc: String,
    pub total_bytes: u64,
    pub dir_sizes: BTreeMap<String, u64>,
}

/// Structured classification explaining why disk analysis fell back from NTFS `$MFT`
/// to unprivileged `FastParallelWalk`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskFallbackKind {
    PermissionDenied,
    NotNtfs,
    Subdirectory,
    MftCrossCheck,
    MftError,
}

/// Aggregated result returned by `analyze_disk_with_progress`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskScanReport {
    #[serde(serialize_with = "serialize_path_lossy")]
    pub root: PathBuf,
    pub engine: DiskScanEngineKind,
    pub fallback_reason: Option<String>,
    #[serde(default)]
    pub fallback_kind: Option<DiskFallbackKind>,
    pub truncated: bool,
    pub elapsed_ms: u64,
    pub total_bytes: u64,
    pub total_files: u64,
    pub total_dirs: u64,
    pub top_dirs: Vec<DiskNodeSummary>,
    pub top_files: Vec<DiskFileSummary>,
    pub snapshot: DiskSnapshot,
}

/// Single directory delta record produced by `diff_disk_snapshots`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskDiffEntry {
    pub path: String,
    pub old_bytes: u64,
    pub new_bytes: u64,
    pub delta_bytes: i64,
}

/// Comparison report between two `DiskSnapshot` captures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskDiffReport {
    pub net_delta_bytes: i64,
    pub top_grown: Vec<DiskDiffEntry>,
    pub top_shrunk: Vec<DiskDiffEntry>,
    pub added_dirs: Vec<DiskDiffEntry>,
    pub removed_dirs: Vec<DiskDiffEntry>,
}

// ---------------------------------------------------------------------------
// Pure-Rust NTFS `$MFT` Parser (Data Runs, USA Fixup, $FILE_NAME, $DATA)
// ---------------------------------------------------------------------------

/// Decoded NTFS non-resident Data Run extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataRun {
    Allocated { start_lcn: u64, cluster_count: u64 },
    Sparse { cluster_count: u64 },
}

/// Decodes NTFS non-resident Data Runs strictly following the little-endian format:
/// - low nibble of header byte = unsigned cluster length byte count;
/// - high nibble of header byte = signed two's-complement relative LCN offset byte count;
/// - offset byte count == 0 denotes a `Sparse` run.
pub fn decode_data_runs(bytes: &[u8]) -> CoreResult<Vec<DataRun>> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut current_lcn: i128 = 0;

    while pos < bytes.len() {
        let header = bytes[pos];
        pos += 1;
        if header == 0 {
            break;
        }
        let len_size = (header & 0x0F) as usize;
        let off_size = ((header >> 4) & 0x0F) as usize;
        if len_size == 0 || len_size > 8 || off_size > 8 {
            return Err(CoreError::Other(format!(
                "invalid NTFS data run header 0x{header:02X}"
            )));
        }
        if pos + len_size + off_size > bytes.len() {
            return Err(CoreError::Other(
                "truncated NTFS data run stream".to_string(),
            ));
        }

        let mut cluster_count = 0u64;
        for i in 0..len_size {
            cluster_count |= u64::from(bytes[pos + i]) << (i * 8);
        }
        pos += len_size;

        if off_size == 0 {
            runs.push(DataRun::Sparse { cluster_count });
            continue;
        }

        // Sign-extend little-endian two's-complement relative LCN delta.
        let mut raw_delta: u64 = 0;
        for i in 0..off_size {
            raw_delta |= u64::from(bytes[pos + i]) << (i * 8);
        }
        pos += off_size;

        let sign_bit = 1u64 << (off_size * 8 - 1);
        let delta: i128 = if (raw_delta & sign_bit) != 0 && off_size < 8 {
            let mask = (!0u64) << (off_size * 8);
            (raw_delta | mask) as i64 as i128
        } else {
            raw_delta as i64 as i128
        };

        current_lcn = current_lcn.checked_add(delta).ok_or_else(|| {
            CoreError::Other("NTFS data run LCN overflow".to_string())
        })?;
        if current_lcn < 0 || current_lcn > i128::from(u64::MAX) {
            return Err(CoreError::Other(format!(
                "NTFS data run resolved out-of-range LCN {current_lcn}"
            )));
        }
        runs.push(DataRun::Allocated {
            start_lcn: current_lcn as u64,
            cluster_count,
        });
    }

    Ok(runs)
}

/// Parsed fields extracted from a single NTFS `FILE` record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedMftRecord {
    pub record_index: u64,
    pub sequence_number: u16,
    pub parent_ref: u64,
    pub parent_sequence: u16,
    pub name: String,
    pub is_directory: bool,
    pub data_size: u64,
    pub allocated_size: u64,
    pub has_attribute_list: bool,
    pub data_runs: Vec<DataRun>,
    pub base_record_ref: Option<u64>,
    pub base_sequence: u16,
    pub is_cloud_placeholder: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct MftScanDiagnostics {
    orphan_dropped_bytes: u64,
}

fn mft_sequence_matches(expected: u16, actual: u16) -> bool {
    expected == 0 || actual == 0 || expected == actual
}

/// Parses a single raw NTFS `FILE` record with fixed 512-byte USA fixup validation,
/// NTFS 3.0+ 42-byte header support, sequence tracking, base/extension record tracking,
/// `$STANDARD_INFORMATION` cloud attribute detection, and Record-0-only `data_runs` decoding.
pub fn parse_mft_file_record(
    record_index: u64,
    raw: &[u8],
    bytes_per_sector: usize,
) -> CoreResult<Option<ParsedMftRecord>> {
    let mut scratch = Vec::with_capacity(raw.len());
    parse_mft_file_record_with_scratch(record_index, raw, bytes_per_sector, &mut scratch)
}

fn parse_mft_file_record_with_scratch(
    record_index: u64,
    raw: &[u8],
    _bytes_per_sector: usize,
    scratch: &mut Vec<u8>,
) -> CoreResult<Option<ParsedMftRecord>> {
    if raw.len() < NTFS_USA_STRIDE
        || raw.len() > MAX_NTFS_RECORD_OR_SECTOR_SIZE
        || !raw.len().is_multiple_of(NTFS_USA_STRIDE)
    {
        return Ok(None);
    }
    if &raw[0..4] != b"FILE" {
        return Ok(None);
    }

    let sequence_number = u16::from_le_bytes([raw[16], raw[17]]);
    let flags = u16::from_le_bytes([raw[22], raw[23]]);
    // Bit 0 = in use; Bit 1 = directory.
    if (flags & 0x01) == 0 {
        return Ok(None);
    }
    let is_directory = (flags & 0x02) != 0;

    let usa_offset = u16::from_le_bytes([raw[4], raw[5]]) as usize;
    let usa_count = u16::from_le_bytes([raw[6], raw[7]]) as usize;
    let first_attr_offset = u16::from_le_bytes([raw[20], raw[21]]) as usize;
    let bytes_in_use = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]) as usize;
    let valid_len = bytes_in_use.min(raw.len());

    let stride_count = raw.len() / NTFS_USA_STRIDE;
    let usa_end = usa_count
        .checked_mul(2)
        .and_then(|n| usa_offset.checked_add(n))
        .ok_or_else(|| CoreError::Other(format!("USA header overflow in MFT record {record_index}")))?;
    if usa_offset < 42
        || !usa_offset.is_multiple_of(2)
        || usa_count < 2
        || usa_end > raw.len()
        || usa_end > first_attr_offset
        || usa_count - 1 < stride_count
    {
        return Err(CoreError::Other(format!(
            "invalid USA header in MFT record {record_index}"
        )));
    }
    if first_attr_offset < 42 || first_attr_offset > valid_len {
        return Err(CoreError::Other(format!(
            "invalid first attribute offset in MFT record {record_index}"
        )));
    }

    // Bytes 32..40 hold Base File Record reference (low 48 bits = record index, high 16 bits = sequence).
    let base_raw = u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ]);
    let base_idx = base_raw & 0x0000_FFFF_FFFF_FFFF;
    let base_record_ref = (base_raw != 0 && base_idx != record_index).then_some(base_idx);
    let base_sequence = if base_record_ref.is_some() {
        (base_raw >> 48) as u16
    } else {
        0
    };

    // Apply Update Sequence Array (USA) fixup in a reusable scratch buffer BEFORE slicing `valid_len`.
    scratch.clear();
    scratch.extend_from_slice(raw);
    let usn = [raw[usa_offset], raw[usa_offset + 1]];
    for i in 0..stride_count {
        let sector_end = (i + 1) * NTFS_USA_STRIDE;
        let tail = [scratch[sector_end - 2], scratch[sector_end - 1]];
        if tail != usn {
            return Err(CoreError::Other(format!(
                "USA fixup mismatch in MFT record {record_index} stride {i}"
            )));
        }
        let repl_pos = usa_offset + 2 + i * 2;
        scratch[sector_end - 2] = raw[repl_pos];
        scratch[sector_end - 1] = raw[repl_pos + 1];
    }
    let buf = &scratch[..valid_len];

    let mut offset = first_attr_offset;
    let mut best_name: Option<(u8, u64, u16, String)> = None;
    let mut data_size = 0u64;
    let mut allocated_size = 0u64;
    let mut has_attribute_list = false;
    let mut data_runs = Vec::new();
    let mut has_cloud_attr = false;

    while let Some(header_end) = offset.checked_add(8) {
        if header_end > buf.len() {
            break;
        }
        let attr_type =
            u32::from_le_bytes([buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3]]);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len =
            u32::from_le_bytes([buf[offset + 4], buf[offset + 5], buf[offset + 6], buf[offset + 7]])
                as usize;
        let Some(attr_end) = offset.checked_add(attr_len) else {
            break;
        };
        if attr_len < 16 || attr_end > buf.len() {
            break;
        }
        let attr = &buf[offset..attr_end];
        let non_resident = attr[8];
        let name_len = attr[9] as usize;

        match attr_type {
            0x10 if non_resident == 0 && attr.len() >= 24 => {
                let content_len =
                    u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
                let content_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
                if let Some(content_end) = content_off.checked_add(content_len) {
                    if content_end <= attr.len() && content_len >= 36 {
                        let si_data = &attr[content_off..content_end];
                        let file_attrs =
                            u32::from_le_bytes([si_data[32], si_data[33], si_data[34], si_data[35]]);
                        if (file_attrs & NTFS_CLOUD_ATTR_MASK) != 0 {
                            has_cloud_attr = true;
                        }
                    }
                }
            }
            0x20 => {
                has_attribute_list = true;
            }
            0x30 if non_resident == 0 && attr.len() >= 24 => {
                let content_len =
                    u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
                let content_off = u16::from_le_bytes([attr[20], attr[21]]) as usize;
                if let Some(content_end) = content_off.checked_add(content_len) {
                    if content_end <= attr.len() && content_len >= 66 {
                        let fn_data = &attr[content_off..content_end];
                        let parent_raw = u64::from_le_bytes([
                            fn_data[0], fn_data[1], fn_data[2], fn_data[3], fn_data[4], fn_data[5],
                            fn_data[6], fn_data[7],
                        ]);
                        // Lower 48 bits hold parent MFT record index; upper 16 bits hold parent sequence.
                        let parent_ref = parent_raw & 0x0000_FFFF_FFFF_FFFF;
                        let parent_sequence = (parent_raw >> 48) as u16;
                        let file_name_len = fn_data[64] as usize;
                        let namespace = fn_data[65];
                        if let Some(name_end) =
                            file_name_len.checked_mul(2).and_then(|n| 66usize.checked_add(n))
                        {
                            if name_end <= fn_data.len() {
                                let units: Vec<u16> = fn_data[66..name_end]
                                    .as_chunks::<2>()
                                    .0
                                    .iter()
                                    .map(|c| u16::from_le_bytes(*c))
                                    .collect();
                                let decoded = String::from_utf16_lossy(&units);
                                let prio = namespace_priority(namespace);
                                let replace = best_name
                                    .as_ref()
                                    .map(|(old_p, _, _, _)| prio > *old_p)
                                    .unwrap_or(true);
                                if replace {
                                    best_name = Some((prio, parent_ref, parent_sequence, decoded));
                                }
                            }
                        }
                    }
                }
            }
            0x80 if name_len == 0 => {
                if non_resident == 0 && attr.len() >= 24 {
                    let content_len =
                        u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as u64;
                    data_size = data_size.max(content_len);
                    allocated_size = allocated_size.max(content_len);
                } else if non_resident == 1 && attr.len() >= 64 {
                    let lowest_vcn = u64::from_le_bytes([
                        attr[16], attr[17], attr[18], attr[19], attr[20], attr[21], attr[22],
                        attr[23],
                    ]);
                    let run_offset = u16::from_le_bytes([attr[32], attr[33]]) as usize;
                    if lowest_vcn == 0 {
                        let alloc = u64::from_le_bytes([
                            attr[40], attr[41], attr[42], attr[43], attr[44], attr[45], attr[46],
                            attr[47],
                        ]);
                        let real = u64::from_le_bytes([
                            attr[48], attr[49], attr[50], attr[51], attr[52], attr[53], attr[54],
                            attr[55],
                        ]);
                        data_size = data_size.max(real);
                        allocated_size = allocated_size.max(alloc);
                    }
                    // Only Record 0 (`$MFT`) needs decoded cluster Data Runs; skipping other records
                    // cuts heap usage dramatically and prevents malformed runs from dropping files.
                    if record_index == 0 {
                        if run_offset < 64 || run_offset >= attr.len() {
                            return Err(CoreError::Other(format!(
                                "invalid data run offset {run_offset} in MFT Record 0"
                            )));
                        }
                        let runs = decode_data_runs(&attr[run_offset..])?;
                        data_runs.extend(runs);
                    }
                }
            }
            _ => {}
        }

        offset = attr_end;
    }

    // Only treat files with cloud attributes AND zero allocated local blocks as unhydrated placeholders.
    let is_cloud_placeholder = has_cloud_attr && allocated_size == 0;

    if base_record_ref.is_some() {
        if best_name.is_none()
            && data_size == 0
            && allocated_size == 0
            && !is_cloud_placeholder
            && !has_attribute_list
        {
            return Ok(None);
        }
        let (parent_ref, parent_sequence, name) = match best_name {
            Some((_, p, ps, n)) => (p, ps, n),
            None => (0, 0, String::new()),
        };
        return Ok(Some(ParsedMftRecord {
            record_index,
            sequence_number,
            parent_ref,
            parent_sequence,
            name,
            is_directory,
            data_size,
            allocated_size,
            has_attribute_list,
            data_runs,
            base_record_ref,
            base_sequence,
            is_cloud_placeholder,
        }));
    }

    let (parent_ref, parent_sequence, name) = match best_name {
        Some((_, p, ps, n)) => (p, ps, n),
        None if has_attribute_list => (0, 0, String::new()),
        None => return Ok(None),
    };

    Ok(Some(ParsedMftRecord {
        record_index,
        sequence_number,
        parent_ref,
        parent_sequence,
        name,
        is_directory,
        data_size,
        allocated_size,
        has_attribute_list,
        data_runs,
        base_record_ref: None,
        base_sequence: 0,
        is_cloud_placeholder,
    }))
}

fn namespace_priority(ns: u8) -> u8 {
    match ns {
        3 => 4, // Win32 & DOS
        1 => 3, // Win32
        0 => 2, // POSIX
        2 => 1, // DOS 8.3 (lowest priority)
        _ => 0,
    }
}

/// Reconstructs directory trees bottom-up from a flat MFT record table with cycle protection.
pub fn aggregate_mft_records(
    records: &[ParsedMftRecord],
    options: &DiskScanOptions,
    elapsed_ms: u64,
    truncated: bool,
) -> DiskScanReport {
    let cancel = CancelToken::new();
    aggregate_mft_records_with_cancel(records, options, elapsed_ms, truncated, &cancel)
        .unwrap_or_else(|_| {
            finalize_disk_report(
                options.root.clone(),
                DiskScanEngineKind::NtfsMft,
                None,
                true,
                elapsed_ms,
                0,
                0,
                0,
                HashMap::new(),
                Vec::new(),
                options,
            )
        })
}

/// Cancellable variant of `aggregate_mft_records`, filtering NTFS system metadata records (`< 16`).
pub fn aggregate_mft_records_with_cancel(
    records: &[ParsedMftRecord],
    options: &DiskScanOptions,
    elapsed_ms: u64,
    truncated: bool,
    cancel: &CancelToken,
) -> CoreResult<DiskScanReport> {
    aggregate_mft_records_with_tree(records, options, elapsed_ms, truncated, cancel)
        .map(|(report, _)| report)
}

fn is_valid_mft_entry_name(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return false;
    }
    if name.contains('\\') || name.contains('/') {
        return false;
    }
    let bytes = name.as_bytes();
    !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// Aggregates parsed MFT records into both a summary report and a drill-down `DiskTreeSession`.
pub fn aggregate_mft_records_with_tree(
    records: &[ParsedMftRecord],
    options: &DiskScanOptions,
    elapsed_ms: u64,
    truncated: bool,
    cancel: &CancelToken,
) -> CoreResult<(DiskScanReport, DiskTreeSession)> {
    aggregate_mft_records_with_tree_and_stats(records, options, elapsed_ms, truncated, cancel)
        .map(|(report, tree, _)| (report, tree))
}

fn normalize_scan_root_path(root: &Path) -> PathBuf {
    let raw = root.to_string_lossy();
    let trimmed_raw = raw.trim();
    let bytes = trimmed_raw.as_bytes();
    let is_windows_like = trimmed_raw.starts_with(r"\\?\")
        || trimmed_raw.starts_with(r"\\.\")
        || trimmed_raw.contains('\\')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':');
    if is_windows_like {
        let prepped = trimmed_raw.replace('/', "\\");
        let stripped = match prepped.strip_prefix(r"\\?\") {
            Some(rest)
                if rest.len() == 2
                    && rest.as_bytes()[0].is_ascii_alphabetic()
                    && rest.as_bytes()[1] == b':' =>
            {
                format!("{rest}\\")
            }
            _ => prepped,
        };
        let mut norm = normalize_windows_like_path(&stripped);
        let nb = norm.as_bytes();
        if nb.len() == 2 && nb[0].is_ascii_alphabetic() && nb[1] == b':' {
            norm.push('\\');
        }
        PathBuf::from(norm)
    } else {
        let trimmed = trimmed_raw.trim_end_matches('/');
        PathBuf::from(if trimmed.is_empty() && trimmed_raw.starts_with('/') {
            "/"
        } else {
            trimmed
        })
    }
}

#[cfg(any(windows, test))]
fn is_cloud_reparse_tag(tag: u32) -> bool {
    (tag & IO_REPARSE_TAG_CLOUD_VARIANT_MASK) == IO_REPARSE_TAG_CLOUD_BASE
}

#[cfg(any(windows, test))]
fn build_win32_find_pattern(dir: &Path) -> String {
    let replaced = dir.to_string_lossy().replace('/', "\\");
    let trimmed = replaced.trim_end_matches('\\');
    if trimmed.starts_with(r"\\?\") || trimmed.starts_with(r"\\.\") {
        format!("{trimmed}\\*")
    } else if let Some(unc) = trimmed.strip_prefix(r"\\") {
        format!(r"\\?\UNC\{unc}\*")
    } else {
        format!(r"\\?\{trimmed}\*")
    }
}

struct MergedMftEntry {
    record_index: u64,
    sequence_number: u16,
    parent_ref: u64,
    parent_sequence: u16,
    name: String,
    is_directory: bool,
    data_size: u64,
    allocated_size: u64,
    is_cloud_placeholder: bool,
}

fn aggregate_mft_records_with_tree_and_stats(
    records: &[ParsedMftRecord],
    options: &DiskScanOptions,
    elapsed_ms: u64,
    mut truncated: bool,
    cancel: &CancelToken,
) -> CoreResult<(DiskScanReport, DiskTreeSession, u64)> {
    // Pass 1: register base records preserving encounter order.
    let mut merged_by_index: HashMap<u64, MergedMftEntry> = HashMap::with_capacity(records.len());
    let mut base_order: Vec<u64> = Vec::with_capacity(records.len());

    for (idx, rec) in records.iter().enumerate() {
        if idx.is_multiple_of(512) {
            cancel.check()?;
        }
        if rec.base_record_ref.is_some() {
            continue;
        }
        if let Some(existing) = merged_by_index.get_mut(&rec.record_index) {
            if existing.sequence_number == 0 {
                existing.sequence_number = rec.sequence_number;
            }
            existing.is_directory |= rec.is_directory;
            existing.data_size = existing.data_size.max(rec.data_size);
            existing.allocated_size = existing.allocated_size.max(rec.allocated_size);
            existing.is_cloud_placeholder |= rec.is_cloud_placeholder;
            if existing.name.is_empty() && !rec.name.is_empty() && is_valid_mft_entry_name(&rec.name)
            {
                existing.name = rec.name.clone();
                existing.parent_ref = rec.parent_ref;
                existing.parent_sequence = rec.parent_sequence;
            }
        } else {
            base_order.push(rec.record_index);
            merged_by_index.insert(
                rec.record_index,
                MergedMftEntry {
                    record_index: rec.record_index,
                    sequence_number: rec.sequence_number,
                    parent_ref: rec.parent_ref,
                    parent_sequence: rec.parent_sequence,
                    name: rec.name.clone(),
                    is_directory: rec.is_directory,
                    data_size: rec.data_size,
                    allocated_size: rec.allocated_size,
                    is_cloud_placeholder: rec.is_cloud_placeholder,
                },
            );
        }
    }

    // Pass 2: fold overflowed `$FILE_NAME`, `$DATA`, directory & cloud flags from Extension Records.
    for (idx, rec) in records.iter().enumerate() {
        if idx.is_multiple_of(512) {
            cancel.check()?;
        }
        let Some(base_idx) = rec.base_record_ref else {
            continue;
        };
        let Some(base) = merged_by_index.get_mut(&base_idx) else {
            continue;
        };
        if !mft_sequence_matches(rec.base_sequence, base.sequence_number) {
            continue;
        }
        base.is_directory |= rec.is_directory;
        base.data_size = base.data_size.max(rec.data_size);
        base.allocated_size = base.allocated_size.max(rec.allocated_size);
        base.is_cloud_placeholder |= rec.is_cloud_placeholder;
        if base.name.is_empty() && !rec.name.is_empty() && is_valid_mft_entry_name(&rec.name) {
            base.name = rec.name.clone();
            base.parent_ref = rec.parent_ref;
            base.parent_sequence = rec.parent_sequence;
        }
    }

    // Cache ONLY directory paths + depth (avoids caching millions of file paths and enforces MAX_MFT_PATH_DEPTH in O(1)).
    let mut dir_path_cache: HashMap<u64, Option<(PathBuf, usize)>> = HashMap::new();
    let root_path = normalize_scan_root_path(&options.root);
    dir_path_cache.insert(5, Some((root_path.clone(), 0)));

    fn build_path_iterative(
        start_idx: u64,
        root: &Path,
        by_index: &HashMap<u64, MergedMftEntry>,
        dir_cache: &mut HashMap<u64, Option<(PathBuf, usize)>>,
    ) -> Option<PathBuf> {
        if let Some(cached) = dir_cache.get(&start_idx) {
            return cached.as_ref().map(|(p, _)| p.clone());
        }
        let mut chain: Vec<(u64, &str, bool)> = Vec::new();
        let mut visiting: HashSet<u64> = HashSet::new();
        let mut cur = start_idx;
        let (base_path, base_depth) = loop {
            if let Some(cached) = dir_cache.get(&cur) {
                match cached {
                    Some((p, d)) => break (p.clone(), *d),
                    None => {
                        for (idx, _, is_dir) in chain {
                            if is_dir {
                                dir_cache.insert(idx, None);
                            }
                        }
                        return None;
                    }
                }
            }
            if cur == 5 {
                break (root.to_path_buf(), 0usize);
            }
            if chain.len() >= MAX_MFT_PATH_DEPTH || !visiting.insert(cur) {
                for (idx, _, is_dir) in chain {
                    if is_dir {
                        dir_cache.insert(idx, None);
                    }
                }
                return None;
            }
            let rec = match by_index.get(&cur) {
                Some(r) => r,
                None => {
                    for (idx, _, is_dir) in chain {
                        if is_dir {
                            dir_cache.insert(idx, None);
                        }
                    }
                    return None;
                }
            };
            // Reject non-root self-loops and unsafe component names.
            if (rec.parent_ref == cur && cur != 5) || !is_valid_mft_entry_name(&rec.name) {
                for (idx, _, is_dir) in chain {
                    if is_dir {
                        dir_cache.insert(idx, None);
                    }
                }
                return None;
            }
            // Verify parent MFT sequence number when non-zero to guard against reused slots.
            if rec.parent_ref != 5 {
                let Some(parent_rec) = by_index.get(&rec.parent_ref) else {
                    for (idx, _, is_dir) in chain {
                        if is_dir {
                            dir_cache.insert(idx, None);
                        }
                    }
                    return None;
                };
                if !mft_sequence_matches(rec.parent_sequence, parent_rec.sequence_number) {
                    for (idx, _, is_dir) in chain {
                        if is_dir {
                            dir_cache.insert(idx, None);
                        }
                    }
                    return None;
                }
            }
            chain.push((cur, rec.name.as_str(), rec.is_directory));
            cur = rec.parent_ref;
        };

        if base_depth.saturating_add(chain.len()) > MAX_MFT_PATH_DEPTH {
            for (idx, _, is_dir) in chain {
                if is_dir {
                    dir_cache.insert(idx, None);
                }
            }
            return None;
        }

        let mut acc = base_path;
        let mut depth = base_depth;
        for (idx, name, is_dir) in chain.into_iter().rev() {
            acc.push(name);
            depth = depth.saturating_add(1);
            if is_dir {
                dir_cache.insert(idx, Some((acc.clone(), depth)));
            }
        }
        Some(acc)
    }

    let mut dir_nodes: HashMap<PathBuf, DiskNodeSummary> = HashMap::new();
    let mut direct_files_by_dir: HashMap<PathBuf, Vec<(String, u64)>> = HashMap::new();
    let mut top_files = TopFilesHeap::new(options.top_files);
    let mut total_bytes = 0u64;
    let mut total_files = 0u64;
    let mut total_dirs = 0u64;
    let mut orphan_dropped_bytes = 0u64;

    dir_nodes.insert(
        root_path.clone(),
        DiskNodeSummary {
            path: root_path.clone(),
            own_file_bytes: 0,
            total_bytes: 0,
            file_count: 0,
            dir_count: 0,
        },
    );

    // Pass 3: aggregate merged base records.
    for (loop_i, rec_idx) in base_order.iter().enumerate() {
        if loop_i.is_multiple_of(512) {
            cancel.check()?;
        }
        // Skip NTFS internal metadata records (< 16).
        if *rec_idx < 16 {
            continue;
        }
        let Some(rec) = merged_by_index.get(rec_idx) else {
            continue;
        };
        // Skip only genuinely unhydrated cloud placeholders (zero allocated local blocks).
        if !rec.is_directory && rec.is_cloud_placeholder && rec.allocated_size == 0 {
            continue;
        }
        let Some(full_path) =
            build_path_iterative(rec.record_index, &root_path, &merged_by_index, &mut dir_path_cache)
        else {
            if !rec.is_directory {
                orphan_dropped_bytes = orphan_dropped_bytes.saturating_add(rec.data_size);
            }
            continue;
        };

        if let Some(max_d) = options.max_depth {
            if relative_depth(&root_path, &full_path) > max_d {
                truncated = true;
                continue;
            }
        }

        if rec.is_directory {
            total_dirs = total_dirs.saturating_add(1);
            dir_nodes.entry(full_path.clone()).or_insert_with(|| DiskNodeSummary {
                path: full_path.clone(),
                own_file_bytes: 0,
                total_bytes: 0,
                file_count: 0,
                dir_count: 0,
            });
            let mut cursor = full_path.parent();
            while let Some(parent) = cursor {
                if let Some(node) = dir_nodes.get_mut(parent) {
                    node.dir_count = node.dir_count.saturating_add(1);
                } else {
                    dir_nodes.insert(
                        parent.to_path_buf(),
                        DiskNodeSummary {
                            path: parent.to_path_buf(),
                            own_file_bytes: 0,
                            total_bytes: 0,
                            file_count: 0,
                            dir_count: 1,
                        },
                    );
                }
                if parent == root_path {
                    break;
                }
                cursor = parent.parent();
            }
        } else {
            let eff_size = rec.data_size;
            total_files = total_files.saturating_add(1);
            total_bytes = total_bytes.saturating_add(eff_size);
            top_files.push(eff_size, full_path.clone());

            if let Some(direct_parent) = full_path.parent() {
                let fname = full_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| rec.name.clone());
                direct_files_by_dir
                    .entry(direct_parent.to_path_buf())
                    .or_default()
                    .push((fname, eff_size));
                let self_dir = dir_nodes
                    .entry(direct_parent.to_path_buf())
                    .or_insert_with(|| DiskNodeSummary {
                        path: direct_parent.to_path_buf(),
                        own_file_bytes: 0,
                        total_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                    });
                self_dir.own_file_bytes = self_dir.own_file_bytes.saturating_add(eff_size);

                let mut cursor = Some(direct_parent);
                while let Some(ancestor) = cursor {
                    let node = dir_nodes
                        .entry(ancestor.to_path_buf())
                        .or_insert_with(|| DiskNodeSummary {
                            path: ancestor.to_path_buf(),
                            own_file_bytes: 0,
                            total_bytes: 0,
                            file_count: 0,
                            dir_count: 0,
                        });
                    node.total_bytes = node.total_bytes.saturating_add(eff_size);
                    node.file_count = node.file_count.saturating_add(1);
                    if ancestor == root_path {
                        break;
                    }
                    cursor = ancestor.parent();
                }
            }
        }
    }

    let tree = DiskTreeSession::from_scan_with_cancel(
        root_path.clone(),
        &dir_nodes,
        direct_files_by_dir,
        cancel,
    )?;
    let report = finalize_disk_report(
        root_path,
        DiskScanEngineKind::NtfsMft,
        None,
        truncated,
        elapsed_ms,
        total_bytes,
        total_files,
        total_dirs,
        dir_nodes,
        top_files.into_sorted_vec(),
        options,
    );
    Ok((report, tree, orphan_dropped_bytes))
}

#[allow(clippy::too_many_arguments)]
fn finalize_disk_report(
    root: PathBuf,
    engine: DiskScanEngineKind,
    fallback_reason: Option<String>,
    truncated: bool,
    elapsed_ms: u64,
    total_bytes: u64,
    total_files: u64,
    total_dirs: u64,
    dir_nodes: HashMap<PathBuf, DiskNodeSummary>,
    mut all_files: Vec<DiskFileSummary>,
    options: &DiskScanOptions,
) -> DiskScanReport {
    let mut snapshot_dirs = BTreeMap::new();
    for node in dir_nodes.values() {
        let depth = relative_depth(&root, &node.path);
        if depth <= options.snapshot_depth {
            snapshot_dirs.insert(node.path.to_string_lossy().into_owned(), node.total_bytes);
        }
    }

    let mut top_dirs: Vec<DiskNodeSummary> = dir_nodes.into_values().collect();
    top_dirs.sort_by(|a, b| b.total_bytes.cmp(&a.total_bytes).then_with(|| a.path.cmp(&b.path)));
    if options.top_dirs > 0 {
        top_dirs.truncate(options.top_dirs);
    }

    all_files.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes).then_with(|| a.path.cmp(&b.path)));
    all_files.truncate(options.top_files);
    if !all_files.is_empty() {
        let safety = SafetyContext::from_system();
        for entry in &mut all_files {
            let (category, risk_tier, deletable, protected_reason) =
                classify_top_file_entry(&entry.path, entry.size_bytes, &safety);
            entry.file_category = category;
            entry.risk_tier = risk_tier;
            entry.deletable = deletable;
            entry.protected_reason = protected_reason;
        }
    }

    let now = unix_timestamp_secs();
    let snapshot = DiskSnapshot {
        schema_version: DISK_SNAPSHOT_SCHEMA_VERSION,
        volume_root: root.to_string_lossy().into_owned(),
        captured_at_unix_secs: now,
        captured_at_utc: format_utc_iso8601(now),
        total_bytes,
        dir_sizes: snapshot_dirs,
    };

    DiskScanReport {
        root,
        engine,
        fallback_reason,
        fallback_kind: None,
        truncated,
        elapsed_ms,
        total_bytes,
        total_files,
        total_dirs,
        top_dirs,
        top_files: all_files,
        snapshot,
    }
}

fn relative_depth(root: &Path, target: &Path) -> usize {
    target
        .strip_prefix(root)
        .map(|rel| rel.components().count())
        .unwrap_or(0)
}

/// Convenience entry point running disk analysis with default no-op progress reporting.
pub fn analyze_disk(options: &DiskScanOptions) -> CoreResult<DiskScanReport> {
    let cancel = CancelToken::new();
    analyze_disk_with_progress(options, &cancel, &NoopProgressReporter)
}

/// Analyzes disk space, preferring NTFS `$MFT` on Windows NTFS volumes and automatically
/// falling back to unprivileged `FastParallelWalk` (`FindFirstFileExW` + `rayon`) on denial,
/// non-NTFS volumes, `$ATTRIBUTE_LIST` complexity, or volume I/O errors.
pub fn analyze_disk_with_progress(
    options: &DiskScanOptions,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<DiskScanReport> {
    analyze_disk_with_tree(options, cancel, reporter).map(|(report, _)| report)
}

fn is_volume_root_path(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let norm = normalize_windows_like_path(&raw);
    let trimmed = norm.trim();
    let bytes = trimmed.as_bytes();
    (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || (bytes.len() == 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\')
}

fn should_trigger_mft_cross_check_fallback(
    vol_used_bytes: u64,
    mft_total_bytes: u64,
    orphan_dropped_bytes: u64,
) -> bool {
    if vol_used_bytes < 50 * GIB {
        return false;
    }
    let severe_undercount = (mft_total_bytes as u128) * 100 < (vol_used_bytes as u128) * 55
        && vol_used_bytes.saturating_sub(mft_total_bytes) > 50 * GIB;
    severe_undercount || orphan_dropped_bytes > 10 * GIB
}

fn should_adopt_fallback_rescan(
    vol_used_bytes: u64,
    mft_total_bytes: u64,
    walk_total_bytes: u64,
) -> bool {
    let min_gain = (vol_used_bytes / 20).max(GIB);
    walk_total_bytes > mft_total_bytes
        && vol_used_bytes
            .abs_diff(walk_total_bytes)
            .saturating_add(min_gain)
            <= vol_used_bytes.abs_diff(mft_total_bytes)
}

#[cfg(windows)]
fn query_volume_used_bytes(root: &Path) -> Option<u64> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let raw = root.to_string_lossy();
    let trimmed = raw.trim().replace('/', "\\");
    let normalized = if trimmed.len() == 2 && trimmed.ends_with(':') {
        format!("{trimmed}\\")
    } else {
        trimmed
    };
    let wide: Vec<u16> = normalized.encode_utf16().chain(std::iter::once(0)).collect();
    let mut free_avail = 0u64;
    let mut total_bytes = 0u64;
    let mut total_free = 0u64;
    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide.as_ptr()),
            Some(&mut free_avail),
            Some(&mut total_bytes),
            Some(&mut total_free),
        )
    }
    .ok()?;
    (total_bytes > 0).then(|| total_bytes.saturating_sub(total_free))
}

#[cfg(not(windows))]
fn query_volume_used_bytes(_root: &Path) -> Option<u64> {
    None
}

/// Platform-independent skip guard for `FastParallelWalk` preventing hydrated local files with
/// `OFFLINE` / `RECALL_ON_OPEN` attributes from being falsely dropped.
#[cfg(any(windows, test))]
fn should_skip_fast_walk_entry(
    attrs: u32,
    reparse_tag: u32,
    is_dir: bool,
    logical_size: u64,
    compressed_size: impl FnOnce() -> Option<u64>,
) -> bool {
    let is_reparse = (attrs & NTFS_FILE_ATTR_REPARSE_POINT) != 0;
    if is_dir {
        if (attrs & NTFS_FILE_ATTR_RECALL_ON_DATA_ACCESS) != 0 {
            return true;
        }
        if is_reparse {
            return !is_cloud_reparse_tag(reparse_tag);
        }
        return false;
    }
    if (attrs & NTFS_FILE_ATTR_RECALL_ON_DATA_ACCESS) != 0 {
        return true;
    }
    let has_soft_cloud = (attrs & (NTFS_FILE_ATTR_OFFLINE | NTFS_FILE_ATTR_RECALL_ON_OPEN)) != 0;
    if is_reparse {
        if reparse_tag == IO_REPARSE_TAG_SYMLINK
            || reparse_tag == IO_REPARSE_TAG_MOUNT_POINT
            || reparse_tag == crate::safety::IO_REPARSE_TAG_AF_UNIX
        {
            return true;
        }
        if reparse_tag == IO_REPARSE_TAG_WOF {
            return has_soft_cloud && logical_size > 0 && compressed_size() == Some(0);
        }
        // Cloud Files (OneDrive/etc.) tag `(tag & 0xFFFF_0FFF) == 0x9000_001A` or other regular
        // reparse files: keep when hydrated locally (`compressed_size > 0`), skip placeholders.
        match compressed_size() {
            Some(sz) => return sz == 0 && logical_size > 0,
            None => return true,
        }
    }
    false
}

/// Classifies an MFT attempt error into a structured `DiskFallbackKind`.
fn classify_mft_fallback_kind(root: &Path, err: &CoreError) -> DiskFallbackKind {
    if !is_volume_root_path(root) {
        return DiskFallbackKind::Subdirectory;
    }
    if err.is_permission_denied() {
        return DiskFallbackKind::PermissionDenied;
    }
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("not ntfs") || msg.contains("不是 ntfs") || msg.contains("非 ntfs") {
        return DiskFallbackKind::NotNtfs;
    }
    if msg.contains("volume roots") || msg.contains("仅适用于整盘") || msg.contains("子目录") {
        return DiskFallbackKind::Subdirectory;
    }
    DiskFallbackKind::MftError
}

fn format_mft_fallback_reason(kind: DiskFallbackKind) -> String {
    match kind {
        DiskFallbackKind::PermissionDenied => "当前未以管理员身份运行，已使用常规扫描",
        DiskFallbackKind::NotNtfs => "当前磁盘分区不是 NTFS 格式，已使用常规扫描",
        DiskFallbackKind::Subdirectory => "子目录分析不支持高速索引扫描，已使用常规扫描",
        DiskFallbackKind::MftCrossCheck => {
            "高速扫描结果与磁盘实际已用空间差异较大，已自动切换为常规扫描补全"
        }
        DiskFallbackKind::MftError => "当前磁盘不支持高速索引扫描，已使用常规扫描",
    }
    .to_string()
}

/// Analyzes disk space and returns both the summary report and an in-memory drill-down `DiskTreeSession`.
pub fn analyze_disk_with_tree(
    options: &DiskScanOptions,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<(DiskScanReport, DiskTreeSession)> {
    cancel.check()?;
    let started = Instant::now();
    let mut fallback_reason: Option<String> = None;
    let mut fallback_kind: Option<DiskFallbackKind> = None;

    if options.prefer_mft {
        if !is_volume_root_path(&options.root) {
            fallback_reason =
                Some("子目录分析不支持高速索引扫描，已使用常规扫描".to_string());
            fallback_kind = Some(DiskFallbackKind::Subdirectory);
        } else {
            match try_scan_ntfs_mft(options, cancel, reporter, started) {
                Ok((mut mft_report, mft_tree, diag)) => {
                    if options.max_depth.is_none()
                        && options.max_entries.is_none()
                        && !mft_report.truncated
                        && is_volume_root_path(&options.root)
                    {
                        if let Some(vol_used_bytes) = query_volume_used_bytes(&options.root) {
                            if should_trigger_mft_cross_check_fallback(
                                vol_used_bytes,
                                mft_report.total_bytes,
                                diag.orphan_dropped_bytes,
                            ) {
                                match scan_fast_parallel_walk_with_tree(
                                    options, cancel, reporter, started,
                                ) {
                                    Ok((mut walk_report, walk_tree)) => {
                                        if should_adopt_fallback_rescan(
                                            vol_used_bytes,
                                            mft_report.total_bytes,
                                            walk_report.total_bytes,
                                        ) {
                                            let vol_gib = vol_used_bytes as f64 / GIB as f64;
                                            let walk_gib =
                                                walk_report.total_bytes as f64 / GIB as f64;
                                            walk_report.fallback_reason = Some(format!(
                                                "高速扫描结果与磁盘实际已用空间差异较大，已自动切换为常规扫描补全（磁盘已用 {vol_gib:.1} GB，补全后 {walk_gib:.1} GB）。"
                                            ));
                                            walk_report.fallback_kind =
                                                Some(DiskFallbackKind::MftCrossCheck);
                                            return Ok((walk_report, walk_tree));
                                        }
                                    }
                                    Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                                    Err(_) => {
                                        mft_report.fallback_kind =
                                            Some(DiskFallbackKind::MftCrossCheck);
                                        mft_report.fallback_reason =
                                            Some("常规扫描补全未能完成，请重试".to_string());
                                    }
                                }
                            }
                        }
                    }
                    return Ok((mft_report, mft_tree));
                }
                Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                Err(err) => {
                    let kind = classify_mft_fallback_kind(&options.root, &err);
                    fallback_kind = Some(kind);
                    fallback_reason = Some(format_mft_fallback_reason(kind));
                }
            }
        }
    }

    let (mut report, tree) = scan_fast_parallel_walk_with_tree(options, cancel, reporter, started)?;
    report.fallback_reason = fallback_reason;
    report.fallback_kind = fallback_kind;
    Ok((report, tree))
}

/// Testable helper demonstrating deterministic fallback from an injected MFT attempt error.
pub fn analyze_disk_with_mft_result(
    options: &DiskScanOptions,
    mft_attempt: CoreResult<DiskScanReport>,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<DiskScanReport> {
    cancel.check()?;
    match mft_attempt {
        Ok(report) => Ok(report),
        Err(CoreError::Cancelled) => Err(CoreError::Cancelled),
        Err(err) => {
            let started = Instant::now();
            let (mut report, _) =
                scan_fast_parallel_walk_with_tree(options, cancel, reporter, started)?;
            let kind = classify_mft_fallback_kind(&options.root, &err);
            report.fallback_kind = Some(kind);
            report.fallback_reason = Some(format_mft_fallback_reason(kind));
            Ok(report)
        }
    }
}

#[cfg(windows)]
fn try_scan_ntfs_mft(
    options: &DiskScanOptions,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
    started: Instant,
) -> CoreResult<(DiskScanReport, DiskTreeSession, MftScanDiagnostics)> {
    use std::ffi::c_void;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetVolumeInformationW, ReadFile, SetFilePointerEx, FILE_ATTRIBUTE_NORMAL,
        FILE_BEGIN, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows::Win32::System::Ioctl::{FSCTL_GET_NTFS_VOLUME_DATA, NTFS_VOLUME_DATA_BUFFER};
    use windows::Win32::System::IO::DeviceIoControl;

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

    let root_str = options.root.to_string_lossy();
    let trimmed_root = normalize_windows_like_path(&root_str);
    let bytes = trimmed_root.as_bytes();
    let is_volume_root = (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || (bytes.len() == 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\');
    if !is_volume_root {
        return Err(CoreError::Other(
            "仅适用于整盘扫描，已使用常规扫描".to_string(),
        ));
    }
    let drive_letter = (bytes[0] as char).to_ascii_uppercase();
    let progress_summary = format!("正在高速读取 {drive_letter}: 盘索引");
    let vol_root = format!("{drive_letter}:\\");
    let vol_root_w: Vec<u16> = vol_root.encode_utf16().chain(std::iter::once(0)).collect();
    let mut fs_name_buf = [0u16; 64];
    unsafe {
        GetVolumeInformationW(
            PCWSTR(vol_root_w.as_ptr()),
            None,
            None,
            None,
            None,
            Some(&mut fs_name_buf),
        )
    }
    .map_err(|e| CoreError::Win32 {
        api: "GetVolumeInformationW",
        code: e.code().0 as u32,
        message: e.message(),
    })?;
    let fs_len = fs_name_buf
        .iter()
        .position(|&u| u == 0)
        .unwrap_or(fs_name_buf.len());
    let fs_name = String::from_utf16_lossy(&fs_name_buf[..fs_len]);
    if !fs_name.eq_ignore_ascii_case("NTFS") {
        return Err(CoreError::Other(format!(
            "当前磁盘分区（{fs_name}）不是 NTFS 格式，已使用常规扫描"
        )));
    }

    let device_path = format!(r"\\.\{drive_letter}:");
    let device_w: Vec<u16> = device_path.encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe {
        CreateFileW(
            PCWSTR(device_w.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
    }
    .map_err(|e| CoreError::Win32 {
        api: "CreateFileW(volume)",
        code: e.code().0 as u32,
        message: e.message(),
    })?;
    let guard = HandleGuard(handle);

    let mut vol_data = NTFS_VOLUME_DATA_BUFFER::default();
    let mut returned = 0u32;
    unsafe {
        DeviceIoControl(
            guard.0,
            FSCTL_GET_NTFS_VOLUME_DATA,
            None,
            0,
            Some(&mut vol_data as *mut _ as *mut c_void),
            std::mem::size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
            Some(&mut returned),
            None,
        )
    }
    .map_err(|e| CoreError::Win32 {
        api: "DeviceIoControl(FSCTL_GET_NTFS_VOLUME_DATA)",
        code: e.code().0 as u32,
        message: e.message(),
    })?;

    let sector_size = vol_data.BytesPerSector as usize;
    let cluster_size = vol_data.BytesPerCluster as u64;
    let record_size = vol_data.BytesPerFileRecordSegment as usize;
    if !(NTFS_USA_STRIDE..=MAX_NTFS_RECORD_OR_SECTOR_SIZE).contains(&sector_size)
        || !sector_size.is_power_of_two()
        || !(NTFS_USA_STRIDE..=MAX_NTFS_RECORD_OR_SECTOR_SIZE).contains(&record_size)
        || !record_size.is_multiple_of(NTFS_USA_STRIDE)
        || cluster_size < sector_size as u64
        || cluster_size > 64 * 1024 * 1024
        || vol_data.MftStartLcn < 0
        || vol_data.TotalClusters <= 0
        || vol_data.MftValidDataLength < 0
    {
        return Err(CoreError::Other(
            "当前磁盘不支持高速索引扫描，已使用常规扫描".to_string(),
        ));
    }
    let total_clusters = vol_data.TotalClusters as u64;
    let valid_mft_bytes = (vol_data.MftValidDataLength > 0).then_some(vol_data.MftValidDataLength as u64);

    // Read Record 0 (`$MFT` itself) sector-aligned so 4Kn (4096B sector / 1024B record) works seamlessly.
    let rec0_offset = (vol_data.MftStartLcn as u64)
        .checked_mul(cluster_size)
        .ok_or_else(|| {
            CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
        })?;
    if rec0_offset > i64::MAX as u64 {
        return Err(CoreError::Other(
            "当前磁盘不支持高速索引扫描，已使用常规扫描".to_string(),
        ));
    }
    let sector_u64 = sector_size as u64;
    let rec0_aligned_off = (rec0_offset / sector_u64) * sector_u64;
    let rec0_delta = (rec0_offset - rec0_aligned_off) as usize;
    let rec0_read_len = rec0_delta
        .checked_add(record_size)
        .ok_or_else(|| {
            CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
        })?
        .div_ceil(sector_size)
        .checked_mul(sector_size)
        .ok_or_else(|| {
            CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
        })?;
    let mut rec0_buf = vec![0u8; rec0_read_len];
    unsafe { SetFilePointerEx(guard.0, rec0_aligned_off as i64, None, FILE_BEGIN) }.map_err(
        |e| CoreError::Win32 {
            api: "SetFilePointerEx(MFT record 0)",
            code: e.code().0 as u32,
            message: e.message(),
        },
    )?;
    let mut read_bytes = 0u32;
    unsafe { ReadFile(guard.0, Some(&mut rec0_buf), Some(&mut read_bytes), None) }.map_err(|e| {
        CoreError::Win32 {
            api: "ReadFile(MFT record 0)",
            code: e.code().0 as u32,
            message: e.message(),
        }
    })?;
    let rec0_end = rec0_delta.checked_add(record_size).ok_or_else(|| {
        CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
    })?;
    if (read_bytes as usize) < rec0_end {
        return Err(CoreError::Other(
            "当前磁盘不支持高速索引扫描，已使用常规扫描".to_string(),
        ));
    }
    let rec0 = parse_mft_file_record(0, &rec0_buf[rec0_delta..rec0_end], sector_size)?.ok_or_else(
        || CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string()),
    )?;
    if rec0.has_attribute_list || rec0.data_runs.is_empty() {
        return Err(CoreError::Other(
            "当前磁盘不支持高速索引扫描，已使用常规扫描".to_string(),
        ));
    }

    let mut records = Vec::new();
    let mut mft_byte_pos = 0u64;
    let mut truncated = false;
    let gcd = {
        let (mut a, mut b) = (sector_size, record_size);
        while b != 0 {
            let t = a % b;
            a = b;
            b = t;
        }
        a.max(1)
    };
    let align_unit = (sector_size / gcd)
        .checked_mul(record_size)
        .ok_or_else(|| {
            CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
        })? as u64;
    let target_chunk = (2048usize).checked_mul(record_size).unwrap_or(2 * 1024 * 1024) as u64;
    let chunk_bytes = target_chunk
        .div_ceil(align_unit)
        .checked_mul(align_unit)
        .ok_or_else(|| {
            CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
        })?;
    let mut chunk_buf = vec![0u8; chunk_bytes as usize];
    let mut scratch_buf = Vec::with_capacity(record_size);
    let mut parse_error_count = 0u64;

    for run in rec0.data_runs {
        cancel.check()?;
        if valid_mft_bytes.is_some_and(|v| mft_byte_pos >= v) {
            break;
        }
        let (start_lcn, cluster_count) = match run {
            DataRun::Allocated {
                start_lcn,
                cluster_count,
            } => (start_lcn, cluster_count),
            DataRun::Sparse { cluster_count } => {
                let sparse_bytes = cluster_count.checked_mul(cluster_size).ok_or_else(|| {
                    CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
                })?;
                mft_byte_pos = mft_byte_pos.checked_add(sparse_bytes).ok_or_else(|| {
                    CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
                })?;
                continue;
            }
        };

        let end_lcn = start_lcn.checked_add(cluster_count).ok_or_else(|| {
            CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
        })?;
        if end_lcn > total_clusters {
            return Err(CoreError::Other(
                "当前磁盘不支持高速索引扫描，已使用常规扫描".to_string(),
            ));
        }

        let run_bytes = cluster_count.checked_mul(cluster_size).ok_or_else(|| {
            CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
        })?;
        let run_disk_start = start_lcn.checked_mul(cluster_size).ok_or_else(|| {
            CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
        })?;
        let effective_run_bytes = match valid_mft_bytes {
            Some(valid) => run_bytes.min(valid.saturating_sub(mft_byte_pos)),
            None => run_bytes,
        };
        let mut run_off = 0u64;

        while run_off < effective_run_bytes {
            cancel.check()?;
            if let Some(limit) = options.max_entries {
                if records.len() >= limit {
                    truncated = true;
                    break;
                }
            }
            let file_offset = run_disk_start.checked_add(run_off).ok_or_else(|| {
                CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
            })?;
            if file_offset > i64::MAX as u64 {
                return Err(CoreError::Other(
                    "当前磁盘不支持高速索引扫描，已使用常规扫描".to_string(),
                ));
            }
            let remaining_disk = run_bytes.saturating_sub(run_off);
            let max_chunk = (chunk_buf.len() as u64).min(remaining_disk);
            let read_len = (max_chunk / sector_u64) * sector_u64;
            if read_len < sector_u64 {
                break;
            }
            unsafe { SetFilePointerEx(guard.0, file_offset as i64, None, FILE_BEGIN) }.map_err(
                |e| CoreError::Win32 {
                    api: "SetFilePointerEx(MFT run)",
                    code: e.code().0 as u32,
                    message: e.message(),
                },
            )?;
            let mut total_got = 0usize;
            let mut hit_eof = false;
            let mut short_read_retries = 0u32;
            let want = read_len as usize;
            while total_got < want {
                cancel.check()?;
                let remain_aligned = ((want - total_got) / sector_size) * sector_size;
                if remain_aligned == 0 {
                    break;
                }
                let mut got = 0u32;
                unsafe {
                    ReadFile(
                        guard.0,
                        Some(&mut chunk_buf[total_got..total_got + remain_aligned]),
                        Some(&mut got),
                        None,
                    )
                }
                .map_err(|e| CoreError::Win32 {
                    api: "ReadFile(MFT run)",
                    code: e.code().0 as u32,
                    message: e.message(),
                })?;
                if got == 0 {
                    hit_eof = true;
                    break;
                }
                let got_usize = got as usize;
                if got_usize < sector_size || !got_usize.is_multiple_of(sector_size) {
                    return Err(CoreError::Other(
                        "当前磁盘不支持高速索引扫描，已使用常规扫描".to_string(),
                    ));
                }
                total_got = total_got.saturating_add(got_usize);
                if total_got < want {
                    short_read_retries += 1;
                    if short_read_retries > 16 {
                        return Err(CoreError::Other(
                            "当前磁盘不支持高速索引扫描，已使用常规扫描".to_string(),
                        ));
                    }
                }
            }
            let valid_got = (total_got as u64).min(effective_run_bytes.saturating_sub(run_off)) as usize;
            let usable = (valid_got / record_size) * record_size;
            if usable == 0 {
                break;
            }
            let base_rec_idx = (mft_byte_pos.saturating_add(run_off)) / (record_size as u64);
            for (i, slice) in chunk_buf[..usable].chunks_exact(record_size).enumerate() {
                let rec_idx = base_rec_idx.saturating_add(i as u64);
                match parse_mft_file_record_with_scratch(rec_idx, slice, sector_size, &mut scratch_buf) {
                    Ok(Some(parsed)) => records.push(parsed),
                    Ok(None) => {}
                    Err(_) => {
                        parse_error_count = parse_error_count.saturating_add(1);
                    }
                }
            }
            let step = usable as u64;
            run_off = run_off.saturating_add(step);
            if hit_eof {
                break;
            }

            reporter.report(ProgressEvent {
                stage: ProgressStage::DiskMftScan,
                processed_items: records.len() as u64,
                estimated_total_items: valid_mft_bytes.map(|v| v / record_size as u64),
                scanned_bytes: mft_byte_pos.saturating_add(run_off),
                current_path_summary: Some(progress_summary.clone()),
            });
        }
        if truncated {
            break;
        }
        mft_byte_pos = mft_byte_pos.checked_add(run_bytes).ok_or_else(|| {
            CoreError::Other("当前磁盘不支持高速索引扫描，已使用常规扫描".to_string())
        })?;
    }

    let total_seen = records.len() as u64 + parse_error_count;
    if parse_error_count > 0
        && (records.is_empty()
            || (parse_error_count >= 64 && parse_error_count.saturating_mul(20) > total_seen))
    {
        return Err(CoreError::Other(
            "当前磁盘不支持高速索引扫描，已使用常规扫描".to_string(),
        ));
    }

    let (report, tree, orphan_dropped_bytes) = aggregate_mft_records_with_tree_and_stats(
        &records,
        options,
        started.elapsed().as_millis() as u64,
        truncated,
        cancel,
    )?;
    Ok((
        report,
        tree,
        MftScanDiagnostics {
            orphan_dropped_bytes,
        },
    ))
}

#[cfg(not(windows))]
fn try_scan_ntfs_mft(
    _options: &DiskScanOptions,
    _cancel: &CancelToken,
    _reporter: &dyn ProgressReporter,
    _started: Instant,
) -> CoreResult<(DiskScanReport, DiskTreeSession, MftScanDiagnostics)> {
    Err(CoreError::UnsupportedPlatform("NTFS raw volume MFT reader"))
}

#[cfg(windows)]
fn scan_fast_parallel_walk_with_tree(
    options: &DiskScanOptions,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
    started: Instant,
) -> CoreResult<(DiskScanReport, DiskTreeSession)> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use rayon::prelude::*;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, NO_ERROR};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW,
        FindNextFileW, GetCompressedFileSizeW, GetFileInformationByHandle,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_OPEN_NO_RECALL,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        FIND_FIRST_EX_LARGE_FETCH, OPEN_EXISTING, WIN32_FIND_DATAW,
    };

    struct FileHandleGuard(HANDLE);
    impl Drop for FileHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn query_allocated_file_size_win32(path: &Path) -> Option<u64> {
        let wide = crate::safety::to_extended_wide_path(path);
        let mut high = 0u32;
        let low = unsafe { GetCompressedFileSizeW(PCWSTR(wide.as_ptr()), Some(&mut high)) };
        if low == 0xFFFF_FFFF && unsafe { GetLastError() } != NO_ERROR {
            return None;
        }
        Some(((high as u64) << 32) | (low as u64))
    }

    fn query_file_identity_and_links_win32(path: &Path) -> Option<(u32, u64, u32)> {
        let wide = crate::safety::to_extended_wide_path(path);
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_NO_RECALL | FILE_FLAG_OPEN_REPARSE_POINT,
                None,
            )
        }
        .ok()?;
        let guard = FileHandleGuard(handle);
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(guard.0, &mut info) }.is_err() {
            return None;
        }
        let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
        Some((info.dwVolumeSerialNumber, file_index, info.nNumberOfLinks))
    }

    struct FindHandleGuard(HANDLE);
    impl Drop for FindHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = FindClose(self.0);
                }
            }
        }
    }

    let root = normalize_scan_root_path(&options.root);
    let seen_entries = AtomicUsize::new(0);
    let total_files = AtomicU64::new(0);
    let total_dirs = AtomicU64::new(0);
    let total_bytes = AtomicU64::new(0);
    let truncated = AtomicBool::new(false);
    let seen_hardlinks: [Mutex<HashSet<(u32, u64)>>; 16] =
        std::array::from_fn(|_| Mutex::new(HashSet::new()));
    let dir_map: Mutex<HashMap<PathBuf, DiskNodeSummary>> = Mutex::new(HashMap::new());
    let direct_files_map: Mutex<HashMap<PathBuf, Vec<(String, u64)>>> = Mutex::new(HashMap::new());
    let top_files_buf: Mutex<TopFilesHeap> = Mutex::new(TopFilesHeap::new(options.top_files));

    dir_map
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            root.clone(),
            DiskNodeSummary {
                path: root.clone(),
                own_file_bytes: 0,
                total_bytes: 0,
                file_count: 0,
                dir_count: 0,
            },
        );

    let mut frontier: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];

    while !frontier.is_empty() {
        cancel.check()?;
        if truncated.load(Ordering::Relaxed) {
            break;
        }

        let next_level: Vec<CoreResult<Vec<(PathBuf, usize)>>> = frontier
            .into_par_iter()
            .map(|(dir, depth)| {
                cancel.check()?;
                if truncated.load(Ordering::Relaxed) {
                    return Ok(Vec::new());
                }
                let pattern = build_win32_find_pattern(&dir);
                let wide: Vec<u16> = pattern.encode_utf16().chain(std::iter::once(0)).collect();
                let mut data = WIN32_FIND_DATAW::default();
                let handle = match unsafe {
                    FindFirstFileExW(
                        PCWSTR(wide.as_ptr()),
                        FindExInfoBasic,
                        &mut data as *mut _ as *mut core::ffi::c_void,
                        FindExSearchNameMatch,
                        None,
                        FIND_FIRST_EX_LARGE_FETCH,
                    )
                } {
                    Ok(h) => h,
                    Err(_) => return Ok(Vec::new()),
                };
                let guard = FindHandleGuard(handle);

                let mut subdirs = Vec::new();
                let mut local_own_bytes = 0u64;
                let mut local_file_count = 0u64;
                let mut local_dir_count = 0u64;
                let mut local_files = TopFilesHeap::new(options.top_files);
                let mut local_direct: Vec<(String, u64)> = Vec::new();

                loop {
                    cancel.check()?;
                    let name_len = data
                        .cFileName
                        .iter()
                        .position(|&u| u == 0)
                        .unwrap_or(data.cFileName.len());
                    let os_name = OsString::from_wide(&data.cFileName[..name_len]);
                    if os_name != "." && os_name != ".." {
                        let attrs = data.dwFileAttributes;
                        let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
                        let logical_size = if is_dir {
                            0
                        } else {
                            ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64)
                        };
                        let child_path = dir.join(&os_name);
                        let skip = should_skip_fast_walk_entry(
                            attrs,
                            data.dwReserved0,
                            is_dir,
                            logical_size,
                            || query_allocated_file_size_win32(&child_path),
                        );
                        if !skip {
                            let count = seen_entries.fetch_add(1, Ordering::Relaxed) + 1;
                            if let Some(max_e) = options.max_entries {
                                if count > max_e {
                                    truncated.store(true, Ordering::Relaxed);
                                    break;
                                }
                            }
                            if is_dir {
                                local_dir_count += 1;
                                total_dirs.fetch_add(1, Ordering::Relaxed);
                                let allow_descend = options
                                    .max_depth
                                    .map(|md| depth < md)
                                    .unwrap_or(true);
                                if allow_descend {
                                    subdirs.push((child_path, depth + 1));
                                }
                            } else {
                                if let Some((vol_serial, file_index, link_count)) =
                                    query_file_identity_and_links_win32(&child_path)
                                {
                                    if link_count > 1 {
                                        let shard = (file_index as usize) & 0x0F;
                                        let mut set = seen_hardlinks[shard]
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner());
                                        if !set.insert((vol_serial, file_index)) {
                                            if unsafe { FindNextFileW(guard.0, &mut data) }.is_err()
                                            {
                                                break;
                                            }
                                            continue;
                                        }
                                    }
                                }
                                let size = logical_size;
                                local_own_bytes = local_own_bytes.saturating_add(size);
                                local_file_count = local_file_count.saturating_add(1);
                                total_files.fetch_add(1, Ordering::Relaxed);
                                total_bytes.fetch_add(size, Ordering::Relaxed);
                                local_files.push(size, child_path);
                                local_direct.push((os_name.to_string_lossy().into_owned(), size));
                            }
                        }
                    }

                    if unsafe { FindNextFileW(guard.0, &mut data) }.is_err() {
                        break;
                    }
                }
                drop(guard);

                {
                    let mut map = dir_map.lock().unwrap_or_else(|e| e.into_inner());
                    let self_node = map.entry(dir.clone()).or_insert_with(|| DiskNodeSummary {
                        path: dir.clone(),
                        own_file_bytes: 0,
                        total_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                    });
                    self_node.own_file_bytes =
                        self_node.own_file_bytes.saturating_add(local_own_bytes);
                    let mut cursor = Some(dir.as_path());
                    while let Some(anc) = cursor {
                        let n = map.entry(anc.to_path_buf()).or_insert_with(|| DiskNodeSummary {
                            path: anc.to_path_buf(),
                            own_file_bytes: 0,
                            total_bytes: 0,
                            file_count: 0,
                            dir_count: 0,
                        });
                        n.total_bytes = n.total_bytes.saturating_add(local_own_bytes);
                        n.file_count = n.file_count.saturating_add(local_file_count);
                        n.dir_count = n.dir_count.saturating_add(local_dir_count);
                        if anc == root {
                            break;
                        }
                        cursor = anc.parent();
                    }
                    // Ensure empty/descended subdirectories also appear as tree nodes.
                    for (sub_p, _) in &subdirs {
                        map.entry(sub_p.clone()).or_insert_with(|| DiskNodeSummary {
                            path: sub_p.clone(),
                            own_file_bytes: 0,
                            total_bytes: 0,
                            file_count: 0,
                            dir_count: 0,
                        });
                    }
                }

                if !local_direct.is_empty() {
                    direct_files_map
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .entry(dir.clone())
                        .or_default()
                        .extend(local_direct);
                }

                let sorted_local = local_files.into_sorted_vec();
                if !sorted_local.is_empty() {
                    let mut heap = top_files_buf.lock().unwrap_or_else(|e| e.into_inner());
                    for item in sorted_local {
                        heap.push_summary(item);
                    }
                }

                reporter.report(ProgressEvent {
                    stage: ProgressStage::DiskFastWalk,
                    processed_items: seen_entries.load(Ordering::Relaxed) as u64,
                    estimated_total_items: options.max_entries.map(|v| v as u64),
                    scanned_bytes: total_bytes.load(Ordering::Relaxed),
                    current_path_summary: dir.file_name().map(|n| n.to_string_lossy().into_owned()),
                });

                Ok(subdirs)
            })
            .collect();

        let mut new_frontier = Vec::new();
        for res in next_level {
            new_frontier.extend(res?);
        }
        frontier = new_frontier;
    }

    let final_dirs = dir_map.into_inner().unwrap_or_else(|e| e.into_inner());
    let final_direct = direct_files_map
        .into_inner()
        .unwrap_or_else(|e| e.into_inner());
    let final_files = top_files_buf
        .into_inner()
        .unwrap_or_else(|e| e.into_inner())
        .into_sorted_vec();

    let tree = DiskTreeSession::from_scan_with_cancel(root.clone(), &final_dirs, final_direct, cancel)?;
    let report = finalize_disk_report(
        root,
        DiskScanEngineKind::FastParallelWalk,
        None,
        truncated.load(Ordering::Relaxed),
        started.elapsed().as_millis() as u64,
        total_bytes.load(Ordering::Relaxed),
        total_files.load(Ordering::Relaxed),
        total_dirs.load(Ordering::Relaxed),
        final_dirs,
        final_files,
        options,
    );
    Ok((report, tree))
}

#[cfg(not(windows))]
fn scan_fast_parallel_walk_with_tree(
    options: &DiskScanOptions,
    cancel: &CancelToken,
    _reporter: &dyn ProgressReporter,
    started: Instant,
) -> CoreResult<(DiskScanReport, DiskTreeSession)> {
    use walkdir::WalkDir;
    let mut dir_map: HashMap<PathBuf, DiskNodeSummary> = HashMap::new();
    let mut direct_files: HashMap<PathBuf, Vec<(String, u64)>> = HashMap::new();
    let mut all_files = TopFilesHeap::new(options.top_files);
    let mut total_bytes = 0u64;
    let mut total_files = 0u64;
    let mut total_dirs = 0u64;
    let mut seen = 0usize;
    let mut truncated = false;
    let max_depth = options.max_depth.unwrap_or(usize::MAX);

    for entry_res in WalkDir::new(&options.root)
        .follow_links(false)
        .max_depth(max_depth)
    {
        cancel.check()?;
        let Ok(entry) = entry_res else {
            continue;
        };
        seen += 1;
        if let Some(limit) = options.max_entries {
            if seen > limit {
                truncated = true;
                break;
            }
        }
        if entry.file_type().is_dir() {
            total_dirs += 1;
            dir_map
                .entry(entry.path().to_path_buf())
                .or_insert_with(|| DiskNodeSummary {
                    path: entry.path().to_path_buf(),
                    own_file_bytes: 0,
                    total_bytes: 0,
                    file_count: 0,
                    dir_count: 0,
                });
            continue;
        }
        if entry.file_type().is_file() {
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            total_files = total_files.saturating_add(1);
            total_bytes = total_bytes.saturating_add(size);
            all_files.push(size, entry.path().to_path_buf());
            if let Some(parent) = entry.path().parent() {
                direct_files
                    .entry(parent.to_path_buf())
                    .or_default()
                    .push((entry.file_name().to_string_lossy().into_owned(), size));
                dir_map
                    .entry(parent.to_path_buf())
                    .or_insert_with(|| DiskNodeSummary {
                        path: parent.to_path_buf(),
                        own_file_bytes: 0,
                        total_bytes: 0,
                        file_count: 0,
                        dir_count: 0,
                    })
                    .own_file_bytes += size;
                let mut cursor = Some(parent);
                while let Some(anc) = cursor {
                    let n = dir_map
                        .entry(anc.to_path_buf())
                        .or_insert_with(|| DiskNodeSummary {
                            path: anc.to_path_buf(),
                            own_file_bytes: 0,
                            total_bytes: 0,
                            file_count: 0,
                            dir_count: 0,
                        });
                    n.total_bytes += size;
                    n.file_count += 1;
                    if anc == options.root {
                        break;
                    }
                    cursor = anc.parent();
                }
            }
        }
    }

    let tree = DiskTreeSession::from_scan(options.root.clone(), &dir_map, direct_files);
    let report = finalize_disk_report(
        options.root.clone(),
        DiskScanEngineKind::FastParallelWalk,
        None,
        truncated,
        started.elapsed().as_millis() as u64,
        total_bytes,
        total_files,
        total_dirs,
        dir_map,
        all_files.into_sorted_vec(),
        options,
    );
    Ok((report, tree))
}

/// Atomically persists a `DiskSnapshot` JSON document via `storage::atomic_write_bytes`.
pub fn save_disk_snapshot_atomic(path: &Path, snapshot: &DiskSnapshot) -> CoreResult<()> {
    let bytes = serde_json::to_vec_pretty(snapshot)?;
    atomic_write_bytes(path, &bytes)
}

/// Loads a persisted `DiskSnapshot` JSON document.
pub fn load_disk_snapshot(path: &Path) -> CoreResult<DiskSnapshot> {
    let raw = fs::read_to_string(path)?;
    let snap: DiskSnapshot = serde_json::from_str(&raw)?;
    if snap.schema_version != DISK_SNAPSHOT_SCHEMA_VERSION {
        return Err(CoreError::Snapshot {
            path: path.to_path_buf(),
            reason: "磁盘快照格式不受支持".to_string(),
        });
    }
    Ok(snap)
}

fn saturating_delta_i64(new_b: u64, old_b: u64) -> i64 {
    let diff = (new_b as i128) - (old_b as i128);
    diff.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

fn normalize_snapshot_dir_map(dir_sizes: &BTreeMap<String, u64>) -> BTreeMap<String, (String, u64)> {
    let mut normalized: BTreeMap<String, (String, u64)> = BTreeMap::new();
    for (path, &bytes) in dir_sizes {
        let display = normalize_scan_root_path(Path::new(path))
            .to_string_lossy()
            .into_owned();
        let key = display.to_ascii_lowercase();
        normalized
            .entry(key)
            .and_modify(|(_, existing)| *existing = existing.saturating_add(bytes))
            .or_insert((display, bytes));
    }
    normalized
}

/// Validates that both snapshots belong to the same normalized volume and chronological order,
/// then compares directory sizes using case-insensitive normalized keys.
pub fn try_diff_disk_snapshots(
    older: &DiskSnapshot,
    newer: &DiskSnapshot,
    top_n: usize,
) -> CoreResult<DiskDiffReport> {
    let older_root = normalize_scan_root_path(Path::new(&older.volume_root))
        .to_string_lossy()
        .to_ascii_lowercase();
    let newer_root = normalize_scan_root_path(Path::new(&newer.volume_root))
        .to_string_lossy()
        .to_ascii_lowercase();
    if older_root.is_empty() || newer_root.is_empty() || older_root != newer_root {
        return Err(CoreError::Other("不支持跨磁盘分区对比快照".to_string()));
    }
    if older.captured_at_unix_secs > newer.captured_at_unix_secs {
        return Err(CoreError::Other("请按先后顺序选择两个快照".to_string()));
    }

    let older_dirs = normalize_snapshot_dir_map(&older.dir_sizes);
    let newer_dirs = normalize_snapshot_dir_map(&newer.dir_sizes);
    let net_delta_bytes = saturating_delta_i64(newer.total_bytes, older.total_bytes);
    let mut top_grown = Vec::new();
    let mut top_shrunk = Vec::new();
    let mut added_dirs = Vec::new();
    let mut removed_dirs = Vec::new();

    for (key, (display_path, new_b)) in &newer_dirs {
        match older_dirs.get(key) {
            Some((_, old_b)) => {
                let delta = saturating_delta_i64(*new_b, *old_b);
                if delta > 0 {
                    top_grown.push(DiskDiffEntry {
                        path: display_path.clone(),
                        old_bytes: *old_b,
                        new_bytes: *new_b,
                        delta_bytes: delta,
                    });
                } else if delta < 0 {
                    top_shrunk.push(DiskDiffEntry {
                        path: display_path.clone(),
                        old_bytes: *old_b,
                        new_bytes: *new_b,
                        delta_bytes: delta,
                    });
                }
            }
            None => added_dirs.push(DiskDiffEntry {
                path: display_path.clone(),
                old_bytes: 0,
                new_bytes: *new_b,
                delta_bytes: (*new_b).min(i64::MAX as u64) as i64,
            }),
        }
    }

    for (key, (display_path, old_b)) in &older_dirs {
        if !newer_dirs.contains_key(key) {
            removed_dirs.push(DiskDiffEntry {
                path: display_path.clone(),
                old_bytes: *old_b,
                new_bytes: 0,
                delta_bytes: -((*old_b).min(i64::MAX as u64) as i64),
            });
        }
    }

    top_grown.sort_by(|a, b| b.delta_bytes.cmp(&a.delta_bytes).then_with(|| a.path.cmp(&b.path)));
    top_shrunk.sort_by(|a, b| a.delta_bytes.cmp(&b.delta_bytes).then_with(|| a.path.cmp(&b.path)));
    added_dirs.sort_by(|a, b| b.new_bytes.cmp(&a.new_bytes).then_with(|| a.path.cmp(&b.path)));
    removed_dirs.sort_by(|a, b| b.old_bytes.cmp(&a.old_bytes).then_with(|| a.path.cmp(&b.path)));
    if top_n > 0 {
        top_grown.truncate(top_n);
        top_shrunk.truncate(top_n);
        added_dirs.truncate(top_n);
        removed_dirs.truncate(top_n);
    }

    Ok(DiskDiffReport {
        net_delta_bytes,
        top_grown,
        top_shrunk,
        added_dirs,
        removed_dirs,
    })
}

/// Compares two `DiskSnapshot` instances and returns net delta, top grown/shrunk, added, and removed dirs.
pub fn diff_disk_snapshots(
    older: &DiskSnapshot,
    newer: &DiskSnapshot,
    top_n: usize,
) -> DiskDiffReport {
    try_diff_disk_snapshots(older, newer, top_n).unwrap_or_else(|_| DiskDiffReport {
        net_delta_bytes: 0,
        top_grown: Vec::new(),
        top_shrunk: Vec::new(),
        added_dirs: Vec::new(),
        removed_dirs: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_mft_record(
        parent_ref: u64,
        name: &str,
        is_dir: bool,
        resident_size: Option<u64>,
        non_resident_real_size: Option<(u64, u64, &[u8])>,
    ) -> Vec<u8> {
        let mut raw = vec![0u8; 1024];
        raw[0..4].copy_from_slice(b"FILE");
        let usa_offset = 48usize;
        let usa_count = 3usize; // USN + 2 sectors (1024 / 512)
        raw[4..6].copy_from_slice(&(usa_offset as u16).to_le_bytes());
        raw[6..8].copy_from_slice(&(usa_count as u16).to_le_bytes());
        let first_attr = 56usize;
        raw[20..22].copy_from_slice(&(first_attr as u16).to_le_bytes());
        let flags: u16 = if is_dir { 0x03 } else { 0x01 };
        raw[22..24].copy_from_slice(&flags.to_le_bytes());

        // Write $FILE_NAME (0x30) attribute.
        let mut pos = first_attr;
        let name_utf16: Vec<u16> = name.encode_utf16().collect();
        let fn_content_len = 66 + name_utf16.len() * 2;
        let fn_attr_len = ((24 + fn_content_len) + 7) & !7;
        raw[pos..pos + 4].copy_from_slice(&0x30u32.to_le_bytes());
        raw[pos + 4..pos + 8].copy_from_slice(&(fn_attr_len as u32).to_le_bytes());
        raw[pos + 8] = 0; // resident
        raw[pos + 16..pos + 20].copy_from_slice(&(fn_content_len as u32).to_le_bytes());
        raw[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
        let fn_start = pos + 24;
        raw[fn_start..fn_start + 8].copy_from_slice(&parent_ref.to_le_bytes());
        raw[fn_start + 64] = name_utf16.len() as u8;
        raw[fn_start + 65] = 1; // Win32 namespace
        for (i, u) in name_utf16.iter().enumerate() {
            raw[fn_start + 66 + i * 2..fn_start + 68 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        pos += fn_attr_len;

        // Optional resident $DATA (0x80).
        if let Some(sz) = resident_size {
            let attr_len = ((24 + sz as usize) + 7) & !7;
            raw[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
            raw[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
            raw[pos + 8] = 0; // resident
            raw[pos + 16..pos + 20].copy_from_slice(&(sz as u32).to_le_bytes());
            raw[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
            pos += attr_len;
        }

        // Optional non-resident $DATA (0x80).
        if let Some((real, alloc, runs)) = non_resident_real_size {
            let attr_len = ((64 + runs.len()) + 7) & !7;
            raw[pos..pos + 4].copy_from_slice(&0x80u32.to_le_bytes());
            raw[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
            raw[pos + 8] = 1; // non-resident
            raw[pos + 32..pos + 34].copy_from_slice(&64u16.to_le_bytes());
            raw[pos + 40..pos + 48].copy_from_slice(&alloc.to_le_bytes());
            raw[pos + 48..pos + 56].copy_from_slice(&real.to_le_bytes());
            raw[pos + 64..pos + 64 + runs.len()].copy_from_slice(runs);
            pos += attr_len;
        }

        // End marker.
        raw[pos..pos + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        pos += 4;
        raw[24..28].copy_from_slice(&(1024u32).to_le_bytes());
        let _ = pos;

        // Populate USA fixup values (save original sector ends and stamp USN 0x1234).
        let usn = [0x34u8, 0x12u8];
        raw[usa_offset..usa_offset + 2].copy_from_slice(&usn);
        for s in 0..2 {
            let end = (s + 1) * 512;
            raw[usa_offset + 2 + s * 2] = raw[end - 2];
            raw[usa_offset + 3 + s * 2] = raw[end - 1];
            raw[end - 2..end].copy_from_slice(&usn);
        }

        raw
    }

    #[test]
    fn decodes_positive_negative_fragmented_and_sparse_data_runs() {
        // Run 1: len=0x10 (1 byte), off=+0x0100 (2 bytes) -> start=256, count=16
        // Run 2: len=0x08 (1 byte), off=-0x0080 (0xFF80, 2 bytes signed) -> start=128, count=8
        // Run 3: len=0x04 (1 byte), off_size=0 -> Sparse count=4
        // Terminator: 0x00
        let stream: &[u8] = &[
            0x21, 0x10, 0x00, 0x01,
            0x21, 0x08, 0x80, 0xFF,
            0x01, 0x04,
            0x00,
        ];
        let runs = decode_data_runs(stream).unwrap();
        assert_eq!(
            runs,
            vec![
                DataRun::Allocated {
                    start_lcn: 256,
                    cluster_count: 16
                },
                DataRun::Allocated {
                    start_lcn: 128,
                    cluster_count: 8
                },
                DataRun::Sparse { cluster_count: 4 },
            ]
        );
    }

    #[test]
    fn parses_synthetic_mft_records_with_usa_fixup_and_aggregates_tree() {
        let dir_raw = build_synthetic_mft_record(5, "Projects", true, None, None);
        let file1_raw = build_synthetic_mft_record(30, "tiny.txt", false, Some(128), None);
        let run_bytes: &[u8] = &[0x21, 0x02, 0x50, 0x00, 0x00];
        let file2_raw =
            build_synthetic_mft_record(30, "big.bin", false, None, Some((4096, 8192, run_bytes)));

        let r_dir = parse_mft_file_record(30, &dir_raw, 512).unwrap().unwrap();
        let r_f1 = parse_mft_file_record(31, &file1_raw, 512).unwrap().unwrap();
        let r_f2 = parse_mft_file_record(32, &file2_raw, 512).unwrap().unwrap();
        assert!(r_dir.is_directory);
        assert_eq!(r_f1.data_size, 128);
        assert_eq!(r_f2.data_size, 4096);
        // Non-zero records skip decoding `data_runs` to save RAM; Record 0 decodes them.
        assert!(r_f2.data_runs.is_empty());
        let r0 = parse_mft_file_record(0, &file2_raw, 512).unwrap().unwrap();
        assert_eq!(
            r0.data_runs,
            vec![DataRun::Allocated {
                start_lcn: 80,
                cluster_count: 2
            }]
        );

        let opts = DiskScanOptions::for_root(PathBuf::from(r"C:\"));
        let report = aggregate_mft_records(&[r_dir, r_f1, r_f2], &opts, 5, false);
        assert_eq!(report.engine, DiskScanEngineKind::NtfsMft);
        assert_eq!(report.total_bytes, 4224);
        assert_eq!(report.total_files, 2);
        assert_eq!(report.top_files[0].path, PathBuf::from(r"C:\Projects\big.bin"));
    }

    #[test]
    fn falls_back_gracefully_on_access_denied_and_respects_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(dir.path().join("a.bin"), vec![1u8; 50]).unwrap();
        fs::write(sub.join("b.bin"), vec![2u8; 70]).unwrap();

        let opts = DiskScanOptions {
            root: dir.path().to_path_buf(),
            prefer_mft: true,
            top_dirs: 10,
            top_files: 10,
            snapshot_depth: 2,
            max_depth: Some(1),
            max_entries: Some(1),
        };
        let report = analyze_disk_with_mft_result(
            &opts,
            Err(CoreError::Win32 {
                api: "CreateFileW(volume)",
                code: 5,
                message: "Access is denied".to_string(),
            }),
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();

        assert_eq!(report.engine, DiskScanEngineKind::FastParallelWalk);
        assert_eq!(report.fallback_kind, Some(DiskFallbackKind::Subdirectory));
        assert!(report
            .fallback_reason
            .as_deref()
            .unwrap()
            .contains("常规扫描"));
        assert!(!report
            .fallback_reason
            .as_deref()
            .unwrap()
            .contains("Access is denied"));
        let perm_kind = classify_mft_fallback_kind(
            Path::new(r"C:\"),
            &CoreError::Win32 {
                api: "CreateFileW(volume)",
                code: 5,
                message: "Access is denied".to_string(),
            },
        );
        assert_eq!(perm_kind, DiskFallbackKind::PermissionDenied);
        assert!(format_mft_fallback_reason(perm_kind).contains("管理员身份运行"));
        assert!(report.truncated);
    }

    #[test]
    fn saves_loads_and_diffs_disk_snapshots() {
        let dir = tempfile::tempdir().unwrap();
        let snap_path = dir.path().join("snap.json");
        let mut old_dirs = BTreeMap::new();
        old_dirs.insert(r"C:\A".to_string(), 100);
        old_dirs.insert(r"C:\B".to_string(), 500);
        old_dirs.insert(r"C:\Gone".to_string(), 80);
        let older = DiskSnapshot {
            schema_version: DISK_SNAPSHOT_SCHEMA_VERSION,
            volume_root: r"C:\".to_string(),
            captured_at_unix_secs: 1,
            captured_at_utc: format_utc_iso8601(1),
            total_bytes: 680,
            dir_sizes: old_dirs,
        };
        save_disk_snapshot_atomic(&snap_path, &older).unwrap();
        let loaded = load_disk_snapshot(&snap_path).unwrap();
        assert_eq!(loaded, older);

        let mut new_dirs = BTreeMap::new();
        new_dirs.insert(r"C:\A".to_string(), 350);
        new_dirs.insert(r"C:\B".to_string(), 400);
        new_dirs.insert(r"C:\New".to_string(), 200);
        let newer = DiskSnapshot {
            total_bytes: 950,
            dir_sizes: new_dirs,
            ..older
        };

        let diff = diff_disk_snapshots(&loaded, &newer, 10);
        assert_eq!(diff.net_delta_bytes, 270);
        assert_eq!(diff.top_grown[0].path, r"C:\A");
        assert_eq!(diff.top_grown[0].delta_bytes, 250);
        assert_eq!(diff.top_shrunk[0].path, r"C:\B");
        assert_eq!(diff.added_dirs[0].path, r"C:\New");
        assert_eq!(diff.removed_dirs[0].path, r"C:\Gone");
    }

    #[test]
    fn rejects_invalid_usa_offset_lcn_overflow_and_filters_meta_records() {
        // usa_offset < 48 must be rejected.
        let mut bad_usa = vec![0u8; 1024];
        bad_usa[0..4].copy_from_slice(b"FILE");
        bad_usa[4..6].copy_from_slice(&40u16.to_le_bytes());
        bad_usa[6..8].copy_from_slice(&3u16.to_le_bytes());
        bad_usa[22..24].copy_from_slice(&1u16.to_le_bytes());
        bad_usa[24..28].copy_from_slice(&1024u32.to_le_bytes());
        assert!(parse_mft_file_record(20, &bad_usa, 512).is_err());

        // Cross-sector USA fixup validation even when bytes_in_use < 1024.
        let mut short_use = build_synthetic_mft_record(5, "short.txt", false, Some(16), None);
        short_use[24..28].copy_from_slice(&200u32.to_le_bytes());
        // Corrupt sector 2 USN tail.
        short_use[1022] ^= 0xFF;
        assert!(parse_mft_file_record(21, &short_use, 512).is_err());

        // LCN overflow past u64::MAX must fail (i64::MAX + i64::MAX + 5 > u64::MAX).
        let overflow: &[u8] = &[
            0x81, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
            0x81, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
            0x11, 0x01, 0x05,
            0x00,
        ];
        assert!(decode_data_runs(overflow).is_err());

        // Records < 16 are NTFS metadata and must be excluded from aggregation.
        let meta = ParsedMftRecord {
            record_index: 0,
            parent_ref: 5,
            name: "$MFT".to_string(),
            is_directory: false,
            data_size: 999_999,
            allocated_size: 999_999,
            ..Default::default()
        };
        let opts = DiskScanOptions::for_root(PathBuf::from(r"C:\"));
        let rep = aggregate_mft_records(&[meta], &opts, 0, false);
        assert_eq!(rep.total_files, 0);
        assert_eq!(rep.total_bytes, 0);
    }

    #[test]
    fn disk_tree_session_drills_down_five_levels_with_pagination_and_mft() {
        let dir = tempfile::tempdir().unwrap();
        let d1 = dir.path().join("l1");
        let d2 = d1.join("l2");
        let d3 = d2.join("l3");
        let d4 = d3.join("l4");
        let d5 = d4.join("l5");
        fs::create_dir_all(&d5).unwrap();
        fs::write(d5.join("deep.bin"), vec![1u8; 400]).unwrap();
        fs::write(d1.join("alpha.bin"), vec![2u8; 100]).unwrap();
        fs::write(d1.join("beta.bin"), vec![3u8; 50]).unwrap();

        let opts = DiskScanOptions {
            root: dir.path().to_path_buf(),
            prefer_mft: false,
            top_dirs: 10,
            top_files: 10,
            snapshot_depth: 2,
            max_depth: None,
            max_entries: None,
        };
        let (rep, tree) =
            analyze_disk_with_tree(&opts, &CancelToken::new(), &NoopProgressReporter).unwrap();
        assert_eq!(rep.total_bytes, 550);

        let root_page = tree.get_children("", 0, 10).unwrap();
        assert!(root_page.parent_path.is_none());
        assert_eq!(root_page.breadcrumbs.len(), 1);
        assert_eq!(root_page.total_children, 1);
        assert_eq!(root_page.nodes[0].name, "l1");
        assert_eq!(root_page.nodes[0].total_bytes, 550);
        assert!((root_page.nodes[0].share_percent - 100.0).abs() < 0.01);

        // Verify pagination inside `l1` (children: l2=400, alpha=100, beta=50).
        let p0 = tree.get_children(&d1.to_string_lossy(), 0, 2).unwrap();
        assert_eq!(p0.total_children, 3);
        assert_eq!(p0.nodes.len(), 2);
        assert_eq!(p0.nodes[0].name, "l2");
        assert_eq!(p0.nodes[1].name, "alpha.bin");
        assert!(p0.parent_path.is_some());
        let p1 = tree.get_children(&d1.to_string_lossy(), 2, 2).unwrap();
        assert_eq!(p1.nodes.len(), 1);
        assert_eq!(p1.nodes[0].name, "beta.bin");

        // Drill down through l2 -> l3 -> l4 -> l5.
        let p2 = tree.get_children(&d2.to_string_lossy(), 0, 10).unwrap();
        assert_eq!(p2.nodes[0].name, "l3");
        let p3 = tree.get_children(&d3.to_string_lossy(), 0, 10).unwrap();
        assert_eq!(p3.nodes[0].name, "l4");
        let p4 = tree.get_children(&d4.to_string_lossy(), 0, 10).unwrap();
        assert_eq!(p4.nodes[0].name, "l5");
        let p5 = tree.get_children(&d5.to_string_lossy(), 0, 10).unwrap();
        assert_eq!(p5.breadcrumbs.len(), 6);
        assert_eq!(p5.nodes[0].name, "deep.bin");
        assert_eq!(p5.nodes[0].total_bytes, 400);

        // Synthetic MFT records must also produce a drillable tree session.
        let recs = vec![
            ParsedMftRecord {
                record_index: 20,
                parent_ref: 5,
                name: "Data".to_string(),
                is_directory: true,
                ..Default::default()
            },
            ParsedMftRecord {
                record_index: 21,
                parent_ref: 20,
                name: "big.dat".to_string(),
                is_directory: false,
                data_size: 1024,
                allocated_size: 4096,
                ..Default::default()
            },
        ];
        let (mft_rep, mft_tree) = aggregate_mft_records_with_tree(
            &recs,
            &DiskScanOptions::for_root(PathBuf::from(r"C:\")),
            1,
            false,
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(mft_rep.total_bytes, 1024);
        let mft_root = mft_tree.get_children(r"C:\", 0, 10).unwrap();
        assert_eq!(mft_root.nodes[0].name, "Data");
        let mft_data = mft_tree.get_children(r"C:\Data", 0, 10).unwrap();
        assert_eq!(mft_data.nodes[0].name, "big.dat");
        assert_eq!(mft_data.nodes[0].total_bytes, 1024);
    }

    #[test]
    fn supports_4kn_usa_512b_stride_and_rejects_short_usa() {
        // 4Kn volume (4096B sector) with 1024B FILE record uses fixed 512B USA stride (2 strides).
        let raw = build_synthetic_mft_record(5, "fourkn.bin", false, Some(256), None);
        let parsed = parse_mft_file_record(40, &raw, 4096).unwrap().unwrap();
        assert_eq!(parsed.name, "fourkn.bin");
        assert_eq!(parsed.data_size, 256);

        // usa_count == 2 gives only 1 stride replacement for a 1024B (2-stride) record -> Err.
        let mut short_usa = raw.clone();
        short_usa[6..8].copy_from_slice(&2u16.to_le_bytes());
        assert!(parse_mft_file_record(41, &short_usa, 4096).is_err());
    }

    #[test]
    fn folds_extension_record_data_skips_cloud_and_avoids_double_count() {
        // Base record 50 has $FILE_NAME but 0 size; extension record 51 references base 50 with $DATA.
        let base_raw = build_synthetic_mft_record(5, "huge.iso", false, None, None);
        let mut ext_raw = build_synthetic_mft_record(
            5,
            "huge.iso",
            false,
            None,
            Some((8192, 8192, &[0x21, 0x02, 0x10, 0x00, 0x00])),
        );
        ext_raw[32..40].copy_from_slice(&50u64.to_le_bytes());

        // Extension record 52 carrying $FILE_NAME is retained so overflowed directory/file names can backfill.
        let mut ext_fn_only = build_synthetic_mft_record(5, "dup_name.iso", false, None, None);
        ext_fn_only[32..40].copy_from_slice(&50u64.to_le_bytes());

        // Extension record 53 with neither $FILE_NAME, $DATA, cloud flag, nor $ATTRIBUTE_LIST is dropped.
        let mut ext_empty = vec![0u8; 1024];
        ext_empty[0..4].copy_from_slice(b"FILE");
        ext_empty[4..6].copy_from_slice(&48u16.to_le_bytes());
        ext_empty[6..8].copy_from_slice(&3u16.to_le_bytes());
        ext_empty[20..22].copy_from_slice(&56u16.to_le_bytes());
        ext_empty[22..24].copy_from_slice(&1u16.to_le_bytes());
        ext_empty[24..28].copy_from_slice(&1024u32.to_le_bytes());
        ext_empty[32..40].copy_from_slice(&50u64.to_le_bytes());
        ext_empty[56..60].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let usn_e = [0x11u8, 0x22u8];
        ext_empty[48..50].copy_from_slice(&usn_e);
        for s in 0..2 {
            let end = (s + 1) * 512;
            ext_empty[50 + s * 2] = ext_empty[end - 2];
            ext_empty[51 + s * 2] = ext_empty[end - 1];
            ext_empty[end - 2..end].copy_from_slice(&usn_e);
        }

        let base = parse_mft_file_record(50, &base_raw, 512).unwrap().unwrap();
        let ext_data = parse_mft_file_record(51, &ext_raw, 512).unwrap().unwrap();
        let ext_fn = parse_mft_file_record(52, &ext_fn_only, 512).unwrap().unwrap();
        let ext_none = parse_mft_file_record(53, &ext_empty, 512).unwrap();
        assert_eq!(ext_data.base_record_ref, Some(50));
        assert_eq!(ext_fn.base_record_ref, Some(50));
        assert!(ext_none.is_none());

        // Cloud placeholder file marked via $STANDARD_INFORMATION (0x10) with allocated_size == 0 must be skipped.
        let mut cloud_rec = ParsedMftRecord {
            record_index: 60,
            parent_ref: 5,
            name: "cloud.bin".to_string(),
            is_directory: false,
            data_size: 4096,
            allocated_size: 0,
            ..Default::default()
        };
        let mut raw_si = vec![0u8; 1024];
        raw_si[0..4].copy_from_slice(b"FILE");
        raw_si[4..6].copy_from_slice(&48u16.to_le_bytes());
        raw_si[6..8].copy_from_slice(&3u16.to_le_bytes());
        raw_si[20..22].copy_from_slice(&56u16.to_le_bytes());
        raw_si[22..24].copy_from_slice(&1u16.to_le_bytes());
        let mut p = 56usize;
        let si_content_len = 48usize;
        let si_attr_len = 24 + si_content_len;
        raw_si[p..p + 4].copy_from_slice(&0x10u32.to_le_bytes());
        raw_si[p + 4..p + 8].copy_from_slice(&(si_attr_len as u32).to_le_bytes());
        raw_si[p + 16..p + 20].copy_from_slice(&(si_content_len as u32).to_le_bytes());
        raw_si[p + 20..p + 22].copy_from_slice(&24u16.to_le_bytes());
        raw_si[p + 24 + 32..p + 24 + 36]
            .copy_from_slice(&NTFS_FILE_ATTR_RECALL_ON_DATA_ACCESS.to_le_bytes());
        p += si_attr_len;
        let fn_len = 66 + 9 * 2;
        let fn_attr_len = ((24 + fn_len) + 7) & !7;
        raw_si[p..p + 4].copy_from_slice(&0x30u32.to_le_bytes());
        raw_si[p + 4..p + 8].copy_from_slice(&(fn_attr_len as u32).to_le_bytes());
        raw_si[p + 16..p + 20].copy_from_slice(&(fn_len as u32).to_le_bytes());
        raw_si[p + 20..p + 22].copy_from_slice(&24u16.to_le_bytes());
        raw_si[p + 24..p + 32].copy_from_slice(&5u64.to_le_bytes());
        raw_si[p + 24 + 64] = 9;
        raw_si[p + 24 + 65] = 1;
        for (i, u) in "cloud.bin".encode_utf16().enumerate() {
            raw_si[p + 24 + 66 + i * 2..p + 24 + 68 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        p += fn_attr_len;
        raw_si[p..p + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        raw_si[24..28].copy_from_slice(&1024u32.to_le_bytes());
        let usn = [0x55u8, 0xAAu8];
        raw_si[48..50].copy_from_slice(&usn);
        for s in 0..2 {
            let end = (s + 1) * 512;
            raw_si[50 + s * 2] = raw_si[end - 2];
            raw_si[51 + s * 2] = raw_si[end - 1];
            raw_si[end - 2..end].copy_from_slice(&usn);
        }
        cloud_rec.is_cloud_placeholder = parse_mft_file_record(60, &raw_si, 512)
            .unwrap()
            .unwrap()
            .is_cloud_placeholder;
        assert!(cloud_rec.is_cloud_placeholder);

        let opts = DiskScanOptions::for_root(PathBuf::from(r"C:\"));
        let rep = aggregate_mft_records(&[base, ext_data, ext_fn, cloud_rec], &opts, 0, false);
        assert_eq!(rep.total_files, 1);
        assert_eq!(rep.total_bytes, 8192);
        assert_eq!(rep.top_files[0].path, PathBuf::from(r"C:\huge.iso"));
    }

    #[test]
    fn hydrated_offline_file_counted_and_unhydrated_cloud_placeholder_skipped() {
        let build_cloud_raw = |attrs: u32, real: u64, alloc: u64, name: &str| {
            let mut raw = vec![0u8; 1024];
            raw[0..4].copy_from_slice(b"FILE");
            raw[4..6].copy_from_slice(&48u16.to_le_bytes());
            raw[6..8].copy_from_slice(&3u16.to_le_bytes());
            raw[20..22].copy_from_slice(&56u16.to_le_bytes());
            raw[22..24].copy_from_slice(&1u16.to_le_bytes());
            let mut p = 56usize;
            let si_len = 48usize;
            let si_attr = 24 + si_len;
            raw[p..p + 4].copy_from_slice(&0x10u32.to_le_bytes());
            raw[p + 4..p + 8].copy_from_slice(&(si_attr as u32).to_le_bytes());
            raw[p + 16..p + 20].copy_from_slice(&(si_len as u32).to_le_bytes());
            raw[p + 20..p + 22].copy_from_slice(&24u16.to_le_bytes());
            raw[p + 24 + 32..p + 24 + 36].copy_from_slice(&attrs.to_le_bytes());
            p += si_attr;

            let name_u16: Vec<u16> = name.encode_utf16().collect();
            let fn_len = 66 + name_u16.len() * 2;
            let fn_attr = ((24 + fn_len) + 7) & !7;
            raw[p..p + 4].copy_from_slice(&0x30u32.to_le_bytes());
            raw[p + 4..p + 8].copy_from_slice(&(fn_attr as u32).to_le_bytes());
            raw[p + 16..p + 20].copy_from_slice(&(fn_len as u32).to_le_bytes());
            raw[p + 20..p + 22].copy_from_slice(&24u16.to_le_bytes());
            raw[p + 24..p + 32].copy_from_slice(&5u64.to_le_bytes());
            raw[p + 24 + 64] = name_u16.len() as u8;
            raw[p + 24 + 65] = 1;
            for (i, u) in name_u16.iter().enumerate() {
                raw[p + 24 + 66 + i * 2..p + 24 + 68 + i * 2].copy_from_slice(&u.to_le_bytes());
            }
            p += fn_attr;

            let runs: &[u8] = &[0x21, 0x02, 0x10, 0x00, 0x00];
            let data_attr = ((64 + runs.len()) + 7) & !7;
            raw[p..p + 4].copy_from_slice(&0x80u32.to_le_bytes());
            raw[p + 4..p + 8].copy_from_slice(&(data_attr as u32).to_le_bytes());
            raw[p + 8] = 1;
            raw[p + 32..p + 34].copy_from_slice(&64u16.to_le_bytes());
            raw[p + 40..p + 48].copy_from_slice(&alloc.to_le_bytes());
            raw[p + 48..p + 56].copy_from_slice(&real.to_le_bytes());
            raw[p + 64..p + 64 + runs.len()].copy_from_slice(runs);
            p += data_attr;

            raw[p..p + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
            raw[24..28].copy_from_slice(&1024u32.to_le_bytes());
            let usn = [0x33u8, 0x77u8];
            raw[48..50].copy_from_slice(&usn);
            for s in 0..2 {
                let end = (s + 1) * 512;
                raw[50 + s * 2] = raw[end - 2];
                raw[51 + s * 2] = raw[end - 1];
                raw[end - 2..end].copy_from_slice(&usn);
            }
            raw
        };

        let hydrated_raw = build_cloud_raw(NTFS_FILE_ATTR_OFFLINE, 200_000, 204_800, "video.mp4");
        let placeholder_raw = build_cloud_raw(
            NTFS_FILE_ATTR_OFFLINE | NTFS_FILE_ATTR_REPARSE_POINT,
            500_000,
            0,
            "stub.mp4",
        );
        let hydrated = parse_mft_file_record(70, &hydrated_raw, 512).unwrap().unwrap();
        let placeholder = parse_mft_file_record(71, &placeholder_raw, 512).unwrap().unwrap();
        assert!(!hydrated.is_cloud_placeholder);
        assert!(placeholder.is_cloud_placeholder);

        let opts = DiskScanOptions::for_root(PathBuf::from(r"D:\"));
        let rep = aggregate_mft_records(&[hydrated, placeholder], &opts, 0, false);
        assert_eq!(rep.total_files, 1);
        assert_eq!(rep.total_bytes, 200_000);
        assert_eq!(rep.top_files[0].path, PathBuf::from(r"D:\video.mp4"));

        // FastParallelWalk guard checks.
        assert!(!should_skip_fast_walk_entry(
            NTFS_FILE_ATTR_OFFLINE,
            0,
            false,
            100_000,
            || Some(0)
        ));
        assert!(should_skip_fast_walk_entry(
            NTFS_FILE_ATTR_OFFLINE | NTFS_FILE_ATTR_REPARSE_POINT,
            0x9000_001A,
            false,
            100_000,
            || Some(0)
        ));
        assert!(!should_skip_fast_walk_entry(
            NTFS_FILE_ATTR_OFFLINE | NTFS_FILE_ATTR_REPARSE_POINT,
            0x9000_001A,
            false,
            100_000,
            || Some(102_400)
        ));
        assert!(should_skip_fast_walk_entry(
            NTFS_FILE_ATTR_RECALL_ON_DATA_ACCESS,
            0,
            false,
            100_000,
            || Some(102_400)
        ));
        assert!(!should_skip_fast_walk_entry(
            NTFS_FILE_ATTR_OFFLINE | NTFS_FILE_ATTR_RECALL_ON_OPEN,
            0,
            true,
            0,
            || None
        ));
    }

    #[test]
    fn attribute_list_directory_backfills_name_from_extension_and_checks_sequence() {
        // Base directory record 100 has $ATTRIBUTE_LIST (0x20) but NO $FILE_NAME.
        let mut base_dir = vec![0u8; 1024];
        base_dir[0..4].copy_from_slice(b"FILE");
        base_dir[4..6].copy_from_slice(&48u16.to_le_bytes());
        base_dir[6..8].copy_from_slice(&3u16.to_le_bytes());
        base_dir[16..18].copy_from_slice(&7u16.to_le_bytes()); // sequence = 7
        base_dir[20..22].copy_from_slice(&56u16.to_le_bytes());
        base_dir[22..24].copy_from_slice(&3u16.to_le_bytes()); // in-use + directory
        base_dir[56..60].copy_from_slice(&0x20u32.to_le_bytes()); // $ATTRIBUTE_LIST
        base_dir[60..64].copy_from_slice(&24u32.to_le_bytes());
        base_dir[80..84].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        base_dir[24..28].copy_from_slice(&1024u32.to_le_bytes());
        let usn = [0x44u8, 0x88u8];
        base_dir[48..50].copy_from_slice(&usn);
        for s in 0..2 {
            let end = (s + 1) * 512;
            base_dir[50 + s * 2] = base_dir[end - 2];
            base_dir[51 + s * 2] = base_dir[end - 1];
            base_dir[end - 2..end].copy_from_slice(&usn);
        }

        // Extension record 101 holds the overflowed $FILE_NAME "Media" with matching base_sequence = 7.
        let mut ext_dir = build_synthetic_mft_record(5, "Media", true, None, None);
        let base_ref = 100u64 | (7u64 << 48);
        ext_dir[32..40].copy_from_slice(&base_ref.to_le_bytes());
        let usn_x = [0x34u8, 0x12u8];
        // Re-apply USA fixup for modified bytes in stride 0.
        let mut ext_fixed = ext_dir.clone();
        for s in 0..2 {
            let end = (s + 1) * 512;
            ext_fixed[48 + 2 + s * 2] = ext_fixed[end - 2];
            ext_fixed[48 + 3 + s * 2] = ext_fixed[end - 1];
        }
        ext_dir[48..50].copy_from_slice(&usn_x);
        // Since header offset 32..40 is outside sector-end tails (510/1022), USA fixup remains valid.

        // Mismatched extension record 102 with wrong base_sequence = 99 must be ignored.
        let mut ext_bad_seq = ext_dir.clone();
        let bad_base_ref = 100u64 | (99u64 << 48);
        ext_bad_seq[32..40].copy_from_slice(&bad_base_ref.to_le_bytes());

        let parsed_base = parse_mft_file_record(100, &base_dir, 512).unwrap().unwrap();
        let parsed_ext = parse_mft_file_record(101, &ext_dir, 512).unwrap().unwrap();
        let parsed_bad = parse_mft_file_record(102, &ext_bad_seq, 512).unwrap().unwrap();
        assert!(parsed_base.has_attribute_list);
        assert!(parsed_base.name.is_empty());
        assert_eq!(parsed_ext.base_sequence, 7);

        let child_ok = ParsedMftRecord {
            record_index: 103,
            sequence_number: 1,
            parent_ref: 100,
            parent_sequence: 7,
            name: "clip.mkv".to_string(),
            is_directory: false,
            data_size: 4096,
            allocated_size: 4096,
            ..Default::default()
        };
        let child_stale_slot = ParsedMftRecord {
            record_index: 104,
            sequence_number: 1,
            parent_ref: 100,
            parent_sequence: 2, // mismatched reused slot
            name: "stale.bin".to_string(),
            is_directory: false,
            data_size: 8192,
            allocated_size: 8192,
            ..Default::default()
        };

        let opts = DiskScanOptions::for_root(PathBuf::from(r"D:\"));
        let (rep, _tree, orphans) = aggregate_mft_records_with_tree_and_stats(
            &[parsed_base, parsed_bad, parsed_ext, child_ok, child_stale_slot],
            &opts,
            0,
            false,
            &CancelToken::new(),
        )
        .unwrap();
        assert_eq!(rep.total_files, 1);
        assert_eq!(rep.total_bytes, 4096);
        assert_eq!(rep.top_files[0].path, PathBuf::from(r"D:\Media\clip.mkv"));
        assert_eq!(orphans, 8192);
    }

    #[test]
    fn parses_ntfs_30_record_with_usa_offset_42() {
        let mut raw = vec![0u8; 1024];
        raw[0..4].copy_from_slice(b"FILE");
        let usa_offset = 42usize;
        let usa_count = 3usize;
        let first_attr = 48usize;
        raw[4..6].copy_from_slice(&(usa_offset as u16).to_le_bytes());
        raw[6..8].copy_from_slice(&(usa_count as u16).to_le_bytes());
        raw[20..22].copy_from_slice(&(first_attr as u16).to_le_bytes());
        raw[22..24].copy_from_slice(&1u16.to_le_bytes());
        raw[24..28].copy_from_slice(&1024u32.to_le_bytes());

        let name_u16: Vec<u16> = "ntfs30.txt".encode_utf16().collect();
        let fn_len = 66 + name_u16.len() * 2;
        let fn_attr = ((24 + fn_len) + 7) & !7;
        let p = first_attr;
        raw[p..p + 4].copy_from_slice(&0x30u32.to_le_bytes());
        raw[p + 4..p + 8].copy_from_slice(&(fn_attr as u32).to_le_bytes());
        raw[p + 16..p + 20].copy_from_slice(&(fn_len as u32).to_le_bytes());
        raw[p + 20..p + 22].copy_from_slice(&24u16.to_le_bytes());
        raw[p + 24..p + 32].copy_from_slice(&5u64.to_le_bytes());
        raw[p + 24 + 64] = name_u16.len() as u8;
        raw[p + 24 + 65] = 1;
        for (i, u) in name_u16.iter().enumerate() {
            raw[p + 24 + 66 + i * 2..p + 24 + 68 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        raw[p + fn_attr..p + fn_attr + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let usn = [0x21u8, 0x43u8];
        raw[usa_offset..usa_offset + 2].copy_from_slice(&usn);
        for s in 0..2 {
            let end = (s + 1) * 512;
            raw[usa_offset + 2 + s * 2] = raw[end - 2];
            raw[usa_offset + 3 + s * 2] = raw[end - 1];
            raw[end - 2..end].copy_from_slice(&usn);
        }

        let parsed = parse_mft_file_record(80, &raw, 512).unwrap().unwrap();
        assert_eq!(parsed.name, "ntfs30.txt");
    }

    #[test]
    fn mft_cross_check_fallback_decision_triggers_on_severe_undercount_or_orphans() {
        // Under 50 GiB volume does not trigger cross-check fallback.
        assert!(!should_trigger_mft_cross_check_fallback(40 * GIB, 5 * GIB, 0));
        // Over 50 GiB volume with >45% undercount and >50 GiB gap triggers fallback.
        assert!(should_trigger_mft_cross_check_fallback(200 * GIB, 90 * GIB, 0));
        // Healthy coverage does not trigger fallback.
        assert!(!should_trigger_mft_cross_check_fallback(200 * GIB, 185 * GIB, 0));
        // High orphan dropped bytes (>10 GiB) triggers fallback even if total looks close.
        assert!(should_trigger_mft_cross_check_fallback(200 * GIB, 180 * GIB, 12 * GIB));
        // Adopt fallback only when significantly closer to volume used bytes.
        assert!(should_adopt_fallback_rescan(200 * GIB, 90 * GIB, 190 * GIB));
        assert!(!should_adopt_fallback_rescan(200 * GIB, 90 * GIB, 92 * GIB));
    }

    #[test]
    fn iterative_path_builder_handles_deep_chain_without_stack_overflow() {
        let mut recs = Vec::with_capacity(2005);
        for i in 0..2000u64 {
            let rec_idx = 20 + i;
            let parent = if i == 0 { 5 } else { rec_idx - 1 };
            recs.push(ParsedMftRecord {
                record_index: rec_idx,
                parent_ref: parent,
                name: format!("d{i}"),
                is_directory: true,
                ..Default::default()
            });
        }
        recs.push(ParsedMftRecord {
            record_index: 2020,
            parent_ref: 2019,
            name: "leaf.bin".to_string(),
            is_directory: false,
            data_size: 100,
            ..Default::default()
        });
        let opts = DiskScanOptions::for_root(PathBuf::from(r"C:\"));
        let rep = aggregate_mft_records(&recs, &opts, 0, false);
        // Depth > MAX_MFT_PATH_DEPTH (512) is safely dropped without panicking/stack overflow.
        assert_eq!(rep.total_files, 0);
        assert_eq!(rep.total_dirs, MAX_MFT_PATH_DEPTH as u64);
    }

    #[test]
    fn respects_top_files_zero_max_depth_and_case_collision_merge() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.bin"), vec![1u8; 32]).unwrap();
        fs::write(dir.path().join("b.bin"), vec![2u8; 64]).unwrap();

        let opts = DiskScanOptions {
            root: dir.path().to_path_buf(),
            prefer_mft: false,
            top_dirs: 5,
            top_files: 0,
            snapshot_depth: 2,
            max_depth: Some(2),
            max_entries: None,
        };
        let walk_rep =
            analyze_disk_with_progress(&opts, &CancelToken::new(), &NoopProgressReporter).unwrap();
        assert!(walk_rep.top_files.is_empty());

        let recs = vec![
            ParsedMftRecord {
                record_index: 20,
                parent_ref: 5,
                name: "L1".to_string(),
                is_directory: true,
                ..Default::default()
            },
            ParsedMftRecord {
                record_index: 21,
                parent_ref: 20,
                name: "L2".to_string(),
                is_directory: true,
                ..Default::default()
            },
            ParsedMftRecord {
                record_index: 22,
                parent_ref: 21,
                name: "deep.bin".to_string(),
                is_directory: false,
                data_size: 99,
                ..Default::default()
            },
            ParsedMftRecord {
                record_index: 23,
                parent_ref: 20,
                name: "ok.bin".to_string(),
                is_directory: false,
                data_size: 10,
                ..Default::default()
            },
        ];
        let mft_opts = DiskScanOptions {
            root: PathBuf::from(r"C:\"),
            prefer_mft: true,
            top_dirs: 5,
            top_files: 0,
            snapshot_depth: 2,
            max_depth: Some(2),
            max_entries: None,
        };
        let mft_rep = aggregate_mft_records(&recs, &mft_opts, 0, false);
        assert!(mft_rep.top_files.is_empty());
        assert!(mft_rep.truncated);
        assert_eq!(mft_rep.total_files, 1);
        assert_eq!(mft_rep.total_bytes, 10);

        // Case-folding collision in DiskTreeSession merges stats instead of overwriting.
        let mut dir_nodes = HashMap::new();
        dir_nodes.insert(
            PathBuf::from(r"C:\"),
            DiskNodeSummary {
                path: PathBuf::from(r"C:\"),
                own_file_bytes: 0,
                total_bytes: 30,
                file_count: 2,
                dir_count: 1,
            },
        );
        dir_nodes.insert(
            PathBuf::from(r"C:\Docs"),
            DiskNodeSummary {
                path: PathBuf::from(r"C:\Docs"),
                own_file_bytes: 10,
                total_bytes: 10,
                file_count: 1,
                dir_count: 0,
            },
        );
        dir_nodes.insert(
            PathBuf::from(r"C:\docs"),
            DiskNodeSummary {
                path: PathBuf::from(r"C:\docs"),
                own_file_bytes: 20,
                total_bytes: 20,
                file_count: 1,
                dir_count: 0,
            },
        );
        let tree = DiskTreeSession::from_scan(PathBuf::from(r"C:\"), &dir_nodes, HashMap::new());
        let root_page = tree.get_children(r"C:\", 0, 10).unwrap();
        assert_eq!(root_page.nodes.len(), 1);
        assert_eq!(root_page.nodes[0].total_bytes, 30);
        assert_eq!(root_page.nodes[0].file_count, 2);
    }

    #[test]
    fn classifies_all_disk_fallback_kinds_accurately() {
        let vol = Path::new(r"C:\");
        let sub = Path::new(r"C:\SomeDir");

        assert_eq!(
            classify_mft_fallback_kind(
                sub,
                &CoreError::Other("any".to_string())
            ),
            DiskFallbackKind::Subdirectory
        );
        assert_eq!(
            classify_mft_fallback_kind(
                vol,
                &CoreError::Win32 {
                    api: "CreateFileW(volume)",
                    code: 5,
                    message: "Access denied".to_string(),
                }
            ),
            DiskFallbackKind::PermissionDenied
        );
        assert_eq!(
            classify_mft_fallback_kind(
                vol,
                &CoreError::Other("volume D:\\ filesystem is 'exFAT', not NTFS".to_string())
            ),
            DiskFallbackKind::NotNtfs
        );
        assert_eq!(
            classify_mft_fallback_kind(
                vol,
                &CoreError::Other("short read on MFT Record 0".to_string())
            ),
            DiskFallbackKind::MftError
        );

        assert_eq!(
            serde_json::to_value(DiskFallbackKind::PermissionDenied).unwrap(),
            "permission_denied"
        );
        assert_eq!(
            serde_json::to_value(DiskFallbackKind::NotNtfs).unwrap(),
            "not_ntfs"
        );
        assert_eq!(
            serde_json::to_value(DiskFallbackKind::Subdirectory).unwrap(),
            "subdirectory"
        );
        assert_eq!(
            serde_json::to_value(DiskFallbackKind::MftCrossCheck).unwrap(),
            "mft_cross_check"
        );
        assert_eq!(
            serde_json::to_value(DiskFallbackKind::MftError).unwrap(),
            "mft_error"
        );

        let dir = tempfile::tempdir().unwrap();
        let (rep, _) = analyze_disk_with_tree(
            &DiskScanOptions {
                root: dir.path().to_path_buf(),
                prefer_mft: true,
                top_dirs: 5,
                top_files: 5,
                snapshot_depth: 1,
                max_depth: Some(1),
                max_entries: Some(50),
            },
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(rep.fallback_kind, Some(DiskFallbackKind::Subdirectory));
        assert_eq!(rep.engine, DiskScanEngineKind::FastParallelWalk);

        let mft_ok = analyze_disk_with_mft_result(
            &DiskScanOptions::for_root(dir.path().to_path_buf()),
            Ok(DiskScanReport {
                root: PathBuf::from(r"C:\"),
                engine: DiskScanEngineKind::NtfsMft,
                fallback_reason: None,
                fallback_kind: None,
                truncated: false,
                elapsed_ms: 1,
                total_bytes: 0,
                total_files: 0,
                total_dirs: 0,
                top_dirs: Vec::new(),
                top_files: Vec::new(),
                snapshot: DiskSnapshot {
                    schema_version: DISK_SNAPSHOT_SCHEMA_VERSION,
                    volume_root: r"C:\".to_string(),
                    captured_at_unix_secs: 0,
                    captured_at_utc: "1970-01-01T00:00:00Z".to_string(),
                    total_bytes: 0,
                    dir_sizes: BTreeMap::new(),
                },
            }),
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(mft_ok.fallback_kind, None);
    }

    #[test]
    fn rejects_invalid_mft_usa_bounds_keeps_hydrated_cloud_files_and_accepts_extended_vol_root() {
        // Extended volume root `\\?\C:\` must be recognized.
        assert!(is_volume_root_path(Path::new(r"\\?\C:\")));
        assert!(is_volume_root_path(Path::new(r"C:\")));
        assert!(!is_volume_root_path(Path::new(r"\\?\C:\Windows")));

        // Hydrated OneDrive/Cloud file (`REPARSE_POINT`, tag 0x9000_001A, compressed_size > 0) stays.
        const CLOUD_TAG: u32 = 0x9000_001A;
        assert!(!should_skip_fast_walk_entry(
            NTFS_FILE_ATTR_REPARSE_POINT,
            CLOUD_TAG,
            false,
            4096,
            || Some(4096)
        ));
        // Unhydrated cloud placeholder (`compressed_size == 0`) skips.
        assert!(should_skip_fast_walk_entry(
            NTFS_FILE_ATTR_REPARSE_POINT,
            CLOUD_TAG,
            false,
            4096,
            || Some(0)
        ));
        // `RECALL_ON_DATA_ACCESS` always skips.
        assert!(should_skip_fast_walk_entry(
            NTFS_FILE_ATTR_REPARSE_POINT | NTFS_FILE_ATTR_RECALL_ON_DATA_ACCESS,
            CLOUD_TAG,
            false,
            4096,
            || Some(4096)
        ));

        // MFT record with `usa_end > first_attr_offset` must be rejected.
        let mut raw = vec![0u8; 1024];
        raw[0..4].copy_from_slice(b"FILE");
        raw[4..6].copy_from_slice(&48u16.to_le_bytes()); // usa_offset
        raw[6..8].copy_from_slice(&4u16.to_le_bytes()); // usa_count => usa_end = 56
        raw[20..22].copy_from_slice(&52u16.to_le_bytes()); // first_attr_offset = 52 < usa_end
        raw[22..24].copy_from_slice(&1u16.to_le_bytes()); // in-use
        raw[24..28].copy_from_slice(&128u32.to_le_bytes());
        assert!(parse_mft_file_record(10, &raw, 512).is_err());

        // Odd `usa_offset` must also be rejected.
        raw[4..6].copy_from_slice(&43u16.to_le_bytes());
        raw[20..22].copy_from_slice(&64u16.to_le_bytes());
        assert!(parse_mft_file_record(10, &raw, 512).is_err());
    }

    #[test]
    fn classifies_top_file_entries_and_protects_core_im_and_ai_models() {
        let safety = SafetyContext::from_env(&crate::safety::MapEnvProvider::new());

        for sys_path in [
            r"C:\Windows\System32\ntoskrnl.exe",
            r"C:\Program Files\App\core.dll",
            r"C:\Windows\Installer\pkg.msi",
            r"C:\ProgramData\Package Cache\setup.exe",
            r"C:\hiberfil.sys",
            r"C:\pagefile.sys",
        ] {
            let (_, tier, deletable, reason) =
                classify_top_file_entry(Path::new(sys_path), 1024, &safety);
            assert_eq!(tier, RiskTier::Caution);
            assert!(!deletable, "expected non-deletable for {sys_path}");
            assert_eq!(reason.as_deref(), Some("系统核心目录"));
        }

        let (_, _, wc_del, wc_reason) = classify_top_file_entry(
            Path::new(r"D:\xwechat_files\acct\db_storage\message_0.db"),
            2048,
            &safety,
        );
        assert!(!wc_del);
        assert_eq!(wc_reason.as_deref(), Some("受保护的聊天数据库"));

        let (_, _, ai_del, ai_reason) =
            classify_top_file_entry(Path::new(r"D:\Models\qwen.gguf"), 4096, &safety);
        assert!(!ai_del);
        assert_eq!(ai_reason.as_deref(), Some("本地 AI 模型权重"));

        let dl_dir = tempfile::tempdir().unwrap();
        for (file_name, expected_cat) in [
            ("os.iso", "磁盘镜像"),
            ("clip.mp4", "视频媒体"),
            ("archive.zip", "压缩包"),
            ("setup.msi", "安装包"),
            ("crash.dmp", "崩溃转储"),
            ("data.bak", "备份文件"),
            ("app.log", "日志缓存"),
            ("blob.bin", "普通文件"),
        ] {
            let sample = dl_dir.path().join(file_name);
            fs::write(&sample, b"x").unwrap();
            let (cat, tier, deletable, reason) =
                classify_top_file_entry(&sample, 1, &safety);
            assert_eq!(cat, expected_cat, "wrong category for {file_name}");
            assert_eq!(tier, RiskTier::Caution);
            assert!(deletable, "expected deletable for {}", sample.display());
            assert!(reason.is_none());
        }

        let missing = dl_dir.path().join("does_not_exist.iso");
        let (_, _, miss_del, miss_reason) = classify_top_file_entry(&missing, 512, &safety);
        assert!(!miss_del);
        assert_eq!(miss_reason.as_deref(), Some("文件已不存在"));

        // Legacy JSON without new metadata fields must still deserialize cleanly.
        let legacy: DiskFileSummary = serde_json::from_value(serde_json::json!({
            "path": "D:\\Downloads\\old.iso",
            "size_bytes": 100
        }))
        .unwrap();
        assert_eq!(legacy.file_category, "普通文件");
        assert_eq!(legacy.risk_tier, RiskTier::Caution);
        assert!(!legacy.deletable);
        assert!(legacy.protected_reason.is_none());
    }

    #[test]
    fn classifies_non_system_memory_dmp_and_reparse_targets_safely() {
        let safety = SafetyContext::from_env(&crate::safety::MapEnvProvider::new());
        let (_, _, d_dmp_del, d_dmp_reason) =
            classify_top_file_entry(Path::new(r"D:\Windows\MEMORY.DMP"), 4096, &safety);
        assert!(!d_dmp_del);
        assert_eq!(d_dmp_reason.as_deref(), Some("系统核心目录"));

        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("movie.mp4");
        fs::write(&regular, b"video").unwrap();
        let (_, _, reg_del, reg_reason) = classify_top_file_entry(&regular, 5, &safety);
        assert!(reg_del);
        assert!(reg_reason.is_none());

        #[cfg(windows)]
        {
            let target_dir = dir.path().join("target_dir");
            fs::create_dir_all(&target_dir).unwrap();
            let junction = dir.path().join("junction_dir");
            let status = std::process::Command::new("cmd")
                .args([
                    "/c",
                    "mklink",
                    "/J",
                    &junction.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .output();
            if status.map(|o| o.status.success()).unwrap_or(false) {
                let (_, _, j_del, j_reason) = classify_top_file_entry(&junction, 0, &safety);
                assert!(!j_del);
                assert_eq!(j_reason.as_deref(), Some("快捷链接或特殊系统映射"));

                // Ancestor junction must block nested regular files inside it.
                let nested_in_target = target_dir.join("nested.bin");
                fs::write(&nested_in_target, b"abc").unwrap();
                let nested_via_junction = junction.join("nested.bin");
                let (_, _, nj_del, nj_reason) =
                    classify_top_file_entry(&nested_via_junction, 3, &safety);
                assert!(!nj_del);
                assert_eq!(nj_reason.as_deref(), Some("快捷链接或特殊系统映射"));
            }
        }
    }

    #[test]
    fn top_files_heap_keeps_lexicographically_smaller_paths_on_size_tie() {
        let mut heap = TopFilesHeap::new(2);
        heap.push(100, PathBuf::from(r"C:\c.bin"));
        heap.push(100, PathBuf::from(r"C:\a.bin"));
        heap.push(100, PathBuf::from(r"C:\b.bin"));
        let out: Vec<PathBuf> = heap.into_sorted_vec().into_iter().map(|e| e.path).collect();
        assert_eq!(out, vec![PathBuf::from(r"C:\a.bin"), PathBuf::from(r"C:\b.bin")]);
    }

    #[test]
    fn normalizes_extended_volume_root_protects_dollar_extend_and_builds_find_pattern() {
        assert_eq!(normalize_scan_root_path(Path::new(r"\\?\C:\")), PathBuf::from(r"C:\"));
        assert_eq!(normalize_scan_root_path(Path::new(r"\\?\C:")), PathBuf::from(r"C:\"));
        assert_eq!(normalize_scan_root_path(Path::new("C:/")), PathBuf::from(r"C:\"));

        let recs = vec![ParsedMftRecord {
            record_index: 25,
            parent_ref: 5,
            name: "sample.bin".to_string(),
            is_directory: false,
            data_size: 42,
            allocated_size: 4096,
            ..Default::default()
        }];
        let opts = DiskScanOptions::for_root(PathBuf::from(r"\\?\C:\"));
        let rep = aggregate_mft_records(&recs, &opts, 0, false);
        assert_eq!(rep.root, PathBuf::from(r"C:\"));
        assert_eq!(rep.top_files[0].path, PathBuf::from(r"C:\sample.bin"));

        let safety = SafetyContext::from_env(&crate::safety::MapEnvProvider::new());
        let (_, _, del, reason) =
            classify_top_file_entry(Path::new(r"C:\$Extend\$UsnJrnl"), 4096, &safety);
        assert!(!del);
        assert_eq!(reason.as_deref(), Some("系统核心目录"));

        assert_eq!(build_win32_find_pattern(Path::new("C:/Users")), r"\\?\C:\Users\*");
        assert_eq!(build_win32_find_pattern(Path::new(r"\\?\C:\")), r"\\?\C:\*");
        assert_eq!(
            build_win32_find_pattern(Path::new(r"\\server\share\dir/")),
            r"\\?\UNC\server\share\dir\*"
        );

        // Cloud reparse directory can be descended; symlink/junction directories stay skipped.
        assert!(!should_skip_fast_walk_entry(
            NTFS_FILE_ATTR_REPARSE_POINT,
            0x9000_001A,
            true,
            0,
            || None
        ));
        assert!(!should_skip_fast_walk_entry(
            NTFS_FILE_ATTR_REPARSE_POINT,
            0x9000_601A,
            true,
            0,
            || None
        ));
        assert!(should_skip_fast_walk_entry(
            NTFS_FILE_ATTR_REPARSE_POINT,
            IO_REPARSE_TAG_SYMLINK,
            true,
            0,
            || None
        ));
        assert!(should_skip_fast_walk_entry(
            NTFS_FILE_ATTR_REPARSE_POINT,
            IO_REPARSE_TAG_MOUNT_POINT,
            true,
            0,
            || None
        ));
    }

    #[cfg(windows)]
    #[test]
    fn fast_parallel_walk_handles_forward_slashes_and_deduplicates_hardlinks() {
        let dir = tempfile::tempdir().unwrap();
        let file_a = dir.path().join("a.bin");
        let file_link = dir.path().join("a_link.bin");
        fs::write(&file_a, vec![0x7Au8; 2048]).unwrap();
        let hardlinked = fs::hard_link(&file_a, &file_link).is_ok();

        let slash_root = PathBuf::from(dir.path().to_string_lossy().replace('\\', "/"));
        let opts = DiskScanOptions {
            root: slash_root,
            prefer_mft: false,
            top_dirs: 5,
            top_files: 5,
            snapshot_depth: 2,
            max_depth: None,
            max_entries: None,
        };
        let rep =
            analyze_disk_with_progress(&opts, &CancelToken::new(), &NoopProgressReporter).unwrap();
        assert_eq!(rep.engine, DiskScanEngineKind::FastParallelWalk);
        if hardlinked {
            assert_eq!(rep.total_files, 1);
            assert_eq!(rep.total_bytes, 2048);
        } else {
            assert_eq!(rep.total_bytes, 2048);
        }
    }

    #[test]
    fn diff_snapshots_rejects_cross_volume_and_reverse_order_and_normalizes_case() {
        let mut d1 = BTreeMap::new();
        d1.insert(r"C:\Users\Demo".to_string(), 100);
        let mut d2 = BTreeMap::new();
        d2.insert(r"c:\users\demo".to_string(), 250);

        let older = DiskSnapshot {
            schema_version: DISK_SNAPSHOT_SCHEMA_VERSION,
            volume_root: r"C:\".to_string(),
            captured_at_unix_secs: 100,
            captured_at_utc: format_utc_iso8601(100),
            total_bytes: 100,
            dir_sizes: d1,
        };
        let newer = DiskSnapshot {
            schema_version: DISK_SNAPSHOT_SCHEMA_VERSION,
            volume_root: "c:/".to_string(),
            captured_at_unix_secs: 200,
            captured_at_utc: format_utc_iso8601(200),
            total_bytes: 250,
            dir_sizes: d2,
        };

        let diff = try_diff_disk_snapshots(&older, &newer, 10).unwrap();
        assert_eq!(diff.net_delta_bytes, 150);
        assert_eq!(diff.top_grown.len(), 1);
        assert_eq!(diff.top_grown[0].delta_bytes, 150);
        assert!(diff.added_dirs.is_empty());
        assert!(diff.removed_dirs.is_empty());

        // Cross-volume rejection.
        let other_vol = DiskSnapshot {
            volume_root: r"D:\".to_string(),
            ..newer.clone()
        };
        assert!(try_diff_disk_snapshots(&older, &other_vol, 10).is_err());
        let compat_empty = diff_disk_snapshots(&older, &other_vol, 10);
        assert_eq!(compat_empty.net_delta_bytes, 0);
        assert!(compat_empty.top_grown.is_empty());

        // Reverse chronological order rejection.
        assert!(try_diff_disk_snapshots(&newer, &older, 10).is_err());
    }
}
