use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::CoreResult;
use crate::models::{serialize_path_lossy, SkipReason};
use crate::progress::{CancelToken, NoopProgressReporter, ProgressEvent, ProgressReporter, ProgressStage};
use crate::safety;

/// Windows file attribute flags identifying offline / cloud-on-demand placeholder files.
pub const ATTR_OFFLINE: u32 = 0x0000_1000;
pub const ATTR_RECALL_ON_OPEN: u32 = 0x0004_0000;
pub const ATTR_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

const FULL_HASH_READ_BUF_BYTES: usize = 1024 * 1024;
const FULL_HASH_CANCEL_CHECK_INTERVAL_BYTES: u64 = 4 * 1024 * 1024;
const PROGRESS_THROTTLE_MS: u64 = 50;

struct ProgressThrottle {
    origin: Instant,
    last_emit_ms: AtomicU64,
    min_interval_ms: u64,
}

impl ProgressThrottle {
    fn new(min_interval_ms: u64) -> Self {
        Self {
            origin: Instant::now(),
            last_emit_ms: AtomicU64::new(0),
            min_interval_ms,
        }
    }

    fn should_emit(&self, done: u64, total: u64) -> bool {
        if done <= 1 || done >= total {
            return true;
        }
        let now_ms = self.origin.elapsed().as_millis() as u64;
        let mut last = self.last_emit_ms.load(Ordering::Relaxed);
        loop {
            if now_ms.saturating_sub(last) < self.min_interval_ms {
                return false;
            }
            match self.last_emit_ms.compare_exchange_weak(
                last,
                now_ms,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(cur) => last = cur,
            }
        }
    }
}

struct PartialHashResult {
    bytes: [u8; 32],
    is_full_hash: bool,
}

/// Retention recommendation strategy for each duplicate file group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeepStrategy {
    #[default]
    KeepNewest,
    KeepOldest,
    KeepShortestPath,
}

/// Configuration options for parallel multi-root duplicate file scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateScanOptions {
    pub roots: Vec<PathBuf>,
    pub min_size_bytes: u64,
    pub partial_chunk_bytes: usize,
    pub skip_protected_system_dirs: bool,
    pub keep_strategy: KeepStrategy,
}

impl Default for DuplicateScanOptions {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            min_size_bytes: 1,
            partial_chunk_bytes: 4096,
            skip_protected_system_dirs: true,
            keep_strategy: KeepStrategy::KeepNewest,
        }
    }
}

/// Platform file entity identity used to deduplicate NTFS hard links and prevent self-deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileIdentity {
    pub volume_serial: u32,
    pub file_index: u64,
}

/// A single file entry inside a duplicate group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateFileEntry {
    #[serde(serialize_with = "serialize_path_lossy")]
    pub path: PathBuf,
    pub size_bytes: u64,
    pub modified_unix_secs: u64,
    pub identity: Option<FileIdentity>,
    pub recommended_keep: bool,
}

/// A group of byte-identical files verified via full-content BLAKE3 hashing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub blake3_hash: String,
    pub size_bytes: u64,
    pub wasted_bytes: u64,
    pub files: Vec<DuplicateFileEntry>,
}

/// Skipped path record produced during duplicate scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateSkip {
    #[serde(serialize_with = "serialize_path_lossy")]
    pub path: PathBuf,
    pub reason: SkipReason,
    pub detail: String,
}

/// Summary report returned by `find_duplicates`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateScanReport {
    pub groups: Vec<DuplicateGroup>,
    pub scanned_files: usize,
    pub skipped_hardlinks: usize,
    pub skipped_cloud_placeholders: usize,
    pub total_wasted_bytes: u64,
    pub skipped: Vec<DuplicateSkip>,
}

/// Returns `true` if Windows file attributes indicate an offline or cloud-recall placeholder.
pub fn is_cloud_placeholder_attributes(attrs: u32) -> bool {
    (attrs & (ATTR_OFFLINE | ATTR_RECALL_ON_OPEN | ATTR_RECALL_ON_DATA_ACCESS)) != 0
}

#[derive(Debug, Clone)]
struct CandidateFile {
    path: PathBuf,
    size_bytes: u64,
    modified_unix_secs: u64,
    identity: Option<FileIdentity>,
}

/// Convenience entry point running three-stage parallel duplicate detection without cancellation.
pub fn find_duplicates(options: &DuplicateScanOptions) -> CoreResult<DuplicateScanReport> {
    let cancel = CancelToken::new();
    find_duplicates_with_progress(options, &cancel, &NoopProgressReporter)
}

/// Runs three-stage parallel duplicate detection with cooperative cancellation and progress events:
/// 1) directory walk & size bucketing (`DuplicateWalk`);
/// 2) head+tail chunk BLAKE3 hashing via `rayon` (`DuplicatePartialHash`);
/// 3) full-stream BLAKE3 verification via `rayon` (`DuplicateFullHash`).
pub fn find_duplicates_with_progress(
    options: &DuplicateScanOptions,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<DuplicateScanReport> {
    cancel.check()?;
    let min_size_bytes = options.min_size_bytes.max(1);
    let chunk_bytes = options.partial_chunk_bytes.clamp(4 * 1024, 4 * 1024 * 1024);
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    let mut by_size: HashMap<u64, Vec<CandidateFile>> = HashMap::new();
    let mut skipped = Vec::new();
    let mut scanned_files = 0usize;
    let mut walked_bytes = 0u64;
    let mut skipped_hardlinks = 0usize;
    let mut skipped_cloud_placeholders = 0usize;

    for root in &options.roots {
        cancel.check()?;
        if !root.exists() {
            skipped.push(DuplicateSkip {
                path: root.clone(),
                reason: SkipReason::MissingTarget,
                detail: "root directory does not exist".to_string(),
            });
            continue;
        }
        if options.skip_protected_system_dirs && safety::is_protected_system_dir(root) {
            skipped.push(DuplicateSkip {
                path: root.clone(),
                reason: SkipReason::ProtectedPath,
                detail: "protected system root skipped".to_string(),
            });
            continue;
        }
        if safety::has_disallowed_reparse_in_ancestor_chain(root).unwrap_or(true) {
            skipped.push(DuplicateSkip {
                path: root.clone(),
                reason: SkipReason::SymlinkOrReparsePoint,
                detail: "root directory or ancestor is a symlink or junction".to_string(),
            });
            continue;
        }

        let walker = WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| {
                if options.skip_protected_system_dirs
                    && entry.file_type().is_dir()
                    && safety::is_protected_system_dir(entry.path())
                {
                    return false;
                }
                if entry.depth() > 0 && (entry.file_type().is_dir() || entry.file_type().is_symlink())
                {
                    return !safety::is_disallowed_reparse_point(entry.path()).unwrap_or(true);
                }
                true
            });

        for entry_res in walker {
            cancel.check()?;
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    let p = err
                        .path()
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| root.clone());
                    skipped.push(DuplicateSkip {
                        path: p,
                        reason: SkipReason::IoError(err.to_string()),
                        detail: err.to_string(),
                    });
                    continue;
                }
            };

            let ft = entry.file_type();
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }

            let path = entry.path().to_path_buf();

            if safety::is_protected_chat_database(&path)
                || safety::is_protected_ai_model_weight(&path)
            {
                skipped.push(DuplicateSkip {
                    path,
                    reason: SkipReason::ProtectedPath,
                    detail: "protected chat database or AI model weight skipped".to_string(),
                });
                continue;
            }

            // Check cloud placeholder and reparse attributes FIRST so we never open offline files and trigger recall.
            if let Some(attrs) = get_file_attributes(&path) {
                if is_cloud_placeholder_attributes(attrs) {
                    skipped_cloud_placeholders += 1;
                    skipped.push(DuplicateSkip {
                        path,
                        reason: SkipReason::CloudPlaceholder,
                        detail: format!("skipped offline/cloud placeholder (attrs=0x{attrs:08X})"),
                    });
                    continue;
                }
                if (attrs & 0x0000_0400) != 0
                    && safety::is_disallowed_reparse_point(&path).unwrap_or(true)
                {
                    skipped.push(DuplicateSkip {
                        path,
                        reason: SkipReason::SymlinkOrReparsePoint,
                        detail: "skipped disallowed reparse point file".to_string(),
                    });
                    continue;
                }
            }

            let metadata = match entry.metadata() {
                Ok(m) => m,
                Err(err) => {
                    skipped.push(DuplicateSkip {
                        path,
                        reason: SkipReason::IoError(err.to_string()),
                        detail: err.to_string(),
                    });
                    continue;
                }
            };

            let size = metadata.len();
            if size < min_size_bytes {
                continue;
            }

            let modified_unix_secs = metadata
                .modified()
                .ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            scanned_files += 1;
            walked_bytes = walked_bytes.saturating_add(size);
            if scanned_files.is_multiple_of(128) {
                reporter.report(ProgressEvent {
                    stage: ProgressStage::DuplicateWalk,
                    processed_items: scanned_files as u64,
                    estimated_total_items: None,
                    scanned_bytes: walked_bytes,
                    current_path_summary: path.file_name().map(|n| n.to_string_lossy().into_owned()),
                });
            }

            by_size.entry(size).or_default().push(CandidateFile {
                path,
                size_bytes: size,
                modified_unix_secs,
                identity: None,
            });
        }
    }

    // Always emit a terminal Stage 1 summary event so small scans still report `DuplicateWalk`.
    reporter.report(ProgressEvent {
        stage: ProgressStage::DuplicateWalk,
        processed_items: scanned_files as u64,
        estimated_total_items: Some(scanned_files as u64),
        scanned_bytes: walked_bytes,
        current_path_summary: None,
    });

    cancel.check()?;
    // Stage 1 filter: defer `canonicalize` & `get_file_identity` until size buckets have >= 2 files!
    let mut size_candidates: Vec<CandidateFile> = Vec::new();
    for bucket in by_size.into_values() {
        if bucket.len() < 2 {
            continue;
        }
        let mut resolved_bucket: Vec<(CandidateFile, Option<(FileIdentity, u32)>)> =
            Vec::with_capacity(bucket.len());
        let mut id_counts: HashMap<FileIdentity, u32> = HashMap::new();
        for mut cand in bucket {
            cancel.check()?;
            let canonical_or_raw = fs::canonicalize(&cand.path).unwrap_or_else(|_| cand.path.clone());
            let path_key = path_dedup_key(&canonical_or_raw);
            if !seen_paths.insert(path_key) {
                continue;
            }
            let id_info = get_file_identity_with_links(&cand.path);
            if cfg!(windows) && id_info.is_none() {
                skipped.push(DuplicateSkip {
                    path: cand.path,
                    reason: SkipReason::IoError("无法获取文件唯一标识，已保守跳过".to_string()),
                    detail: "cannot query FileIdentity; skipped conservatively to preserve hardlink dedup".to_string(),
                });
                continue;
            }
            if let Some((id, _)) = id_info {
                *id_counts.entry(id).or_insert(0) += 1;
                cand.identity = Some(id);
            }
            resolved_bucket.push((cand, id_info));
        }

        let mut dedup_bucket = Vec::with_capacity(resolved_bucket.len());
        for (cand, id_info) in resolved_bucket {
            if let Some((id, link_count)) = id_info {
                let count_in_bucket = id_counts.get(&id).copied().unwrap_or(1);
                // Any inode appearing multiple times in the scan scope (hardlink group, even when
                // mixed with independent copies) is excluded completely so deleting one link never
                // yields 0 reclaimed bytes; hardlinks with external links are likewise excluded.
                if count_in_bucket > 1 {
                    skipped_hardlinks += 1;
                    skipped.push(DuplicateSkip {
                        path: cand.path,
                        reason: SkipReason::ProtectedPath,
                        detail: format!(
                            "hardlink inode appears {count_in_bucket} times inside scan scope ({link_count} total links); all links excluded to prevent 0-byte reclaim"
                        ),
                    });
                    continue;
                }
                if link_count > 1 && count_in_bucket < link_count {
                    skipped_hardlinks += 1;
                    skipped.push(DuplicateSkip {
                        path: cand.path,
                        reason: SkipReason::ProtectedPath,
                        detail: format!(
                            "hardlink has {link_count} links ({count_in_bucket} inside scan scope); excluded conservatively"
                        ),
                    });
                    continue;
                }
            }
            dedup_bucket.push(cand);
        }
        if dedup_bucket.len() >= 2 {
            size_candidates.extend(dedup_bucket);
        }
    }

    // Stage 2: parallel head+tail partial BLAKE3 hash (also full hash when size <= 2 * chunk_bytes).
    type PartialKey = (u64, [u8; 32]);
    type HashItem<K> = Result<(K, CandidateFile), DuplicateSkip>;
    type HashResult<K> = CoreResult<HashItem<K>>;
    let partial_total = size_candidates.len() as u64;
    let partial_done = AtomicU64::new(0);
    let partial_bytes = AtomicU64::new(0);
    let partial_throttle = ProgressThrottle::new(PROGRESS_THROTTLE_MS);

    let partial_results: CoreResult<Vec<HashItem<(PartialKey, bool)>>> =
        size_candidates
            .into_par_iter()
            .map(|cand| -> HashResult<(PartialKey, bool)> {
                cancel.check()?;
                let read_est = cand.size_bytes.min((chunk_bytes as u64).saturating_mul(2));
                let res = match compute_partial_blake3(
                    &cand.path,
                    cand.size_bytes,
                    cand.identity,
                    chunk_bytes,
                    cancel,
                ) {
                    Ok(ph) => Ok((((cand.size_bytes, ph.bytes), ph.is_full_hash), cand)),
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                        return Err(crate::error::CoreError::Cancelled);
                    }
                    Err(err) => Err(DuplicateSkip {
                        path: cand.path,
                        reason: SkipReason::IoError(err.to_string()),
                        detail: format!("partial hash failed: {err}"),
                    }),
                };
                let bytes = partial_bytes.fetch_add(read_est, Ordering::Relaxed) + read_est;
                let done = partial_done.fetch_add(1, Ordering::SeqCst) + 1;
                if partial_throttle.should_emit(done, partial_total) {
                    reporter.report(ProgressEvent {
                        stage: ProgressStage::DuplicatePartialHash,
                        processed_items: done,
                        estimated_total_items: Some(partial_total),
                        scanned_bytes: bytes,
                        current_path_summary: None,
                    });
                }
                Ok(res)
            })
            .collect();

    let mut by_partial: HashMap<PartialKey, (bool, Vec<CandidateFile>)> = HashMap::new();
    for item in partial_results? {
        match item {
            Ok(((key, is_full_hash), cand)) => {
                let entry = by_partial
                    .entry(key)
                    .or_insert_with(|| (is_full_hash, Vec::new()));
                entry.0 &= is_full_hash;
                entry.1.push(cand);
            }
            Err(skip) => skipped.push(skip),
        }
    }

    cancel.check()?;
    let mut by_full: HashMap<(u64, String), Vec<CandidateFile>> = HashMap::new();
    let mut partial_candidates: Vec<CandidateFile> = Vec::new();
    for ((size_bytes, hash_bytes), (is_full_hash, bucket)) in by_partial {
        if bucket.len() < 2 {
            continue;
        }
        if is_full_hash {
            let full_hex = blake3::Hash::from(hash_bytes).to_hex().to_string();
            by_full.entry((size_bytes, full_hex)).or_default().extend(bucket);
        } else {
            partial_candidates.extend(bucket);
        }
    }

    // Stage 3: parallel full-file BLAKE3 verification with size re-check (skipped for small files).
    let full_total = partial_candidates.len() as u64;
    let full_done = AtomicU64::new(0);
    let full_bytes = AtomicU64::new(0);
    let full_throttle = ProgressThrottle::new(PROGRESS_THROTTLE_MS);

    let full_results: CoreResult<Vec<HashItem<(u64, String)>>> =
        partial_candidates
            .into_par_iter()
            .map(|cand| -> HashResult<(u64, String)> {
                cancel.check()?;
                let size = cand.size_bytes;
                let res = match compute_full_blake3(&cand.path, size, cand.identity, cancel) {
                    Ok(hash) => Ok(((size, hash), cand)),
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {
                        return Err(crate::error::CoreError::Cancelled);
                    }
                    Err(err) => Err(DuplicateSkip {
                        path: cand.path,
                        reason: SkipReason::IoError(err.to_string()),
                        detail: format!("full hash failed: {err}"),
                    }),
                };
                let bytes = full_bytes.fetch_add(size, Ordering::Relaxed) + size;
                let done = full_done.fetch_add(1, Ordering::SeqCst) + 1;
                if full_throttle.should_emit(done, full_total) {
                    reporter.report(ProgressEvent {
                        stage: ProgressStage::DuplicateFullHash,
                        processed_items: done,
                        estimated_total_items: Some(full_total),
                        scanned_bytes: bytes,
                        current_path_summary: None,
                    });
                }
                Ok(res)
            })
            .collect();

    for item in full_results? {
        match item {
            Ok((key, cand)) => by_full.entry(key).or_default().push(cand),
            Err(skip) => skipped.push(skip),
        }
    }

    let mut groups = Vec::new();
    for ((size_bytes, blake3_hash), mut cands) in by_full {
        if cands.len() < 2 {
            continue;
        }
        cands.sort_by(|a, b| a.path.cmp(&b.path));
        let keep_idx = select_keep_index(&cands, options.keep_strategy);
        let files: Vec<DuplicateFileEntry> = cands
            .into_iter()
            .enumerate()
            .map(|(i, c)| DuplicateFileEntry {
                path: c.path,
                size_bytes: c.size_bytes,
                modified_unix_secs: c.modified_unix_secs,
                identity: c.identity,
                recommended_keep: i == keep_idx,
            })
            .collect();
        let wasted_bytes = size_bytes.saturating_mul((files.len() as u64).saturating_sub(1));
        groups.push(DuplicateGroup {
            blake3_hash,
            size_bytes,
            wasted_bytes,
            files,
        });
    }

    groups.sort_by(|a, b| {
        b.wasted_bytes
            .cmp(&a.wasted_bytes)
            .then_with(|| a.blake3_hash.cmp(&b.blake3_hash))
    });
    let total_wasted_bytes = groups.iter().map(|g| g.wasted_bytes).sum();

    Ok(DuplicateScanReport {
        groups,
        scanned_files,
        skipped_hardlinks,
        skipped_cloud_placeholders,
        total_wasted_bytes,
        skipped,
    })
}

fn select_keep_index(cands: &[CandidateFile], strategy: KeepStrategy) -> usize {
    match strategy {
        KeepStrategy::KeepNewest => cands
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| {
                a.modified_unix_secs
                    .cmp(&b.modified_unix_secs)
                    .then_with(|| b.path.cmp(&a.path))
            })
            .map(|(i, _)| i)
            .unwrap_or(0),
        KeepStrategy::KeepOldest => cands
            .iter()
            .enumerate()
            .min_by(|(_, a), (_, b)| {
                a.modified_unix_secs
                    .cmp(&b.modified_unix_secs)
                    .then_with(|| a.path.cmp(&b.path))
            })
            .map(|(i, _)| i)
            .unwrap_or(0),
        KeepStrategy::KeepShortestPath => cands
            .iter()
            .enumerate()
            .min_by(|(_, a), (_, b)| {
                a.path
                    .as_os_str()
                    .len()
                    .cmp(&b.path.as_os_str().len())
                    .then_with(|| a.path.cmp(&b.path))
            })
            .map(|(i, _)| i)
            .unwrap_or(0),
    }
}

fn compute_partial_blake3(
    path: &Path,
    size: u64,
    expected_identity: Option<FileIdentity>,
    chunk_bytes: usize,
    cancel: &CancelToken,
) -> std::io::Result<PartialHashResult> {
    if cancel.is_cancelled() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "cancelled",
        ));
    }
    let mut file = open_file_no_recall_verified(path, size, expected_identity)?;
    let mut hasher = blake3::Hasher::new();

    if size <= (chunk_bytes as u64).saturating_mul(2) {
        let mut all = Vec::with_capacity(size as usize);
        file.take(size.saturating_add(1)).read_to_end(&mut all)?;
        if all.len() as u64 != size {
            return Err(std::io::Error::other(format!(
                "file content length changed while hashing (expected {size}, read {})",
                all.len()
            )));
        }
        hasher.update(&all);
        return Ok(PartialHashResult {
            bytes: *hasher.finalize().as_bytes(),
            is_full_hash: true,
        });
    }

    let mut buf = vec![0u8; chunk_bytes];
    file.read_exact(&mut buf)?;
    hasher.update(&buf);
    if cancel.is_cancelled() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "cancelled",
        ));
    }
    file.seek(SeekFrom::End(-(chunk_bytes as i64)))?;
    file.read_exact(&mut buf)?;
    hasher.update(&buf);

    Ok(PartialHashResult {
        bytes: *hasher.finalize().as_bytes(),
        is_full_hash: false,
    })
}

fn path_dedup_key(path: &Path) -> String {
    let norm = safety::normalize_windows_like_path(&path.to_string_lossy());
    if cfg!(windows) {
        norm.to_ascii_lowercase()
    } else {
        norm
    }
}

fn compute_full_blake3(
    path: &Path,
    expected_size: u64,
    expected_identity: Option<FileIdentity>,
    cancel: &CancelToken,
) -> std::io::Result<String> {
    if cancel.check().is_err() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "cancelled",
        ));
    }
    let mut file = open_file_no_recall_verified(path, expected_size, expected_identity)?;
    let mut hasher = blake3::Hasher::new();
    let buf_len = (expected_size.min(FULL_HASH_READ_BUF_BYTES as u64) as usize).max(4096);
    let mut buf = vec![0u8; buf_len];
    let mut total_read = 0u64;
    let mut bytes_since_cancel = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        bytes_since_cancel = bytes_since_cancel.saturating_add(n as u64);
        hasher.update(&buf[..n]);
        if bytes_since_cancel >= FULL_HASH_CANCEL_CHECK_INTERVAL_BYTES {
            bytes_since_cancel = 0;
            if cancel.check().is_err() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "cancelled",
                ));
            }
        }
    }
    if total_read != expected_size {
        return Err(std::io::Error::other(format!(
            "file content length changed while hashing (expected {expected_size}, read {total_read})"
        )));
    }
    Ok(hasher.finalize().to_hex().to_string())
}

#[cfg(windows)]
fn open_file_no_recall_verified(
    path: &Path,
    expected_size: u64,
    expected_identity: Option<FileIdentity>,
) -> std::io::Result<File> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{GENERIC_READ, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    let wide = safety::to_extended_wide_path(path);
    // SAFETY: NUL-terminated UTF-16 path; `FILE_FLAG_OPEN_NO_RECALL | FILE_FLAG_OPEN_REPARSE_POINT`
    // prevents hydrating cloud placeholders or following symlinks during hashing.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_NO_RECALL | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(|e| std::io::Error::from_raw_os_error((e.code().0 as u32 & 0xFFFF) as i32))?;
    // SAFETY: `handle` is a newly created owned Win32 file handle.
    let file = unsafe { File::from_raw_handle(handle.0) };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }.is_err() {
        return Err(std::io::Error::other(
            "failed to query file identity on opened handle",
        ));
    }
    if is_cloud_placeholder_attributes(info.dwFileAttributes) {
        return Err(std::io::Error::other(
            "file became a cloud placeholder before hashing",
        ));
    }
    if (info.dwFileAttributes & 0x0000_0400) != 0
        && safety::is_disallowed_reparse_point(path).unwrap_or(true)
    {
        return Err(std::io::Error::other(
            "file is a disallowed reparse point",
        ));
    }
    let actual_size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    if actual_size != expected_size {
        return Err(std::io::Error::other(format!(
            "file size changed during duplicate scan (expected {expected_size}, got {actual_size})"
        )));
    }
    let actual_identity = FileIdentity {
        volume_serial: info.dwVolumeSerialNumber,
        file_index: ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64),
    };
    if let Some(expected_id) = expected_identity {
        if actual_identity != expected_id {
            return Err(std::io::Error::other(
                "file identity changed during duplicate scan",
            ));
        }
    }
    Ok(file)
}

#[cfg(not(windows))]
fn open_file_no_recall_verified(
    path: &Path,
    expected_size: u64,
    _expected_identity: Option<FileIdentity>,
) -> std::io::Result<File> {
    let file = File::open(path)?;
    let actual_size = file.metadata()?.len();
    if actual_size != expected_size {
        return Err(std::io::Error::other(format!(
            "file size changed during duplicate scan (expected {expected_size}, got {actual_size})"
        )));
    }
    Ok(file)
}

#[cfg(windows)]
fn get_file_attributes(path: &Path) -> Option<u32> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetFileAttributesW, INVALID_FILE_ATTRIBUTES};

    let wide = safety::to_extended_wide_path(path);
    // SAFETY: NUL-terminated UTF-16 buffer lives for the synchronous call.
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        None
    } else {
        Some(attrs)
    }
}

#[cfg(not(windows))]
fn get_file_attributes(_path: &Path) -> Option<u32> {
    None
}

#[cfg(windows)]
fn get_file_identity_with_links(path: &Path) -> Option<(FileIdentity, u32)> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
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

    let wide = safety::to_extended_wide_path(path);
    // DesiredAccess = 0 queries metadata without requesting read lock or triggering cloud recall.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL,
            None,
        )
    }
    .ok()?;
    let guard = HandleGuard(handle);
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let ok = unsafe { GetFileInformationByHandle(guard.0, &mut info) }.is_ok();
    if !ok {
        return None;
    }
    let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    Some((
        FileIdentity {
            volume_serial: info.dwVolumeSerialNumber,
            file_index,
        },
        info.nNumberOfLinks,
    ))
}

#[cfg(not(windows))]
fn get_file_identity_with_links(_path: &Path) -> Option<(FileIdentity, u32)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CoreError;
    use crate::progress::progress_reporter_fn;
    use std::sync::{Arc, Mutex};

    #[test]
    fn three_stage_duplicate_detection_filters_all_four_fixture_classes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Class 1: Same size (100 bytes), different head/tail.
        let mut s1 = vec![b'A'; 100];
        let mut s2 = vec![b'B'; 100];
        s1[0] = b'X';
        s2[0] = b'Y';
        fs::write(root.join("diff_head_1.bin"), &s1).unwrap();
        fs::write(root.join("diff_head_2.bin"), &s2).unwrap();

        // Class 2: Same size (10 KiB > 2 * 4 KiB chunk), same head/tail, different middle.
        let mut m1 = vec![b'M'; 10 * 1024];
        let mut m2 = vec![b'M'; 10 * 1024];
        m1[5120] = b'1';
        m2[5120] = b'2';
        fs::write(root.join("same_edges_1.bin"), &m1).unwrap();
        fs::write(root.join("same_edges_2.bin"), &m2).unwrap();

        // Class 3: True duplicate pair (10 KiB, identical).
        let dup_data = vec![b'Z'; 10 * 1024];
        let dup_short = root.join("dup.bin");
        let dup_long = root.join("nested_folder").join("duplicate_copy.bin");
        fs::create_dir_all(dup_long.parent().unwrap()).unwrap();
        fs::write(&dup_short, &dup_data).unwrap();
        fs::write(&dup_long, &dup_data).unwrap();

        // Class 4: Unique size.
        fs::write(root.join("unique.bin"), vec![b'U'; 77]).unwrap();

        let stages = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&stages);
        let reporter = progress_reporter_fn(move |evt| {
            sink.lock().unwrap().push(evt.stage);
        });
        let cancel = CancelToken::new();

        let report = find_duplicates_with_progress(
            &DuplicateScanOptions {
                roots: vec![root.to_path_buf()],
                min_size_bytes: 1,
                partial_chunk_bytes: 32,
                skip_protected_system_dirs: true,
                keep_strategy: KeepStrategy::KeepShortestPath,
            },
            &cancel,
            &reporter,
        )
        .unwrap();

        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].files.len(), 2);
        assert_eq!(report.total_wasted_bytes, 10 * 1024);
        let kept = report.groups[0]
            .files
            .iter()
            .find(|f| f.recommended_keep)
            .unwrap();
        assert_eq!(kept.path, dup_short);

        let seen = stages.lock().unwrap();
        assert!(seen.contains(&ProgressStage::DuplicateWalk));
        assert!(seen.contains(&ProgressStage::DuplicatePartialHash));
        assert!(seen.contains(&ProgressStage::DuplicateFullHash));
    }

    #[test]
    fn precancelled_duplicate_scan_returns_cancelled() {
        let dir = tempfile::tempdir().unwrap();
        let cancel = CancelToken::new();
        cancel.cancel();
        let res = find_duplicates_with_progress(
            &DuplicateScanOptions {
                roots: vec![dir.path().to_path_buf()],
                ..Default::default()
            },
            &cancel,
            &NoopProgressReporter,
        );
        assert!(matches!(res, Err(CoreError::Cancelled)));
    }

    #[test]
    fn detects_cloud_placeholder_attribute_bits() {
        assert!(is_cloud_placeholder_attributes(ATTR_OFFLINE));
        assert!(is_cloud_placeholder_attributes(ATTR_RECALL_ON_OPEN));
        assert!(is_cloud_placeholder_attributes(ATTR_RECALL_ON_DATA_ACCESS));
        assert!(!is_cloud_placeholder_attributes(0x20)); // FILE_ATTRIBUTE_ARCHIVE
    }

    #[cfg(windows)]
    #[test]
    fn deduplicates_ntfs_hardlinks_as_single_entity() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("orig.dat");
        let linked = dir.path().join("hardlink.dat");
        fs::write(&original, vec![0x42u8; 256]).unwrap();
        if fs::hard_link(&original, &linked).is_err() {
            // Filesystem does not support hard links; skip gracefully.
            return;
        }

        let report = find_duplicates(&DuplicateScanOptions {
            roots: vec![dir.path().to_path_buf()],
            min_size_bytes: 1,
            partial_chunk_bytes: 32,
            skip_protected_system_dirs: true,
            keep_strategy: KeepStrategy::KeepOldest,
        })
        .unwrap();

        assert!(report.groups.is_empty());
        assert_eq!(report.skipped_hardlinks, 2);
    }

    #[cfg(windows)]
    #[test]
    fn excludes_all_hardlinks_in_mixed_group_to_prevent_zero_byte_reclaim() {
        let dir = tempfile::tempdir().unwrap();
        let a1 = dir.path().join("a1.dat");
        let a2 = dir.path().join("a2.dat");
        let b = dir.path().join("b.dat");
        let payload = vec![0x33u8; 512];
        fs::write(&a1, &payload).unwrap();
        fs::write(&b, &payload).unwrap();
        if fs::hard_link(&a1, &a2).is_err() {
            return;
        }

        // `[A1, A2, B]` -> both A1 and A2 excluded; only B remains -> 0 groups.
        let report_single_copy = find_duplicates(&DuplicateScanOptions {
            roots: vec![dir.path().to_path_buf()],
            min_size_bytes: 1,
            partial_chunk_bytes: 4096,
            skip_protected_system_dirs: true,
            keep_strategy: KeepStrategy::KeepNewest,
        })
        .unwrap();
        assert!(report_single_copy.groups.is_empty());
        assert_eq!(report_single_copy.skipped_hardlinks, 2);

        // `[A1, A2, B, C]` -> A1 and A2 excluded; `[B, C]` form the only duplicate group.
        let c = dir.path().join("c.dat");
        fs::write(&c, &payload).unwrap();
        let report_with_c = find_duplicates(&DuplicateScanOptions {
            roots: vec![dir.path().to_path_buf()],
            min_size_bytes: 1,
            partial_chunk_bytes: 4096,
            skip_protected_system_dirs: true,
            keep_strategy: KeepStrategy::KeepShortestPath,
        })
        .unwrap();
        assert_eq!(report_with_c.skipped_hardlinks, 2);
        assert_eq!(report_with_c.groups.len(), 1);
        let group_paths: Vec<&Path> = report_with_c.groups[0]
            .files
            .iter()
            .map(|f| f.path.as_path())
            .collect();
        assert_eq!(group_paths, vec![b.as_path(), c.as_path()]);
    }

    #[test]
    fn small_files_within_two_chunks_skip_stage_three_and_preserve_exact_blake3() {
        let dir = tempfile::tempdir().unwrap();
        let payload = vec![0x99u8; 1024];
        fs::write(dir.path().join("small_1.bin"), &payload).unwrap();
        fs::write(dir.path().join("small_2.bin"), &payload).unwrap();
        let expected_hash = blake3::hash(&payload).to_hex().to_string();

        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let reporter = progress_reporter_fn(move |evt| {
            sink.lock().unwrap().push(evt);
        });

        let report = find_duplicates_with_progress(
            &DuplicateScanOptions {
                roots: vec![dir.path().to_path_buf()],
                min_size_bytes: 1,
                partial_chunk_bytes: 4096,
                skip_protected_system_dirs: true,
                keep_strategy: KeepStrategy::KeepShortestPath,
            },
            &CancelToken::new(),
            &reporter,
        )
        .unwrap();
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].blake3_hash, expected_hash);

        let recorded = events.lock().unwrap();
        assert!(
            !recorded
                .iter()
                .any(|e| e.stage == ProgressStage::DuplicateFullHash),
            "small files <= 2 * chunk_bytes must skip Stage 3"
        );
        let partial_evts: Vec<_> = recorded
            .iter()
            .filter(|e| e.stage == ProgressStage::DuplicatePartialHash)
            .collect();
        assert_eq!(partial_evts.first().map(|e| e.processed_items), Some(1));
        assert_eq!(partial_evts.last().map(|e| e.processed_items), Some(2));
        assert_eq!(partial_evts.last().map(|e| e.scanned_bytes), Some(2048));
    }

    #[test]
    fn progress_throttle_guarantees_first_and_last_events_and_limits_burst() {
        let throttle = ProgressThrottle::new(50);
        assert!(throttle.should_emit(1, 100));
        let mut mid_emits = 0usize;
        for done in 2..100u64 {
            if throttle.should_emit(done, 100) {
                mid_emits += 1;
            }
        }
        assert_eq!(mid_emits, 0);
        assert!(throttle.should_emit(100, 100));
    }

    #[cfg(windows)]
    #[test]
    fn excludes_cross_root_hardlink_and_skips_ai_weights() {
        let dir = tempfile::tempdir().unwrap();
        let root_a = dir.path().join("root_a");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&root_a).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let a_file = root_a.join("a.dat");
        let b_file = root_a.join("b.dat");
        let ext_link = outside.join("ext.dat");
        fs::write(&a_file, vec![0x55u8; 300]).unwrap();
        fs::write(&b_file, vec![0x55u8; 300]).unwrap();
        fs::write(root_a.join("w1.gguf"), vec![0x66u8; 400]).unwrap();
        fs::write(root_a.join("w2.gguf"), vec![0x66u8; 400]).unwrap();
        if fs::hard_link(&a_file, &ext_link).is_err() {
            return;
        }

        let report = find_duplicates(&DuplicateScanOptions {
            roots: vec![root_a],
            min_size_bytes: 0,
            partial_chunk_bytes: 8,
            skip_protected_system_dirs: true,
            keep_strategy: KeepStrategy::KeepNewest,
        })
        .unwrap();
        assert!(report.groups.is_empty());
        assert_eq!(report.skipped_hardlinks, 1);
    }
}
