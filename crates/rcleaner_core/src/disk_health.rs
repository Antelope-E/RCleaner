//! Pure Win32 `kernel32.dll` private-FFI read-only disk health / S.M.A.R.T. engine.
//!
//! Features:
//! - Logical drive letter to physical disk index mapping via `IOCTL_STORAGE_GET_DEVICE_NUMBER`.
//! - Physical drive descriptor enumeration (`\\.\PhysicalDrive0..15`) via `IOCTL_STORAGE_QUERY_PROPERTY`.
//! - NVMe Health Information Log (`0x02`) parsing via `StorageAdapterProtocolSpecificProperty` (49)
//!   with fallback to `StorageDeviceProtocolSpecificProperty` (50).
//! - SATA / ATA unambiguous red-line SMART attribute parsing via `SMART_RCV_DRIVE_DATA`.
//! - Honest `UnsupportedController` degradation for USB/RAID/SAS/unsupported bridges.
//!
//! Strictly read-only: NEVER issues any write IOCTL or mutating storage command.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};
use crate::models::{format_bytes_human, unix_timestamp_secs};
use crate::storage::atomic_write_bytes;

/// Storage bus classification derived from `STORAGE_BUS_TYPE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskBusKind {
    Nvme,
    Sata,
    Sas,
    Usb,
    Raid,
    Unknown,
}

/// Telemetry acquisition outcome for a physical drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskHealthTelemetryStatus {
    Ok,
    PermissionDenied,
    UnsupportedController,
    ReadError,
}

/// Overall physical disk health rating computed deterministically from telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskHealthLevel {
    Healthy,
    Warning,
    Critical,
    Unknown,
}

/// Decoded NVMe Critical Warning bitmask (Health Info Log byte `0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NvmeCriticalWarnings {
    pub available_spare_below_threshold: bool,
    pub temperature_exceeded: bool,
    pub reliability_degraded: bool,
    pub media_read_only: bool,
    pub volatile_backup_failed: bool,
    pub persistent_memory_read_only: bool,
}

impl NvmeCriticalWarnings {
    /// Returns `true` if any of the 6 NVMe critical warning bits is asserted.
    pub fn any_warning(&self) -> bool {
        self.available_spare_below_threshold
            || self.temperature_exceeded
            || self.reliability_degraded
            || self.media_read_only
            || self.volatile_backup_failed
            || self.persistent_memory_read_only
    }
}

/// Parsed fields from an NVMe 512-byte Health Information Log page (`0x02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvmeHealthLogParsed {
    pub critical_warnings: NvmeCriticalWarnings,
    pub temperature_celsius: Option<i32>,
    pub available_spare_percent: u8,
    pub available_spare_threshold_percent: u8,
    pub percentage_used: u8,
    pub health_percent: u8,
    pub total_bytes_read: u64,
    pub total_bytes_written: u64,
    pub power_cycles: u64,
    pub power_on_hours: u64,
    pub unsafe_shutdowns: u64,
    pub media_errors: u64,
    pub error_log_entries: u64,
}

/// Parsed unambiguous red-line attributes from a 512-byte SATA/ATA SMART attribute page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SataSmartParsed {
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub uncorrectable_sectors: Option<u64>,
    pub temperature_celsius: Option<i32>,
    pub power_on_hours: Option<u64>,
    pub power_cycles: Option<u64>,
    #[serde(default)]
    pub health_percent: Option<u8>,
    #[serde(default)]
    pub percentage_used: Option<u8>,
    #[serde(default)]
    pub available_spare_percent: Option<u8>,
    #[serde(default)]
    pub available_spare_threshold_percent: Option<u8>,
    #[serde(default)]
    pub unsafe_shutdowns: Option<u64>,
    #[serde(default)]
    pub total_bytes_read: Option<u64>,
    #[serde(default)]
    pub total_bytes_written: Option<u64>,
}

/// Status classification for an individual SATA/ATA S.M.A.R.T. attribute row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartAttributeStatus {
    Ok,
    Warning,
    Critical,
    Unknown,
}

/// Full decoded row from a SATA/ATA S.M.A.R.T. attribute page (`0xD0`) merged with thresholds (`0xD1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartAttributeRow {
    pub id: u8,
    pub id_hex: String,
    pub name: String,
    pub current: u8,
    pub worst: u8,
    pub threshold: Option<u8>,
    pub raw_value: u64,
    pub raw_hex: String,
    pub status: SmartAttributeStatus,
}

/// Extended telemetry fields from an NVMe 512-byte Health Information Log page (`0x02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NvmeExtendedHealth {
    pub host_read_commands: u64,
    pub host_write_commands: u64,
    pub controller_busy_minutes: u64,
    pub warning_temp_time_minutes: u32,
    pub critical_temp_time_minutes: u32,
    pub temperature_sensors_celsius: Vec<i32>,
    pub thermal_mgmt_t1_count: u32,
    pub thermal_mgmt_t2_count: u32,
    pub thermal_mgmt_t1_seconds: u32,
    pub thermal_mgmt_t2_seconds: u32,
}

/// Single point-in-time snapshot recorded in the local disk health ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskHealthSnapshot {
    pub recorded_unix_secs: u64,
    pub total_bytes_read: Option<u64>,
    pub total_bytes_written: Option<u64>,
    pub temperature_celsius: Option<i32>,
    pub health_percent: Option<u8>,
    pub power_on_hours: Option<u64>,
    pub manual: bool,
    pub note: Option<String>,
}

/// Read/write delta statistics computed between two adjacent snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskDeltaInterval {
    pub from_unix_secs: u64,
    pub to_unix_secs: u64,
    pub elapsed_secs: u64,
    pub delta_read_bytes: Option<u64>,
    pub delta_written_bytes: Option<u64>,
    pub avg_read_bytes_per_hour: Option<u64>,
    pub avg_written_bytes_per_hour: Option<u64>,
    pub end_temperature_celsius: Option<i32>,
    #[serde(default)]
    pub manual: bool,
    pub note: Option<String>,
}

/// Per-disk history and user-configured TBW budget stored in `DiskHealthLedger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskLedgerRecord {
    pub disk_uid: String,
    pub model: String,
    pub tbw_budget_gb: Option<u64>,
    pub snapshots: Vec<DiskHealthSnapshot>,
}

/// Local zero-background disk health snapshot ledger persisted atomically by the host layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskHealthLedger {
    pub schema_version: u32,
    pub disks: Vec<DiskLedgerRecord>,
}

/// Health report entry for a single physical storage drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalDiskHealth {
    pub disk_index: u32,
    pub model: String,
    pub serial_number: Option<String>,
    pub firmware_revision: Option<String>,
    pub bus_type: DiskBusKind,
    pub capacity_bytes: u64,
    pub drive_letters: Vec<String>,
    pub telemetry_status: DiskHealthTelemetryStatus,
    pub telemetry_note: Option<String>,
    pub health_level: DiskHealthLevel,
    pub health_percent: Option<u8>,
    pub percentage_used: Option<u8>,
    pub available_spare_percent: Option<u8>,
    pub available_spare_threshold_percent: Option<u8>,
    pub temperature_celsius: Option<i32>,
    pub total_bytes_read: Option<u64>,
    pub total_bytes_written: Option<u64>,
    pub power_on_hours: Option<u64>,
    pub power_cycles: Option<u64>,
    pub unsafe_shutdowns: Option<u64>,
    pub media_errors: Option<u64>,
    pub error_log_entries: Option<u64>,
    pub reallocated_sectors: Option<u64>,
    pub pending_sectors: Option<u64>,
    pub uncorrectable_sectors: Option<u64>,
    pub critical_warnings: Option<NvmeCriticalWarnings>,
    #[serde(default)]
    pub disk_uid: String,
    #[serde(default)]
    pub nvme_extended: Option<NvmeExtendedHealth>,
    #[serde(default)]
    pub smart_attributes: Vec<SmartAttributeRow>,
}

/// Aggregated physical disk health inspection report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskHealthReport {
    pub disks: Vec<PhysicalDiskHealth>,
    pub elevated_required_any: bool,
}

// ---------------------------------------------------------------------------
// Win32 ABI structures (defined unconditionally so layout tests always run)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Default)]
struct StorageDeviceNumber {
    device_type: u32,
    device_number: u32,
    _partition_number: u32,
}

#[repr(C)]
#[derive(Default)]
struct StoragePropertyQuery {
    property_id: u32,
    query_type: u32,
    _additional_parameters: [u8; 1],
}

#[repr(C)]
#[derive(Default)]
struct StorageDeviceDescriptor {
    _version: u32,
    _size: u32,
    _device_type: u8,
    _device_type_modifier: u8,
    _removable_media: u8,
    _command_queueing: u8,
    vendor_id_offset: u32,
    product_id_offset: u32,
    product_revision_offset: u32,
    serial_number_offset: u32,
    bus_type: u32,
    _raw_properties_length: u32,
    _raw_device_properties: [u8; 1],
}

#[repr(C)]
#[derive(Default)]
struct GetLengthInformation {
    length: i64,
}

#[repr(C)]
#[derive(Default)]
struct DiskGeometry {
    _cylinders: i64,
    _media_type: u32,
    _tracks_per_cylinder: u32,
    _sectors_per_track: u32,
    _bytes_per_sector: u32,
}

#[repr(C)]
struct DiskGeometryExBuffer {
    _geometry: DiskGeometry,
    disk_size: i64,
    _data: [u8; 256],
}

impl Default for DiskGeometryExBuffer {
    fn default() -> Self {
        Self {
            _geometry: DiskGeometry::default(),
            disk_size: 0,
            _data: [0u8; 256],
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct StorageProtocolSpecificData {
    protocol_type: u32,
    data_type: u32,
    protocol_data_request_value: u32,
    protocol_data_request_sub_value: u32,
    protocol_data_offset: u32,
    protocol_data_length: u32,
    _fixed_protocol_return_data: u32,
    _reserved: [u32; 3],
}

#[repr(C)]
#[derive(Default)]
struct StorageProtocolDataDescriptor {
    _version: u32,
    _size: u32,
    protocol_specific_data: StorageProtocolSpecificData,
}

#[repr(C)]
struct NvmeHealthQueryBuffer {
    property_id: u32,
    query_type: u32,
    protocol_data: StorageProtocolSpecificData,
    log_data: [u8; 512],
}

impl Default for NvmeHealthQueryBuffer {
    fn default() -> Self {
        Self {
            property_id: 0,
            query_type: 0,
            protocol_data: StorageProtocolSpecificData::default(),
            log_data: [0u8; 512],
        }
    }
}

#[repr(C, packed)]
#[derive(Default, Clone, Copy)]
struct IdeRegs {
    b_features_reg: u8,
    b_sector_count_reg: u8,
    b_sector_number_reg: u8,
    b_cyl_low_reg: u8,
    b_cyl_high_reg: u8,
    b_drive_head_reg: u8,
    b_command_reg: u8,
    _b_reserved: u8,
}

#[repr(C, packed)]
#[derive(Default, Clone, Copy)]
struct DriverStatus {
    b_driver_error: u8,
    _b_ide_error: u8,
    _b_reserved: [u8; 2],
    _dw_reserved: [u32; 2],
}

#[repr(C, packed)]
#[derive(Default, Clone, Copy)]
struct SendCmdInParams {
    c_buffer_size: u32,
    ir_drive_regs: IdeRegs,
    b_drive_number: u8,
    _b_reserved: [u8; 3],
    _dw_reserved: [u32; 4],
    _b_buffer: [u8; 1],
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct SendCmdOutParams512 {
    _c_buffer_size: u32,
    driver_status: DriverStatus,
    b_buffer: [u8; 512],
}

impl Default for SendCmdOutParams512 {
    fn default() -> Self {
        Self {
            _c_buffer_size: 0,
            driver_status: DriverStatus::default(),
            b_buffer: [0u8; 512],
        }
    }
}

// ---------------------------------------------------------------------------
// Pure parsers & rating evaluator (unit-testable on all platforms)
// ---------------------------------------------------------------------------

const DISK_HEALTH_LEDGER_SCHEMA_VERSION: u32 = 1;
const MAX_DISK_HEALTH_LEDGER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SNAPSHOTS_PER_DISK: usize = 180;
const MIN_PROTECTED_MANUAL_SNAPSHOTS: usize = 30;
const MAX_DISK_UID_RAW_LEN: usize = 110;
const MAX_DISK_UID_FINAL_LEN: usize = 128;
/// Minimum cooldown (30 minutes) between automatic disk health snapshots per drive.
pub const AUTO_SNAPSHOT_MIN_COOLDOWN_SECS: u64 = 30 * 60;
const AUTO_DEDUP_MIN_ELAPSED_SECS: u64 = 6 * 3600;
const AUTO_DEDUP_MIN_DELTA_BYTES: u64 = 1024 * 1024 * 1024;
const MIN_TBW_BUDGET_GB: u64 = 1;
const MAX_TBW_BUDGET_GB: u64 = 100_000_000;

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset.checked_add(4)?)?;
    let bytes: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u128_le(buf: &[u8], offset: usize) -> Option<u128> {
    let slice = buf.get(offset..offset.checked_add(16)?)?;
    let bytes: [u8; 16] = slice.try_into().ok()?;
    Some(u128::from_le_bytes(bytes))
}

fn clamp_u128_to_u64(val: u128) -> u64 {
    val.min(u64::MAX as u128) as u64
}

fn bus_kind_uid_prefix(bus_type: DiskBusKind) -> &'static str {
    match bus_type {
        DiskBusKind::Nvme => "nvme",
        DiskBusKind::Sata => "sata",
        DiskBusKind::Sas => "sas",
        DiskBusKind::Usb => "usb",
        DiskBusKind::Raid => "raid",
        DiskBusKind::Unknown => "unknown",
    }
}

fn bus_kind_label_zh(bus_type: DiskBusKind) -> &'static str {
    match bus_type {
        DiskBusKind::Nvme => "NVMe",
        DiskBusKind::Sata => "SATA",
        DiskBusKind::Sas => "SAS",
        DiskBusKind::Usb => "USB",
        DiskBusKind::Raid => "RAID",
        DiskBusKind::Unknown => "未知",
    }
}

fn sanitize_uid_token(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_sep = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_sep = false;
        } else if !out.is_empty() && !prev_sep {
            out.push('_');
            prev_sep = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    out
}

fn is_placeholder_serial(serial: &str) -> bool {
    let compact: String = serial
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '_' | '-' | '.'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if compact.is_empty() {
        return true;
    }
    if compact.bytes().all(|b| b == b'0') || compact.bytes().all(|b| b == b'f') {
        return true;
    }
    if compact.len() >= 4
        && compact.ends_with('1')
        && compact[..compact.len() - 1].bytes().all(|b| b == b'0')
    {
        return true;
    }
    matches!(
        compact.as_str(),
        "default"
            | "unknown"
            | "none"
            | "na"
            | "serial"
            | "serialnumber"
            | "tobefilledbyoem"
            | "notapplicable"
            | "invalid"
            | "0123456789"
            | "1234567890"
    )
}

fn cap_disk_uid(raw: String, max_len: usize) -> String {
    if raw.len() <= max_len {
        return raw;
    }
    let digest = blake3::hash(raw.as_bytes());
    let digest_bytes = digest.as_bytes();
    let hash_u64 = u64::from_le_bytes([
        digest_bytes[0],
        digest_bytes[1],
        digest_bytes[2],
        digest_bytes[3],
        digest_bytes[4],
        digest_bytes[5],
        digest_bytes[6],
        digest_bytes[7],
    ]);
    let hash_hex = format!("{hash_u64:016x}");
    let prefix_budget = max_len.saturating_sub(17);
    let mut prefix_end = 0usize;
    for (idx, ch) in raw.char_indices() {
        let next = idx + ch.len_utf8();
        if next > prefix_budget {
            break;
        }
        prefix_end = next;
    }
    let prefix = raw[..prefix_end].trim_end_matches(['_', '-']);
    if prefix.is_empty() {
        hash_hex
    } else {
        format!("{prefix}-{hash_hex}")
    }
}

/// Computes a stable lowercase ASCII-safe unique disk identifier independent of `PhysicalDriveN`.
pub fn compute_disk_uid(
    bus_type: DiskBusKind,
    serial_number: Option<&str>,
    model: &str,
    capacity_bytes: u64,
) -> String {
    let prefix = bus_kind_uid_prefix(bus_type);
    let sn_uid = serial_number
        .map(str::trim)
        .filter(|sn| !is_placeholder_serial(sn))
        .map(sanitize_uid_token)
        .filter(|clean| !clean.is_empty())
        .map(|clean| format!("{prefix}-sn-{clean}"));
    let raw = sn_uid.unwrap_or_else(|| {
        let clean_model = sanitize_uid_token(model);
        let model_tok = if clean_model.is_empty() {
            "unnamed"
        } else {
            clean_model.as_str()
        };
        format!("{prefix}-model-{model_tok}-cap-{capacity_bytes}")
    });
    cap_disk_uid(raw, MAX_DISK_UID_RAW_LEN)
}

fn deduplicate_disk_uids(disks: &mut [PhysicalDiskHealth]) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for disk in disks.iter() {
        *counts.entry(disk.disk_uid.clone()).or_insert(0) += 1;
    }
    for disk in disks.iter_mut() {
        if counts.get(&disk.disk_uid).copied().unwrap_or(0) > 1 {
            let candidate = format!("{}-idx{}", disk.disk_uid, disk.disk_index);
            disk.disk_uid = cap_disk_uid(candidate, MAX_DISK_UID_FINAL_LEN);
        }
    }
}

fn sort_disks_by_drive_letters(disks: &mut [PhysicalDiskHealth]) {
    for disk in disks.iter_mut() {
        disk.drive_letters.sort();
        disk.drive_letters.dedup();
    }
    disks.sort_by(|a, b| {
        let key_a = (
            a.drive_letters.is_empty(),
            a.drive_letters.first().map(String::as_str).unwrap_or(""),
            a.disk_index,
        );
        let key_b = (
            b.drive_letters.is_empty(),
            b.drive_letters.first().map(String::as_str).unwrap_or(""),
            b.disk_index,
        );
        key_a.cmp(&key_b)
    });
}

/// Parses extended fields from a raw 512-byte NVMe SMART / Health Information Log page (`0x02`).
pub fn parse_nvme_extended_health(buf: &[u8]) -> Option<NvmeExtendedHealth> {
    if buf.len() < 512 {
        return None;
    }
    let host_read_commands = clamp_u128_to_u64(read_u128_le(buf, 64)?);
    let host_write_commands = clamp_u128_to_u64(read_u128_le(buf, 80)?);
    let controller_busy_minutes = clamp_u128_to_u64(read_u128_le(buf, 96)?);
    let warning_temp_time_minutes = read_u32_le(buf, 192)?;
    let critical_temp_time_minutes = read_u32_le(buf, 196)?;

    let mut temperature_sensors_celsius = Vec::new();
    for i in 0..8 {
        let off = 200 + i * 2;
        let temp_k = u16::from_le_bytes([buf[off], buf[off + 1]]);
        if temp_k > 0 {
            let temp_c = i32::from(temp_k) - 273;
            if (-40..=150).contains(&temp_c) {
                temperature_sensors_celsius.push(temp_c);
            }
        }
    }

    let thermal_mgmt_t1_count = read_u32_le(buf, 216)?;
    let thermal_mgmt_t2_count = read_u32_le(buf, 220)?;
    let thermal_mgmt_t1_seconds = read_u32_le(buf, 224)?;
    let thermal_mgmt_t2_seconds = read_u32_le(buf, 228)?;

    Some(NvmeExtendedHealth {
        host_read_commands,
        host_write_commands,
        controller_busy_minutes,
        warning_temp_time_minutes,
        critical_temp_time_minutes,
        temperature_sensors_celsius,
        thermal_mgmt_t1_count,
        thermal_mgmt_t2_count,
        thermal_mgmt_t1_seconds,
        thermal_mgmt_t2_seconds,
    })
}

fn sata_smart_attribute_name(id: u8) -> String {
    let known = match id {
        0x01 => Some("底层数据读取错误率"),
        0x02 => Some("磁盘吞吐性能"),
        0x03 => Some("主轴起转时间"),
        0x04 => Some("启停次数"),
        0x05 => Some("重新映射扇区计数"),
        0x06 => Some("读取通道裕度"),
        0x07 => Some("寻道错误率"),
        0x08 => Some("寻道时间性能"),
        0x09 => Some("通电时长"),
        0x0A => Some("主轴起转重试计数"),
        0x0B => Some("校准重试计数"),
        0x0C => Some("通电周期计数"),
        0x0D => Some("软件读取错误率"),
        0xA0 => Some("不可纠正扇区计数（读写）"),
        0xA1 => Some("有效备用块"),
        0xA3 => Some("初始无效块计数"),
        0xA4 => Some("总擦除次数"),
        0xA5 => Some("最大擦除次数"),
        0xA6 => Some("最小擦除次数"),
        0xA7 => Some("平均擦除次数"),
        0xA8 => Some("SATA 物理层错误计数"),
        0xA9 => Some("剩余寿命百分比"),
        0xAA => Some("保留块计数"),
        0xAB => Some("SSD 编程失败计数"),
        0xAC => Some("SSD 擦除失败计数"),
        0xAD => Some("SSD 平均磨损计数"),
        0xAE => Some("意外断电计数"),
        0xAF => Some("断电保护失败计数"),
        0xB0 => Some("擦除失败计数（芯片）"),
        0xB1 => Some("磨损均衡计数"),
        0xB2 => Some("已用保留块计数（芯片）"),
        0xB3 => Some("已用保留块计数（总计）"),
        0xB4 => Some("未用保留块计数（总计）"),
        0xB5 => Some("编程失败计数（总计）"),
        0xB6 => Some("擦除失败计数（总计）"),
        0xB7 => Some("运行时坏块总计"),
        0xB8 => Some("端到端纠错错误计数"),
        0xBB => Some("报告的不可纠正错误"),
        0xBC => Some("命令超时计数"),
        0xBD => Some("高飞写入计数"),
        0xBE => Some("气流温度"),
        0xBF => Some("冲击感应错误率"),
        0xC0 => Some("断电磁头回缩计数"),
        0xC1 => Some("磁头加载/卸载周期计数"),
        0xC2 => Some("设备温度"),
        0xC3 => Some("硬件 ECC 恢复计数"),
        0xC4 => Some("重映射事件计数"),
        0xC5 => Some("当前待处理扇区计数"),
        0xC6 => Some("脱机不可纠正扇区计数"),
        0xC7 => Some("UltraDMA CRC 错误计数"),
        0xC8 => Some("多区域写入错误率"),
        0xCA => Some("已用寿命百分比"),
        0xDC => Some("盘片偏移量"),
        0xDE => Some("磁头加载时长"),
        0xE1 => Some("加载/卸载周期"),
        0xE6 => Some("驱动器寿命保护状态"),
        0xE7 => Some("SSD 剩余寿命"),
        0xE8 => Some("可用备用空间"),
        0xE9 => Some("介质磨损指标"),
        0xEA => Some("热节流状态"),
        0xF0 => Some("磁头飞行小时数"),
        0xF1 => Some("主机总写入计数"),
        0xF2 => Some("主机总读取计数"),
        0xF6 => Some("主机总写入扇区数"),
        0xF9 => Some("NAND 累计写入量"),
        _ => None,
    };
    match known {
        Some(label) => label.to_string(),
        None => format!("厂商自定义属性 (0x{id:02X})"),
    }
}

/// Parses up to 30 SATA/ATA S.M.A.R.T. rows from `0xD0` attribute bytes merged with optional
/// `0xD1` threshold bytes.
pub fn parse_sata_smart_table(
    attr_buf: &[u8],
    threshold_buf: Option<&[u8]>,
) -> Vec<SmartAttributeRow> {
    if attr_buf.len() < 362 {
        return Vec::new();
    }

    let mut thresholds = [None::<u8>; 256];
    if let Some(tb) = threshold_buf {
        if tb.len() >= 362 {
            for idx in 0..30 {
                let off = 2 + idx * 12;
                if let Some(entry) = tb.get(off..off + 12) {
                    let id = entry[0];
                    if id != 0 {
                        thresholds[id as usize] = Some(entry[1]);
                    }
                }
            }
        }
    }

    let mut rows = Vec::new();
    for idx in 0..30 {
        let off = 2 + idx * 12;
        let Some(entry) = attr_buf.get(off..off + 12) else {
            break;
        };
        let id = entry[0];
        if id == 0 {
            continue;
        }
        let current = entry[3];
        let worst = entry[4];
        let threshold = thresholds[id as usize];
        let raw_value = u64::from_le_bytes([
            entry[5], entry[6], entry[7], entry[8], entry[9], entry[10], 0, 0,
        ]);
        let status = if threshold.is_some_and(|t| t > 0 && current <= t)
            || (id == 0xC6 && raw_value > 0)
        {
            SmartAttributeStatus::Critical
        } else if matches!(id, 0x05 | 0xBB | 0xC5 | 0xC7) && raw_value > 0 {
            SmartAttributeStatus::Warning
        } else {
            SmartAttributeStatus::Ok
        };
        rows.push(SmartAttributeRow {
            id,
            id_hex: format!("0x{id:02X}"),
            name: sata_smart_attribute_name(id),
            current,
            worst,
            threshold,
            raw_value,
            raw_hex: format!("{raw_value:012X}"),
            status,
        });
    }
    rows
}

fn sanitize_snapshot_note(note: Option<&str>) -> Option<String> {
    let raw = note?;
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(200)
        .collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn quarantine_corrupt_ledger(path: &Path) -> std::io::Result<PathBuf> {
    let ts = unix_timestamp_secs();
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("disk_health_ledger");
    let parent = path.parent();
    let make_candidate = |name: String| -> PathBuf {
        match parent {
            Some(dir) if !dir.as_os_str().is_empty() => dir.join(name),
            _ => PathBuf::from(name),
        }
    };
    let mut target = make_candidate(format!("{stem}.corrupt.{ts}.bak"));
    if target.exists() {
        for n in 1..=100u32 {
            let alt = make_candidate(format!("{stem}.corrupt.{ts}.{n}.bak"));
            if !alt.exists() {
                target = alt;
                break;
            }
        }
    }
    fs::rename(path, &target)?;
    Ok(target)
}

fn empty_disk_health_ledger() -> DiskHealthLedger {
    DiskHealthLedger {
        schema_version: DISK_HEALTH_LEDGER_SCHEMA_VERSION,
        disks: Vec::new(),
    }
}

/// Loads the local disk health ledger; enforces a 16 MiB size cap and `schema_version` bounds,
/// and quarantines corrupt JSON files to `<stem>.corrupt.<unix_secs>.bak` before returning a fresh v1 ledger.
pub fn load_disk_health_ledger(path: &Path) -> CoreResult<DiskHealthLedger> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(empty_disk_health_ledger()),
        Err(err) => return Err(CoreError::Io(err)),
    };
    let meta = file.metadata()?;
    if meta.len() > MAX_DISK_HEALTH_LEDGER_BYTES {
        return Err(CoreError::Snapshot {
            path: path.to_path_buf(),
            reason: format!(
                "磁盘健康账本大小超出上限（{} 字节 > {} 字节）",
                meta.len(),
                MAX_DISK_HEALTH_LEDGER_BYTES
            ),
        });
    }
    let mut bytes = Vec::new();
    file.take(MAX_DISK_HEALTH_LEDGER_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_DISK_HEALTH_LEDGER_BYTES {
        return Err(CoreError::Snapshot {
            path: path.to_path_buf(),
            reason: format!(
                "磁盘健康账本读取超出上限（> {} 字节）",
                MAX_DISK_HEALTH_LEDGER_BYTES
            ),
        });
    }

    let ledger = match serde_json::from_slice::<DiskHealthLedger>(&bytes) {
        Ok(parsed) => parsed,
        Err(parse_err) => match quarantine_corrupt_ledger(path) {
            Ok(_) => return Ok(empty_disk_health_ledger()),
            Err(rename_err) if rename_err.kind() == ErrorKind::NotFound => {
                return Ok(empty_disk_health_ledger());
            }
            Err(rename_err) => {
                return Err(CoreError::Snapshot {
                    path: path.to_path_buf(),
                    reason: format!(
                        "磁盘健康账本 JSON 解析失败（{parse_err}），且隔离损坏文件失败：{rename_err}"
                    ),
                });
            }
        },
    };
    if ledger.schema_version == 0 || ledger.schema_version > DISK_HEALTH_LEDGER_SCHEMA_VERSION {
        return Err(CoreError::Snapshot {
            path: path.to_path_buf(),
            reason: format!(
                "不支持的磁盘健康账本 schema_version {}（允许 1..={DISK_HEALTH_LEDGER_SCHEMA_VERSION}）",
                ledger.schema_version
            ),
        });
    }
    Ok(ledger)
}

fn evict_excess_snapshots(
    snapshots: &mut Vec<DiskHealthSnapshot>,
    max_total: usize,
    min_protected_manual: usize,
) {
    if snapshots.len() <= max_total {
        return;
    }
    let mut protected = vec![false; snapshots.len()];
    let protect_cap = min_protected_manual.min(max_total);
    let mut protected_count = 0usize;
    for (idx, snap) in snapshots.iter().enumerate().rev() {
        if protected_count >= protect_cap {
            break;
        }
        if snap.manual {
            protected[idx] = true;
            protected_count += 1;
        }
    }

    let mut to_remove = snapshots.len() - max_total;
    let mut remove_flags = vec![false; snapshots.len()];
    for idx in 0..snapshots.len() {
        if to_remove == 0 {
            break;
        }
        if !protected[idx] {
            remove_flags[idx] = true;
            to_remove -= 1;
        }
    }
    let mut cursor = 0usize;
    snapshots.retain(|_| {
        let keep = !remove_flags[cursor];
        cursor += 1;
        keep
    });
}

/// Atomically persists the local disk health ledger via a sibling temporary file.
pub fn save_disk_health_ledger(path: &Path, ledger: &DiskHealthLedger) -> CoreResult<()> {
    let bytes = serde_json::to_vec_pretty(ledger)?;
    atomic_write_bytes(path, &bytes)
}

fn has_snapshot_metric(disk: &PhysicalDiskHealth) -> bool {
    disk.total_bytes_read.is_some()
        || disk.total_bytes_written.is_some()
        || disk.temperature_celsius.is_some()
        || disk.health_percent.is_some()
        || disk.power_on_hours.is_some()
}

fn byte_change_at_least(current: Option<u64>, previous: Option<u64>, min_delta: u64) -> bool {
    match (current, previous) {
        (Some(cur), Some(prev)) => cur.abs_diff(prev) >= min_delta,
        (None, None) => false,
        _ => true,
    }
}

/// Records disk health snapshots into the local ledger with automatic throttling or manual tagging.
pub fn record_disk_health_snapshots(
    path: &Path,
    report: &DiskHealthReport,
    manual: bool,
    note: Option<&str>,
    now_unix_secs: u64,
) -> CoreResult<DiskHealthLedger> {
    let mut ledger = load_disk_health_ledger(path)?;
    let clean_note = sanitize_snapshot_note(note);
    let mut changed = false;

    for disk in &report.disks {
        if disk.telemetry_status != DiskHealthTelemetryStatus::Ok || !has_snapshot_metric(disk) {
            continue;
        }
        let uid = if disk.disk_uid.trim().is_empty() {
            compute_disk_uid(
                disk.bus_type,
                disk.serial_number.as_deref(),
                &disk.model,
                disk.capacity_bytes,
            )
        } else {
            disk.disk_uid.clone()
        };

        let record_pos = if let Some(pos) = ledger.disks.iter().position(|r| r.disk_uid == uid) {
            pos
        } else {
            ledger.disks.push(DiskLedgerRecord {
                disk_uid: uid,
                model: disk.model.clone(),
                tbw_budget_gb: None,
                snapshots: Vec::new(),
            });
            ledger.disks.len() - 1
        };

        let record = &mut ledger.disks[record_pos];
        if !manual {
            if let Some(last) = record.snapshots.last() {
                let elapsed = now_unix_secs.saturating_sub(last.recorded_unix_secs);
                if elapsed < AUTO_SNAPSHOT_MIN_COOLDOWN_SECS {
                    continue;
                }
                let read_changed = byte_change_at_least(
                    disk.total_bytes_read,
                    last.total_bytes_read,
                    AUTO_DEDUP_MIN_DELTA_BYTES,
                );
                let write_changed = byte_change_at_least(
                    disk.total_bytes_written,
                    last.total_bytes_written,
                    AUTO_DEDUP_MIN_DELTA_BYTES,
                );
                if elapsed < AUTO_DEDUP_MIN_ELAPSED_SECS && !read_changed && !write_changed {
                    continue;
                }
            }
        }

        record.model = disk.model.clone();
        record.snapshots.push(DiskHealthSnapshot {
            recorded_unix_secs: now_unix_secs,
            total_bytes_read: disk.total_bytes_read,
            total_bytes_written: disk.total_bytes_written,
            temperature_celsius: disk.temperature_celsius,
            health_percent: disk.health_percent,
            power_on_hours: disk.power_on_hours,
            manual,
            note: clean_note.clone(),
        });
        if record.snapshots.len() > MAX_SNAPSHOTS_PER_DISK {
            evict_excess_snapshots(
                &mut record.snapshots,
                MAX_SNAPSHOTS_PER_DISK,
                MIN_PROTECTED_MANUAL_SNAPSHOTS,
            );
        }
        changed = true;
    }

    if changed {
        save_disk_health_ledger(path, &ledger)?;
    }
    Ok(ledger)
}

/// Sets or clears a user-defined TBW endurance budget (`1..=100_000_000` GB) for `disk_uid`.
pub fn set_disk_tbw_budget(
    path: &Path,
    disk_uid: &str,
    model: &str,
    tbw_budget_gb: Option<u64>,
) -> CoreResult<DiskHealthLedger> {
    let uid = disk_uid.trim();
    if uid.is_empty() {
        return Err(CoreError::Other("磁盘标识 disk_uid 不能为空".to_string()));
    }
    if let Some(gb) = tbw_budget_gb {
        if !(MIN_TBW_BUDGET_GB..=MAX_TBW_BUDGET_GB).contains(&gb) {
            return Err(CoreError::Other(format!(
                "TBW 预算必须在 {MIN_TBW_BUDGET_GB}..={MAX_TBW_BUDGET_GB} GB（最高 100,000 TB）之间"
            )));
        }
    }

    let mut ledger = load_disk_health_ledger(path)?;
    if let Some(record) = ledger.disks.iter_mut().find(|r| r.disk_uid == uid) {
        record.tbw_budget_gb = tbw_budget_gb;
        if !model.trim().is_empty() {
            record.model = model.trim().to_string();
        }
    } else {
        ledger.disks.push(DiskLedgerRecord {
            disk_uid: uid.to_string(),
            model: model.trim().to_string(),
            tbw_budget_gb,
            snapshots: Vec::new(),
        });
    }
    save_disk_health_ledger(path, &ledger)?;
    Ok(ledger)
}

/// Computes read/write deltas between adjacent snapshots without underflowing on counter resets.
pub fn compute_disk_deltas(snapshots: &[DiskHealthSnapshot]) -> Vec<DiskDeltaInterval> {
    if snapshots.len() < 2 {
        return Vec::new();
    }
    let mut intervals = Vec::with_capacity(snapshots.len() - 1);
    for pair in snapshots.windows(2) {
        let from = &pair[0];
        let to = &pair[1];
        if to.recorded_unix_secs <= from.recorded_unix_secs {
            continue;
        }
        let elapsed_secs = to.recorded_unix_secs - from.recorded_unix_secs;
        let delta_read_bytes = match (to.total_bytes_read, from.total_bytes_read) {
            (Some(cur), Some(prev)) => cur.checked_sub(prev),
            _ => None,
        };
        let delta_written_bytes = match (to.total_bytes_written, from.total_bytes_written) {
            (Some(cur), Some(prev)) => cur.checked_sub(prev),
            _ => None,
        };
        let avg_rate = |delta: Option<u64>| -> Option<u64> {
            if elapsed_secs < 60 {
                return None;
            }
            let d = delta?;
            Some(clamp_u128_to_u64(
                (u128::from(d) * 3600u128) / u128::from(elapsed_secs),
            ))
        };
        intervals.push(DiskDeltaInterval {
            from_unix_secs: from.recorded_unix_secs,
            to_unix_secs: to.recorded_unix_secs,
            elapsed_secs,
            delta_read_bytes,
            delta_written_bytes,
            avg_read_bytes_per_hour: avg_rate(delta_read_bytes),
            avg_written_bytes_per_hour: avg_rate(delta_written_bytes),
            end_temperature_celsius: to.temperature_celsius,
            manual: to.manual,
            note: to.note.clone(),
        });
    }
    intervals
}

/// Formats a structured plain-text diagnostic report suitable for clipboard export.
pub fn format_disk_health_text_report(
    disk: &PhysicalDiskHealth,
    tbw_budget_gb: Option<u64>,
) -> String {
    let mut out = String::new();
    out.push_str("=== RCleaner 磁盘健康诊断报告 ===\n");
    out.push_str(&format!(
        "磁盘编号: PhysicalDrive{}\n",
        disk.disk_index
    ));
    if !disk.disk_uid.trim().is_empty() {
        out.push_str(&format!("稳定标识: {}\n", disk.disk_uid));
    }
    out.push_str(&format!("型号: {}\n", disk.model));
    out.push_str(&format!("接口总线: {}\n", bus_kind_label_zh(disk.bus_type)));
    out.push_str(&format!("容量: {}\n", format_bytes_human(disk.capacity_bytes)));
    if !disk.drive_letters.is_empty() {
        out.push_str(&format!("关联盘符: {}\n", disk.drive_letters.join(", ")));
    }
    if let Some(ref fw) = disk.firmware_revision {
        out.push_str(&format!("固件版本: {fw}\n"));
    }
    let health_label = match disk.health_level {
        DiskHealthLevel::Healthy => "健康",
        DiskHealthLevel::Warning => "警告",
        DiskHealthLevel::Critical => "严重",
        DiskHealthLevel::Unknown => "未知",
    };
    let status_label = match disk.telemetry_status {
        DiskHealthTelemetryStatus::Ok => "正常",
        DiskHealthTelemetryStatus::PermissionDenied => "需要管理员权限",
        DiskHealthTelemetryStatus::UnsupportedController => "控制器不支持",
        DiskHealthTelemetryStatus::ReadError => "读取失败",
    };
    out.push_str(&format!("采集状态: {status_label}\n"));
    out.push_str(&format!("健康评级: {health_label}\n"));
    if let Some(ref note) = disk.telemetry_note {
        out.push_str(&format!("说明: {note}\n"));
    }

    out.push_str("\n[核心指标]\n");
    if let Some(v) = disk.health_percent {
        out.push_str(&format!("健康度: {v}%\n"));
    }
    if let Some(v) = disk.percentage_used {
        out.push_str(&format!("已用寿命: {v}%\n"));
    }
    if let Some(v) = disk.available_spare_percent {
        if let Some(t) = disk.available_spare_threshold_percent {
            out.push_str(&format!("可用备用块: {v}%（阈值 {t}%）\n"));
        } else {
            out.push_str(&format!("可用备用块: {v}%\n"));
        }
    }
    if let Some(v) = disk.temperature_celsius {
        out.push_str(&format!("当前温度: {v} °C\n"));
    }
    if let Some(v) = disk.total_bytes_read {
        out.push_str(&format!("累计读取: {}\n", format_bytes_human(v)));
    }
    if let Some(v) = disk.total_bytes_written {
        out.push_str(&format!("累计写入: {}\n", format_bytes_human(v)));
    }
    if let Some(budget_gb) = tbw_budget_gb.filter(|&v| v > 0) {
        if let Some(written) = disk.total_bytes_written {
            let pct = (written as f64 / (budget_gb as f64 * 1_000_000_000.0)) * 100.0;
            out.push_str(&format!(
                "TBW 预算进度（十进制 GB）: {pct:.2}%（预算 {budget_gb} GB）\n"
            ));
        } else {
            out.push_str(&format!("TBW 预算（十进制 GB）: {budget_gb} GB\n"));
        }
    }
    if let Some(v) = disk.power_on_hours {
        out.push_str(&format!("通电时长: {v} 小时\n"));
    }
    if let Some(v) = disk.power_cycles {
        out.push_str(&format!("通电周期: {v} 次\n"));
    }
    if let Some(v) = disk.unsafe_shutdowns {
        out.push_str(&format!("异常断电: {v} 次\n"));
    }
    if let Some(v) = disk.media_errors {
        out.push_str(&format!("介质错误: {v}\n"));
    }
    if let Some(v) = disk.error_log_entries {
        out.push_str(&format!("错误日志条数: {v}\n"));
    }
    if let Some(v) = disk.reallocated_sectors {
        out.push_str(&format!("重新映射扇区: {v}\n"));
    }
    if let Some(v) = disk.pending_sectors {
        out.push_str(&format!("当前待处理扇区: {v}\n"));
    }
    if let Some(v) = disk.uncorrectable_sectors {
        out.push_str(&format!("脱机不可纠正扇区: {v}\n"));
    }

    if let Some(ref ext) = disk.nvme_extended {
        out.push_str("\n[NVMe 扩展遥测]\n");
        out.push_str(&format!("主机读命令数: {}\n", ext.host_read_commands));
        out.push_str(&format!("主机写命令数: {}\n", ext.host_write_commands));
        out.push_str(&format!(
            "控制器繁忙时长: {} 分钟\n",
            ext.controller_busy_minutes
        ));
        out.push_str(&format!(
            "高温警告/严重时长: {} / {} 分钟\n",
            ext.warning_temp_time_minutes, ext.critical_temp_time_minutes
        ));
        if !ext.temperature_sensors_celsius.is_empty() {
            let temps: Vec<String> = ext
                .temperature_sensors_celsius
                .iter()
                .map(|t| format!("{t} °C"))
                .collect();
            out.push_str(&format!("传感器温度: {}\n", temps.join(", ")));
        }
        out.push_str(&format!(
            "热管理 T1/T2 次数: {} / {}，时长: {} / {} 秒\n",
            ext.thermal_mgmt_t1_count,
            ext.thermal_mgmt_t2_count,
            ext.thermal_mgmt_t1_seconds,
            ext.thermal_mgmt_t2_seconds
        ));
    }

    if !disk.smart_attributes.is_empty() {
        out.push_str("\n[S.M.A.R.T. 属性详表]\n");
        out.push_str("ID     名称                           当前  最差  阈值  原始值(Hex)     状态\n");
        for row in &disk.smart_attributes {
            let th_str = row
                .threshold
                .map(|v| format!("{v}"))
                .unwrap_or_else(|| "-".to_string());
            let st_str = match row.status {
                SmartAttributeStatus::Ok => "正常",
                SmartAttributeStatus::Warning => "警告",
                SmartAttributeStatus::Critical => "严重",
                SmartAttributeStatus::Unknown => "未知",
            };
            out.push_str(&format!(
                "{:<6} {:<26} {:>4}  {:>4}  {:>4}  0x{}  {}\n",
                row.id_hex, row.name, row.current, row.worst, th_str, row.raw_hex, st_str
            ));
        }
    }

    out
}

/// Parses a raw 512-byte NVMe SMART / Health Information Log page (`0x02`).
pub fn parse_nvme_health_log(buf: &[u8]) -> Option<NvmeHealthLogParsed> {
    if buf.len() < 512 {
        return None;
    }

    let cw_byte = buf[0];
    let critical_warnings = NvmeCriticalWarnings {
        available_spare_below_threshold: (cw_byte & 0x01) != 0,
        temperature_exceeded: (cw_byte & 0x02) != 0,
        reliability_degraded: (cw_byte & 0x04) != 0,
        media_read_only: (cw_byte & 0x08) != 0,
        volatile_backup_failed: (cw_byte & 0x10) != 0,
        persistent_memory_read_only: (cw_byte & 0x20) != 0,
    };

    let temp_k = u16::from_le_bytes([buf[1], buf[2]]);
    let temp_c = i32::from(temp_k) - 273;
    let temperature_celsius = (temp_k > 0 && (-40..=150).contains(&temp_c)).then_some(temp_c);

    let available_spare_percent = buf[3];
    let available_spare_threshold_percent = buf[4];
    let percentage_used = buf[5];
    let health_percent = 100u8.saturating_sub(percentage_used);

    let data_units_read = read_u128_le(buf, 32)?;
    let data_units_written = read_u128_le(buf, 48)?;
    let total_bytes_read = clamp_u128_to_u64(data_units_read.saturating_mul(512_000));
    let total_bytes_written = clamp_u128_to_u64(data_units_written.saturating_mul(512_000));

    let power_cycles = clamp_u128_to_u64(read_u128_le(buf, 112)?);
    let power_on_hours = clamp_u128_to_u64(read_u128_le(buf, 128)?);
    let unsafe_shutdowns = clamp_u128_to_u64(read_u128_le(buf, 144)?);
    let media_errors = clamp_u128_to_u64(read_u128_le(buf, 160)?);
    let error_log_entries = clamp_u128_to_u64(read_u128_le(buf, 176)?);

    Some(NvmeHealthLogParsed {
        critical_warnings,
        temperature_celsius,
        available_spare_percent,
        available_spare_threshold_percent,
        percentage_used,
        health_percent,
        total_bytes_read,
        total_bytes_written,
        power_cycles,
        power_on_hours,
        unsafe_shutdowns,
        media_errors,
        error_log_entries,
    })
}

fn normalize_model_for_whitelist(model: &str) -> String {
    let mut out = String::with_capacity(model.len());
    let mut prev_ws = false;
    for ch in model.trim().chars() {
        if ch.is_whitespace() {
            if !out.is_empty() && !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_ws = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    if let Some(rest) = out.strip_prefix("ata ") {
        rest.to_string()
    } else {
        out
    }
}

fn has_token_prefix(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '-', '_', '.']))
}

fn matches_samsung_512b_sata(norm: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "samsung ssd 840",
        "samsung ssd 850",
        "samsung ssd 860",
        "samsung ssd 870",
    ];
    PREFIXES.iter().any(|p| has_token_prefix(norm, p))
}

fn matches_intel_solidigm_32mib_sata(norm: &str) -> bool {
    const CLIENT_PREFIXES: &[&str] = &[
        "intel ssd 320",
        "intel ssd 520",
        "intel ssd 530",
        "intel ssd 535",
        "intel ssd 540",
        "intel ssd 545",
        "intel 320",
        "intel 520",
        "intel 530",
        "intel 535",
        "intel 540",
        "intel 545",
    ];
    if CLIENT_PREFIXES.iter().any(|p| {
        norm.strip_prefix(p).is_some_and(|rest| {
            rest.is_empty()
                || rest.starts_with([' ', '-', '_', '.'])
                || rest
                    .strip_prefix('s')
                    .is_some_and(|r| r.is_empty() || r.starts_with([' ', '-', '_', '.']))
        })
    }) {
        return true;
    }

    const DC_SERIES_PREFIXES: &[&str] = &[
        "intel ssd dc s35",
        "intel ssd dc s36",
        "intel ssd dc s37",
        "intel ssd dc s45",
        "intel ssd dc s46",
        "intel dc s35",
        "intel dc s36",
        "intel dc s37",
        "intel dc s45",
        "intel dc s46",
        "intel ssd d3-s45",
        "intel ssd d3-s46",
        "intel d3-s45",
        "intel d3-s46",
        "solidigm ssd dc s45",
        "solidigm ssd dc s46",
        "solidigm dc s45",
        "solidigm dc s46",
        "solidigm ssd d3-s45",
        "solidigm ssd d3-s46",
        "solidigm d3-s45",
        "solidigm d3-s46",
    ];
    if DC_SERIES_PREFIXES.iter().any(|p| {
        norm.strip_prefix(p).is_some_and(|rest| {
            rest.is_empty()
                || rest.starts_with([' ', '-', '_', '.'])
                || rest.as_bytes().first().is_some_and(u8::is_ascii_digit)
        })
    }) {
        return true;
    }

    const ATA_MODEL_PREFIXES: &[&str] = &[
        "intel ssdsa2cw",
        "intel ssdsa2bw",
        "intel ssdsa1nw",
        "intel ssdsa2bz",
        "intel ssdsc2cw",
        "intel ssdsc2bw",
        "intel ssdmceaw",
        "intel ssdsckgw",
        "intel ssdsckjw",
        "intel ssdsc2kw",
        "intel ssdsckkw",
        "intel ssdsc2bb",
        "intel ssdsc1nb",
        "intel ssdsc2bx",
        "intel ssdsc2ba",
        "intel ssdsc1na",
        "intel ssdsc2kb",
        "intel ssdsc2kg",
        "solidigm ssdsc2kb",
        "solidigm ssdsc2kg",
    ];
    ATA_MODEL_PREFIXES.iter().any(|p| norm.starts_with(p))
}

fn matches_crucial_micron_mxbx_512b_sata(norm: &str) -> bool {
    const DIRECT_PREFIXES: &[&str] = &["crucial mx", "crucial bx", "micron mx", "micron bx"];
    if DIRECT_PREFIXES.iter().any(|p| {
        norm.strip_prefix(p)
            .is_some_and(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_digit))
    }) {
        return true;
    }

    const CT_PREFIXES: &[&str] = &["crucial_ct", "crucial ct", "ct"];
    for prefix in CT_PREFIXES {
        if let Some(rest) = norm.strip_prefix(prefix) {
            let cap_digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if cap_digits == 0 {
                continue;
            }
            let after_cap = &rest[cap_digits..];
            if let Some(series_rest) = after_cap
                .strip_prefix("mx")
                .or_else(|| after_cap.strip_prefix("bx"))
            {
                if series_rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                    return true;
                }
            }
        }
    }
    false
}

fn matches_sandisk_wd_gib_sata(norm: &str) -> bool {
    if has_token_prefix(norm, "sandisk ultra")
        || norm.starts_with("sandisk sdssdh3")
        || norm.starts_with("sandisk sdssdhii")
        || has_token_prefix(norm, "wd blue sa510")
        || has_token_prefix(norm, "wdc wd blue sa510")
    {
        return true;
    }
    let wds_tail = norm
        .strip_prefix("wdc wds")
        .or_else(|| norm.strip_prefix("wds"));
    if let Some(rest) = wds_tail {
        if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            let token = rest.split(' ').next().unwrap_or(rest);
            if token.contains("3b0a") || token.contains("3b0b") {
                return true;
            }
        }
    }
    false
}

/// Resolves SATA SSD cumulative host `(total_bytes_read, total_bytes_written)` strictly via an
/// auditable model-prefix whitelist. Unknown or OEM-rebadged drives return `(None, None)`.
pub fn resolve_sata_host_rw_bytes(
    model: &str,
    _firmware: Option<&str>,
    rows: &[SmartAttributeRow],
) -> (Option<u64>, Option<u64>) {
    let norm = normalize_model_for_whitelist(model);
    let find_raw = |id: u8| rows.iter().find(|r| r.id == id).map(|r| r.raw_value);

    if matches_samsung_512b_sata(&norm) {
        let read = find_raw(0xF2).and_then(|v| v.checked_mul(512));
        let written = find_raw(0xF1).and_then(|v| v.checked_mul(512));
        return (read, written);
    }
    if matches_intel_solidigm_32mib_sata(&norm) {
        const UNIT_BYTES: u64 = 32 * 1024 * 1024;
        let read = find_raw(0xF2).and_then(|v| v.checked_mul(UNIT_BYTES));
        let written = find_raw(0xF1).and_then(|v| v.checked_mul(UNIT_BYTES));
        return (read, written);
    }
    if matches_crucial_micron_mxbx_512b_sata(&norm) {
        let written = find_raw(0xF6).and_then(|v| v.checked_mul(512));
        return (None, written);
    }
    if matches_sandisk_wd_gib_sata(&norm) {
        const UNIT_BYTES: u64 = 1024 * 1024 * 1024;
        let read = find_raw(0xF2).and_then(|v| v.checked_mul(UNIT_BYTES));
        let written = find_raw(0xF1).and_then(|v| v.checked_mul(UNIT_BYTES));
        return (read, written);
    }
    (None, None)
}

fn parse_sata_smart_summary_from_rows(rows: &[SmartAttributeRow]) -> SataSmartParsed {
    let mut parsed = SataSmartParsed::default();
    let find_row = |id: u8| rows.iter().find(|r| r.id == id);

    parsed.reallocated_sectors = find_row(0x05).map(|r| r.raw_value);
    parsed.pending_sectors = find_row(0xC5).map(|r| r.raw_value);
    parsed.uncorrectable_sectors = find_row(0xC6).map(|r| r.raw_value);

    let extract_temp = |r: &SmartAttributeRow| {
        let t = i32::from((r.raw_value & 0xFF) as u8);
        (1..=110).contains(&t).then_some(t)
    };
    parsed.temperature_celsius = find_row(0xC2)
        .and_then(extract_temp)
        .or_else(|| find_row(0xBE).and_then(extract_temp));

    parsed.power_on_hours = find_row(0x09).map(|r| r.raw_value & 0xFFFF_FFFF);
    parsed.power_cycles = find_row(0x0C).map(|r| r.raw_value);

    let health_percent = find_row(0xE7)
        .and_then(|r| (r.current <= 100).then_some(r.current))
        .or_else(|| {
            find_row(0xA9).and_then(|r| {
                (r.current <= 100
                    && r.worst <= 100
                    && r.raw_value <= 100
                    && (u64::from(r.current) == r.raw_value || r.raw_value == 100))
                    .then_some(r.current)
            })
        })
        .or_else(|| find_row(0xE9).and_then(|r| (r.current <= 100).then_some(r.current)))
        .or_else(|| find_row(0xCA).and_then(|r| (r.raw_value <= 100).then(|| 100u8 - r.raw_value as u8)));
    if let Some(h) = health_percent {
        parsed.health_percent = Some(h);
        parsed.percentage_used = Some(100u8.saturating_sub(h));
    }

    let spare_row = find_row(0xE8)
        .filter(|r| r.current <= 100)
        .or_else(|| find_row(0xA1).filter(|r| r.current <= 100))
        .or_else(|| find_row(0xB4).filter(|r| r.current <= 100));
    if let Some(row) = spare_row {
        parsed.available_spare_percent = Some(row.current);
        parsed.available_spare_threshold_percent = row.threshold;
    }

    parsed.unsafe_shutdowns = find_row(0xAE)
        .or_else(|| find_row(0xC0))
        .map(|r| r.raw_value & 0xFFFF_FFFF);

    parsed
}

/// Parses unambiguous red-line attributes from a 512-byte SATA/ATA SMART attribute page.
pub fn parse_sata_smart_attributes(buf: &[u8]) -> SataSmartParsed {
    let rows = parse_sata_smart_table(buf, None);
    parse_sata_smart_summary_from_rows(&rows)
}

/// Deterministically evaluates a physical disk's health rating from collected telemetry.
pub fn evaluate_disk_health_level(disk: &PhysicalDiskHealth) -> DiskHealthLevel {
    if disk.telemetry_status != DiskHealthTelemetryStatus::Ok {
        return DiskHealthLevel::Unknown;
    }

    let is_critical = disk
        .critical_warnings
        .as_ref()
        .is_some_and(NvmeCriticalWarnings::any_warning)
        || disk.media_errors.is_some_and(|v| v > 0)
        || disk.uncorrectable_sectors.is_some_and(|v| v > 0)
        || disk.health_percent.is_some_and(|v| v <= 10)
        || disk.temperature_celsius.is_some_and(|t| t >= 75)
        || disk
            .smart_attributes
            .iter()
            .any(|r| r.status == SmartAttributeStatus::Critical);
    if is_critical {
        return DiskHealthLevel::Critical;
    }

    let is_warning = disk.reallocated_sectors.is_some_and(|v| v > 0)
        || disk.pending_sectors.is_some_and(|v| v > 0)
        || disk.health_percent.is_some_and(|v| v <= 25)
        || disk.temperature_celsius.is_some_and(|t| t >= 65)
        || disk
            .smart_attributes
            .iter()
            .any(|r| r.status == SmartAttributeStatus::Warning);
    if is_warning {
        return DiskHealthLevel::Warning;
    }

    let has_any_metric = disk.health_percent.is_some()
        || disk.percentage_used.is_some()
        || disk.available_spare_percent.is_some()
        || disk.temperature_celsius.is_some()
        || disk.total_bytes_read.is_some()
        || disk.total_bytes_written.is_some()
        || disk.power_on_hours.is_some()
        || disk.power_cycles.is_some()
        || disk.unsafe_shutdowns.is_some()
        || disk.media_errors.is_some()
        || disk.error_log_entries.is_some()
        || disk.reallocated_sectors.is_some()
        || disk.pending_sectors.is_some()
        || disk.uncorrectable_sectors.is_some()
        || disk.critical_warnings.is_some();
    if has_any_metric {
        DiskHealthLevel::Healthy
    } else {
        DiskHealthLevel::Unknown
    }
}

fn map_storage_bus_type(raw: u32) -> DiskBusKind {
    match raw {
        17 => DiskBusKind::Nvme,
        11 | 3 => DiskBusKind::Sata,
        10 => DiskBusKind::Sas,
        7 => DiskBusKind::Usb,
        8 => DiskBusKind::Raid,
        _ => DiskBusKind::Unknown,
    }
}

fn extract_ascii_cstr(buf: &[u8], offset: u32) -> Option<String> {
    let start = offset as usize;
    if offset == 0 || start >= buf.len() {
        return None;
    }
    let slice = &buf[start..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let cleaned: String = slice[..end]
        .iter()
        .copied()
        .filter(|&b| (0x20..=0x7E).contains(&b))
        .map(char::from)
        .collect();
    let trimmed = cleaned.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn empty_physical_disk(
    disk_index: u32,
    drive_letters: Vec<String>,
) -> PhysicalDiskHealth {
    PhysicalDiskHealth {
        disk_index,
        model: format!("PhysicalDrive{disk_index}"),
        serial_number: None,
        firmware_revision: None,
        bus_type: DiskBusKind::Unknown,
        capacity_bytes: 0,
        drive_letters,
        telemetry_status: DiskHealthTelemetryStatus::UnsupportedController,
        telemetry_note: None,
        health_level: DiskHealthLevel::Unknown,
        health_percent: None,
        percentage_used: None,
        available_spare_percent: None,
        available_spare_threshold_percent: None,
        temperature_celsius: None,
        total_bytes_read: None,
        total_bytes_written: None,
        power_on_hours: None,
        power_cycles: None,
        unsafe_shutdowns: None,
        media_errors: None,
        error_log_entries: None,
        reallocated_sectors: None,
        pending_sectors: None,
        uncorrectable_sectors: None,
        critical_warnings: None,
        disk_uid: String::new(),
        nvme_extended: None,
        smart_attributes: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Real Win32 read-only enumeration & IOCTL probing
// ---------------------------------------------------------------------------

/// Enumerates physical drives (`0..=15`), maps logical drive letters, and collects
/// read-only NVMe / SATA S.M.A.R.T. health telemetry without ever modifying device state.
#[cfg(windows)]
pub fn inspect_disks_health() -> CoreResult<DiskHealthReport> {
    win32_probe::inspect_disks_health_impl()
}

#[cfg(not(windows))]
pub fn inspect_disks_health() -> CoreResult<DiskHealthReport> {
    Ok(DiskHealthReport {
        disks: Vec::new(),
        elevated_required_any: false,
    })
}

#[cfg(windows)]
mod win32_probe {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: isize = -1;

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_FIXED: u32 = 3;
    const FILE_DEVICE_DISK: u32 = 7;

    const ERROR_INVALID_FUNCTION: u32 = 1;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_NOT_SUPPORTED: u32 = 50;
    const ERROR_INVALID_PARAMETER: u32 = 87;

    const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;
    const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
    const SMART_RCV_DRIVE_DATA: u32 = 0x0007_C088;
    const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;

    const STORAGE_DEVICE_PROPERTY: u32 = 0;
    const STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY: u32 = 49;
    const STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY: u32 = 50;
    const PROPERTY_STANDARD_QUERY: u32 = 0;
    const PROTOCOL_TYPE_NVME: u32 = 3;
    const NVME_DATA_TYPE_LOG_PAGE: u32 = 2;
    const NVME_LOG_PAGE_HEALTH_INFO: u32 = 2;

    const UNSUPPORTED_NOTE: &str = "当前磁盘控制器或 USB 桥接不支持读取底层 S.M.A.R.T. 信息";
    const NVME_ELEVATION_NOTE: &str = "开启管理员运行以读取 NVMe 底层读写量与健康指标";
    const SATA_ELEVATION_NOTE: &str = "开启管理员运行以读取 SATA 底层 S.M.A.R.T. 健康指标";

    #[link(name = "kernel32")]
    extern "system" {
        fn GetLogicalDrives() -> u32;
        fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: isize,
        ) -> isize;
        fn DeviceIoControl(
            h_device: isize,
            dw_io_control_code: u32,
            lp_in_buffer: *const c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(h_object: isize) -> i32;
        fn GetLastError() -> u32;
    }

    struct RawHandleGuard(isize);

    impl RawHandleGuard {
        fn is_valid(&self) -> bool {
            self.0 != 0 && self.0 != INVALID_HANDLE_VALUE
        }
    }

    impl Drop for RawHandleGuard {
        fn drop(&mut self) {
            if self.is_valid() {
                // SAFETY: `self.0` is exclusively owned and valid until drop.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_device(path: &str, access: u32) -> Result<RawHandleGuard, u32> {
        let wide = to_wide(path);
        // SAFETY: `wide` is NUL-terminated and lives for the synchronous call.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                null(),
                OPEN_EXISTING,
                0,
                0,
            )
        };
        let guard = RawHandleGuard(handle);
        if !guard.is_valid() {
            return Err(unsafe { GetLastError() });
        }
        Ok(guard)
    }

    fn is_unsupported_ioctl_error(code: u32) -> bool {
        matches!(
            code,
            ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED | ERROR_INVALID_PARAMETER
        )
    }

    fn map_drive_letters_to_disks() -> HashMap<u32, Vec<String>> {
        let mut map: HashMap<u32, Vec<String>> = HashMap::new();
        // SAFETY: `GetLogicalDrives` takes no arguments and returns a 26-bit mask.
        let mask = unsafe { GetLogicalDrives() };
        for i in 0..26u8 {
            if (mask & (1u32 << i)) == 0 {
                continue;
            }
            let letter = (b'A' + i) as char;
            let root = format!("{letter}:\\");
            let root_w = to_wide(&root);
            let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
            if drive_type != DRIVE_FIXED && drive_type != DRIVE_REMOVABLE {
                continue;
            }
            let vol_path = format!(r"\\.\{letter}:");
            let Ok(handle) = open_device(&vol_path, 0) else {
                continue;
            };
            let mut dev_num = StorageDeviceNumber::default();
            let mut returned = 0u32;
            let ok = unsafe {
                DeviceIoControl(
                    handle.0,
                    IOCTL_STORAGE_GET_DEVICE_NUMBER,
                    null(),
                    0,
                    (&mut dev_num as *mut StorageDeviceNumber).cast::<c_void>(),
                    size_of::<StorageDeviceNumber>() as u32,
                    &mut returned,
                    null_mut(),
                )
            };
            if ok != 0 && dev_num.device_type == FILE_DEVICE_DISK {
                let entry = map.entry(dev_num.device_number).or_default();
                let label = format!("{letter}:");
                if !entry.contains(&label) {
                    entry.push(label);
                }
            }
        }
        for letters in map.values_mut() {
            letters.sort();
            letters.dedup();
        }
        map
    }

    fn query_device_descriptor(handle: isize, disk: &mut PhysicalDiskHealth) {
        let query = StoragePropertyQuery {
            property_id: STORAGE_DEVICE_PROPERTY,
            query_type: PROPERTY_STANDARD_QUERY,
            _additional_parameters: [0],
        };
        let mut out_buf = [0u8; 4096];
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&query as *const StoragePropertyQuery).cast::<c_void>(),
                size_of::<StoragePropertyQuery>() as u32,
                out_buf.as_mut_ptr().cast::<c_void>(),
                out_buf.len() as u32,
                &mut returned,
                null_mut(),
            )
        };
        let ret_len = (returned as usize).min(out_buf.len());
        if ok == 0 || ret_len < size_of::<StorageDeviceDescriptor>() {
            return;
        }
        // SAFETY: `ret_len >= size_of::<StorageDeviceDescriptor>()` and read_unaligned avoids alignment UB.
        let desc =
            unsafe { (out_buf.as_ptr() as *const StorageDeviceDescriptor).read_unaligned() };
        let valid = &out_buf[..ret_len];
        let vendor = extract_ascii_cstr(valid, desc.vendor_id_offset);
        let product = extract_ascii_cstr(valid, desc.product_id_offset);
        disk.model = match (vendor, product) {
            (Some(v), Some(p)) if !p.to_ascii_lowercase().starts_with(&v.to_ascii_lowercase()) => {
                format!("{v} {p}")
            }
            (_, Some(p)) => p,
            (Some(v), None) => v,
            (None, None) => format!("PhysicalDrive{}", disk.disk_index),
        };
        disk.firmware_revision = extract_ascii_cstr(valid, desc.product_revision_offset);
        disk.serial_number = extract_ascii_cstr(valid, desc.serial_number_offset);
        disk.bus_type = map_storage_bus_type(desc.bus_type);
    }

    fn query_capacity_length_info(handle: isize) -> Option<u64> {
        let mut info = GetLengthInformation::default();
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_DISK_GET_LENGTH_INFO,
                null(),
                0,
                (&mut info as *mut GetLengthInformation).cast::<c_void>(),
                size_of::<GetLengthInformation>() as u32,
                &mut returned,
                null_mut(),
            )
        };
        (ok != 0 && info.length > 0).then_some(info.length as u64)
    }

    fn query_capacity_geometry_ex(handle: isize) -> Option<u64> {
        let mut geom = DiskGeometryExBuffer::default();
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
                null(),
                0,
                (&mut geom as *mut DiskGeometryExBuffer).cast::<c_void>(),
                size_of::<DiskGeometryExBuffer>() as u32,
                &mut returned,
                null_mut(),
            )
        };
        (ok != 0 && geom.disk_size > 0).then_some(geom.disk_size as u64)
    }

    fn send_nvme_health_ioctl(
        handle: isize,
        property_id: u32,
    ) -> Result<(NvmeHealthLogParsed, Option<NvmeExtendedHealth>), u32> {
        let mut buf = NvmeHealthQueryBuffer {
            property_id,
            query_type: PROPERTY_STANDARD_QUERY,
            protocol_data: StorageProtocolSpecificData {
                protocol_type: PROTOCOL_TYPE_NVME,
                data_type: NVME_DATA_TYPE_LOG_PAGE,
                protocol_data_request_value: NVME_LOG_PAGE_HEALTH_INFO,
                protocol_data_request_sub_value: 0,
                protocol_data_offset: size_of::<StorageProtocolSpecificData>() as u32,
                protocol_data_length: 512,
                _fixed_protocol_return_data: 0,
                _reserved: [0; 3],
            },
            log_data: [0u8; 512],
        };
        let mut returned = 0u32;
        let buf_len = size_of::<NvmeHealthQueryBuffer>() as u32;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&buf as *const NvmeHealthQueryBuffer).cast::<c_void>(),
                buf_len,
                (&mut buf as *mut NvmeHealthQueryBuffer).cast::<c_void>(),
                buf_len,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(unsafe { GetLastError() });
        }
        let ret_len = (returned as usize).min(size_of::<NvmeHealthQueryBuffer>());
        if ret_len < size_of::<StorageProtocolDataDescriptor>() {
            return Err(ERROR_NOT_SUPPORTED);
        }
        // SAFETY: `buf` is initialized and aligned for `NvmeHealthQueryBuffer`.
        let raw_bytes: &[u8] = unsafe {
            std::slice::from_raw_parts(
                (&buf as *const NvmeHealthQueryBuffer).cast::<u8>(),
                ret_len,
            )
        };
        let desc = unsafe {
            (raw_bytes.as_ptr() as *const StorageProtocolDataDescriptor).read_unaligned()
        };
        let data_off = desc.protocol_specific_data.protocol_data_offset as usize;
        let data_len = desc.protocol_specific_data.protocol_data_length as usize;
        let header_prefix = 8usize; // offsetof(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData)
        let start = header_prefix.saturating_add(data_off);
        let end = start.saturating_add(data_len);
        if data_len < 512 || end > raw_bytes.len() {
            return Err(ERROR_NOT_SUPPORTED);
        }
        let log_slice = &raw_bytes[start..end];
        let parsed = parse_nvme_health_log(log_slice).ok_or(ERROR_NOT_SUPPORTED)?;
        let extended = parse_nvme_extended_health(log_slice);
        Ok((parsed, extended))
    }

    fn probe_nvme_telemetry(dev_path: &str, disk: &mut PhysicalDiskHealth) -> bool {
        let handle = match open_device(dev_path, GENERIC_READ | GENERIC_WRITE) {
            Ok(h) => h,
            Err(ERROR_ACCESS_DENIED) => {
                disk.telemetry_status = DiskHealthTelemetryStatus::PermissionDenied;
                disk.telemetry_note = Some(NVME_ELEVATION_NOTE.to_string());
                return true;
            }
            Err(code) if is_unsupported_ioctl_error(code) => {
                disk.telemetry_status = DiskHealthTelemetryStatus::UnsupportedController;
                disk.telemetry_note = Some(UNSUPPORTED_NOTE.to_string());
                return false;
            }
            Err(code) => {
                disk.telemetry_status = DiskHealthTelemetryStatus::ReadError;
                disk.telemetry_note = Some(format!("打开 NVMe 设备失败（Win32 {code}）"));
                return false;
            }
        };

        if disk.capacity_bytes == 0 {
            if let Some(cap) = query_capacity_length_info(handle.0) {
                disk.capacity_bytes = cap;
            }
        }

        let res = match send_nvme_health_ioctl(
            handle.0,
            STORAGE_ADAPTER_PROTOCOL_SPECIFIC_PROPERTY,
        ) {
            Err(code) if is_unsupported_ioctl_error(code) => {
                send_nvme_health_ioctl(handle.0, STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY)
            }
            other => other,
        };

        match res {
            Ok((parsed, extended)) => {
                disk.telemetry_status = DiskHealthTelemetryStatus::Ok;
                disk.telemetry_note = None;
                disk.health_percent = Some(parsed.health_percent);
                disk.percentage_used = Some(parsed.percentage_used);
                disk.available_spare_percent = Some(parsed.available_spare_percent);
                disk.available_spare_threshold_percent =
                    Some(parsed.available_spare_threshold_percent);
                disk.temperature_celsius = parsed.temperature_celsius;
                disk.total_bytes_read = Some(parsed.total_bytes_read);
                disk.total_bytes_written = Some(parsed.total_bytes_written);
                disk.power_on_hours = Some(parsed.power_on_hours);
                disk.power_cycles = Some(parsed.power_cycles);
                disk.unsafe_shutdowns = Some(parsed.unsafe_shutdowns);
                disk.media_errors = Some(parsed.media_errors);
                disk.error_log_entries = Some(parsed.error_log_entries);
                disk.critical_warnings = Some(parsed.critical_warnings);
                disk.nvme_extended = extended;
                false
            }
            Err(ERROR_ACCESS_DENIED) => {
                disk.telemetry_status = DiskHealthTelemetryStatus::PermissionDenied;
                disk.telemetry_note = Some(NVME_ELEVATION_NOTE.to_string());
                true
            }
            Err(code) if is_unsupported_ioctl_error(code) => {
                disk.telemetry_status = DiskHealthTelemetryStatus::UnsupportedController;
                disk.telemetry_note = Some(UNSUPPORTED_NOTE.to_string());
                false
            }
            Err(code) => {
                disk.telemetry_status = DiskHealthTelemetryStatus::ReadError;
                disk.telemetry_note = Some(format!("读取 NVMe 健康日志失败（Win32 {code}）"));
                false
            }
        }
    }

    fn probe_sata_telemetry(dev_path: &str, disk: &mut PhysicalDiskHealth) -> bool {
        let handle = match open_device(dev_path, GENERIC_READ | GENERIC_WRITE) {
            Ok(h) => h,
            Err(ERROR_ACCESS_DENIED) => {
                disk.telemetry_status = DiskHealthTelemetryStatus::PermissionDenied;
                disk.telemetry_note = Some(SATA_ELEVATION_NOTE.to_string());
                return true;
            }
            Err(code) if is_unsupported_ioctl_error(code) => {
                disk.telemetry_status = DiskHealthTelemetryStatus::UnsupportedController;
                disk.telemetry_note = Some(UNSUPPORTED_NOTE.to_string());
                return false;
            }
            Err(code) => {
                disk.telemetry_status = DiskHealthTelemetryStatus::ReadError;
                disk.telemetry_note = Some(format!("打开 SATA 设备失败（Win32 {code}）"));
                return false;
            }
        };

        if disk.capacity_bytes == 0 {
            if let Some(cap) = query_capacity_length_info(handle.0) {
                disk.capacity_bytes = cap;
            }
        }

        let input = SendCmdInParams {
            c_buffer_size: 512,
            ir_drive_regs: IdeRegs {
                b_features_reg: 0xD0,
                b_sector_count_reg: 1,
                b_sector_number_reg: 1,
                b_cyl_low_reg: 0x4F,
                b_cyl_high_reg: 0xC2,
                b_drive_head_reg: 0xA0 | (((disk.disk_index as u8) & 1) << 4),
                b_command_reg: 0xB0,
                _b_reserved: 0,
            },
            b_drive_number: disk.disk_index as u8,
            _b_reserved: [0; 3],
            _dw_reserved: [0; 4],
            _b_buffer: [0],
        };
        let mut output = SendCmdOutParams512::default();
        let mut returned = 0u32;
        let ok = unsafe {
            DeviceIoControl(
                handle.0,
                SMART_RCV_DRIVE_DATA,
                (&input as *const SendCmdInParams).cast::<c_void>(),
                (size_of::<SendCmdInParams>() - 1) as u32,
                (&mut output as *mut SendCmdOutParams512).cast::<c_void>(),
                size_of::<SendCmdOutParams512>() as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_ACCESS_DENIED {
                disk.telemetry_status = DiskHealthTelemetryStatus::PermissionDenied;
                disk.telemetry_note = Some(SATA_ELEVATION_NOTE.to_string());
                return true;
            }
            if is_unsupported_ioctl_error(code) {
                disk.telemetry_status = DiskHealthTelemetryStatus::UnsupportedController;
                disk.telemetry_note = Some(UNSUPPORTED_NOTE.to_string());
                return false;
            }
            disk.telemetry_status = DiskHealthTelemetryStatus::ReadError;
            disk.telemetry_note = Some(format!("读取 SATA S.M.A.R.T. 失败（Win32 {code}）"));
            return false;
        }
        if output.driver_status.b_driver_error != 0 {
            disk.telemetry_status = DiskHealthTelemetryStatus::UnsupportedController;
            disk.telemetry_note = Some(UNSUPPORTED_NOTE.to_string());
            return false;
        }

        let thresh_input = SendCmdInParams {
            c_buffer_size: 512,
            ir_drive_regs: IdeRegs {
                b_features_reg: 0xD1,
                b_sector_count_reg: 1,
                b_sector_number_reg: 1,
                b_cyl_low_reg: 0x4F,
                b_cyl_high_reg: 0xC2,
                b_drive_head_reg: 0xA0 | (((disk.disk_index as u8) & 1) << 4),
                b_command_reg: 0xB0,
                _b_reserved: 0,
            },
            b_drive_number: disk.disk_index as u8,
            _b_reserved: [0; 3],
            _dw_reserved: [0; 4],
            _b_buffer: [0],
        };
        let mut thresh_output = SendCmdOutParams512::default();
        let mut thresh_returned = 0u32;
        let thresh_ok = unsafe {
            DeviceIoControl(
                handle.0,
                SMART_RCV_DRIVE_DATA,
                (&thresh_input as *const SendCmdInParams).cast::<c_void>(),
                (size_of::<SendCmdInParams>() - 1) as u32,
                (&mut thresh_output as *mut SendCmdOutParams512).cast::<c_void>(),
                size_of::<SendCmdOutParams512>() as u32,
                &mut thresh_returned,
                null_mut(),
            )
        };
        let threshold_buf = (thresh_ok != 0 && thresh_output.driver_status.b_driver_error == 0)
            .then_some(thresh_output.b_buffer.as_slice());

        let smart_attributes = parse_sata_smart_table(&output.b_buffer, threshold_buf);
        let mut parsed = parse_sata_smart_summary_from_rows(&smart_attributes);
        let (total_bytes_read, total_bytes_written) = resolve_sata_host_rw_bytes(
            &disk.model,
            disk.firmware_revision.as_deref(),
            &smart_attributes,
        );
        parsed.total_bytes_read = total_bytes_read;
        parsed.total_bytes_written = total_bytes_written;
        disk.telemetry_status = DiskHealthTelemetryStatus::Ok;
        disk.telemetry_note = None;
        disk.reallocated_sectors = parsed.reallocated_sectors;
        disk.pending_sectors = parsed.pending_sectors;
        disk.uncorrectable_sectors = parsed.uncorrectable_sectors;
        disk.temperature_celsius = parsed.temperature_celsius;
        disk.total_bytes_read = parsed.total_bytes_read;
        disk.total_bytes_written = parsed.total_bytes_written;
        disk.power_on_hours = parsed.power_on_hours;
        disk.power_cycles = parsed.power_cycles;
        disk.health_percent = parsed.health_percent;
        disk.percentage_used = parsed.percentage_used;
        disk.available_spare_percent = parsed.available_spare_percent;
        disk.available_spare_threshold_percent = parsed.available_spare_threshold_percent;
        disk.unsafe_shutdowns = parsed.unsafe_shutdowns;
        disk.smart_attributes = smart_attributes;
        false
    }

    pub(super) fn inspect_disks_health_impl() -> CoreResult<DiskHealthReport> {
        let drive_map = map_drive_letters_to_disks();
        let mut disks = Vec::new();
        let mut elevated_required_any = false;

        for disk_index in 0..16u32 {
            let dev_path = format!(r"\\.\PhysicalDrive{disk_index}");
            let Ok(probe_handle) = open_device(&dev_path, 0) else {
                continue;
            };
            let letters = drive_map.get(&disk_index).cloned().unwrap_or_default();
            let mut disk = empty_physical_disk(disk_index, letters);
            query_device_descriptor(probe_handle.0, &mut disk);
            disk.capacity_bytes = query_capacity_length_info(probe_handle.0)
                .or_else(|| query_capacity_geometry_ex(probe_handle.0))
                .unwrap_or(0);
            drop(probe_handle);

            let needs_elevation = match disk.bus_type {
                DiskBusKind::Nvme => probe_nvme_telemetry(&dev_path, &mut disk),
                DiskBusKind::Sata => probe_sata_telemetry(&dev_path, &mut disk),
                DiskBusKind::Usb
                | DiskBusKind::Raid
                | DiskBusKind::Sas
                | DiskBusKind::Unknown => {
                    disk.telemetry_status = DiskHealthTelemetryStatus::UnsupportedController;
                    disk.telemetry_note = Some(UNSUPPORTED_NOTE.to_string());
                    false
                }
            };
            elevated_required_any |= needs_elevation;
            disk.disk_uid = compute_disk_uid(
                disk.bus_type,
                disk.serial_number.as_deref(),
                &disk.model,
                disk.capacity_bytes,
            );
            disk.health_level = evaluate_disk_health_level(&disk);
            disks.push(disk);
        }

        deduplicate_disk_uids(&mut disks);
        sort_disks_by_drive_letters(&mut disks);

        Ok(DiskHealthReport {
            disks,
            elevated_required_any,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    fn write_u128_le(buf: &mut [u8], offset: usize, val: u128) {
        buf[offset..offset + 16].copy_from_slice(&val.to_le_bytes());
    }

    fn write_sata_attr(buf: &mut [u8], slot: usize, id: u8, raw48: u64) {
        let off = 2 + slot * 12;
        buf[off] = id;
        let bytes = raw48.to_le_bytes();
        buf[off + 5..off + 11].copy_from_slice(&bytes[..6]);
    }

    #[test]
    fn ffi_repr_c_struct_layouts_match_windows_abi() {
        assert_eq!(size_of::<StorageDeviceNumber>(), 12);
        assert_eq!(size_of::<StoragePropertyQuery>(), 12);
        assert_eq!(size_of::<StorageDeviceDescriptor>(), 40);
        assert_eq!(size_of::<GetLengthInformation>(), 8);
        assert_eq!(size_of::<DiskGeometry>(), 24);
        assert_eq!(size_of::<DiskGeometryExBuffer>(), 288);
        assert_eq!(offset_of!(DiskGeometryExBuffer, disk_size), 24);
        assert_eq!(size_of::<StorageProtocolSpecificData>(), 40);
        assert_eq!(size_of::<StorageProtocolDataDescriptor>(), 48);
        assert_eq!(offset_of!(StorageProtocolDataDescriptor, protocol_specific_data), 8);
        assert_eq!(size_of::<NvmeHealthQueryBuffer>(), 560);
        assert_eq!(offset_of!(NvmeHealthQueryBuffer, protocol_data), 8);
        assert_eq!(offset_of!(NvmeHealthQueryBuffer, log_data), 48);
        assert_eq!(size_of::<IdeRegs>(), 8);
        assert_eq!(size_of::<DriverStatus>(), 12);
        assert_eq!(size_of::<SendCmdInParams>(), 33);
        assert_eq!(size_of::<SendCmdOutParams512>(), 528);
        assert_eq!(offset_of!(SendCmdOutParams512, b_buffer), 16);
    }

    #[test]
    fn parses_synthetic_nvme_health_log_with_all_fields_and_saturation() {
        assert!(parse_nvme_health_log(&[0u8; 511]).is_none());

        let mut log = [0u8; 512];
        log[0] = 0b0011_1111; // all 6 critical warnings asserted
        log[1..3].copy_from_slice(&318u16.to_le_bytes()); // 318 K -> 45 C
        log[3] = 98; // available_spare
        log[4] = 10; // threshold
        log[5] = 135; // >100% percentage_used -> saturates health_percent to 0
        write_u128_le(&mut log, 32, 200); // 200 * 512_000 = 102_400_000
        write_u128_le(&mut log, 48, 300); // 300 * 512_000 = 153_600_000
        write_u128_le(&mut log, 112, 42); // power_cycles
        write_u128_le(&mut log, 128, 1234); // power_on_hours
        write_u128_le(&mut log, 144, 7); // unsafe_shutdowns
        write_u128_le(&mut log, 160, 2); // media_errors
        write_u128_le(&mut log, 176, 9); // error_log_entries

        let parsed = parse_nvme_health_log(&log).unwrap();
        assert!(parsed.critical_warnings.available_spare_below_threshold);
        assert!(parsed.critical_warnings.temperature_exceeded);
        assert!(parsed.critical_warnings.reliability_degraded);
        assert!(parsed.critical_warnings.media_read_only);
        assert!(parsed.critical_warnings.volatile_backup_failed);
        assert!(parsed.critical_warnings.persistent_memory_read_only);
        assert!(parsed.critical_warnings.any_warning());
        assert_eq!(parsed.temperature_celsius, Some(45));
        assert_eq!(parsed.available_spare_percent, 98);
        assert_eq!(parsed.available_spare_threshold_percent, 10);
        assert_eq!(parsed.percentage_used, 135);
        assert_eq!(parsed.health_percent, 0);
        assert_eq!(parsed.total_bytes_read, 102_400_000);
        assert_eq!(parsed.total_bytes_written, 153_600_000);
        assert_eq!(parsed.power_cycles, 42);
        assert_eq!(parsed.power_on_hours, 1234);
        assert_eq!(parsed.unsafe_shutdowns, 7);
        assert_eq!(parsed.media_errors, 2);
        assert_eq!(parsed.error_log_entries, 9);

        // Out-of-range Kelvin values yield None temperature.
        log[1..3].copy_from_slice(&500u16.to_le_bytes()); // 227 C
        assert_eq!(parse_nvme_health_log(&log).unwrap().temperature_celsius, None);
    }

    #[test]
    fn parses_synthetic_sata_smart_attributes_and_redlines() {
        let mut buf = [0u8; 512];
        write_sata_attr(&mut buf, 0, 0x05, 3);
        write_sata_attr(&mut buf, 1, 0xC5, 1);
        write_sata_attr(&mut buf, 2, 0xC6, 2);
        write_sata_attr(&mut buf, 3, 0xBE, 36);
        write_sata_attr(&mut buf, 4, 0xC2, 41); // 0xC2 takes precedence over 0xBE
        write_sata_attr(&mut buf, 5, 0x09, 0x00AB_0000_1234); // low 32 bits only = 0x1234
        write_sata_attr(&mut buf, 6, 0x0C, 555);

        let parsed = parse_sata_smart_attributes(&buf);
        assert_eq!(parsed.reallocated_sectors, Some(3));
        assert_eq!(parsed.pending_sectors, Some(1));
        assert_eq!(parsed.uncorrectable_sectors, Some(2));
        assert_eq!(parsed.temperature_celsius, Some(41));
        assert_eq!(parsed.power_on_hours, Some(0x1234));
        assert_eq!(parsed.power_cycles, Some(555));

        // Fallback to 0xBE when 0xC2 is absent; reject out-of-range temperatures.
        let mut fb = [0u8; 512];
        write_sata_attr(&mut fb, 0, 0xBE, 39);
        assert_eq!(parse_sata_smart_attributes(&fb).temperature_celsius, Some(39));

        let mut bad_temp = [0u8; 512];
        write_sata_attr(&mut bad_temp, 0, 0xC2, 200);
        assert_eq!(parse_sata_smart_attributes(&bad_temp).temperature_celsius, None);

        assert_eq!(parse_sata_smart_attributes(&[0u8; 10]), SataSmartParsed::default());
    }

    #[test]
    fn evaluates_all_four_disk_health_levels() {
        let mut disk = empty_physical_disk(0, vec!["C:".to_string()]);
        disk.telemetry_status = DiskHealthTelemetryStatus::PermissionDenied;
        assert_eq!(evaluate_disk_health_level(&disk), DiskHealthLevel::Unknown);

        disk.telemetry_status = DiskHealthTelemetryStatus::Ok;
        assert_eq!(evaluate_disk_health_level(&disk), DiskHealthLevel::Unknown);

        disk.health_percent = Some(95);
        disk.temperature_celsius = Some(40);
        assert_eq!(evaluate_disk_health_level(&disk), DiskHealthLevel::Healthy);

        // Warning cases
        let mut warn = disk.clone();
        warn.reallocated_sectors = Some(1);
        assert_eq!(evaluate_disk_health_level(&warn), DiskHealthLevel::Warning);
        let mut warn = disk.clone();
        warn.pending_sectors = Some(1);
        assert_eq!(evaluate_disk_health_level(&warn), DiskHealthLevel::Warning);
        let mut warn = disk.clone();
        warn.health_percent = Some(25);
        assert_eq!(evaluate_disk_health_level(&warn), DiskHealthLevel::Warning);
        let mut warn = disk.clone();
        warn.temperature_celsius = Some(65);
        assert_eq!(evaluate_disk_health_level(&warn), DiskHealthLevel::Warning);

        // Critical cases
        let mut crit = disk.clone();
        crit.media_errors = Some(1);
        assert_eq!(evaluate_disk_health_level(&crit), DiskHealthLevel::Critical);
        let mut crit = disk.clone();
        crit.uncorrectable_sectors = Some(1);
        assert_eq!(evaluate_disk_health_level(&crit), DiskHealthLevel::Critical);
        let mut crit = disk.clone();
        crit.critical_warnings = Some(NvmeCriticalWarnings {
            reliability_degraded: true,
            ..Default::default()
        });
        assert_eq!(evaluate_disk_health_level(&crit), DiskHealthLevel::Critical);
        let mut crit = disk.clone();
        crit.health_percent = Some(10);
        assert_eq!(evaluate_disk_health_level(&crit), DiskHealthLevel::Critical);
        let mut crit = disk.clone();
        crit.temperature_celsius = Some(75);
        assert_eq!(evaluate_disk_health_level(&crit), DiskHealthLevel::Critical);
    }

    #[test]
    fn parses_nvme_extended_health_sensors_and_thermal_counters() {
        assert!(parse_nvme_extended_health(&[0u8; 511]).is_none());

        let mut log = [0u8; 512];
        write_u128_le(&mut log, 64, 1001);
        write_u128_le(&mut log, 80, 2002);
        write_u128_le(&mut log, 96, 55);
        log[192..196].copy_from_slice(&12u32.to_le_bytes());
        log[196..200].copy_from_slice(&3u32.to_le_bytes());
        // Sensor 1 = 313 K (40 C), Sensor 2 = 0 (ignored), Sensor 3 = 600 K (327 C, ignored), Sensor 4 = 298 K (25 C)
        log[200..202].copy_from_slice(&313u16.to_le_bytes());
        log[202..204].copy_from_slice(&0u16.to_le_bytes());
        log[204..206].copy_from_slice(&600u16.to_le_bytes());
        log[206..208].copy_from_slice(&298u16.to_le_bytes());
        log[216..220].copy_from_slice(&7u32.to_le_bytes());
        log[220..224].copy_from_slice(&2u32.to_le_bytes());
        log[224..228].copy_from_slice(&120u32.to_le_bytes());
        log[228..232].copy_from_slice(&45u32.to_le_bytes());

        let ext = parse_nvme_extended_health(&log).unwrap();
        assert_eq!(ext.host_read_commands, 1001);
        assert_eq!(ext.host_write_commands, 2002);
        assert_eq!(ext.controller_busy_minutes, 55);
        assert_eq!(ext.warning_temp_time_minutes, 12);
        assert_eq!(ext.critical_temp_time_minutes, 3);
        assert_eq!(ext.temperature_sensors_celsius, vec![40, 25]);
        assert_eq!(ext.thermal_mgmt_t1_count, 7);
        assert_eq!(ext.thermal_mgmt_t2_count, 2);
        assert_eq!(ext.thermal_mgmt_t1_seconds, 120);
        assert_eq!(ext.thermal_mgmt_t2_seconds, 45);
    }

    #[test]
    fn parses_full_sata_smart_table_with_thresholds_and_statuses() {
        let mut attr = [0u8; 512];
        let mut thresh = [0u8; 512];

        let put_attr = |buf: &mut [u8], slot: usize, id: u8, cur: u8, worst: u8, raw48: u64| {
            let off = 2 + slot * 12;
            buf[off] = id;
            buf[off + 3] = cur;
            buf[off + 4] = worst;
            let bytes = raw48.to_le_bytes();
            buf[off + 5..off + 11].copy_from_slice(&bytes[..6]);
        };
        let put_thresh = |buf: &mut [u8], slot: usize, id: u8, th: u8| {
            let off = 2 + slot * 12;
            buf[off] = id;
            buf[off + 1] = th;
        };

        put_attr(&mut attr, 0, 0x05, 95, 95, 2); // Warning (0x05 > 0)
        put_thresh(&mut thresh, 0, 0x05, 10);
        put_attr(&mut attr, 1, 0xC6, 100, 100, 1); // Critical (0xC6 > 0)
        put_thresh(&mut thresh, 1, 0xC6, 0);
        put_attr(&mut attr, 2, 0x09, 99, 99, 0x0000_0000_0100); // Ok
        put_thresh(&mut thresh, 2, 0x09, 0);
        put_attr(&mut attr, 3, 0xD2, 10, 10, 5); // Critical (current <= threshold)
        put_thresh(&mut thresh, 3, 0xD2, 20);
        put_attr(&mut attr, 4, 0xC5, 100, 100, 4); // Warning (0xC5 > 0)

        let rows = parse_sata_smart_table(&attr, Some(&thresh));
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].id_hex, "0x05");
        assert_eq!(rows[0].threshold, Some(10));
        assert_eq!(rows[0].status, SmartAttributeStatus::Warning);
        assert_eq!(rows[1].status, SmartAttributeStatus::Critical);
        assert_eq!(rows[2].raw_hex, "000000000100");
        assert_eq!(rows[2].status, SmartAttributeStatus::Ok);
        assert_eq!(rows[3].name, "厂商自定义属性 (0xD2)");
        assert_eq!(rows[3].status, SmartAttributeStatus::Critical);
        assert_eq!(rows[4].status, SmartAttributeStatus::Warning);

        let no_thresh = parse_sata_smart_table(&attr, None);
        assert!(no_thresh.iter().all(|r| r.threshold.is_none()));
        assert_eq!(parse_sata_smart_table(&[0u8; 64], None).len(), 0);
    }

    #[test]
    fn compute_disk_uid_handles_placeholder_serials_and_collisions() {
        let uid_real = compute_disk_uid(DiskBusKind::Nvme, Some("DEMO-SN-1234"), "DemoNVMe", 1_000);
        assert_eq!(uid_real, "nvme-sn-demo_sn_1234");

        let uid_placeholder = compute_disk_uid(
            DiskBusKind::Sata,
            Some("0000_0000_0000_0001"),
            "DemoSSD 1TB",
            1_000_000,
        );
        assert_eq!(uid_placeholder, "sata-model-demossd_1tb-cap-1000000");

        let uid_zero = compute_disk_uid(DiskBusKind::Sata, Some("00000000"), "DemoSSD 1TB", 1_000_000);
        assert_eq!(uid_zero, uid_placeholder);

        let mut d0 = empty_physical_disk(0, vec!["D:".to_string()]);
        d0.disk_uid = uid_placeholder.clone();
        let mut d1 = empty_physical_disk(1, vec!["E:".to_string()]);
        d1.disk_uid = uid_placeholder;
        let mut pair = vec![d0, d1];
        deduplicate_disk_uids(&mut pair);
        assert_ne!(pair[0].disk_uid, pair[1].disk_uid);
        assert!(pair[0].disk_uid.ends_with("-idx0"));
        assert!(pair[1].disk_uid.ends_with("-idx1"));
    }

    #[test]
    fn ledger_handles_dedup_manual_cap_deltas_tbw_and_text_report() {
        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("disk_ledger.json");

        let make_report = |read: u64, written: u64| {
            let mut disk = empty_physical_disk(0, vec!["C:".to_string()]);
            disk.model = "SyntheticDrive 1TB".to_string();
            disk.bus_type = DiskBusKind::Nvme;
            disk.capacity_bytes = 1_000_000_000_000;
            disk.disk_uid = "nvme-sn-synthetic_001".to_string();
            disk.telemetry_status = DiskHealthTelemetryStatus::Ok;
            disk.health_percent = Some(97);
            disk.temperature_celsius = Some(42);
            disk.total_bytes_read = Some(read);
            disk.total_bytes_written = Some(written);
            disk.power_on_hours = Some(100);
            DiskHealthReport {
                disks: vec![disk],
                elevated_required_any: false,
            }
        };

        // Missing file returns empty v1 ledger.
        let empty = load_disk_health_ledger(&ledger_path).unwrap();
        assert_eq!(empty.schema_version, 1);
        assert!(empty.disks.is_empty());

        // First auto snapshot persisted.
        let gib = 1024 * 1024 * 1024u64;
        let base_ts = 1_750_000_000u64;
        let l1 = record_disk_health_snapshots(&ledger_path, &make_report(10 * gib, 5 * gib), false, None, base_ts).unwrap();
        assert_eq!(l1.disks[0].snapshots.len(), 1);

        // Auto snapshot within 6h and < 1 GiB delta is skipped.
        let l2 = record_disk_health_snapshots(&ledger_path, &make_report(10 * gib + 100, 5 * gib + 200), false, None, base_ts + 3600).unwrap();
        assert_eq!(l2.disks[0].snapshots.len(), 1);

        // Auto snapshot within 6h with >= 1 GiB delta IS recorded.
        let l3 = record_disk_health_snapshots(&ledger_path, &make_report(12 * gib, 6 * gib), false, None, base_ts + 3600).unwrap();
        assert_eq!(l3.disks[0].snapshots.len(), 2);

        // Manual snapshot always records even with 0 delta and 0 elapsed.
        let l4 = record_disk_health_snapshots(&ledger_path, &make_report(12 * gib, 6 * gib), true, Some("before benchmark\x07"), base_ts + 3600).unwrap();
        assert_eq!(l4.disks[0].snapshots.len(), 3);
        assert!(l4.disks[0].snapshots[2].manual);
        assert_eq!(l4.disks[0].snapshots[2].note.as_deref(), Some("before benchmark"));

        // Delta calculation avoids underflow on firmware counter reset.
        let deltas = compute_disk_deltas(&[
            DiskHealthSnapshot {
                recorded_unix_secs: 1000,
                total_bytes_read: Some(1000),
                total_bytes_written: Some(2000),
                temperature_celsius: Some(40),
                health_percent: Some(98),
                power_on_hours: Some(10),
                manual: false,
                note: None,
            },
            DiskHealthSnapshot {
                recorded_unix_secs: 4600,
                total_bytes_read: Some(4600),
                total_bytes_written: Some(500), // counter reset
                temperature_celsius: Some(44),
                health_percent: Some(98),
                power_on_hours: Some(11),
                manual: true,
                note: Some("tag".to_string()),
            },
        ]);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].elapsed_secs, 3600);
        assert_eq!(deltas[0].delta_read_bytes, Some(3600));
        assert_eq!(deltas[0].avg_read_bytes_per_hour, Some(3600));
        assert_eq!(deltas[0].delta_written_bytes, None);
        assert_eq!(deltas[0].avg_written_bytes_per_hour, None);

        // TBW validation, set, and clear.
        assert!(set_disk_tbw_budget(&ledger_path, "nvme-sn-synthetic_001", "SyntheticDrive 1TB", Some(0)).is_err());
        assert!(set_disk_tbw_budget(&ledger_path, "nvme-sn-synthetic_001", "SyntheticDrive 1TB", Some(100_000_001)).is_err());
        let with_tbw_1200 = set_disk_tbw_budget(&ledger_path, "nvme-sn-synthetic_001", "SyntheticDrive 1TB", Some(1_200_000)).unwrap();
        assert_eq!(with_tbw_1200.disks[0].tbw_budget_gb, Some(1_200_000));
        let with_tbw_max = set_disk_tbw_budget(&ledger_path, "nvme-sn-synthetic_001", "SyntheticDrive 1TB", Some(100_000_000)).unwrap();
        assert_eq!(with_tbw_max.disks[0].tbw_budget_gb, Some(100_000_000));
        let with_tbw = set_disk_tbw_budget(&ledger_path, "nvme-sn-synthetic_001", "SyntheticDrive 1TB", Some(600)).unwrap();
        assert_eq!(with_tbw.disks[0].tbw_budget_gb, Some(600));
        let cleared = set_disk_tbw_budget(&ledger_path, "nvme-sn-synthetic_001", "SyntheticDrive 1TB", None).unwrap();
        assert_eq!(cleared.disks[0].tbw_budget_gb, None);

        // Text report format check.
        let rep = make_report(10 * gib, 5 * gib);
        let text = format_disk_health_text_report(&rep.disks[0], Some(600));
        assert!(text.contains("RCleaner 磁盘健康诊断报告"));
        assert!(text.contains("TBW 预算进度"));
        assert!(text.contains("SyntheticDrive 1TB"));

        // 180-snapshot eviction cap.
        let cap_path = dir.path().join("cap_ledger.json");
        let mut cur_ledger = load_disk_health_ledger(&cap_path).unwrap();
        for i in 0..190u64 {
            cur_ledger = record_disk_health_snapshots(
                &cap_path,
                &make_report(i, i),
                true,
                None,
                base_ts + i,
            )
            .unwrap();
        }
        assert_eq!(cur_ledger.disks[0].snapshots.len(), 180);
        assert_eq!(cur_ledger.disks[0].snapshots[0].recorded_unix_secs, base_ts + 10);

        // Corrupt JSON is quarantined to `.corrupt.<unix_secs>.bak` and self-heals to an empty v1 ledger.
        fs::write(&ledger_path, b"{not json").unwrap();
        let healed = load_disk_health_ledger(&ledger_path).unwrap();
        assert_eq!(healed.schema_version, DISK_HEALTH_LEDGER_SCHEMA_VERSION);
        assert!(healed.disks.is_empty());
        assert!(!ledger_path.exists());
        let backup_exists = fs::read_dir(dir.path()).unwrap().any(|entry| {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            name.starts_with("disk_ledger.corrupt.") && name.ends_with(".bak")
        });
        assert!(backup_exists, "expected corrupt ledger backup file");
        // Subsequent writes succeed immediately after self-healing.
        let recovered =
            record_disk_health_snapshots(&ledger_path, &make_report(1, 2), true, None, base_ts)
                .unwrap();
        assert_eq!(recovered.disks[0].snapshots.len(), 1);
    }

    #[test]
    fn sorts_disks_by_ascending_drive_letters_then_unassigned_by_index() {
        let mut disks = vec![
            empty_physical_disk(5, vec![]),
            empty_physical_disk(4, vec!["F:".to_string()]),
            empty_physical_disk(3, vec!["E:".to_string()]),
            empty_physical_disk(2, vec![]),
            empty_physical_disk(1, vec!["D:".to_string()]),
            empty_physical_disk(0, vec!["C:".to_string()]),
        ];
        sort_disks_by_drive_letters(&mut disks);
        let order: Vec<(u32, Vec<&str>)> = disks
            .iter()
            .map(|d| (d.disk_index, d.drive_letters.iter().map(String::as_str).collect()))
            .collect();
        assert_eq!(
            order,
            vec![
                (0, vec!["C:"]),
                (1, vec!["D:"]),
                (3, vec!["E:"]),
                (4, vec!["F:"]),
                (2, vec![]),
                (5, vec![]),
            ]
        );

        let mut multi = vec![
            empty_physical_disk(1, vec!["F:".to_string()]),
            empty_physical_disk(0, vec!["G:".to_string(), "B:".to_string()]),
        ];
        sort_disks_by_drive_letters(&mut multi);
        assert_eq!(multi[0].disk_index, 0);
        assert_eq!(multi[0].drive_letters, vec!["B:".to_string(), "G:".to_string()]);
        assert_eq!(multi[1].disk_index, 1);
    }

    #[test]
    fn maps_sata_ssd_summary_fields_safely_and_excludes_zero_temp() {
        let write_entry = |buf: &mut [u8], slot: usize, id: u8, cur: u8, raw48: u64| {
            let off = 2 + slot * 12;
            buf[off] = id;
            buf[off + 3] = cur;
            buf[off + 4] = cur;
            let bytes = raw48.to_le_bytes();
            buf[off + 5..off + 11].copy_from_slice(&bytes[..6]);
        };
        let write_thresh = |buf: &mut [u8], slot: usize, id: u8, th: u8| {
            let off = 2 + slot * 12;
            buf[off] = id;
            buf[off + 1] = th;
        };

        // 0xA9 lifetime (raw=100) maps cleanly.
        let mut a9_ok = [0u8; 512];
        write_entry(&mut a9_ok, 0, 0xA9, 100, 100);
        let parsed_ok = parse_sata_smart_attributes(&a9_ok);
        assert_eq!(parsed_ok.health_percent, Some(100));
        assert_eq!(parsed_ok.percentage_used, Some(0));

        // 0xA9 used as large bad-block counter (raw=10_485_770) is skipped safely.
        let mut a9_bad = [0u8; 512];
        write_entry(&mut a9_bad, 0, 0xA9, 100, 10_485_770);
        let parsed_bad = parse_sata_smart_attributes(&a9_bad);
        assert_eq!(parsed_bad.health_percent, None);
        assert_eq!(parsed_bad.percentage_used, None);

        // Falls back to 0xE9 when 0xA9 is heterogeneous; 0xCA name and fallback work.
        let mut a9_fb = [0u8; 512];
        write_entry(&mut a9_fb, 0, 0xA9, 100, 10_485_770);
        write_entry(&mut a9_fb, 1, 0xE9, 88, 500);
        assert_eq!(parse_sata_smart_attributes(&a9_fb).health_percent, Some(88));
        assert_eq!(parse_sata_smart_attributes(&a9_fb).percentage_used, Some(12));

        let mut ca_buf = [0u8; 512];
        write_entry(&mut ca_buf, 0, 0xCA, 85, 15);
        let ca_rows = parse_sata_smart_table(&ca_buf, None);
        assert_eq!(ca_rows[0].name, "已用寿命百分比");
        let ca_parsed = parse_sata_smart_summary_from_rows(&ca_rows);
        assert_eq!(ca_parsed.health_percent, Some(85));
        assert_eq!(ca_parsed.percentage_used, Some(15));

        // 0xE7 overrides 0xA9 / 0xE9 / 0xCA.
        let mut prio = [0u8; 512];
        write_entry(&mut prio, 0, 0xCA, 80, 20);
        write_entry(&mut prio, 1, 0xE9, 90, 0);
        write_entry(&mut prio, 2, 0xA9, 95, 95);
        write_entry(&mut prio, 3, 0xE7, 73, 0);
        assert_eq!(parse_sata_smart_attributes(&prio).health_percent, Some(73));
        assert_eq!(parse_sata_smart_attributes(&prio).percentage_used, Some(27));

        // 0xA1 maps available_spare_percent + threshold; 0xE8 takes priority over 0xA1 and 0xB4.
        let mut spare_a1 = [0u8; 512];
        let mut thresh_a1 = [0u8; 512];
        write_entry(&mut spare_a1, 0, 0xA1, 92, 0);
        write_thresh(&mut thresh_a1, 0, 0xA1, 10);
        write_entry(&mut spare_a1, 1, 0xC0, 100, 0x0012_0000_002A);
        let rows_a1 = parse_sata_smart_table(&spare_a1, Some(&thresh_a1));
        let sum_a1 = parse_sata_smart_summary_from_rows(&rows_a1);
        assert_eq!(sum_a1.available_spare_percent, Some(92));
        assert_eq!(sum_a1.available_spare_threshold_percent, Some(10));
        assert_eq!(sum_a1.unsafe_shutdowns, Some(0x2A));

        let mut spare_prio = [0u8; 512];
        write_entry(&mut spare_prio, 0, 0xB4, 70, 0);
        write_entry(&mut spare_prio, 1, 0xA1, 80, 0);
        write_entry(&mut spare_prio, 2, 0xE8, 96, 0);
        write_entry(&mut spare_prio, 3, 0xC0, 100, 99);
        write_entry(&mut spare_prio, 4, 0xAE, 100, 0x0001_0000_0007);
        let sum_prio = parse_sata_smart_attributes(&spare_prio);
        assert_eq!(sum_prio.available_spare_percent, Some(96));
        assert_eq!(sum_prio.unsafe_shutdowns, Some(7));

        // 0°C sensor reading is excluded (returns None); falls back to valid 0xBE.
        let mut zero_temp = [0u8; 512];
        write_entry(&mut zero_temp, 0, 0xC2, 100, 0);
        assert_eq!(parse_sata_smart_attributes(&zero_temp).temperature_celsius, None);

        let mut zero_be = [0u8; 512];
        write_entry(&mut zero_be, 0, 0xBE, 100, 0);
        assert_eq!(parse_sata_smart_attributes(&zero_be).temperature_celsius, None);

        let mut c2_zero_be_ok = [0u8; 512];
        write_entry(&mut c2_zero_be_ok, 0, 0xC2, 100, 0);
        write_entry(&mut c2_zero_be_ok, 1, 0xBE, 100, 38);
        assert_eq!(parse_sata_smart_attributes(&c2_zero_be_ok).temperature_celsius, Some(38));
    }

    #[test]
    fn evaluates_health_level_from_smart_attribute_rows() {
        let mut disk = empty_physical_disk(0, vec!["C:".to_string()]);
        disk.telemetry_status = DiskHealthTelemetryStatus::Ok;
        disk.health_percent = Some(98);
        disk.temperature_celsius = Some(38);
        assert_eq!(evaluate_disk_health_level(&disk), DiskHealthLevel::Healthy);

        disk.smart_attributes.push(SmartAttributeRow {
            id: 0xBB,
            id_hex: "0xBB".to_string(),
            name: "报告的不可纠正错误".to_string(),
            current: 90,
            worst: 90,
            threshold: Some(10),
            raw_value: 1,
            raw_hex: "000000000001".to_string(),
            status: SmartAttributeStatus::Warning,
        });
        assert_eq!(evaluate_disk_health_level(&disk), DiskHealthLevel::Warning);

        disk.smart_attributes.push(SmartAttributeRow {
            id: 0xD2,
            id_hex: "0xD2".to_string(),
            name: "厂商自定义属性 (0xD2)".to_string(),
            current: 5,
            worst: 5,
            threshold: Some(20),
            raw_value: 3,
            raw_hex: "000000000003".to_string(),
            status: SmartAttributeStatus::Critical,
        });
        assert_eq!(evaluate_disk_health_level(&disk), DiskHealthLevel::Critical);
    }

    #[test]
    fn ledger_enforces_size_and_schema_protects_manual_snapshots_and_skips_clock_rollback() {
        let dir = tempfile::tempdir().unwrap();

        // Reject unsupported schema_version (0 and > CURRENT) without quarantining the file.
        for bad_ver in [0u32, DISK_HEALTH_LEDGER_SCHEMA_VERSION + 1] {
            let p = dir.path().join(format!("schema_{bad_ver}.json"));
            let json = format!(r#"{{"schema_version":{bad_ver},"disks":[]}}"#);
            fs::write(&p, json).unwrap();
            assert!(load_disk_health_ledger(&p).is_err());
            assert!(p.exists(), "schema mismatch must not quarantine file");
        }

        // Reject files larger than 16 MiB.
        let huge_path = dir.path().join("huge.json");
        let huge_file = File::create(&huge_path).unwrap();
        huge_file.set_len(MAX_DISK_HEALTH_LEDGER_BYTES + 1).unwrap();
        drop(huge_file);
        assert!(load_disk_health_ledger(&huge_path).is_err());

        // Manual snapshot retention: 35 old manual + 165 newer auto = 200 -> 180 kept, at least 30 manual survive.
        let mut snaps = Vec::new();
        for i in 0..35u64 {
            snaps.push(DiskHealthSnapshot {
                recorded_unix_secs: 1_000 + i,
                total_bytes_read: Some(i),
                total_bytes_written: Some(i),
                temperature_celsius: Some(35),
                health_percent: Some(99),
                power_on_hours: Some(10),
                manual: true,
                note: Some(format!("m{i}")),
            });
        }
        for i in 0..165u64 {
            snaps.push(DiskHealthSnapshot {
                recorded_unix_secs: 2_000 + i,
                total_bytes_read: Some(100 + i),
                total_bytes_written: Some(100 + i),
                temperature_celsius: Some(36),
                health_percent: Some(99),
                power_on_hours: Some(11),
                manual: false,
                note: None,
            });
        }
        evict_excess_snapshots(
            &mut snaps,
            MAX_SNAPSHOTS_PER_DISK,
            MIN_PROTECTED_MANUAL_SNAPSHOTS,
        );
        assert_eq!(snaps.len(), MAX_SNAPSHOTS_PER_DISK);
        let manual_kept = snaps.iter().filter(|s| s.manual).count();
        assert_eq!(manual_kept, MIN_PROTECTED_MANUAL_SNAPSHOTS);
        // Oldest 5 manual (m0..m4) evicted, most recent 30 (m5..m34) preserved.
        assert_eq!(snaps[0].note.as_deref(), Some("m5"));
        assert_eq!(snaps[29].note.as_deref(), Some("m34"));
        assert!(snaps.windows(2).all(|w| w[0].recorded_unix_secs < w[1].recorded_unix_secs));

        // compute_disk_deltas skips `to <= from` (clock rollback or duplicate timestamp).
        let mk = |ts: u64, w: u64| DiskHealthSnapshot {
            recorded_unix_secs: ts,
            total_bytes_read: Some(w),
            total_bytes_written: Some(w),
            temperature_celsius: Some(40),
            health_percent: Some(99),
            power_on_hours: Some(10),
            manual: false,
            note: None,
        };
        let deltas = compute_disk_deltas(&[mk(2000, 100), mk(2000, 200), mk(1500, 300), mk(5100, 900)]);
        assert_eq!(deltas.len(), 1);
        assert_eq!(deltas[0].from_unix_secs, 1500);
        assert_eq!(deltas[0].to_unix_secs, 5100);
        assert_eq!(deltas[0].elapsed_secs, 3600);
    }

    #[test]
    fn compute_disk_uid_caps_length_deterministically_within_128_bytes() {
        let long_sn = "SN_".to_string() + &"A1B2C3D4".repeat(30);
        let uid_a = compute_disk_uid(DiskBusKind::Nvme, Some(&long_sn), "LongModel", 1_000_000);
        let uid_b = compute_disk_uid(DiskBusKind::Nvme, Some(&long_sn), "LongModel", 1_000_000);
        assert_eq!(uid_a, uid_b);
        assert!(uid_a.len() <= MAX_DISK_UID_RAW_LEN);
        assert!(uid_a.len() <= MAX_DISK_UID_FINAL_LEN);

        let long_sn_other = "SN_".to_string() + &"A1B2C3D4".repeat(30) + "X";
        let uid_c = compute_disk_uid(
            DiskBusKind::Nvme,
            Some(&long_sn_other),
            "LongModel",
            1_000_000,
        );
        assert_ne!(uid_a, uid_c);
        assert!(uid_c.len() <= MAX_DISK_UID_RAW_LEN);

        let mut d0 = empty_physical_disk(0, vec!["C:".to_string()]);
        d0.disk_uid = "x".repeat(140);
        let mut d1 = empty_physical_disk(1, vec!["D:".to_string()]);
        d1.disk_uid = "x".repeat(140);
        let mut pair = vec![d0, d1];
        deduplicate_disk_uids(&mut pair);
        assert_ne!(pair[0].disk_uid, pair[1].disk_uid);
        assert!(pair[0].disk_uid.len() <= MAX_DISK_UID_FINAL_LEN);
        assert!(pair[1].disk_uid.len() <= MAX_DISK_UID_FINAL_LEN);
    }

    #[test]
    fn sata_lifetime_boundaries_names_warnings_and_rw_whitelist() {
        let make_attr = |buf: &mut [u8], slot: usize, id: u8, cur: u8, worst: u8, raw48: u64| {
            let off = 2 + slot * 12;
            buf[off] = id;
            buf[off + 3] = cur;
            buf[off + 4] = worst;
            let bytes = raw48.to_le_bytes();
            buf[off + 5..off + 11].copy_from_slice(&bytes[..6]);
        };

        // 0xE7 and 0xE9 allow 0% exhausted drives.
        let mut e7_zero = [0u8; 512];
        make_attr(&mut e7_zero, 0, 0xE7, 0, 0, 100);
        let p_e7 = parse_sata_smart_attributes(&e7_zero);
        assert_eq!(p_e7.health_percent, Some(0));
        assert_eq!(p_e7.percentage_used, Some(100));

        let mut e9_zero = [0u8; 512];
        make_attr(&mut e9_zero, 0, 0xE9, 0, 0, 100);
        let p_e9 = parse_sata_smart_attributes(&e9_zero);
        assert_eq!(p_e9.health_percent, Some(0));
        assert_eq!(p_e9.percentage_used, Some(100));

        // 0xCA rejects raw_value > 100.
        let mut ca_over = [0u8; 512];
        make_attr(&mut ca_over, 0, 0xCA, 100, 100, 150);
        let p_ca = parse_sata_smart_attributes(&ca_over);
        assert_eq!(p_ca.health_percent, None);
        assert_eq!(p_ca.percentage_used, None);

        // 0xA9 rejects small bad-block counts where raw != current && raw != 100, or worst > 100.
        let mut a9_bad_blocks = [0u8; 512];
        make_attr(&mut a9_bad_blocks, 0, 0xA9, 100, 100, 3);
        assert_eq!(parse_sata_smart_attributes(&a9_bad_blocks).health_percent, None);

        let mut a9_worst_over = [0u8; 512];
        make_attr(&mut a9_worst_over, 0, 0xA9, 90, 200, 90);
        assert_eq!(parse_sata_smart_attributes(&a9_worst_over).health_percent, None);

        let mut a9_valid = [0u8; 512];
        make_attr(&mut a9_valid, 0, 0xA9, 87, 87, 87);
        assert_eq!(parse_sata_smart_attributes(&a9_valid).health_percent, Some(87));

        // 0xBB / 0xC7 non-zero raw_value => Warning; 0xF1 / 0xF2 / 0xF6 names updated.
        let mut table_buf = [0u8; 512];
        make_attr(&mut table_buf, 0, 0xBB, 100, 100, 2);
        make_attr(&mut table_buf, 1, 0xC7, 200, 200, 1);
        make_attr(&mut table_buf, 2, 0xF1, 100, 100, 1000);
        make_attr(&mut table_buf, 3, 0xF2, 100, 100, 2000);
        make_attr(&mut table_buf, 4, 0xF6, 100, 100, 3000);
        let rows = parse_sata_smart_table(&table_buf, None);
        assert_eq!(rows[0].status, SmartAttributeStatus::Warning);
        assert_eq!(rows[1].status, SmartAttributeStatus::Warning);
        assert_eq!(rows[2].name, "主机总写入计数");
        assert_eq!(rows[3].name, "主机总读取计数");
        assert_eq!(rows[4].name, "主机总写入扇区数");

        // Whitelist resolution for all 4 families and None for unknown OEM drives.
        assert_eq!(
            resolve_sata_host_rw_bytes("Samsung SSD 870 EVO 1TB", None, &rows),
            (Some(2000 * 512), Some(1000 * 512))
        );
        assert_eq!(
            resolve_sata_host_rw_bytes("INTEL SSDSC2KB480G8", None, &rows),
            (
                Some(2000 * 32 * 1024 * 1024),
                Some(1000 * 32 * 1024 * 1024)
            )
        );
        assert_eq!(
            resolve_sata_host_rw_bytes("INTEL SSD 545s Series", None, &rows),
            (
                Some(2000 * 32 * 1024 * 1024),
                Some(1000 * 32 * 1024 * 1024)
            )
        );
        assert_eq!(
            resolve_sata_host_rw_bytes("Solidigm SSD DC S4520", None, &rows),
            (
                Some(2000 * 32 * 1024 * 1024),
                Some(1000 * 32 * 1024 * 1024)
            )
        );
        assert_eq!(
            resolve_sata_host_rw_bytes("Crucial_CT1000MX500SSD1", None, &rows),
            (None, Some(3000 * 512))
        );
        assert_eq!(
            resolve_sata_host_rw_bytes("CT480BX500SSD1", None, &rows),
            (None, Some(3000 * 512))
        );
        assert_eq!(
            resolve_sata_host_rw_bytes("SanDisk Ultra 3D SSD", None, &rows),
            (
                Some(2000 * 1024 * 1024 * 1024),
                Some(1000 * 1024 * 1024 * 1024)
            )
        );
        assert_eq!(
            resolve_sata_host_rw_bytes("WDC WDS100T3B0A-00C7S0", None, &rows),
            (
                Some(2000 * 1024 * 1024 * 1024),
                Some(1000 * 1024 * 1024 * 1024)
            )
        );
        assert_eq!(
            resolve_sata_host_rw_bytes("Generic OEM SATA SSD 512GB", None, &rows),
            (None, None)
        );
        assert_eq!(
            resolve_sata_host_rw_bytes("Samsung SSD 8700 Fake", None, &rows),
            (None, None)
        );
    }

    #[test]
    fn auto_snapshot_enforces_30min_cooldown_and_deltas_carry_manual_flag() {
        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("cooldown_ledger.json");

        let make_report = |read: u64, written: u64| {
            let mut disk = empty_physical_disk(0, vec!["C:".to_string()]);
            disk.model = "SyntheticDrive 2TB".to_string();
            disk.bus_type = DiskBusKind::Nvme;
            disk.capacity_bytes = 2_000_000_000_000;
            disk.disk_uid = "nvme-sn-cooldown_001".to_string();
            disk.telemetry_status = DiskHealthTelemetryStatus::Ok;
            disk.health_percent = Some(99);
            disk.temperature_celsius = Some(39);
            disk.total_bytes_read = Some(read);
            disk.total_bytes_written = Some(written);
            disk.power_on_hours = Some(50);
            DiskHealthReport {
                disks: vec![disk],
                elevated_required_any: false,
            }
        };

        let gib = 1024 * 1024 * 1024u64;
        let base_ts = 1_750_000_000u64;

        let l1 = record_disk_health_snapshots(
            &ledger_path,
            &make_report(10 * gib, 5 * gib),
            false,
            None,
            base_ts,
        )
        .unwrap();
        assert_eq!(l1.disks[0].snapshots.len(), 1);

        // 17 seconds later with +5 GiB write: still skipped by 30-min cooldown.
        let l2 = record_disk_health_snapshots(
            &ledger_path,
            &make_report(10 * gib, 10 * gib),
            false,
            None,
            base_ts + 17,
        )
        .unwrap();
        assert_eq!(l2.disks[0].snapshots.len(), 1);

        // 29 minutes later with +5 GiB write: still skipped by 30-min cooldown.
        let l3 = record_disk_health_snapshots(
            &ledger_path,
            &make_report(10 * gib, 10 * gib),
            false,
            None,
            base_ts + 29 * 60,
        )
        .unwrap();
        assert_eq!(l3.disks[0].snapshots.len(), 1);

        // 31 minutes later with +5 GiB write: recorded as automatic snapshot.
        let l4 = record_disk_health_snapshots(
            &ledger_path,
            &make_report(10 * gib, 10 * gib),
            false,
            None,
            base_ts + 31 * 60,
        )
        .unwrap();
        assert_eq!(l4.disks[0].snapshots.len(), 2);
        assert!(!l4.disks[0].snapshots[1].manual);

        // Manual snapshot 17 seconds after the last snapshot: always recorded immediately.
        let l5 = record_disk_health_snapshots(
            &ledger_path,
            &make_report(10 * gib, 10 * gib),
            true,
            Some("manual tag"),
            base_ts + 31 * 60 + 17,
        )
        .unwrap();
        assert_eq!(l5.disks[0].snapshots.len(), 3);
        assert!(l5.disks[0].snapshots[2].manual);

        let deltas = compute_disk_deltas(&l5.disks[0].snapshots);
        assert_eq!(deltas.len(), 2);
        assert!(!deltas[0].manual);
        assert!(deltas[1].manual);
    }
}
