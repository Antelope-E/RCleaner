use std::path::PathBuf;

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use thiserror::Error;

fn has_cjk(s: &str) -> bool {
    s.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))
}

fn contains_raw_tech_code(s: &str) -> bool {
    s.contains("Win32 ") || s.contains("HRESULT") || s.contains("NTSTATUS")
}

fn format_io_error(err: &std::io::Error) -> &'static str {
    if err.kind() == std::io::ErrorKind::PermissionDenied
        || matches!(err.raw_os_error(), Some(5) | Some(740))
    {
        return "权限不足，请以管理员身份运行后重试";
    }
    if matches!(err.raw_os_error(), Some(32) | Some(33)) {
        return "文件正被其他程序占用，请关闭相关程序后重试";
    }
    if err.kind() == std::io::ErrorKind::NotFound
        || matches!(err.raw_os_error(), Some(2) | Some(3))
    {
        return "未找到目标文件或目录";
    }
    if err.kind() == std::io::ErrorKind::AlreadyExists || err.raw_os_error() == Some(183) {
        return "目标文件或目录已存在";
    }
    match err.kind() {
        std::io::ErrorKind::InvalidInput | std::io::ErrorKind::InvalidData => {
            "文件数据或路径格式无效"
        }
        std::io::ErrorKind::TimedOut => "操作超时，请稍后重试",
        _ => "文件读写失败，请稍后重试",
    }
}

fn format_win32_error(code: u32, message: &str) -> String {
    if has_cjk(message) && !contains_raw_tech_code(message) {
        return message.to_string();
    }
    match code {
        5 | 740 | 0x8007_0005 | 0x8007_02E4 => "权限不足，请以管理员身份运行后重试",
        32 | 33 | 0x8007_0020 | 0x8007_0021 => "文件正被其他程序占用，请关闭相关程序后重试",
        2 | 3 | 0x8007_0002 | 0x8007_0003 => "未找到目标文件、路径或系统项",
        183 | 0x8007_00B7 => "目标项目已存在",
        1223 => "操作已取消",
        _ => "系统操作未能完成，请稍后重试",
    }
    .to_string()
}

fn format_com_error(hresult: u32, message: &str) -> String {
    if has_cjk(message) && !contains_raw_tech_code(message) {
        return message.to_string();
    }
    match hresult {
        0x8007_0005 | 0x8007_02E4 => "权限不足，请以管理员身份运行后重试",
        0x8007_0020 | 0x8007_0021 | 0x8027_000A | 0x8027_000B => {
            "文件正被其他程序占用，请关闭相关程序后重试"
        }
        0x8007_0002 | 0x8007_0003 => "未找到目标项目",
        0x8007_00B7 => "目标项目已存在",
        0x8007_04C7 => "操作已取消",
        _ => "系统组件调用失败，请稍后重试",
    }
    .to_string()
}

fn format_reason_or_default(prefix: &str, reason: &str, fallback: &str) -> String {
    if has_cjk(reason) && !contains_raw_tech_code(reason) {
        format!("{prefix}：{reason}")
    } else {
        fallback.to_string()
    }
}

/// Unified error type exposed by `rcleaner_core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("{}", format_io_error(.0))]
    Io(#[from] std::io::Error),

    #[error("数据或配置格式无效，无法读取")]
    Json(#[from] serde_json::Error),

    #[error("{}", format_reason_or_default("清理规则配置无效", reason, "清理规则配置无效，请检查规则文件内容"))]
    InvalidRule { rule_id: String, reason: String },

    #[error("{}", format_reason_or_default("路径未通过安全校验", reason, "路径不符合安全规范，已阻止操作"))]
    UnsafePath { path: String, reason: String },

    #[error("{}", format_reason_or_default("目标受保护，已跳过", reason, "目标属于受保护项目，已禁止操作"))]
    ProtectedTarget { target: String, reason: String },

    #[error("{}", if has_cjk(.0) { (*(.0)).to_string() } else { "当前系统环境不支持此操作".to_string() })]
    UnsupportedPlatform(&'static str),

    #[error("{}", format_win32_error(*code, message))]
    Win32 {
        api: &'static str,
        code: u32,
        message: String,
    },

    #[error("{}", format_com_error(*hresult, message))]
    Com {
        api: &'static str,
        hresult: u32,
        message: String,
    },

    #[error("{}", if has_cjk(.0) { (.0).clone() } else { "未找到目标项目".to_string() })]
    NotFound(String),

    #[error("未检测到系统软件管理工具（WinGet），请先安装或更新应用安装程序")]
    WinGetNotFound,

    #[error("软件更新服务执行失败，请稍后重试")]
    WinGetFailed { code: i32, stderr: String },

    #[error("未能识别软件更新列表内容，请稍后重试")]
    WinGetParse(String),

    #[error("{}", format_reason_or_default("计划任务参数无效", .0, "计划任务参数无效，请检查后重试"))]
    InvalidXmlInput(String),

    #[error("{}", format_reason_or_default("备份或快照处理失败", reason, "备份或快照处理失败，请重试"))]
    Snapshot { path: PathBuf, reason: String },

    #[error("恢复已部分完成，{total_count} 项中有 {failed_count} 项未能恢复")]
    RollbackPartialFailure {
        failed_count: usize,
        total_count: usize,
        details: Vec<String>,
    },

    #[error("操作已取消")]
    Cancelled,

    #[error("{0}")]
    Other(String),
}

impl CoreError {
    /// Returns a stable machine-readable error code for IPC and UI handling.
    pub fn code(&self) -> &'static str {
        match self {
            CoreError::Io(err)
                if err.kind() == std::io::ErrorKind::PermissionDenied
                    || matches!(err.raw_os_error(), Some(5) | Some(740)) =>
            {
                "PERMISSION_DENIED"
            }
            CoreError::Io(err) if matches!(err.raw_os_error(), Some(32) | Some(33)) => {
                "FILE_LOCKED"
            }
            CoreError::Io(err)
                if err.kind() == std::io::ErrorKind::AlreadyExists
                    || err.raw_os_error() == Some(183) =>
            {
                "ALREADY_EXISTS"
            }
            CoreError::Io(err)
                if err.kind() == std::io::ErrorKind::NotFound
                    || matches!(err.raw_os_error(), Some(2) | Some(3)) =>
            {
                "NOT_FOUND"
            }
            CoreError::Io(_) => "IO_ERROR",
            CoreError::Json(_) => "JSON_ERROR",
            CoreError::InvalidRule { .. } => "INVALID_RULE",
            CoreError::UnsafePath { .. } => "UNSAFE_PATH",
            CoreError::ProtectedTarget { .. } => "PROTECTED_TARGET",
            CoreError::UnsupportedPlatform(_) => "UNSUPPORTED_PLATFORM",
            CoreError::Win32 {
                code: 5 | 740 | 0x8007_0005 | 0x8007_02E4,
                ..
            } => "PERMISSION_DENIED",
            CoreError::Win32 {
                code: 32 | 33 | 0x8007_0020 | 0x8007_0021,
                ..
            } => "FILE_LOCKED",
            CoreError::Win32 {
                code: 183 | 0x8007_00B7,
                ..
            } => "ALREADY_EXISTS",
            CoreError::Win32 {
                code: 2 | 3 | 0x8007_0002 | 0x8007_0003,
                ..
            } => "NOT_FOUND",
            CoreError::Win32 { .. } => "WIN32_ERROR",
            CoreError::Com {
                hresult: 0x8007_0005 | 0x8007_02E4,
                ..
            } => "PERMISSION_DENIED",
            CoreError::Com {
                hresult: 0x8007_0020 | 0x8007_0021 | 0x8027_000A | 0x8027_000B,
                ..
            } => "FILE_LOCKED",
            CoreError::Com {
                hresult: 0x8007_00B7,
                ..
            } => "ALREADY_EXISTS",
            CoreError::Com {
                hresult: 0x8007_0002 | 0x8007_0003,
                ..
            } => "NOT_FOUND",
            CoreError::Com { .. } => "COM_ERROR",
            CoreError::NotFound(_) => "NOT_FOUND",
            CoreError::WinGetNotFound => "WINGET_NOT_FOUND",
            CoreError::WinGetFailed { .. } => "WINGET_FAILED",
            CoreError::WinGetParse(_) => "WINGET_PARSE_ERROR",
            CoreError::InvalidXmlInput(_) => "INVALID_XML_INPUT",
            CoreError::Snapshot { .. } => "SNAPSHOT_ERROR",
            CoreError::RollbackPartialFailure { .. } => "ROLLBACK_PARTIAL_FAILURE",
            CoreError::Cancelled => "CANCELLED",
            CoreError::Other(_) => "INTERNAL_ERROR",
        }
    }

    /// Returns whether this error represents an OS/COM permission denial or elevation requirement.
    pub fn is_permission_denied(&self) -> bool {
        match self {
            CoreError::Io(err) => {
                err.kind() == std::io::ErrorKind::PermissionDenied
                    || matches!(err.raw_os_error(), Some(5) | Some(740))
            }
            CoreError::Win32 { code, .. } => {
                matches!(*code, 5 | 740 | 0x8007_0005 | 0x8007_02E4)
            }
            CoreError::Com { hresult, .. } => {
                matches!(*hresult, 0x8007_0005 | 0x8007_02E4)
            }
            _ => false,
        }
    }

    /// Returns whether retrying the operation later (e.g. after closing an app) may succeed.
    pub fn retryable(&self) -> bool {
        match self {
            CoreError::Io(err) => matches!(err.raw_os_error(), Some(32) | Some(33)),
            CoreError::Win32 { code, .. } => {
                matches!(code, 32 | 33 | 0x8007_0020 | 0x8007_0021)
            }
            CoreError::Com { hresult, .. } => matches!(
                *hresult,
                0x8007_0020 | 0x8007_0021 | 0x8027_000A | 0x8027_000B
            ),
            CoreError::WinGetFailed { .. } => true,
            _ => false,
        }
    }

    fn details(&self) -> Option<serde_json::Value> {
        match self {
            CoreError::Io(err) => Some(serde_json::json!({
                "io_kind": format!("{:?}", err.kind()),
                "os_error": err.raw_os_error(),
            })),
            CoreError::InvalidRule { rule_id, reason } => Some(serde_json::json!({
                "rule_id": rule_id,
                "reason": reason,
            })),
            CoreError::UnsafePath { path, reason } => Some(serde_json::json!({
                "path": path,
                "reason": reason,
            })),
            CoreError::ProtectedTarget { target, reason } => Some(serde_json::json!({
                "target": target,
                "reason": reason,
            })),
            CoreError::Win32 { api, code, message } => Some(serde_json::json!({
                "api": api,
                "code": code,
                "message": message,
            })),
            CoreError::Com {
                api,
                hresult,
                message,
            } => Some(serde_json::json!({
                "api": api,
                "hresult": format!("0x{hresult:08X}"),
                "hresult_code": hresult,
                "message": message,
            })),
            CoreError::NotFound(target) => Some(serde_json::json!({
                "target": target,
            })),
            CoreError::WinGetFailed { code, stderr } => Some(serde_json::json!({
                "exit_code": code,
                "stderr": stderr,
            })),
            CoreError::Snapshot { path, reason } => Some(serde_json::json!({
                "path": path.to_string_lossy(),
                "reason": reason,
            })),
            CoreError::RollbackPartialFailure {
                failed_count,
                total_count,
                details,
            } => Some(serde_json::json!({
                "failed_count": failed_count,
                "total_count": total_count,
                "details": details,
            })),
            _ => None,
        }
    }
}

impl Serialize for CoreError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("CoreError", 4)?;
        st.serialize_field("code", self.code())?;
        st.serialize_field("message", &self.to_string())?;
        st.serialize_field("retryable", &self.retryable())?;
        st.serialize_field("details", &self.details())?;
        st.end()
    }
}

pub type CoreResult<T> = Result<T, CoreError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_win32_740_not_found_com_retryable_and_rich_details() {
        let e740 = CoreError::Win32 {
            api: "ShellExecuteW",
            code: 740,
            message: "elevation required".to_string(),
        };
        let v740 = serde_json::to_value(&e740).unwrap();
        assert_eq!(v740["code"], "PERMISSION_DENIED");
        assert_eq!(v740["details"]["message"], "elevation required");

        let e2 = CoreError::Win32 {
            api: "Open",
            code: 2,
            message: "missing".to_string(),
        };
        assert_eq!(e2.code(), "NOT_FOUND");

        let io_740 = CoreError::Io(std::io::Error::from_raw_os_error(740));
        assert_eq!(io_740.code(), "PERMISSION_DENIED");
        assert_eq!(
            serde_json::to_value(&io_740).unwrap()["details"]["os_error"],
            740
        );

        let io_nf = CoreError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "nope"));
        assert_eq!(io_nf.code(), "NOT_FOUND");

        let com_lock = CoreError::Com {
            api: "PerformOperations",
            hresult: 0x8027_000A,
            message: "busy".to_string(),
        };
        assert!(com_lock.retryable());
        let com_val = serde_json::to_value(&com_lock).unwrap();
        assert_eq!(com_val["details"]["hresult_code"], 0x8027_000Au32);
        assert_eq!(com_val["details"]["message"], "busy");

        let nf = CoreError::NotFound("sample".to_string());
        assert_eq!(serde_json::to_value(&nf).unwrap()["details"]["target"], "sample");
    }

    #[test]
    fn maps_com_and_hresult_permission_denied_consistently() {
        let com_denied = CoreError::Com {
            api: "IRegisteredTask::SetEnabled",
            hresult: 0x8007_0005u32,
            message: "Access is denied.".to_string(),
        };
        assert_eq!(com_denied.code(), "PERMISSION_DENIED");
        assert!(com_denied.is_permission_denied());
        assert_eq!(
            serde_json::to_value(&com_denied).unwrap()["code"],
            "PERMISSION_DENIED"
        );

        let com_elev = CoreError::Com {
            api: "ITaskFolder::RegisterTask",
            hresult: 0x8007_02E4u32,
            message: "elevation required".to_string(),
        };
        assert_eq!(com_elev.code(), "PERMISSION_DENIED");
        assert!(com_elev.is_permission_denied());

        let win32_hr = CoreError::Win32 {
            api: "OpenServiceW",
            code: 0x8007_0005,
            message: "access denied".to_string(),
        };
        assert_eq!(win32_hr.code(), "PERMISSION_DENIED");
        assert!(win32_hr.is_permission_denied());

        let win32_5 = CoreError::Win32 {
            api: "OpenServiceW",
            code: 5,
            message: "access denied".to_string(),
        };
        assert!(win32_5.is_permission_denied());

        let io_denied = CoreError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        ));
        assert!(io_denied.is_permission_denied());

        let com_other = CoreError::Com {
            api: "Connect",
            hresult: 0x8000_4005,
            message: "E_FAIL".to_string(),
        };
        assert_eq!(com_other.code(), "COM_ERROR");
        assert!(!com_other.is_permission_denied());

        let win32_nf = CoreError::Win32 {
            api: "Open",
            code: 0x8007_0002,
            message: "not found".to_string(),
        };
        assert_eq!(win32_nf.code(), "NOT_FOUND");
        assert!(!win32_nf.is_permission_denied());

        for locked in [
            CoreError::Win32 { api: "Delete", code: 32, message: "share".to_string() },
            CoreError::Win32 { api: "Delete", code: 33, message: "lock".to_string() },
            CoreError::Win32 { api: "Delete", code: 0x8007_0020, message: "share hr".to_string() },
            CoreError::Com { api: "Delete", hresult: 0x8007_0021, message: "lock hr".to_string() },
        ] {
            assert_eq!(locked.code(), "FILE_LOCKED");
        }
        assert_eq!(
            CoreError::Win32 { api: "Create", code: 183, message: "exists".to_string() }.code(),
            "ALREADY_EXISTS"
        );
        assert_eq!(
            CoreError::Win32 { api: "Create", code: 0x8007_00B7, message: "exists hr".to_string() }.code(),
            "ALREADY_EXISTS"
        );
        assert_eq!(
            CoreError::Com { api: "Bind", hresult: 0x8007_0002, message: "missing".to_string() }.code(),
            "NOT_FOUND"
        );
        assert_eq!(
            CoreError::Com { api: "Bind", hresult: 0x8007_0003, message: "path missing".to_string() }.code(),
            "NOT_FOUND"
        );
    }

    #[test]
    fn display_messages_hide_raw_codes_and_english_templates() {
        let samples = [
            CoreError::Io(std::io::Error::from_raw_os_error(5)).to_string(),
            CoreError::Io(std::io::Error::from_raw_os_error(32)).to_string(),
            CoreError::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "raw")).to_string(),
            CoreError::Win32 {
                api: "CreateFileW",
                code: 5,
                message: "Access is denied.".to_string(),
            }
            .to_string(),
            CoreError::Win32 {
                api: "Open",
                code: 999,
                message: "Win32 999 raw".to_string(),
            }
            .to_string(),
            CoreError::Com {
                api: "PerformOperations",
                hresult: 0x8000_4005,
                message: "E_FAIL".to_string(),
            }
            .to_string(),
            CoreError::WinGetFailed {
                code: 1,
                stderr: "raw stderr".to_string(),
            }
            .to_string(),
            CoreError::Cancelled.to_string(),
        ];
        for text in samples {
            for banned in ["Win32", "HRESULT", "I/O error", "stderr", "E_FAIL"] {
                assert!(!text.contains(banned), "unexpected token '{banned}' in '{text}'");
            }
        }
    }
}
