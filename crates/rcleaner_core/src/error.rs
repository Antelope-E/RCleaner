use std::path::PathBuf;

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use thiserror::Error;

/// Unified error type exposed by `rcleaner_core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid cleanup rule '{rule_id}': {reason}")]
    InvalidRule { rule_id: String, reason: String },

    #[error("unsafe path '{path}': {reason}")]
    UnsafePath { path: String, reason: String },

    #[error("protected target '{target}': {reason}")]
    ProtectedTarget { target: String, reason: String },

    #[error("operation not supported on this platform: {0}")]
    UnsupportedPlatform(&'static str),

    #[error("Win32 API '{api}' failed with code {code}: {message}")]
    Win32 {
        api: &'static str,
        code: u32,
        message: String,
    },

    #[error("COM call '{api}' failed with HRESULT 0x{hresult:08X}: {message}")]
    Com {
        api: &'static str,
        hresult: u32,
        message: String,
    },

    #[error("target not found: {0}")]
    NotFound(String),

    #[error("WinGet executable was not found in PATH or standard installation locations")]
    WinGetNotFound,

    #[error("WinGet exited with code {code}: {stderr}")]
    WinGetFailed { code: i32, stderr: String },

    #[error("failed to parse WinGet output: {0}")]
    WinGetParse(String),

    #[error("invalid scheduled task XML input: {0}")]
    InvalidXmlInput(String),

    #[error("snapshot error at '{path}': {reason}")]
    Snapshot { path: PathBuf, reason: String },

    #[error("rollback completed with {failed_count} failed item(s) out of {total_count}")]
    RollbackPartialFailure {
        failed_count: usize,
        total_count: usize,
        details: Vec<String>,
    },

    #[error("operation cancelled")]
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
}
