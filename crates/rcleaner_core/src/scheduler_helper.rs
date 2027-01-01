//! Pure string-based Windows Task Scheduler 1.4 XML builder and validator.
//!
//! This module NEVER registers, modifies, or deletes scheduled tasks on the host OS.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

/// Default task name used for on-demand skip-UAC elevation relaunch.
pub const SKIP_UAC_TASK_NAME: &str = "RCleanerSkipUAC";
/// Command-line marker passed to the process when launched via the skip-UAC scheduled task.
pub const SKIP_UAC_LAUNCH_ARG: &str = "--skip-uac-launched";

/// Privilege level used in generated Task Scheduler XML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunLevel {
    LeastPrivilege,
    HighestAvailable,
}

impl RunLevel {
    pub fn as_xml_value(self) -> &'static str {
        match self {
            RunLevel::LeastPrivilege => "LeastPrivilege",
            RunLevel::HighestAvailable => "HighestAvailable",
        }
    }
}

/// Weekday flag for weekly scheduled triggers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weekday {
    Sunday,
    Monday,
    Tuesday,
    Wednesday,
    Thursday,
    Friday,
    Saturday,
}

impl Weekday {
    fn xml_tag(self) -> &'static str {
        match self {
            Weekday::Sunday => "Sunday",
            Weekday::Monday => "Monday",
            Weekday::Tuesday => "Tuesday",
            Weekday::Wednesday => "Wednesday",
            Weekday::Thursday => "Thursday",
            Weekday::Friday => "Friday",
            Weekday::Saturday => "Saturday",
        }
    }
}

/// Supported schedule trigger definitions for generated Task XML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TaskScheduleTrigger {
    Daily {
        hour: u8,
        minute: u8,
    },
    Weekly {
        hour: u8,
        minute: u8,
        days: Vec<Weekday>,
    },
    AtLogon,
    OnDemandOnly,
}

/// Declarative specification for generating a Windows Task Scheduler 1.4 XML document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTaskSpec {
    pub task_name: String,
    pub description: String,
    pub executable_path: String,
    pub arguments: String,
    pub working_directory: Option<String>,
    pub run_level: RunLevel,
    pub trigger: TaskScheduleTrigger,
    pub start_when_available: bool,
    pub allow_start_on_batteries: bool,
}

fn has_invalid_xml10_control(s: &str) -> bool {
    s.chars().any(|c| {
        let code = c as u32;
        (code <= 0x1F && !matches!(c, '\t' | '\n' | '\r')) || matches!(code, 0xFFFE | 0xFFFF)
    })
}

fn is_windows_reserved_device_name(seg: &str) -> bool {
    let base = seg.split('.').next().unwrap_or(seg).trim().to_ascii_uppercase();
    matches!(
        base.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn validate_strict_local_path(raw: &str, label: &str, require_exe: bool) -> CoreResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidXmlInput(format!("{label} 不能为空")));
    }
    if has_invalid_xml10_control(trimmed) || trimmed.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(CoreError::InvalidXmlInput(format!(
            "{label} 包含非法的空字符、控制字符或 XML 无效字符"
        )));
    }
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") || trimmed.starts_with(r"\??\") {
        return Err(CoreError::InvalidXmlInput(format!(
            "{label} 不能为网络共享或设备路径"
        )));
    }
    let normalized = trimmed.replace('/', "\\");
    let bytes = normalized.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(CoreError::InvalidXmlInput(format!(
            "{label} 必须是本地盘符绝对路径"
        )));
    }
    let rest = &normalized[3..];
    if rest.contains(':') {
        return Err(CoreError::InvalidXmlInput(format!(
            "{label} 包含非法的备用数据流或多余冒号"
        )));
    }
    for seg in rest.split('\\') {
        if seg.is_empty() {
            continue;
        }
        if seg == ".." {
            return Err(CoreError::InvalidXmlInput(format!(
                "{label} 不能包含上级目录跳转"
            )));
        }
        if seg.ends_with(' ') || seg.ends_with('.') {
            return Err(CoreError::InvalidXmlInput(format!(
                "{label} 路径段不能以空格或点结尾"
            )));
        }
        if is_windows_reserved_device_name(seg) {
            return Err(CoreError::InvalidXmlInput(format!(
                "{label} 包含 Windows 保留设备名"
            )));
        }
    }
    if require_exe && !normalized.to_ascii_lowercase().ends_with(".exe") {
        return Err(CoreError::InvalidXmlInput(format!(
            "{label} 必须指向 .exe 可执行文件"
        )));
    }
    Ok(normalized)
}

/// Encodes generated Task Scheduler XML as CRLF-normalized UTF-16LE bytes with BOM (`0xFF, 0xFE`),
/// matching the `<?xml version="1.0" encoding="UTF-16"?>` declaration required by `schtasks /XML`.
pub fn encode_task_xml_utf16le_bom(xml: &str) -> Vec<u8> {
    let stripped = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let normalized = stripped.replace("\r\n", "\n").replace('\n', "\r\n");
    let mut bytes = Vec::with_capacity(2 + normalized.len() * 2);
    bytes.push(0xFF);
    bytes.push(0xFE);
    for unit in normalized.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Validates a `ScheduledTaskSpec` before emitting XML.
pub fn validate_task_spec(spec: &ScheduledTaskSpec) -> CoreResult<()> {
    let name = spec.task_name.trim();
    if name.is_empty() {
        return Err(CoreError::InvalidXmlInput(
            "task_name must not be empty".to_string(),
        ));
    }
    if name.chars().any(|c| c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '<' | '>' | '|')) {
        return Err(CoreError::InvalidXmlInput(format!(
            "task_name '{name}' contains disallowed path or control characters"
        )));
    }
    if has_invalid_xml10_control(&spec.description) {
        return Err(CoreError::InvalidXmlInput(
            "description contains illegal XML 1.0 control characters".to_string(),
        ));
    }

    let _ = validate_strict_local_path(&spec.executable_path, "executable_path", false)?;
    if spec.arguments.chars().any(|c| c == '\0' || c == '\r' || c == '\n')
        || has_invalid_xml10_control(&spec.arguments)
    {
        return Err(CoreError::InvalidXmlInput(
            "arguments must not contain illegal XML control or newline characters".to_string(),
        ));
    }
    if let Some(ref wd) = spec.working_directory {
        let _ = validate_strict_local_path(wd, "working_directory", false)?;
    }

    match &spec.trigger {
        TaskScheduleTrigger::Daily { hour, minute } => {
            if *hour > 23 || *minute > 59 {
                return Err(CoreError::InvalidXmlInput(format!(
                    "invalid daily time {hour:02}:{minute:02}"
                )));
            }
        }
        TaskScheduleTrigger::Weekly { hour, minute, days } => {
            if *hour > 23 || *minute > 59 {
                return Err(CoreError::InvalidXmlInput(format!(
                    "invalid weekly time {hour:02}:{minute:02}"
                )));
            }
            if days.is_empty() {
                return Err(CoreError::InvalidXmlInput(
                    "weekly trigger must include at least one weekday".to_string(),
                ));
            }
        }
        TaskScheduleTrigger::AtLogon | TaskScheduleTrigger::OnDemandOnly => {}
    }

    Ok(())
}

/// Escapes special XML characters (`&`, `<`, `>`, `"`, `'`).
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

/// Builds a validated Windows Task Scheduler 1.4 XML string (UTF-16 declaration).
/// Does NOT register the task with the host OS.
pub fn build_task_xml(spec: &ScheduledTaskSpec) -> CoreResult<String> {
    validate_task_spec(spec)?;

    let triggers_xml = match &spec.trigger {
        TaskScheduleTrigger::Daily { hour, minute } => format!(
            "    <CalendarTrigger>\r\n\
             \x20     <StartBoundary>2026-01-01T{hour:02}:{minute:02}:00</StartBoundary>\r\n\
             \x20     <Enabled>true</Enabled>\r\n\
             \x20     <ScheduleByDay>\r\n\
             \x20       <DaysInterval>1</DaysInterval>\r\n\
             \x20     </ScheduleByDay>\r\n\
             \x20   </CalendarTrigger>\r\n"
        ),
        TaskScheduleTrigger::Weekly { hour, minute, days } => {
            let mut seen = Vec::new();
            for d in days {
                if !seen.contains(d) {
                    seen.push(*d);
                }
            }
            let day_tags: String = seen
                .iter()
                .map(|d| format!("          <{} />\r\n", d.xml_tag()))
                .collect();
            format!(
                "    <CalendarTrigger>\r\n\
                 \x20     <StartBoundary>2026-01-01T{hour:02}:{minute:02}:00</StartBoundary>\r\n\
                 \x20     <Enabled>true</Enabled>\r\n\
                 \x20     <ScheduleByWeek>\r\n\
                 \x20       <WeeksInterval>1</WeeksInterval>\r\n\
                 \x20       <DaysOfWeek>\r\n\
                 {day_tags}\
                 \x20       </DaysOfWeek>\r\n\
                 \x20     </ScheduleByWeek>\r\n\
                 \x20   </CalendarTrigger>\r\n"
            )
        }
        TaskScheduleTrigger::AtLogon => "    <LogonTrigger>\r\n\
             \x20     <Enabled>true</Enabled>\r\n\
             \x20   </LogonTrigger>\r\n"
            .to_string(),
        TaskScheduleTrigger::OnDemandOnly => String::new(),
    };

    let args_xml = if spec.arguments.is_empty() {
        String::new()
    } else {
        format!(
            "      <Arguments>{}</Arguments>\r\n",
            xml_escape(&spec.arguments)
        )
    };
    let wd_xml = match &spec.working_directory {
        Some(wd) if !wd.trim().is_empty() => format!(
            "      <WorkingDirectory>{}</WorkingDirectory>\r\n",
            xml_escape(wd.trim())
        ),
        _ => String::new(),
    };

    let disallow_batteries = if spec.allow_start_on_batteries {
        "false"
    } else {
        "true"
    };
    let start_when_avail = if spec.start_when_available {
        "true"
    } else {
        "false"
    };

    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
         <Task version=\"1.4\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
         \x20 <RegistrationInfo>\r\n\
         \x20   <Description>{desc}</Description>\r\n\
         \x20   <URI>\\RCleaner\\{name}</URI>\r\n\
         \x20 </RegistrationInfo>\r\n\
         \x20 <Triggers>\r\n\
         {triggers_xml}\
         \x20 </Triggers>\r\n\
         \x20 <Principals>\r\n\
         \x20   <Principal id=\"Author\">\r\n\
         \x20     <LogonType>InteractiveToken</LogonType>\r\n\
         \x20     <RunLevel>{run_level}</RunLevel>\r\n\
         \x20   </Principal>\r\n\
         \x20 </Principals>\r\n\
         \x20 <Settings>\r\n\
         \x20   <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
         \x20   <DisallowStartIfOnBatteries>{disallow_batteries}</DisallowStartIfOnBatteries>\r\n\
         \x20   <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
         \x20   <StartWhenAvailable>{start_when_avail}</StartWhenAvailable>\r\n\
         \x20   <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
         \x20   <Enabled>true</Enabled>\r\n\
         \x20 </Settings>\r\n\
         \x20 <Actions Context=\"Author\">\r\n\
         \x20   <Exec>\r\n\
         \x20     <Command>{exe}</Command>\r\n\
         {args_xml}\
         {wd_xml}\
         \x20   </Exec>\r\n\
         \x20 </Actions>\r\n\
         </Task>\r\n",
        desc = xml_escape(&spec.description),
        name = xml_escape(spec.task_name.trim()),
        run_level = spec.run_level.as_xml_value(),
        exe = xml_escape(spec.executable_path.trim()),
    ))
}

fn validate_skip_uac_exe_path(exe_path: &Path) -> CoreResult<String> {
    let raw = exe_path.to_string_lossy();
    validate_strict_local_path(&raw, "skip-UAC executable path", true)
}

fn xml_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after = &rest[amp_idx + 1..];
        if let Some(semi_idx) = after.find(';') {
            let entity = &after[..semi_idx];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                s if s.starts_with("#x") || s.starts_with("#X") => {
                    u32::from_str_radix(&s[2..], 16).ok().and_then(char::from_u32)
                }
                s if s.starts_with('#') => s[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi_idx + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

/// Generates a Task Scheduler 1.2 XML payload for on-demand skip-UAC relaunch.
/// Pure string builder: never registers tasks on the host OS.
pub fn generate_skip_uac_task_xml(exe_path: &Path) -> CoreResult<String> {
    let clean_exe = validate_skip_uac_exe_path(exe_path)?;
    Ok(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
         <Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
         \x20 <RegistrationInfo>\r\n\
         \x20   <Description>RCleaner on-demand elevated launch task</Description>\r\n\
         \x20   <URI>\\{task_name}</URI>\r\n\
         \x20 </RegistrationInfo>\r\n\
         \x20 <Triggers />\r\n\
         \x20 <Principals>\r\n\
         \x20   <Principal id=\"Author\">\r\n\
         \x20     <LogonType>InteractiveToken</LogonType>\r\n\
         \x20     <RunLevel>HighestAvailable</RunLevel>\r\n\
         \x20   </Principal>\r\n\
         \x20 </Principals>\r\n\
         \x20 <Settings>\r\n\
         \x20   <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>\r\n\
         \x20   <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
         \x20   <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
         \x20   <AllowStartOnDemand>true</AllowStartOnDemand>\r\n\
         \x20   <Enabled>true</Enabled>\r\n\
         \x20   <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n\
         \x20 </Settings>\r\n\
         \x20 <Actions Context=\"Author\">\r\n\
         \x20   <Exec>\r\n\
         \x20     <Command>{exe}</Command>\r\n\
         \x20     <Arguments>{arg}</Arguments>\r\n\
         \x20   </Exec>\r\n\
         \x20 </Actions>\r\n\
         </Task>\r\n",
        task_name = SKIP_UAC_TASK_NAME,
        exe = xml_escape(&clean_exe),
        arg = xml_escape(SKIP_UAC_LAUNCH_ARG),
    ))
}

/// Extracts and XML-unescapes the `<Command>` executable path from a Task Scheduler XML payload.
pub fn extract_skip_uac_task_exe_path(xml: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("<command") {
        let start = search_from + rel;
        let after_name = start + "<command".len();
        let next_byte = lower.as_bytes().get(after_name).copied()?;
        if !matches!(next_byte, b'>' | b' ' | b'\t' | b'\r' | b'\n') {
            search_from = after_name;
            continue;
        }
        let open_end = after_name + lower[after_name..].find('>')?;
        let content_start = open_end + 1;
        let close_rel = lower[content_start..].find("</command>")?;
        let raw_inner = &xml[content_start..content_start + close_rel];
        let unescaped = xml_unescape(raw_inner);
        let trimmed = unescaped.trim();
        let stripped = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
            &trimmed[1..trimmed.len() - 1]
        } else {
            trimmed
        };
        let final_path = stripped.trim();
        return if final_path.is_empty() {
            None
        } else {
            Some(final_path.to_string())
        };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_escaped_task_xml_for_both_run_levels() {
        let spec = ScheduledTaskSpec {
            task_name: "ScheduledCleanup".to_string(),
            description: "Clean & optimize <daily>".to_string(),
            executable_path: r#"C:\Program Files\R&D "Tools"\rcleaner.exe"#.to_string(),
            arguments: "--dry-run --tag=\"nightly&safe\"".to_string(),
            working_directory: Some(r"C:\Program Files\R&D Tools".to_string()),
            run_level: RunLevel::HighestAvailable,
            trigger: TaskScheduleTrigger::Weekly {
                hour: 3,
                minute: 30,
                days: vec![Weekday::Monday, Weekday::Friday],
            },
            start_when_available: true,
            allow_start_on_batteries: true,
        };

        let xml = build_task_xml(&spec).unwrap();
        assert!(xml.contains("version=\"1.4\""));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("&amp;"));
        assert!(xml.contains("&lt;daily&gt;"));
        assert!(xml.contains("&quot;Tools&quot;"));
        assert!(xml.contains("<Monday />"));
        assert!(xml.contains("<Friday />"));

        let least = ScheduledTaskSpec {
            run_level: RunLevel::LeastPrivilege,
            trigger: TaskScheduleTrigger::OnDemandOnly,
            ..spec
        };
        let xml_least = build_task_xml(&least).unwrap();
        assert!(xml_least.contains("<RunLevel>LeastPrivilege</RunLevel>"));
    }

    #[test]
    fn rejects_invalid_task_spec_paths_and_times() {
        let bad_path = ScheduledTaskSpec {
            task_name: "Test".to_string(),
            description: String::new(),
            executable_path: r"C:\Apps\..\evil.exe".to_string(),
            arguments: String::new(),
            working_directory: None,
            run_level: RunLevel::LeastPrivilege,
            trigger: TaskScheduleTrigger::AtLogon,
            start_when_available: false,
            allow_start_on_batteries: true,
        };
        assert!(matches!(
            build_task_xml(&bad_path),
            Err(CoreError::InvalidXmlInput(_))
        ));

        let bad_time = ScheduledTaskSpec {
            executable_path: r"C:\Apps\rcleaner.exe".to_string(),
            trigger: TaskScheduleTrigger::Daily {
                hour: 25,
                minute: 0,
            },
            ..bad_path.clone()
        };
        assert!(matches!(
            build_task_xml(&bad_time),
            Err(CoreError::InvalidXmlInput(_))
        ));

        let bad_desc = ScheduledTaskSpec {
            description: "bad\u{0007}bell".to_string(),
            executable_path: r"C:\Apps\rcleaner.exe".to_string(),
            trigger: TaskScheduleTrigger::OnDemandOnly,
            ..bad_path.clone()
        };
        assert!(matches!(
            build_task_xml(&bad_desc),
            Err(CoreError::InvalidXmlInput(_))
        ));

        let bad_args = ScheduledTaskSpec {
            arguments: "--x=\u{001B}esc".to_string(),
            executable_path: r"C:\Apps\rcleaner.exe".to_string(),
            trigger: TaskScheduleTrigger::OnDemandOnly,
            ..bad_path
        };
        assert!(matches!(
            build_task_xml(&bad_args),
            Err(CoreError::InvalidXmlInput(_))
        ));
    }

    #[test]
    fn deduplicates_weekly_days_and_encodes_utf16le_bom() {
        let spec = ScheduledTaskSpec {
            task_name: "WeeklyDup".to_string(),
            description: "line1\nline2".to_string(),
            executable_path: r"C:\Apps\rcleaner.exe".to_string(),
            arguments: "--scan".to_string(),
            working_directory: None,
            run_level: RunLevel::LeastPrivilege,
            trigger: TaskScheduleTrigger::Weekly {
                hour: 4,
                minute: 15,
                days: vec![Weekday::Monday, Weekday::Monday, Weekday::Wednesday, Weekday::Monday],
            },
            start_when_available: false,
            allow_start_on_batteries: true,
        };
        let xml = build_task_xml(&spec).unwrap();
        assert_eq!(xml.matches("<Monday />").count(), 1);
        assert_eq!(xml.matches("<Wednesday />").count(), 1);

        let bytes = encode_task_xml_utf16le_bom(&xml);
        assert!(bytes.starts_with(&[0xFF, 0xFE]));
        let u16s: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let decoded = String::from_utf16(&u16s).unwrap();
        assert!(decoded.starts_with("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n"));
        assert!(!decoded.contains("line1\nline2") || decoded.contains("line1\r\nline2"));
    }

    #[test]
    fn generates_and_parses_skip_uac_task_xml_and_rejects_bad_paths() {
        let exe = Path::new(r"C:\Program Files\R&D Tools\rcleaner.exe");
        let xml = generate_skip_uac_task_xml(exe).unwrap();
        assert!(xml.contains("version=\"1.2\""));
        assert!(xml.contains("<Triggers />"));
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
        assert!(xml.contains("<AllowStartOnDemand>true</AllowStartOnDemand>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains(r"<Command>C:\Program Files\R&amp;D Tools\rcleaner.exe</Command>"));
        assert!(xml.contains(&format!("<Arguments>{SKIP_UAC_LAUNCH_ARG}</Arguments>")));
        assert_eq!(
            extract_skip_uac_task_exe_path(&xml).as_deref(),
            Some(r"C:\Program Files\R&D Tools\rcleaner.exe")
        );

        let quoted = "<Task><Actions><Exec><COMMAND attr=\"1\">  &quot;D:\\Apps\\A&#x26;B\\rcleaner.exe&quot;  </COMMAND></Exec></Actions></Task>";
        assert_eq!(
            extract_skip_uac_task_exe_path(quoted).as_deref(),
            Some(r"D:\Apps\A&B\rcleaner.exe")
        );
        assert_eq!(
            extract_skip_uac_task_exe_path("<Task><CommandLine>ignore</CommandLine></Task>"),
            None
        );

        for bad in [
            r"relative\rcleaner.exe",
            r"\\server\share\rcleaner.exe",
            r"\\?\C:\Apps\rcleaner.exe",
            r"C:\Apps\..\rcleaner.exe",
            "C:\\Apps\\bad\0.exe",
            r"C:\Apps\rcleaner.bat",
            r"C:\Apps\rcleaner.exe:ads",
            r"C:\BadDir \rcleaner.exe",
            r"C:\BadDir.\rcleaner.exe",
        ] {
            assert!(
                matches!(
                    generate_skip_uac_task_xml(Path::new(bad)),
                    Err(CoreError::InvalidXmlInput(_))
                ),
                "expected InvalidXmlInput for {bad:?}"
            );
        }
    }
}
