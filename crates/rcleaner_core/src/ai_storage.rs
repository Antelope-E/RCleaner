//! AI desktop client cache scanning and strictly read-only local model weight space analysis.
//!
//! Model weight reports (`AiModelSpaceReport`) intentionally carry NO deletion or selection flags.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

use crate::error::CoreResult;
use crate::models::{serialize_path_lossy, RiskTier};
use crate::progress::{CancelToken, ProgressEvent, ProgressReporter, ProgressStage};
use crate::safety::{
    expand_env_path_with, has_disallowed_reparse_in_ancestor_chain,
    is_cloud_or_disallowed_reparse_file, is_disallowed_reparse_point, is_protected_chat_database,
    normalize_windows_like_path, EnvProvider, SafetyContext,
};

/// Supported AI client, IDE, and local inference runtimes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiToolKind {
    Cursor,
    Claude,
    Codex,
    Windsurf,
    LmStudio,
    Ollama,
    Antigravity,
    HuggingFace,
    PyTorch,
    Custom(String),
}

impl AiToolKind {
    pub fn display_name(&self) -> &str {
        match self {
            AiToolKind::Cursor => "Cursor",
            AiToolKind::Claude => "Claude",
            AiToolKind::Codex => "Codex",
            AiToolKind::Windsurf => "Windsurf",
            AiToolKind::LmStudio => "LM Studio",
            AiToolKind::Ollama => "Ollama",
            AiToolKind::Antigravity => "Antigravity",
            AiToolKind::HuggingFace => "Hugging Face",
            AiToolKind::PyTorch => "PyTorch",
            AiToolKind::Custom(name) => name.as_str(),
        }
    }
}

/// Optional extra target definitions injected by callers or tests.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AiStorageScanOptions {
    pub extra_cache_targets: Vec<(AiToolKind, PathBuf, RiskTier, String)>,
    pub extra_model_roots: Vec<(AiToolKind, PathBuf)>,
    pub top_model_files: usize,
}

/// Single cleanable AI client cache/log item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiCacheEntry {
    pub tool: AiToolKind,
    #[serde(serialize_with = "serialize_path_lossy")]
    pub path: PathBuf,
    pub size_bytes: u64,
    pub risk_tier: RiskTier,
    pub default_selected: bool,
    pub allow_select_all: bool,
    pub risk_note: String,
}

/// Aggregated report of cleanable AI tool caches and logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiCacheReport {
    pub entries: Vec<AiCacheEntry>,
    pub total_bytes: u64,
    pub safe_bytes: u64,
    pub moderate_bytes: u64,
    pub caution_bytes: u64,
    pub skipped_unsafe_count: usize,
}

/// Recognized local AI model weight / blob format (read-only analysis).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiModelFormat {
    Gguf,
    Safetensors,
    Onnx,
    Ckpt,
    PyTorchPt,
    PyTorchPth,
    OllamaBlob,
}

impl AiModelFormat {
    pub fn as_label(self) -> &'static str {
        match self {
            AiModelFormat::Gguf => "GGUF",
            AiModelFormat::Safetensors => "Safetensors",
            AiModelFormat::Onnx => "ONNX",
            AiModelFormat::Ckpt => "CKPT",
            AiModelFormat::PyTorchPt => "PT",
            AiModelFormat::PyTorchPth => "PTH",
            AiModelFormat::OllamaBlob => "Ollama Blob",
        }
    }
}

/// Strictly read-only descriptor of one local AI model weight file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiModelFileEntry {
    pub tool: AiToolKind,
    pub format: AiModelFormat,
    #[serde(serialize_with = "serialize_path_lossy")]
    pub path: PathBuf,
    pub size_bytes: u64,
}

/// Strictly read-only size rollup grouped by AI tool and root directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiModelGroupSummary {
    pub tool: AiToolKind,
    #[serde(serialize_with = "serialize_path_lossy")]
    pub root_dir: PathBuf,
    pub total_bytes: u64,
    pub file_count: usize,
}

/// Strictly read-only space report for local AI model weights, LoRAs, and embeddings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiModelSpaceReport {
    pub groups: Vec<AiModelGroupSummary>,
    pub bytes_by_format: BTreeMap<AiModelFormat, u64>,
    pub largest_files: Vec<AiModelFileEntry>,
    pub total_bytes: u64,
    pub total_files: usize,
}

const FORBIDDEN_AI_SUBPATH_SEGMENTS: &[&str] = &[
    "sessions",
    "local storage",
    "indexeddb",
    "webstorage",
    "plugins",
    "extensions",
    ".git",
    "node_modules",
];

fn is_forbidden_ai_subpath(path: &Path) -> bool {
    let norm = normalize_windows_like_path(&path.to_string_lossy()).to_ascii_lowercase();
    norm.split('\\')
        .any(|seg| FORBIDDEN_AI_SUBPATH_SEGMENTS.contains(&seg))
}

fn default_ai_cache_specs() -> Vec<(AiToolKind, &'static str, RiskTier, &'static str)> {
    let custom = |name: &str| AiToolKind::Custom(name.to_string());
    vec![
        // 1. Cursor
        (AiToolKind::Cursor, r"%APPDATA%\Cursor\Cache", RiskTier::Safe, "Cursor 网页与界面缓存，不影响项目与配置。"),
        (AiToolKind::Cursor, r"%APPDATA%\Cursor\CachedData", RiskTier::Safe, "Cursor 字节码与编译缓存。"),
        (AiToolKind::Cursor, r"%APPDATA%\Cursor\Code Cache", RiskTier::Safe, "Cursor 脚本代码缓存。"),
        (AiToolKind::Cursor, r"%APPDATA%\Cursor\GPUCache", RiskTier::Safe, "Cursor GPU 着色器缓存。"),
        (AiToolKind::Cursor, r"%APPDATA%\Cursor\DawnGraphiteCache", RiskTier::Safe, "Cursor 图形渲染缓存。"),
        (AiToolKind::Cursor, r"%APPDATA%\Cursor\DawnWebGPUCache", RiskTier::Safe, "Cursor WebGPU 渲染缓存。"),
        (AiToolKind::Cursor, r"%APPDATA%\Cursor\Crashpad\reports", RiskTier::Moderate, "Cursor 崩溃转储报告。"),
        (AiToolKind::Cursor, r"%APPDATA%\Cursor\logs", RiskTier::Moderate, "Cursor 运行日志，无故障排查需求时可清理。"),
        // 2. Windsurf
        (AiToolKind::Windsurf, r"%APPDATA%\Windsurf\Cache", RiskTier::Safe, "Windsurf 临时缓存。"),
        (AiToolKind::Windsurf, r"%APPDATA%\Windsurf\CachedData", RiskTier::Safe, "Windsurf 字节码缓存。"),
        (AiToolKind::Windsurf, r"%APPDATA%\Windsurf\Code Cache", RiskTier::Safe, "Windsurf 脚本代码缓存。"),
        (AiToolKind::Windsurf, r"%APPDATA%\Windsurf\GPUCache", RiskTier::Safe, "Windsurf GPU 缓存。"),
        (AiToolKind::Windsurf, r"%APPDATA%\Windsurf\DawnGraphiteCache", RiskTier::Safe, "Windsurf 图形渲染缓存。"),
        (AiToolKind::Windsurf, r"%APPDATA%\Windsurf\DawnWebGPUCache", RiskTier::Safe, "Windsurf WebGPU 缓存。"),
        (AiToolKind::Windsurf, r"%APPDATA%\Windsurf\Crashpad\reports", RiskTier::Moderate, "Windsurf 崩溃转储报告。"),
        (AiToolKind::Windsurf, r"%APPDATA%\Windsurf\logs", RiskTier::Moderate, "Windsurf 诊断日志。"),
        // 3. Trae / Trae CN
        (custom("Trae"), r"%APPDATA%\Trae\Cache", RiskTier::Safe, "Trae 临时缓存。"),
        (custom("Trae"), r"%APPDATA%\Trae\CachedData", RiskTier::Safe, "Trae 字节码缓存。"),
        (custom("Trae"), r"%APPDATA%\Trae\Code Cache", RiskTier::Safe, "Trae 脚本代码缓存。"),
        (custom("Trae"), r"%APPDATA%\Trae\GPUCache", RiskTier::Safe, "Trae GPU 缓存。"),
        (custom("Trae"), r"%APPDATA%\Trae\DawnGraphiteCache", RiskTier::Safe, "Trae 图形渲染缓存。"),
        (custom("Trae"), r"%APPDATA%\Trae\DawnWebGPUCache", RiskTier::Safe, "Trae WebGPU 缓存。"),
        (custom("Trae"), r"%APPDATA%\Trae\Crashpad\reports", RiskTier::Moderate, "Trae 崩溃转储报告。"),
        (custom("Trae"), r"%APPDATA%\Trae\logs", RiskTier::Moderate, "Trae 运行日志。"),
        (custom("Trae"), r"%APPDATA%\Trae CN\Cache", RiskTier::Safe, "Trae CN 临时缓存。"),
        (custom("Trae"), r"%APPDATA%\Trae CN\CachedData", RiskTier::Safe, "Trae CN 字节码缓存。"),
        (custom("Trae"), r"%APPDATA%\Trae CN\Code Cache", RiskTier::Safe, "Trae CN 脚本代码缓存。"),
        (custom("Trae"), r"%APPDATA%\Trae CN\GPUCache", RiskTier::Safe, "Trae CN GPU 缓存。"),
        (custom("Trae"), r"%APPDATA%\Trae CN\logs", RiskTier::Moderate, "Trae CN 运行日志。"),
        // 4. Antigravity
        (AiToolKind::Antigravity, r"%APPDATA%\Antigravity\Cache", RiskTier::Safe, "Antigravity 界面临时缓存。"),
        (AiToolKind::Antigravity, r"%APPDATA%\Antigravity\CachedData", RiskTier::Safe, "Antigravity 字节码缓存。"),
        (AiToolKind::Antigravity, r"%APPDATA%\Antigravity\Code Cache", RiskTier::Safe, "Antigravity 脚本代码缓存。"),
        (AiToolKind::Antigravity, r"%APPDATA%\Antigravity\GPUCache", RiskTier::Safe, "Antigravity GPU 缓存。"),
        (AiToolKind::Antigravity, r"%APPDATA%\Antigravity\DawnGraphiteCache", RiskTier::Safe, "Antigravity 图形渲染缓存。"),
        (AiToolKind::Antigravity, r"%APPDATA%\Antigravity\DawnWebGPUCache", RiskTier::Safe, "Antigravity WebGPU 缓存。"),
        (AiToolKind::Antigravity, r"%APPDATA%\Antigravity\Crashpad\reports", RiskTier::Moderate, "Antigravity 崩溃转储报告。"),
        (AiToolKind::Antigravity, r"%APPDATA%\Antigravity\logs", RiskTier::Moderate, "Antigravity 运行日志。"),
        // 5. Kiro
        (custom("Kiro"), r"%APPDATA%\Kiro\Cache", RiskTier::Safe, "Kiro 临时缓存。"),
        (custom("Kiro"), r"%APPDATA%\Kiro\CachedData", RiskTier::Safe, "Kiro 字节码缓存。"),
        (custom("Kiro"), r"%APPDATA%\Kiro\Code Cache", RiskTier::Safe, "Kiro 脚本代码缓存。"),
        (custom("Kiro"), r"%APPDATA%\Kiro\GPUCache", RiskTier::Safe, "Kiro GPU 缓存。"),
        (custom("Kiro"), r"%APPDATA%\Kiro\DawnGraphiteCache", RiskTier::Safe, "Kiro 图形渲染缓存。"),
        (custom("Kiro"), r"%APPDATA%\Kiro\DawnWebGPUCache", RiskTier::Safe, "Kiro WebGPU 缓存。"),
        (custom("Kiro"), r"%APPDATA%\Kiro\Crashpad\reports", RiskTier::Moderate, "Kiro 崩溃转储报告。"),
        (custom("Kiro"), r"%APPDATA%\Kiro\logs", RiskTier::Moderate, "Kiro 运行日志。"),
        // 6. Claude Desktop
        (AiToolKind::Claude, r"%APPDATA%\Claude\Cache", RiskTier::Safe, "Claude 客户端临时缓存。"),
        (AiToolKind::Claude, r"%APPDATA%\Claude\Code Cache", RiskTier::Safe, "Claude 客户端脚本缓存。"),
        (AiToolKind::Claude, r"%APPDATA%\Claude\GPUCache", RiskTier::Safe, "Claude 客户端 GPU 缓存。"),
        (AiToolKind::Claude, r"%APPDATA%\Claude\DawnGraphiteCache", RiskTier::Safe, "Claude 图形渲染缓存。"),
        (AiToolKind::Claude, r"%APPDATA%\Claude\DawnWebGPUCache", RiskTier::Safe, "Claude WebGPU 缓存。"),
        (AiToolKind::Claude, r"%APPDATA%\Claude\Crashpad\reports", RiskTier::Moderate, "Claude 崩溃转储报告。"),
        (AiToolKind::Claude, r"%APPDATA%\Claude\logs", RiskTier::Moderate, "Claude 客户端诊断日志。"),
        // 7. ChatGPT Desktop
        (custom("ChatGPT Desktop"), r"%APPDATA%\ChatGPT\Cache", RiskTier::Safe, "ChatGPT 桌面端临时缓存。"),
        (custom("ChatGPT Desktop"), r"%APPDATA%\ChatGPT\Code Cache", RiskTier::Safe, "ChatGPT 桌面端脚本缓存。"),
        (custom("ChatGPT Desktop"), r"%APPDATA%\ChatGPT\GPUCache", RiskTier::Safe, "ChatGPT 桌面端 GPU 缓存。"),
        (custom("ChatGPT Desktop"), r"%APPDATA%\ChatGPT\Crashpad\reports", RiskTier::Moderate, "ChatGPT 崩溃转储报告。"),
        (custom("ChatGPT Desktop"), r"%APPDATA%\ChatGPT\logs", RiskTier::Moderate, "ChatGPT 运行日志。"),
        (custom("ChatGPT Desktop"), r"%LOCALAPPDATA%\OpenAI\ChatGPT\cache", RiskTier::Safe, "ChatGPT 本地缓存。"),
        // 8. Cherry Studio
        (custom("Cherry Studio"), r"%APPDATA%\CherryStudio\Cache", RiskTier::Safe, "Cherry Studio 临时缓存。"),
        (custom("Cherry Studio"), r"%APPDATA%\CherryStudio\Code Cache", RiskTier::Safe, "Cherry Studio 脚本缓存。"),
        (custom("Cherry Studio"), r"%APPDATA%\CherryStudio\GPUCache", RiskTier::Safe, "Cherry Studio GPU 缓存。"),
        (custom("Cherry Studio"), r"%APPDATA%\CherryStudio\logs", RiskTier::Moderate, "Cherry Studio 运行日志。"),
        // 9. Chatbox
        (custom("Chatbox"), r"%APPDATA%\xyz.chatboxapp.app\Cache", RiskTier::Safe, "Chatbox 临时缓存。"),
        (custom("Chatbox"), r"%APPDATA%\xyz.chatboxapp.app\Code Cache", RiskTier::Safe, "Chatbox 脚本缓存。"),
        (custom("Chatbox"), r"%APPDATA%\xyz.chatboxapp.app\GPUCache", RiskTier::Safe, "Chatbox GPU 缓存。"),
        (custom("Chatbox"), r"%APPDATA%\xyz.chatboxapp.app\logs", RiskTier::Moderate, "Chatbox 运行日志。"),
        (custom("Chatbox"), r"%APPDATA%\chatbox\Cache", RiskTier::Safe, "Chatbox 临时缓存。"),
        (custom("Chatbox"), r"%APPDATA%\chatbox\GPUCache", RiskTier::Safe, "Chatbox GPU 缓存。"),
        (custom("Chatbox"), r"%APPDATA%\chatbox\logs", RiskTier::Moderate, "Chatbox 运行日志。"),
        // 10. Jan
        (custom("Jan"), r"%APPDATA%\Jan\Cache", RiskTier::Safe, "Jan 临时缓存。"),
        (custom("Jan"), r"%APPDATA%\Jan\Code Cache", RiskTier::Safe, "Jan 脚本缓存。"),
        (custom("Jan"), r"%APPDATA%\Jan\GPUCache", RiskTier::Safe, "Jan GPU 缓存。"),
        (custom("Jan"), r"%APPDATA%\Jan\logs", RiskTier::Moderate, "Jan 运行日志。"),
        (custom("Jan"), r"%USERPROFILE%\jan\logs", RiskTier::Moderate, "Jan 本地引擎日志。"),
        // 11. LM Studio
        (AiToolKind::LmStudio, r"%USERPROFILE%\.cache\lm-studio\tmp", RiskTier::Safe, "LM Studio 下载或运行临时目录。"),
        (AiToolKind::LmStudio, r"%APPDATA%\LM Studio\Cache", RiskTier::Safe, "LM Studio 界面缓存。"),
        (AiToolKind::LmStudio, r"%APPDATA%\LM Studio\Code Cache", RiskTier::Safe, "LM Studio 脚本缓存。"),
        (AiToolKind::LmStudio, r"%APPDATA%\LM Studio\GPUCache", RiskTier::Safe, "LM Studio GPU 缓存。"),
        (AiToolKind::LmStudio, r"%APPDATA%\LM Studio\logs", RiskTier::Moderate, "LM Studio 运行日志。"),
        // 12. Ollama
        (AiToolKind::Ollama, r"%LOCALAPPDATA%\Ollama\tmp", RiskTier::Safe, "Ollama 临时暂存文件。"),
        (AiToolKind::Ollama, r"%LOCALAPPDATA%\Ollama\logs", RiskTier::Moderate, "Ollama 服务日志。"),
        // 13. Zed
        (custom("Zed"), r"%LOCALAPPDATA%\Zed\cache", RiskTier::Safe, "Zed 编辑器临时缓存。"),
        (custom("Zed"), r"%LOCALAPPDATA%\Zed\logs", RiskTier::Moderate, "Zed 编辑器运行日志。"),
        // 14. Continue
        (custom("Continue"), r"%USERPROFILE%\.continue\index\cache", RiskTier::Safe, "Continue 本地索引缓存。"),
        (custom("Continue"), r"%USERPROFILE%\.continue\logs", RiskTier::Moderate, "Continue 运行日志。"),
        // 15. Cline
        (custom("Cline"), r"%APPDATA%\Code\User\globalStorage\saoudrizwan.claude-dev\cache", RiskTier::Safe, "Cline 扩展临时缓存。"),
        (custom("Cline"), r"%APPDATA%\Code\User\globalStorage\saoudrizwan.claude-dev\logs", RiskTier::Moderate, "Cline 扩展运行日志。"),
        // 16. Roo Code
        (custom("Roo Code"), r"%APPDATA%\Code\User\globalStorage\rooveterinaryinc.roo-cline\cache", RiskTier::Safe, "Roo Code 扩展临时缓存。"),
        (custom("Roo Code"), r"%APPDATA%\Code\User\globalStorage\rooveterinaryinc.roo-cline\logs", RiskTier::Moderate, "Roo Code 扩展运行日志。"),
        // 17. ComfyUI Desktop
        (custom("ComfyUI Desktop"), r"%APPDATA%\ComfyUI\Cache", RiskTier::Safe, "ComfyUI Desktop 界面缓存。"),
        (custom("ComfyUI Desktop"), r"%APPDATA%\ComfyUI\Code Cache", RiskTier::Safe, "ComfyUI Desktop 脚本缓存。"),
        (custom("ComfyUI Desktop"), r"%APPDATA%\ComfyUI\GPUCache", RiskTier::Safe, "ComfyUI Desktop GPU 缓存。"),
        (custom("ComfyUI Desktop"), r"%APPDATA%\ComfyUI\logs", RiskTier::Moderate, "ComfyUI Desktop 运行日志。"),
        // 18. Claude Code
        (custom("Claude Code"), r"%USERPROFILE%\.claude\debug", RiskTier::Moderate, "Claude Code 调试日志。"),
        (custom("Claude Code"), r"%USERPROFILE%\.claude\logs", RiskTier::Moderate, "Claude Code 运行日志。"),
        (custom("Claude Code"), r"%LOCALAPPDATA%\claude-cli-nodejs\Cache", RiskTier::Safe, "Claude Code CLI 临时缓存。"),
        // 19. Codex CLI
        (AiToolKind::Codex, r"%LOCALAPPDATA%\OpenAI\Codex\cache", RiskTier::Safe, "Codex 本地临时缓存。"),
        (AiToolKind::Codex, r"%USERPROFILE%\.codex\log", RiskTier::Moderate, "Codex 运行日志。"),
        (AiToolKind::Codex, r"%USERPROFILE%\.codex\tmp", RiskTier::Safe, "Codex 临时暂存文件。"),
        // 20. Gemini CLI
        (custom("Gemini CLI"), r"%USERPROFILE%\.gemini\tmp", RiskTier::Safe, "Gemini CLI 临时文件。"),
        (custom("Gemini CLI"), r"%LOCALAPPDATA%\gemini-cli\cache", RiskTier::Safe, "Gemini CLI 缓存。"),
        // 21. GitHub Copilot CLI
        (custom("GitHub Copilot CLI"), r"%LOCALAPPDATA%\github-copilot\logs", RiskTier::Moderate, "GitHub Copilot CLI 运行日志。"),
        (custom("GitHub Copilot CLI"), r"%USERPROFILE%\.copilot\logs", RiskTier::Moderate, "GitHub Copilot 运行日志。"),
        // 22. OpenCode
        (custom("OpenCode"), r"%LOCALAPPDATA%\opencode\cache", RiskTier::Safe, "OpenCode 本地临时缓存。"),
        (custom("OpenCode"), r"%LOCALAPPDATA%\opencode\log", RiskTier::Moderate, "OpenCode 运行日志。"),
        (custom("OpenCode"), r"%USERPROFILE%\.cache\opencode", RiskTier::Safe, "OpenCode 通用缓存。"),
        // 23. Aider
        (custom("Aider"), r"%USERPROFILE%\.aider.cache", RiskTier::Safe, "Aider 临时缓存。"),
        (custom("Aider"), r"%LOCALAPPDATA%\aider\cache", RiskTier::Safe, "Aider 本地缓存。"),
        // 24. Poe
        (custom("Poe"), r"%APPDATA%\Poe\Cache", RiskTier::Safe, "Poe 客户端临时缓存。"),
        (custom("Poe"), r"%APPDATA%\Poe\Code Cache", RiskTier::Safe, "Poe 客户端脚本缓存。"),
        (custom("Poe"), r"%APPDATA%\Poe\GPUCache", RiskTier::Safe, "Poe 客户端 GPU 缓存。"),
        (custom("Poe"), r"%APPDATA%\Poe\logs", RiskTier::Moderate, "Poe 客户端运行日志。"),
        // 25. Perplexity
        (custom("Perplexity"), r"%APPDATA%\Perplexity\Cache", RiskTier::Safe, "Perplexity 客户端临时缓存。"),
        (custom("Perplexity"), r"%APPDATA%\Perplexity\Code Cache", RiskTier::Safe, "Perplexity 客户端脚本缓存。"),
        (custom("Perplexity"), r"%APPDATA%\Perplexity\GPUCache", RiskTier::Safe, "Perplexity 客户端 GPU 缓存。"),
        (custom("Perplexity"), r"%APPDATA%\Perplexity\logs", RiskTier::Moderate, "Perplexity 客户端运行日志。"),
        // 26. Hugging Face
        (AiToolKind::HuggingFace, r"%USERPROFILE%\.cache\huggingface\hub", RiskTier::Caution, "可能含模型或数据集缓存，清理后需重新下载，请看清再清。"),
        // 27. PyTorch
        (AiToolKind::PyTorch, r"%USERPROFILE%\.cache\torch", RiskTier::Caution, "可能含预训练权重缓存，清理后需重新下载，请看清再清。"),
    ]
}

fn default_ai_model_root_specs() -> Vec<(AiToolKind, &'static str)> {
    let comfy = || AiToolKind::Custom("ComfyUI".to_string());
    vec![
        (AiToolKind::Ollama, r"%USERPROFILE%\.ollama\models"),
        (AiToolKind::LmStudio, r"%USERPROFILE%\.lmstudio\models"),
        (AiToolKind::LmStudio, r"%USERPROFILE%\.cache\lm-studio\models"),
        (AiToolKind::HuggingFace, r"%USERPROFILE%\.cache\huggingface\hub"),
        (AiToolKind::PyTorch, r"%USERPROFILE%\.cache\torch"),
        (comfy(), r"%USERPROFILE%\Documents\ComfyUI\models"),
        (comfy(), r"%USERPROFILE%\ComfyUI\models"),
        (comfy(), r"%APPDATA%\ComfyUI\models"),
        (comfy(), r"%LOCALAPPDATA%\ComfyUI\models"),
        (
            comfy(),
            r"%LOCALAPPDATA%\Programs\@comfyorgcomfyui-electron\resources\ComfyUI\models",
        ),
    ]
}

/// Scans cleanable AI client caches and logs while strictly enforcing `RiskTier` guards.
pub fn scan_ai_caches(
    env: &dyn EnvProvider,
    options: &AiStorageScanOptions,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<AiCacheReport> {
    cancel.check()?;
    let safety = SafetyContext::from_env(env);
    let mut targets: Vec<(AiToolKind, PathBuf, RiskTier, String)> = Vec::new();
    for (tool, raw_path, tier, note) in default_ai_cache_specs() {
        if let Ok(expanded) = safety.expand_env_path(raw_path) {
            targets.push((tool, expanded, tier, note.to_string()));
        }
    }
    targets.extend(options.extra_cache_targets.clone());

    let mut entries = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let mut total_bytes = 0u64;
    let mut safe_bytes = 0u64;
    let mut moderate_bytes = 0u64;
    let mut caution_bytes = 0u64;
    let mut skipped_unsafe_count = 0usize;
    let mut processed = 0u64;

    for (tool, dir, tier, note) in targets {
        cancel.check()?;
        if !dir.exists() {
            continue;
        }
        if has_disallowed_reparse_in_ancestor_chain(&dir).unwrap_or(true)
            || safety.validate_deletable_target(&dir).is_err()
        {
            skipped_unsafe_count += 1;
            continue;
        }

        let walker = WalkDir::new(&dir)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    true
                } else if e.file_type().is_dir() || e.file_type().is_symlink() {
                    !is_disallowed_reparse_point(e.path()).unwrap_or(true)
                } else {
                    true
                }
            });
        for entry_res in walker {
            cancel.check()?;
            let Ok(entry) = entry_res else {
                continue;
            };
            if entry.file_type().is_symlink() {
                skipped_unsafe_count += 1;
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path().to_path_buf();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if is_cloud_or_disallowed_reparse_file(&path, meta.file_attributes()) {
                    skipped_unsafe_count += 1;
                    continue;
                }
            }
            if is_forbidden_ai_subpath(&path)
                || is_protected_chat_database(&path)
                || safety.validate_deletable_target(&path).is_err()
            {
                skipped_unsafe_count += 1;
                continue;
            }
            let dedup_key =
                normalize_windows_like_path(&path.to_string_lossy()).to_ascii_lowercase();
            if !seen_paths.insert(dedup_key) {
                continue;
            }
            let size_bytes = meta.len();
            processed += 1;
            total_bytes += size_bytes;
            match tier {
                RiskTier::Safe => safe_bytes += size_bytes,
                RiskTier::Moderate => moderate_bytes += size_bytes,
                RiskTier::Caution => caution_bytes += size_bytes,
            }
            entries.push(AiCacheEntry {
                tool: tool.clone(),
                path,
                size_bytes,
                risk_tier: tier,
                default_selected: tier.default_selected(),
                allow_select_all: tier.allow_select_all(),
                risk_note: note.clone(),
            });

            if processed.is_multiple_of(64) {
                reporter.report(ProgressEvent {
                    stage: ProgressStage::AiStorageScan,
                    processed_items: processed,
                    estimated_total_items: None,
                    scanned_bytes: total_bytes,
                    current_path_summary: Some(tool.display_name().to_string()),
                });
            }
        }
    }

    entries.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes).then_with(|| a.path.cmp(&b.path)));

    Ok(AiCacheReport {
        entries,
        total_bytes,
        safe_bytes,
        moderate_bytes,
        caution_bytes,
        skipped_unsafe_count,
    })
}

/// Pure read-only analyzer aggregating local AI model weights, LoRAs, embeddings, and Ollama blobs.
pub fn analyze_ai_model_space(
    env: &dyn EnvProvider,
    options: &AiStorageScanOptions,
    cancel: &CancelToken,
    reporter: &dyn ProgressReporter,
) -> CoreResult<AiModelSpaceReport> {
    cancel.check()?;
    let mut roots: Vec<(AiToolKind, PathBuf)> = Vec::new();
    for (tool, raw) in default_ai_model_root_specs() {
        if let Ok(expanded) = expand_env_path_with(raw, env) {
            roots.push((tool, expanded));
        }
    }
    if let Some(docs) = env.documents_folder() {
        roots.push((
            AiToolKind::Custom("ComfyUI".to_string()),
            docs.join("ComfyUI").join("models"),
        ));
    }
    if let Some(ollama_models) = env.get_var("OLLAMA_MODELS") {
        let trimmed = ollama_models.trim();
        if !trimmed.is_empty() {
            roots.push((
                AiToolKind::Ollama,
                PathBuf::from(normalize_windows_like_path(trimmed)),
            ));
        }
    }
    roots.extend(options.extra_model_roots.clone());

    let mut groups = Vec::new();
    let mut bytes_by_format: BTreeMap<AiModelFormat, u64> = BTreeMap::new();
    let mut all_files = Vec::new();
    let mut seen_roots: HashSet<String> = HashSet::new();
    let mut seen_files: HashSet<String> = HashSet::new();
    let mut total_bytes = 0u64;
    let mut total_files = 0usize;

    for (tool, root_dir) in roots {
        cancel.check()?;
        let root_key = normalize_windows_like_path(&root_dir.to_string_lossy()).to_ascii_lowercase();
        let root_canon_key = std::fs::canonicalize(&root_dir)
            .map(|p| normalize_windows_like_path(&p.to_string_lossy()).to_ascii_lowercase())
            .ok();
        let is_dup_root = seen_roots.contains(&root_key)
            || root_canon_key
                .as_ref()
                .is_some_and(|ck| seen_roots.contains(ck));
        if is_dup_root {
            continue;
        }
        seen_roots.insert(root_key);
        if let Some(ck) = root_canon_key {
            seen_roots.insert(ck);
        }
        if !root_dir.exists() || has_disallowed_reparse_in_ancestor_chain(&root_dir).unwrap_or(true)
        {
            continue;
        }
        let mut group_bytes = 0u64;
        let mut group_files = 0usize;

        let walker = WalkDir::new(&root_dir)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    true
                } else if e.file_type().is_dir() || e.file_type().is_symlink() {
                    !is_disallowed_reparse_point(e.path()).unwrap_or(true)
                } else {
                    true
                }
            });
        for entry_res in walker {
            cancel.check()?;
            let Ok(entry) = entry_res else {
                continue;
            };
            if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if is_cloud_or_disallowed_reparse_file(path, meta.file_attributes()) {
                    continue;
                }
            }
            let Some(format) = detect_model_format(path) else {
                continue;
            };
            let file_key =
                normalize_windows_like_path(&path.to_string_lossy()).to_ascii_lowercase();
            if !seen_files.insert(file_key) {
                continue;
            }
            let size_bytes = meta.len();
            group_bytes += size_bytes;
            group_files += 1;
            total_bytes += size_bytes;
            total_files += 1;
            *bytes_by_format.entry(format).or_insert(0) += size_bytes;
            all_files.push(AiModelFileEntry {
                tool: tool.clone(),
                format,
                path: path.to_path_buf(),
                size_bytes,
            });
        }

        if group_files > 0 {
            groups.push(AiModelGroupSummary {
                tool: tool.clone(),
                root_dir,
                total_bytes: group_bytes,
                file_count: group_files,
            });
        }

        reporter.report(ProgressEvent {
            stage: ProgressStage::AiStorageScan,
            processed_items: total_files as u64,
            estimated_total_items: None,
            scanned_bytes: total_bytes,
            current_path_summary: Some(tool.display_name().to_string()),
        });
    }

    groups.sort_by_key(|a| std::cmp::Reverse(a.total_bytes));
    all_files.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes).then_with(|| a.path.cmp(&b.path)));
    let limit = if options.top_model_files == 0 {
        50
    } else {
        options.top_model_files
    };
    all_files.truncate(limit);

    Ok(AiModelSpaceReport {
        groups,
        bytes_by_format,
        largest_files: all_files,
        total_bytes,
        total_files,
    })
}

/// Identifies local AI model weight files by extension or Ollama `models/blobs` layout.
pub fn detect_model_format(path: &Path) -> Option<AiModelFormat> {
    let lower = path.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    if lower.ends_with(".gguf") {
        return Some(AiModelFormat::Gguf);
    }
    if lower.ends_with(".safetensors") || lower.ends_with(".sft") {
        return Some(AiModelFormat::Safetensors);
    }
    if lower.ends_with(".onnx") {
        return Some(AiModelFormat::Onnx);
    }
    if lower.ends_with(".ckpt") {
        return Some(AiModelFormat::Ckpt);
    }
    if lower.ends_with(".pt") {
        return Some(AiModelFormat::PyTorchPt);
    }
    if lower.ends_with(".pth") {
        return Some(AiModelFormat::PyTorchPth);
    }
    if lower.contains("\\models\\blobs\\") || lower.contains("\\blobs\\sha256-") {
        return Some(AiModelFormat::OllamaBlob);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::NoopProgressReporter;
    use crate::safety::MapEnvProvider;
    use std::fs;

    #[test]
    fn scans_ai_caches_with_risk_tier_guards_and_analyzes_models_read_only() {
        let dir = tempfile::tempdir().unwrap();
        let cache_safe = dir.path().join("cursor_cache");
        let cache_caution = dir.path().join("hf_cache");
        let lm_models = dir.path().join("lm_models");
        let ollama_blobs = dir.path().join("ollama").join("models").join("blobs");
        for d in [&cache_safe, &cache_caution, &lm_models, &ollama_blobs] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(cache_safe.join("item.bin"), vec![1u8; 100]).unwrap();
        fs::write(cache_caution.join("weights.safetensors"), vec![2u8; 500]).unwrap();
        fs::write(lm_models.join("demo.gguf"), vec![3u8; 1024]).unwrap();
        fs::write(ollama_blobs.join("sha256-abcdef"), vec![4u8; 2048]).unwrap();

        let env = MapEnvProvider::new();
        let options = AiStorageScanOptions {
            extra_cache_targets: vec![
                (
                    AiToolKind::Cursor,
                    cache_safe,
                    RiskTier::Safe,
                    "safe cache".to_string(),
                ),
                (
                    AiToolKind::HuggingFace,
                    cache_caution.clone(),
                    RiskTier::Caution,
                    "caution weights".to_string(),
                ),
            ],
            extra_model_roots: vec![
                (AiToolKind::LmStudio, lm_models),
                (AiToolKind::Ollama, dir.path().join("ollama")),
                (AiToolKind::HuggingFace, cache_caution),
            ],
            top_model_files: 10,
        };

        let cache_report =
            scan_ai_caches(&env, &options, &CancelToken::new(), &NoopProgressReporter).unwrap();
        assert_eq!(cache_report.safe_bytes, 100);
        assert_eq!(cache_report.caution_bytes, 500);
        let caution_item = cache_report
            .entries
            .iter()
            .find(|e| e.risk_tier == RiskTier::Caution)
            .unwrap();
        assert!(!caution_item.default_selected);
        assert!(!caution_item.allow_select_all);

        let model_report =
            analyze_ai_model_space(&env, &options, &CancelToken::new(), &NoopProgressReporter)
                .unwrap();
        assert_eq!(model_report.total_files, 3);
        assert_eq!(model_report.total_bytes, 3572);
        assert_eq!(model_report.bytes_by_format.get(&AiModelFormat::Gguf), Some(&1024));
        assert_eq!(
            model_report.bytes_by_format.get(&AiModelFormat::OllamaBlob),
            Some(&2048)
        );
        assert_eq!(
            model_report
                .bytes_by_format
                .get(&AiModelFormat::Safetensors),
            Some(&500)
        );
    }

    #[test]
    fn precancelled_ai_scans_return_cancelled() {
        let cancel = CancelToken::new();
        cancel.cancel();
        let env = MapEnvProvider::new();
        let opts = AiStorageScanOptions::default();
        assert!(matches!(
            scan_ai_caches(&env, &opts, &cancel, &NoopProgressReporter),
            Err(crate::error::CoreError::Cancelled)
        ));
        assert!(matches!(
            analyze_ai_model_space(&env, &opts, &cancel, &NoopProgressReporter),
            Err(crate::error::CoreError::Cancelled)
        ));
    }

    #[test]
    fn covers_25_plus_ai_tools_and_never_touches_forbidden_subpaths_or_weights() {
        let specs = default_ai_cache_specs();
        let distinct_tools: HashSet<String> = specs
            .iter()
            .map(|(tool, _, _, _)| tool.display_name().to_string())
            .collect();
        assert!(
            distinct_tools.len() >= 25,
            "expected >= 25 AI tools, got {}",
            distinct_tools.len()
        );

        for (_, raw_path, _, _) in &specs {
            let low = raw_path.to_ascii_lowercase();
            for forbidden in [
                "sessions",
                "local storage",
                "indexeddb",
                "webstorage",
                "plugins",
                "extensions",
                ".git",
                "node_modules",
                "\\models",
            ] {
                assert!(
                    !low.contains(forbidden),
                    "AI cache spec {raw_path} must not reference forbidden segment {forbidden}"
                );
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("ai_app");
        let ok_cache = root.join("Cache");
        let plugins = ok_cache.join("plugins");
        let local_storage = ok_cache.join("Local Storage");
        let sessions = ok_cache.join("sessions");
        let node_modules = ok_cache.join("node_modules");
        let models = ok_cache.join("models");
        for d in [&ok_cache, &plugins, &local_storage, &sessions, &node_modules, &models] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(ok_cache.join("ui.cache"), b"ok").unwrap();
        fs::write(plugins.join("ext.js"), b"keep").unwrap();
        fs::write(local_storage.join("state.bin"), b"keep").unwrap();
        fs::write(sessions.join("chat.json"), b"keep").unwrap();
        fs::write(node_modules.join("pkg.js"), b"keep").unwrap();
        fs::write(models.join("weights.safetensors"), b"keep").unwrap();
        fs::write(ok_cache.join("local.gguf"), b"keep").unwrap();

        let opts = AiStorageScanOptions {
            extra_cache_targets: vec![(
                AiToolKind::Custom("Trae".to_string()),
                ok_cache,
                RiskTier::Safe,
                "safe".to_string(),
            )],
            extra_model_roots: Vec::new(),
            top_model_files: 10,
        };
        let rep = scan_ai_caches(
            &MapEnvProvider::new(),
            &opts,
            &CancelToken::new(),
            &NoopProgressReporter,
        )
        .unwrap();
        assert_eq!(rep.entries.len(), 1);
        assert!(rep.entries[0].path.ends_with("ui.cache"));
    }

    #[test]
    fn recognizes_comfyui_model_dirs_read_only_and_never_marks_them_cleanable() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        let ckpt = profile
            .join("Documents")
            .join("ComfyUI")
            .join("models")
            .join("checkpoints")
            .join("sdxl.safetensors");
        let vae = profile
            .join("Documents")
            .join("ComfyUI")
            .join("models")
            .join("vae")
            .join("ae.sft");
        for f in [&ckpt, &vae] {
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, vec![7u8; 256]).unwrap();
        }

        let mut env = MapEnvProvider::new();
        env.insert("USERPROFILE", profile.to_string_lossy().into_owned())
            .set_documents_folder(profile.join("Documents"));
        let opts = AiStorageScanOptions::default();

        let models =
            analyze_ai_model_space(&env, &opts, &CancelToken::new(), &NoopProgressReporter)
                .unwrap();
        assert_eq!(models.total_files, 2);
        assert_eq!(models.total_bytes, 512);
        assert_eq!(
            models.bytes_by_format.get(&AiModelFormat::Safetensors),
            Some(&512)
        );
        assert!(models
            .groups
            .iter()
            .any(|g| g.tool == AiToolKind::Custom("ComfyUI".to_string())));

        let caches =
            scan_ai_caches(&env, &opts, &CancelToken::new(), &NoopProgressReporter).unwrap();
        assert!(caches.entries.is_empty());
    }
}
