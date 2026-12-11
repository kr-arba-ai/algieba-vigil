//! Module contracts. Modules only see each other through these traits and
//! the bus, never through each other's structs, so any optional module can
//! be compiled out (Cargo feature) or switched off (`[modules]` in vigil.toml).
//!
//! Async methods return a boxed future so the traits stay object safe and
//! the server can hold `Box<dyn Analyzer>` chosen at runtime.

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};

use crate::Result;
use crate::Timestamp;
use crate::alert::Alert;
use crate::command::{CommandOutcome, ResponseCommand};
use crate::ids::EventId;
use crate::log::LogRecord;
use crate::raw::{RawLog, SourceKind};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Every module the product knows. Core modules cannot be switched off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleId {
    Collect,
    Normalize,
    Store,
    Detect,
    Ai,
    Prompt,
    Loupe,
    Scout,
    Soar,
    Aegis,
    Vuln,
    Notify,
}

impl ModuleId {
    pub fn is_core(self) -> bool {
        matches!(self, Self::Collect | Self::Normalize | Self::Store | Self::Detect)
    }

    /// Modules that must be on for this one to start.
    pub fn depends_on(self) -> &'static [ModuleId] {
        match self {
            Self::Normalize => &[Self::Collect],
            Self::Store => &[Self::Normalize],
            Self::Detect => &[Self::Store],
            // Raw logs never leave the server without pseudonymization.
            Self::Ai => &[Self::Prompt],
            Self::Loupe | Self::Scout => &[Self::Ai],
            _ => &[],
        }
    }
}

/// Agent side: reads one kind of log from the host.
pub trait Source: Send {
    fn kind(&self) -> SourceKind;
    /// Waits for and returns the next batch. Empty batch means "nothing yet".
    fn next_batch(&mut self) -> BoxFuture<'_, Result<Vec<RawLog>>>;
}

/// Server side: turns one raw line into a normalized record.
pub trait Parser: Send + Sync {
    fn kind(&self) -> SourceKind;
    fn parse(&self, raw: &RawLog) -> Result<LogRecord>;
}

/// Matches logs against rules. Stateful because threshold and sequence rules
/// keep sliding windows in memory.
pub trait Detector: Send {
    fn name(&self) -> &str;
    fn observe(&mut self, log: &LogRecord) -> Vec<Alert>;
    /// Called periodically so windows can expire without new logs arriving.
    fn tick(&mut self, _now: Timestamp) -> Vec<Alert> {
        Vec::new()
    }
}

/// Adds context to an alert before analysts or playbooks see it
/// (CVE data, threat intel, asset tags).
pub trait Enricher: Send + Sync {
    fn name(&self) -> &str;
    fn enrich<'a>(&'a self, alert: &'a mut Alert) -> BoxFuture<'a, Result<()>>;
}

/// Prompt module: replaces IPs, accounts and host names with stable
/// placeholders (`IP_1`, `USER_1`) before anything goes to Claude.
pub trait Redactor: Send + Sync {
    fn redact(&self, text: &str) -> Redacted;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Redacted {
    pub text: String,
    /// Original -> placeholder. Stays on the server; shown in the audit tab.
    pub mappings: Vec<(String, String)>,
}

/// AI analysis. Only called when a user presses a button or a scheduled
/// monitoring job the user created runs. Never automatic.
pub trait Analyzer: Send + Sync {
    fn analyze(&self, req: AnalysisRequest) -> BoxFuture<'_, Result<AnalysisResult>>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisRequest {
    pub kind: AnalysisKind,
    pub tier: ModelTier,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<EventId>,
    /// Already redacted by a [`Redactor`].
    pub context: String,
    pub max_output_tokens: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisKind {
    /// "AI로 분석하기" on one event.
    EventVerdict,
    /// Loupe over a time range, one window at a time.
    LoupeWindow,
    /// Scout hunting run.
    ScoutHunt,
    /// Narrative summary for a period report.
    ReportSummary,
}

/// Fast for screening (Haiku), deep for judgement (Sonnet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    Fast,
    Deep,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub techniques: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_steps: Vec<String>,
    pub model: String,
    pub input_tokens: u32,
    pub output_tokens: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Malicious,
    Suspicious,
    Benign,
}

/// Agent side: executes one kind of response command.
pub trait Action: Send + Sync {
    /// True if this action can run the command on this OS.
    fn supports(&self, cmd: &ResponseCommand) -> bool;
    fn execute<'a>(&'a self, cmd: &'a ResponseCommand) -> BoxFuture<'a, Result<CommandOutcome>>;
}
