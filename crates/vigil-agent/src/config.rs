//! `agent.toml`. One file per host, usually /etc/vigil/agent.toml.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use vigil_common::raw::SourceKind;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Overrides the OS host name in every log.
    pub hostname: Option<String>,
    /// Offsets and the agent id live here. Must survive reboots.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,
    pub server: ServerConfig,
    #[serde(default)]
    pub batch: BatchConfig,
    #[serde(default)]
    pub spool: SpoolConfig,
    #[serde(default)]
    pub response: ResponseConfig,
    #[serde(default)]
    pub inventory: InventoryConfig,
    #[serde(rename = "source")]
    pub sources: Vec<SourceConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Base URL, e.g. `https://vigil.example.internal:8443`.
    pub url: String,
    /// CA that signed the server certificate.
    pub ca_cert: Option<PathBuf>,
    /// This agent's client certificate and key (PEM) for mTLS.
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    /// Allows `http://` for local development. Never in production.
    #[serde(default)]
    pub insecure_dev: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchConfig {
    pub max_lines: usize,
    pub max_wait_ms: u64,
}

impl Default for BatchConfig {
    fn default() -> Self {
        Self { max_lines: 500, max_wait_ms: 2_000 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpoolConfig {
    /// Where unsent batches wait while the server is down.
    pub dir: Option<PathBuf>,
    /// Oldest batches are dropped (with a warning) past this size.
    pub max_mb: u64,
    pub retry_secs: u64,
}

impl Default for SpoolConfig {
    fn default() -> Self {
        Self { dir: None, max_mb: 512, retry_secs: 10 }
    }
}

/// `[response]`: run SOAR commands (IP block/unblock) the server hands out
/// after an analyst approved them. Off unless turned on here.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Addresses this host never blocks, whatever the server says
    /// (`a.b.c.d` or `a.b.c.d/n`). The server's own address is always kept.
    #[serde(default)]
    pub never_block: Vec<String>,
    /// Longest block accepted, in seconds.
    #[serde(default = "default_max_block")]
    pub max_block_secs: u64,
}

fn default_max_block() -> u64 {
    86_400
}

impl Default for ResponseConfig {
    fn default() -> Self {
        Self { enabled: false, never_block: Vec::new(), max_block_secs: default_max_block() }
    }
}

/// `[inventory]`: report installed packages (dpkg) every 6 hours for the
/// 취약점 module. On by default; hosts without dpkg report nothing.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

impl Default for InventoryConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceConfig {
    /// What the lines are, so the server picks the right parser.
    pub kind: SourceKind,
    /// File to follow (file kinds). Rotation (rename or truncate) is handled.
    pub path: Option<PathBuf>,
    /// Event log channel, e.g. `Security` (`windows_event_log` only).
    pub channel: Option<String>,
    /// Only these event ids (`windows_event_log` only). Empty = all.
    #[serde(default)]
    pub event_ids: Vec<u32>,
    /// Read the existing content on first start instead of only new lines.
    #[serde(default)]
    pub from_beginning: bool,
}

fn default_state_dir() -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(r"C:\ProgramData\Vigil\state")
    } else {
        PathBuf::from("/var/lib/vigil-agent")
    }
}

impl AgentConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading {}", path.display()))?;
        let cfg: Self = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if self.sources.is_empty() {
            bail!("at least one [[source]] is required");
        }
        let url = self.server.url.as_str();
        if url.starts_with("http://") && !self.server.insecure_dev {
            bail!("server.url is plain http; use https, or set insecure_dev = true for local testing");
        }
        let mtls = (self.server.client_cert.is_some(), self.server.client_key.is_some());
        if mtls.0 != mtls.1 {
            bail!("server.client_cert and server.client_key must be set together");
        }
        for (i, src) in self.sources.iter().enumerate() {
            let n = i + 1;
            match src.kind {
                SourceKind::WindowsEventLog => {
                    if src.channel.is_none() {
                        bail!("source #{n}: windows_event_log needs `channel` (e.g. \"Security\")");
                    }
                }
                SourceKind::Syslog => bail!("source #{n}: syslog is received by the server, not read by the agent"),
                _ => {
                    if src.path.is_none() {
                        bail!("source #{n}: {:?} needs `path`", src.kind);
                    }
                }
            }
        }
        for n in &self.response.never_block {
            vigil_soar::guard::Cidr::parse(n).map_err(|e| anyhow::anyhow!("response.never_block: {e}"))?;
        }
        if self.batch.max_lines == 0 {
            bail!("batch.max_lines must be at least 1");
        }
        Ok(())
    }

    pub fn spool_dir(&self) -> PathBuf {
        self.spool.dir.clone().unwrap_or_else(|| self.state_dir.join("spool"))
    }
}
