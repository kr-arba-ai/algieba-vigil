//! `vigil.toml`. Core sections are required; optional modules default to off
//! except where noted, and `ai_mode` is always manual unless changed.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::module::ModuleId;
use crate::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VigilConfig {
    pub server: ServerConfig,
    pub storage: StorageConfig,
    #[serde(default)]
    pub modules: ModulesConfig,
    #[serde(default)]
    pub detect: DetectConfig,
    #[serde(default)]
    pub ai: AiConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// e.g. `0.0.0.0:8443`.
    pub listen: String,
    /// CA that signs agent client certificates (mTLS).
    pub agent_ca: PathBuf,
    pub tls_cert: PathBuf,
    pub tls_key: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub clickhouse_url: String,
    #[serde(default = "default_ch_db")]
    pub clickhouse_database: String,
    pub postgres_url: String,
    /// Days to keep logs in ClickHouse (TTL). Alerts and events are kept.
    #[serde(default = "default_retention")]
    pub log_retention_days: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModulesConfig {
    pub ai: bool,
    pub ai_mode: AiMode,
    pub prompt: bool,
    pub loupe: bool,
    pub scout: bool,
    pub soar: bool,
    pub aegis: bool,
    pub vuln: bool,
    pub notify: bool,
}

impl Default for ModulesConfig {
    fn default() -> Self {
        Self {
            ai: false,
            ai_mode: AiMode::Manual,
            // On by default so that turning AI on is never unsafe.
            prompt: true,
            loupe: false,
            scout: false,
            soar: false,
            aegis: false,
            vuln: false,
            notify: false,
        }
    }
}

impl ModulesConfig {
    pub fn is_enabled(&self, id: ModuleId) -> bool {
        match id {
            ModuleId::Collect | ModuleId::Normalize | ModuleId::Store | ModuleId::Detect => true,
            ModuleId::Ai => self.ai,
            ModuleId::Prompt => self.prompt,
            ModuleId::Loupe => self.loupe,
            ModuleId::Scout => self.scout,
            ModuleId::Soar => self.soar,
            ModuleId::Aegis => self.aegis,
            ModuleId::Vuln => self.vuln,
            ModuleId::Notify => self.notify,
        }
    }
}

/// How AI is triggered. Only `Manual` exists today: buttons and user-made
/// schedules. The enum leaves room without changing the config format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiMode {
    #[default]
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectConfig {
    pub rules_dir: PathBuf,
    /// Alerts with the same group key within this window join one event.
    pub group_window_secs: u64,
}

impl Default for DetectConfig {
    fn default() -> Self {
        Self { rules_dir: PathBuf::from("rules"), group_window_secs: 30 * 60 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiConfig {
    /// Name of the environment variable holding the key. The key itself
    /// never goes in the file.
    pub api_key_env: String,
    pub deep_model: String,
    pub fast_model: String,
    /// Hard stop for all AI calls per day, scheduled jobs included.
    pub daily_token_cap: u64,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            api_key_env: "ANTHROPIC_API_KEY".into(),
            deep_model: "claude-sonnet-5-5".into(),
            fast_model: "claude-haiku-5-5".into(),
            daily_token_cap: 2_000_000,
        }
    }
}

fn default_ch_db() -> String {
    "vigil".into()
}

fn default_retention() -> u16 {
    30
}

impl VigilConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Rejects module combinations that cannot work, with a message the
    /// module settings screen can show as is.
    pub fn validate(&self) -> Result<()> {
        let all = [
            ModuleId::Ai,
            ModuleId::Prompt,
            ModuleId::Loupe,
            ModuleId::Scout,
            ModuleId::Soar,
            ModuleId::Aegis,
            ModuleId::Vuln,
            ModuleId::Notify,
        ];
        for id in all {
            if !self.modules.is_enabled(id) {
                continue;
            }
            for dep in id.depends_on() {
                if !self.modules.is_enabled(*dep) {
                    return Err(Error::Config(format!("module {id:?} needs {dep:?} to be enabled")));
                }
            }
        }
        if self.storage.log_retention_days == 0 {
            return Err(Error::Config("storage.log_retention_days must be at least 1".into()));
        }
        Ok(())
    }
}
