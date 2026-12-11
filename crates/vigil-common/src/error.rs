use thiserror::Error;

/// Errors shared across modules. Crates with richer failure modes define
/// their own error type and convert into this one at module boundaries.
#[derive(Debug, Error)]
pub enum Error {
    #[error("parse failed for {source_kind}: {reason}")]
    Parse { source_kind: String, reason: String },

    #[error("invalid config: {0}")]
    Config(String),

    #[error("module `{module}` is not enabled")]
    ModuleDisabled { module: &'static str },

    #[error("storage error: {0}")]
    Storage(String),

    #[error("external call failed: {0}")]
    External(String),

    #[error(transparent)]
    Json(#[from] serde_json::Error),

    #[error(transparent)]
    Toml(#[from] toml::de::Error),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
