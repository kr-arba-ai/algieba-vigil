//! Small files under `state_dir`: the agent id and one offset per followed file.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use vigil_common::ids::AgentId;

/// Loads the agent id, creating it on first start. The server binds it to
/// the client certificate when the agent enrolls.
pub fn agent_id(state_dir: &Path) -> Result<AgentId> {
    let path = state_dir.join("agent_id");
    if let Ok(text) = std::fs::read_to_string(&path) {
        let id = text.trim().parse().with_context(|| format!("bad agent id in {}", path.display()))?;
        return Ok(AgentId(id));
    }
    let id = AgentId::new();
    std::fs::write(&path, id.to_string()).with_context(|| format!("writing {}", path.display()))?;
    Ok(id)
}

/// Where we stopped reading a file. `file_id` changes when the file is rotated.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Offset {
    pub file_id: u64,
    pub pos: u64,
}

pub struct OffsetStore {
    path: PathBuf,
}

impl OffsetStore {
    pub fn new(state_dir: &Path, watched: &Path) -> Self {
        // One file per source, named after the watched path.
        let name: String = watched
            .to_string_lossy()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        Self { path: state_dir.join("offsets").join(format!("{name}.json")) }
    }

    pub fn load(&self) -> Option<Offset> {
        let text = std::fs::read_to_string(&self.path).ok()?;
        serde_json::from_str(&text).ok()
    }

    pub fn save(&self, offset: Offset) -> Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Write then rename so a crash never leaves half a file.
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec(&offset)?)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}
