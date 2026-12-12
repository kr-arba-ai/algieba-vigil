//! Host inventory: the installed packages an agent reports, so the server can
//! match them against public vulnerability data (the 취약점 module).
//!
//! Only distribution packages are reported (dpkg on Debian/Ubuntu), by
//! *source* package name and version, because that is what distribution
//! security trackers (and OSV) key their advisories on.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::ids::AgentId;

/// How often agents send their inventory (also once shortly after start).
pub const INTERVAL_SECS: u64 = 6 * 3600;

/// Body of `POST /api/v1/agent/inventory`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inventory {
    pub agent_id: AgentId,
    pub hostname: String,
    /// `/etc/os-release` `ID`, e.g. `ubuntu`.
    pub os_id: String,
    /// `/etc/os-release` `VERSION_ID`, e.g. `24.04`.
    pub os_version: String,
    /// The host's own addresses, so events that name a destination IP can be
    /// tied to this host.
    #[serde(default)]
    pub addresses: Vec<String>,
    pub collected_at: Timestamp,
    pub packages: Vec<Package>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Package {
    /// Source package name, e.g. `openssh` (not `openssh-server`).
    pub name: String,
    /// Full version with epoch, e.g. `1:9.6p1-3ubuntu13.20`.
    pub version: String,
}
