//! Identifiers. Internal ids are UUID v7 (time ordered, good for ClickHouse
//! and Postgres indexes). Events also carry a short human number (`EVT-0142`)
//! because analysts say it out loud and paste it into chat.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

macro_rules! uuid_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub Uuid);

        impl $name {
            pub fn new() -> Self {
                Self(Uuid::now_v7())
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
    };
}

uuid_id!(
    /// One normalized log record.
    LogId
);
uuid_id!(
    /// One alert (a rule match).
    AlertId
);
uuid_id!(
    /// One installed agent. Bound to its mTLS client certificate.
    AgentId
);
uuid_id!(
    /// One response command sent to an agent.
    CommandId
);
uuid_id!(
    /// One run of a SOAR playbook.
    PlaybookRunId
);

/// Detection rule id. Sigma rules already carry a UUID `id`, so we keep it as text.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RuleId(pub String);

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Human-facing event number, shown as `EVT-0142`. Assigned by a Postgres sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventId(pub u64);

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EVT-{:04}", self.0)
    }
}

impl FromStr for EventId {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let digits = s.strip_prefix("EVT-").unwrap_or(s);
        digits.parse().map(EventId).map_err(|_| crate::Error::Parse {
            source_kind: "event id".into(),
            reason: format!("`{s}` is not EVT-<number>"),
        })
    }
}
