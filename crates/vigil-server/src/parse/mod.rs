//! Normalization: `RawLog` -> `LogRecord` (ECS subset).
//!
//! Every raw line becomes a record, parsed or not: unknown formats keep the
//! agent's collection time, the host name and `event.original`, so nothing
//! the agent sent is lost.

mod linux_auth;
mod suricata;
mod windows;

use std::collections::BTreeMap;

use vigil_common::Timestamp;
use vigil_common::ids::LogId;
use vigil_common::log::{AgentInfo, EventMeta, Host, LogRecord};
use vigil_common::raw::{RawLog, SourceKind};

pub fn normalize(raw: &RawLog, ingested_at: Timestamp) -> LogRecord {
    let mut rec = base(raw, ingested_at);
    let payload = strip_bom(&raw.payload);
    match raw.source {
        SourceKind::LinuxAuthLog => linux_auth::parse(&mut rec, payload),
        SourceKind::WindowsEventLog => windows::parse(&mut rec, payload),
        SourceKind::SuricataEve => suricata::parse(&mut rec, payload),
        _ => {}
    }
    rec
}

fn strip_bom(s: &str) -> &str {
    s.strip_prefix('\u{feff}').unwrap_or(s)
}

fn base(raw: &RawLog, ingested_at: Timestamp) -> LogRecord {
    LogRecord {
        id: LogId::new(),
        timestamp: raw.collected_at,
        ingested_at,
        agent: AgentInfo { id: raw.agent_id, source: raw.source },
        event: EventMeta {
            dataset: raw.source.dataset().into(),
            original: Some(raw.payload.clone()),
            ..Default::default()
        },
        host: Host { name: raw.hostname.clone(), ..Default::default() },
        source: None,
        destination: None,
        user: None,
        process: None,
        network: None,
        file: None,
        dns: None,
        url: None,
        labels: BTreeMap::new(),
    }
}
