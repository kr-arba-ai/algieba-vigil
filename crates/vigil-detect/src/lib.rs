//! Detection: rules that turn normalized logs into alerts, and the grouping
//! step that turns alerts into events.
//!
//! - [`bruteforce::BruteForce`]: threshold rule on failed logons per source
//!   IP, plus the "brute force then success" follow-up alert. Profiles for
//!   SSH and Windows network/RDP logons.
//! - [`suricata::SuricataAlerts`]: Suricata IDS alerts become alerts as they
//!   are, with repeats of one signature from one source folded together.
//! - [`group::EventGrouper`]: alerts with the same `group_key` inside the
//!   grouping window join one [`vigil_common::event::Event`].
//!
//! - [`sigma::SigmaDetector`]: Aegis Sigma rules loaded from YAML files.
//! - [`catalog`]: all rules in one list, and the on/off switch.

pub mod bruteforce;
pub mod catalog;
pub mod group;
pub mod sigma;
pub mod suricata;

use vigil_common::Timestamp;

/// Whole seconds from `a` to `b` (negative if `b` is earlier).
pub(crate) fn secs_between(a: Timestamp, b: Timestamp) -> i64 {
    b.as_second() - a.as_second()
}

/// A blank record for unit tests.
#[cfg(test)]
pub(crate) fn test_log(dataset: &str) -> vigil_common::log::LogRecord {
    use vigil_common::ids::{AgentId, LogId};
    use vigil_common::log::{AgentInfo, EventMeta, Host, LogRecord};
    use vigil_common::raw::SourceKind;
    let ts = Timestamp::from_second(1_800_000_000).unwrap();
    let source = match dataset {
        "windows.eventlog" => SourceKind::WindowsEventLog,
        "suricata.eve" => SourceKind::SuricataEve,
        _ => SourceKind::LinuxAuthLog,
    };
    LogRecord {
        id: LogId::new(),
        timestamp: ts,
        ingested_at: ts,
        agent: AgentInfo { id: AgentId::new(), source },
        event: EventMeta { dataset: dataset.into(), ..Default::default() },
        host: Host { name: "w1".into(), ..Default::default() },
        source: None,
        destination: None,
        user: None,
        process: None,
        network: None,
        file: None,
        dns: None,
        url: None,
        labels: Default::default(),
    }
}
