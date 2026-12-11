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
//! Sigma rules (rsigma) will plug in behind the same `Detector` trait later.

pub mod bruteforce;
pub mod group;
pub mod suricata;

use vigil_common::Timestamp;

/// Whole seconds from `a` to `b` (negative if `b` is earlier).
pub(crate) fn secs_between(a: Timestamp, b: Timestamp) -> i64 {
    b.as_second() - a.as_second()
}
