//! In-memory state: the most recent raw logs and per host/source counters.
//! Stand-in until vigil-store writes to ClickHouse.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use serde::Serialize;
use vigil_common::Timestamp;
use vigil_common::raw::RawLog;

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Mutex<Inner>>,
}

struct Inner {
    capacity: usize,
    recent: VecDeque<RawLog>,
    total_logs: u64,
    total_batches: u64,
    /// Key: (hostname, dataset).
    per_source: BTreeMap<(String, &'static str), SourceStats>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceStats {
    pub hostname: String,
    pub dataset: &'static str,
    pub agent_id: String,
    pub count: u64,
    pub last_seen: Timestamp,
}

#[derive(Debug, Serialize)]
pub struct Stats {
    pub total_logs: u64,
    pub total_batches: u64,
    pub sources: Vec<SourceStats>,
}

impl AppState {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                capacity,
                recent: VecDeque::with_capacity(capacity),
                total_logs: 0,
                total_batches: 0,
                per_source: BTreeMap::new(),
            })),
        }
    }

    pub fn push_batch(&self, logs: Vec<RawLog>) {
        let now = Timestamp::now();
        let mut g = self.inner.lock().expect("state lock poisoned");
        g.total_batches += 1;
        g.total_logs += logs.len() as u64;
        for log in logs {
            let key = (log.hostname.clone(), log.source.dataset());
            let entry = g.per_source.entry(key).or_insert_with(|| SourceStats {
                hostname: log.hostname.clone(),
                dataset: log.source.dataset(),
                agent_id: log.agent_id.to_string(),
                count: 0,
                last_seen: now,
            });
            entry.count += 1;
            entry.last_seen = now;
            entry.agent_id = log.agent_id.to_string();
            if g.recent.len() == g.capacity {
                g.recent.pop_front();
            }
            g.recent.push_back(log);
        }
    }

    pub fn stats(&self) -> Stats {
        let g = self.inner.lock().expect("state lock poisoned");
        Stats {
            total_logs: g.total_logs,
            total_batches: g.total_batches,
            sources: g.per_source.values().cloned().collect(),
        }
    }

    /// Newest first.
    pub fn recent(&self, limit: usize) -> Vec<RawLog> {
        let g = self.inner.lock().expect("state lock poisoned");
        g.recent.iter().rev().take(limit).cloned().collect()
    }
}
