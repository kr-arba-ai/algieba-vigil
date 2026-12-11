//! Windows Event Log source: reads one channel (e.g. `Security`) and ships
//! each record rendered as XML, the form the server's parser expects.
//!
//! Polls with `EvtQuery` for records after the last `EventRecordID` it
//! shipped, which it keeps in the state dir. Record ids only grow within a
//! channel, so a restart neither loses nor repeats records. Reading the
//! Security channel needs Administrator or the Event Log Readers group.

use std::path::Path;
use std::time::Duration;

use anyhow::{Result, anyhow};
use tracing::{info, warn};
use vigil_common::Timestamp;
use vigil_common::ids::AgentId;
use vigil_common::module::{BoxFuture, Source};
use vigil_common::raw::{RawLog, SourceKind};

use crate::state::{Offset, OffsetStore};

const POLL: Duration = Duration::from_secs(1);

pub struct WinEventLog {
    channel: String,
    /// Empty means every event id.
    event_ids: Vec<u32>,
    from_beginning: bool,
    agent_id: AgentId,
    hostname: String,
    max_batch: usize,
    store: OffsetStore,
    /// Last shipped record id; `None` until the first read.
    last: Option<u64>,
}

impl WinEventLog {
    pub fn new(
        channel: &str,
        event_ids: &[u32],
        from_beginning: bool,
        state_dir: &Path,
        agent_id: AgentId,
        hostname: String,
        max_batch: usize,
    ) -> Self {
        Self {
            channel: channel.to_owned(),
            event_ids: event_ids.to_vec(),
            from_beginning,
            agent_id,
            hostname,
            max_batch,
            store: OffsetStore::new(state_dir, Path::new(&format!("winlog-{channel}"))),
            last: None,
        }
    }

    /// XPath for records after `last`, limited to the configured ids.
    fn xpath(&self, last: u64) -> String {
        if self.event_ids.is_empty() {
            return format!("*[System[EventRecordID>{last}]]");
        }
        let ids: Vec<String> = self.event_ids.iter().map(|id| format!("EventID={id}")).collect();
        format!("*[System[({}) and EventRecordID>{last}]]", ids.join(" or "))
    }

    async fn start_position(&self) -> Result<u64> {
        let channel = self.channel.clone();
        let newest = tokio::task::spawn_blocking(move || imp::newest_record_id(&channel)).await??;
        let saved = self.store.load().map(|o| o.pos);
        Ok(match saved {
            // The log was cleared or recreated: start over.
            Some(pos) if pos > newest => {
                warn!(channel = %self.channel, saved = pos, newest, "record ids went back; reading from the start");
                0
            }
            Some(pos) => pos,
            None if self.from_beginning => 0,
            None => newest,
        })
    }

    async fn read(&mut self) -> Result<Vec<RawLog>> {
        let last = match self.last {
            Some(l) => l,
            None => {
                let l = self.start_position().await?;
                info!(channel = %self.channel, from_record = l, "reading event log");
                // Save right away: records written while the agent is
                // stopped must be read after the next start.
                if let Err(e) = self.store.save(Offset { file_id: 0, pos: l }) {
                    warn!(error = %e, "could not save event log position");
                }
                self.last = Some(l);
                l
            }
        };
        let (channel, xpath, max) = (self.channel.clone(), self.xpath(last), self.max_batch);
        let records = tokio::task::spawn_blocking(move || imp::read_after(&channel, &xpath, max)).await??;
        let Some(newest) = records.iter().map(|(id, _)| *id).max() else {
            tokio::time::sleep(POLL).await;
            return Ok(Vec::new());
        };
        self.last = Some(newest);
        if let Err(e) = self.store.save(Offset { file_id: 0, pos: newest }) {
            warn!(error = %e, "could not save event log position");
        }
        let now = Timestamp::now();
        Ok(records
            .into_iter()
            .map(|(_, xml)| RawLog {
                agent_id: self.agent_id,
                source: SourceKind::WindowsEventLog,
                collected_at: now,
                hostname: self.hostname.clone(),
                payload: xml,
            })
            .collect())
    }
}

impl Source for WinEventLog {
    fn kind(&self) -> SourceKind {
        SourceKind::WindowsEventLog
    }

    fn next_batch(&mut self) -> BoxFuture<'_, vigil_common::Result<Vec<RawLog>>> {
        Box::pin(async move {
            self.read()
                .await
                .map_err(|e| vigil_common::Error::External(format!("event log {}: {e:#}", self.channel)))
        })
    }
}

/// `<EventRecordID>123</EventRecordID>` -> 123.
#[cfg_attr(not(windows), allow(dead_code))]
fn record_id(xml: &str) -> Option<u64> {
    let start = xml.find("<EventRecordID>")? + "<EventRecordID>".len();
    let end = xml[start..].find('<')? + start;
    xml[start..end].parse().ok()
}

#[cfg(windows)]
mod imp {
    use super::*;
    use anyhow::Context;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, GetLastError};
    use windows_sys::Win32::System::EventLog::{
        EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryForwardDirection,
        EvtQueryReverseDirection, EvtRender, EvtRenderEventXml,
    };

    /// Closes an event log handle when dropped.
    struct Handle(EVT_HANDLE);

    impl Drop for Handle {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: the handle came from EvtQuery/EvtNext and is closed once.
                unsafe { EvtClose(self.0) };
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn query(channel: &str, xpath: &str, flags: u32) -> Result<Handle> {
        let (c, q) = (wide(channel), wide(xpath));
        // SAFETY: both strings are NUL terminated and outlive the call.
        let h = unsafe { EvtQuery(0, c.as_ptr(), q.as_ptr(), EvtQueryChannelPath | flags) };
        if h == 0 {
            let code = unsafe { GetLastError() };
            return Err(anyhow!("EvtQuery failed (error {code}); missing channel or access denied?"));
        }
        Ok(Handle(h))
    }

    /// Up to `max` events from the result set, in query order.
    fn next(results: &Handle, max: usize) -> Result<Vec<Handle>> {
        let mut out = Vec::new();
        while out.len() < max {
            let mut buf = [0isize; 64];
            let want = buf.len().min(max - out.len()) as u32;
            let mut got = 0u32;
            // SAFETY: buf holds `want` slots; `got` receives the count filled.
            let ok = unsafe { EvtNext(results.0, want, buf.as_mut_ptr(), 1000, 0, &mut got) };
            if ok == 0 {
                let code = unsafe { GetLastError() };
                if code == ERROR_NO_MORE_ITEMS {
                    break;
                }
                return Err(anyhow!("EvtNext failed (error {code})"));
            }
            out.extend(buf[..got as usize].iter().map(|h| Handle(*h)));
        }
        Ok(out)
    }

    fn render_xml(event: &Handle) -> Result<String> {
        let (mut used, mut props) = (0u32, 0u32);
        // SAFETY: a zero-size call only reports the needed size in `used`.
        let ok = unsafe { EvtRender(0, event.0, EvtRenderEventXml, 0, std::ptr::null_mut(), &mut used, &mut props) };
        if ok == 0 && unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
            return Err(anyhow!("EvtRender size query failed (error {})", unsafe { GetLastError() }));
        }
        let mut buf = vec![0u16; (used as usize).div_ceil(2)];
        // SAFETY: buf is `used` bytes long, as EvtRender asked for.
        let ok = unsafe {
            EvtRender(0, event.0, EvtRenderEventXml, used, buf.as_mut_ptr().cast(), &mut used, &mut props)
        };
        if ok == 0 {
            return Err(anyhow!("EvtRender failed (error {})", unsafe { GetLastError() }));
        }
        let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        Ok(String::from_utf16_lossy(&buf[..len]))
    }

    pub fn newest_record_id(channel: &str) -> Result<u64> {
        let results = query(channel, "*", EvtQueryReverseDirection)?;
        let Some(ev) = next(&results, 1)?.into_iter().next() else { return Ok(0) };
        let xml = render_xml(&ev)?;
        record_id(&xml).context("newest record has no EventRecordID")
    }

    pub fn read_after(channel: &str, xpath: &str, max: usize) -> Result<Vec<(u64, String)>> {
        let results = query(channel, xpath, EvtQueryForwardDirection)?;
        let mut out = Vec::new();
        for ev in next(&results, max)? {
            let xml = render_xml(&ev)?;
            let id = record_id(&xml).context("record without EventRecordID")?;
            out.push((id, xml));
        }
        Ok(out)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn newest_record_id(_channel: &str) -> Result<u64> {
        Err(anyhow!("windows_event_log sources only work on Windows"))
    }

    pub fn read_after(_channel: &str, _xpath: &str, _max: usize) -> Result<Vec<(u64, String)>> {
        Err(anyhow!("windows_event_log sources only work on Windows"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xpath_and_record_id() {
        let w = WinEventLog::new("Security", &[4624, 4625], false, Path::new("."), AgentId::new(), "h".into(), 10);
        assert_eq!(w.xpath(7), "*[System[(EventID=4624 or EventID=4625) and EventRecordID>7]]");
        let all = WinEventLog::new("Security", &[], false, Path::new("."), AgentId::new(), "h".into(), 10);
        assert_eq!(all.xpath(0), "*[System[EventRecordID>0]]");
        assert_eq!(record_id("<System><EventRecordID>42</EventRecordID></System>"), Some(42));
    }
}
