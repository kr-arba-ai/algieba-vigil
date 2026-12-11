//! Follows a text file line by line, like `tail -F`, and remembers where it
//! stopped so a restart neither loses nor repeats lines.
//!
//! Polling instead of inotify keeps it simple and works the same on every
//! filesystem; a 500 ms poll is far below the delay anyone notices.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use tokio::fs::File;
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader, SeekFrom};
use tracing::{info, warn};
use vigil_common::ids::AgentId;
use vigil_common::module::{BoxFuture, Source};
use vigil_common::raw::{RawLog, SourceKind};
use vigil_common::Timestamp;

use crate::config::SourceConfig;
use crate::state::{Offset, OffsetStore};

const POLL: Duration = Duration::from_millis(500);
/// Longest line we keep. Longer ones are cut so one bad line cannot eat memory.
const MAX_LINE: usize = 64 * 1024;

pub struct FileTail {
    kind: SourceKind,
    path: PathBuf,
    from_beginning: bool,
    agent_id: AgentId,
    hostname: String,
    max_batch: usize,
    store: OffsetStore,
    reader: Option<BufReader<File>>,
    offset: Offset,
    /// Text after the last newline: a line the writer has not finished yet.
    partial: String,
}

impl FileTail {
    pub fn new(cfg: &SourceConfig, state_dir: &std::path::Path, agent_id: AgentId, hostname: String, max_batch: usize) -> Self {
        let path = cfg.path.clone().expect("validated: file sources have a path");
        Self {
            kind: cfg.kind,
            store: OffsetStore::new(state_dir, &path),
            path,
            from_beginning: cfg.from_beginning,
            agent_id,
            hostname,
            max_batch,
            reader: None,
            offset: Offset::default(),
            partial: String::new(),
        }
    }

    /// Opens the file and seeks to the right place. `Ok(false)` if it does not exist yet.
    async fn open(&mut self) -> Result<bool> {
        let meta = match tokio::fs::metadata(&self.path).await {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e.into()),
        };
        let file_id = file_id(&meta);
        let saved = self.store.load();
        let pos = match saved {
            // Same file as last time, and it has not been truncated.
            Some(s) if s.file_id == file_id && s.pos <= meta.len() => s.pos,
            // First start ever: only new lines unless asked otherwise.
            None if !self.from_beginning => meta.len(),
            // Rotated or truncated since we last looked: the new file is all new.
            _ => 0,
        };
        let mut file = File::open(&self.path).await?;
        file.seek(SeekFrom::Start(pos)).await?;
        self.reader = Some(BufReader::new(file));
        self.offset = Offset { file_id, pos };
        self.partial.clear();
        info!(path = %self.path.display(), pos, "following file");
        Ok(true)
    }

    /// True if the path now points to a different or shorter file.
    async fn rotated(&self) -> bool {
        match tokio::fs::metadata(&self.path).await {
            Ok(meta) => file_id(&meta) != self.offset.file_id || meta.len() < self.offset.pos,
            Err(_) => true,
        }
    }

    async fn read_available(&mut self) -> Result<Vec<RawLog>> {
        let Some(reader) = self.reader.as_mut() else { return Ok(Vec::new()) };
        let mut out = Vec::new();
        let mut buf = Vec::new();
        while out.len() < self.max_batch {
            buf.clear();
            let n = reader.read_until(b'\n', &mut buf).await?;
            if n == 0 {
                break;
            }
            self.offset.pos += n as u64;
            let chunk = String::from_utf8_lossy(&buf);
            if !chunk.ends_with('\n') {
                // Writer is mid-line. Keep it and finish the line next time.
                self.partial.push_str(&chunk);
                continue;
            }
            let mut line = std::mem::take(&mut self.partial);
            line.push_str(chunk.trim_end_matches(['\n', '\r']));
            if line.is_empty() {
                continue;
            }
            if line.len() > MAX_LINE {
                let mut cut = MAX_LINE;
                while !line.is_char_boundary(cut) {
                    cut -= 1;
                }
                line.truncate(cut);
            }
            out.push(RawLog {
                agent_id: self.agent_id,
                source: self.kind,
                collected_at: Timestamp::now(),
                hostname: self.hostname.clone(),
                payload: line,
            });
        }
        if !out.is_empty() {
            // Saved as soon as lines are handed to the shipper, which spools
            // them to disk if the server is down. A crash in between can lose
            // at most one in-memory batch.
            if let Err(e) = self.store.save(self.offset) {
                warn!(error = %e, "could not save offset");
            }
        }
        Ok(out)
    }
}

impl Source for FileTail {
    fn kind(&self) -> SourceKind {
        self.kind
    }

    fn next_batch(&mut self) -> BoxFuture<'_, vigil_common::Result<Vec<RawLog>>> {
        Box::pin(async move {
            let res: Result<Vec<RawLog>> = async {
                if self.reader.is_none() && !self.open().await? {
                    tokio::time::sleep(POLL).await;
                    return Ok(Vec::new());
                }
                let lines = self.read_available().await?;
                if !lines.is_empty() {
                    return Ok(lines);
                }
                // At end of file: drained, so it is safe to switch if rotated.
                if self.rotated().await {
                    info!(path = %self.path.display(), "file rotated, reopening");
                    self.reader = None;
                    let _ = self.store.save(Offset { file_id: 0, pos: 0 });
                    return Ok(Vec::new());
                }
                tokio::time::sleep(POLL).await;
                Ok(Vec::new())
            }
            .await;
            res.map_err(|e| vigil_common::Error::External(format!("{}: {e:#}", self.path.display())))
        })
    }
}

#[cfg(unix)]
fn file_id(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    (meta.dev() << 32) ^ meta.ino()
}

#[cfg(not(unix))]
fn file_id(_meta: &std::fs::Metadata) -> u64 {
    // Windows sources use the Event Log API, not files. Truncation is still
    // detected through the length check.
    0
}
