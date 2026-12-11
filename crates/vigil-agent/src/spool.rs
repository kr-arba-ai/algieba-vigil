//! Disk queue for batches the server could not take. Each batch is one
//! gzip NDJSON file, named so that sorting by name sends the oldest first.

use std::path::{Path, PathBuf};

use anyhow::Result;
use tracing::warn;
use uuid::Uuid;
use vigil_common::Timestamp;

pub struct Spool {
    dir: PathBuf,
    max_bytes: u64,
}

impl Spool {
    pub fn new(dir: PathBuf, max_mb: u64) -> Result<Self> {
        std::fs::create_dir_all(dir.join("rejected"))?;
        Ok(Self { dir, max_bytes: max_mb * 1024 * 1024 })
    }

    pub async fn push(&self, body: &[u8]) -> Result<()> {
        let name = format!("{:013}-{}.ndjson.gz", Timestamp::now().as_millisecond(), Uuid::now_v7());
        let tmp = self.dir.join(format!("{name}.tmp"));
        tokio::fs::write(&tmp, body).await?;
        tokio::fs::rename(&tmp, self.dir.join(&name)).await?;
        self.enforce_limit().await
    }

    /// Spooled batches, oldest first.
    pub async fn list(&self) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        let mut rd = tokio::fs::read_dir(&self.dir).await?;
        while let Some(e) = rd.next_entry().await? {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "gz") {
                out.push(p);
            }
        }
        out.sort();
        Ok(out)
    }

    /// Moves a batch the server refused as invalid out of the retry queue,
    /// so it can be inspected instead of retried forever.
    pub async fn reject(&self, path: &Path) -> Result<()> {
        if let Some(name) = path.file_name() {
            tokio::fs::rename(path, self.dir.join("rejected").join(name)).await?;
        }
        Ok(())
    }

    async fn enforce_limit(&self) -> Result<()> {
        let files = self.list().await?;
        let mut sizes = Vec::with_capacity(files.len());
        for f in &files {
            sizes.push(tokio::fs::metadata(f).await.map(|m| m.len()).unwrap_or(0));
        }
        let mut total: u64 = sizes.iter().sum();
        for (f, size) in files.iter().zip(sizes) {
            if total <= self.max_bytes {
                break;
            }
            warn!(file = %f.display(), "spool full, dropping oldest batch");
            let _ = tokio::fs::remove_file(f).await;
            total -= size;
        }
        Ok(())
    }
}
