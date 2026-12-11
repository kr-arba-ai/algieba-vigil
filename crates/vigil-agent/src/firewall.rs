//! Host firewall for SOAR blocks.
//!
//! Linux: nftables. Blocks live in table `inet vigil`, sets `block4` and
//! `block6` with the `timeout` flag, so the kernel lifts each block by
//! itself when its time is up, even if the agent is stopped. The input
//! chain drops every packet from a blocked address, existing connections
//! included. `nft list table inet vigil` shows what is in force; deleting
//! the table removes every block.
//!
//! Other systems: not supported yet (the command is rejected).

use std::net::IpAddr;

/// Why a firewall change did not happen.
pub enum FwError {
    /// This host cannot do it at all (no nftables, not Linux).
    Unsupported(String),
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Failed(String),
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    const TABLE: &str = "table inet vigil {
  set block4 { type ipv4_addr; flags timeout; }
  set block6 { type ipv6_addr; flags timeout; }
  chain input {
    type filter hook input priority -10; policy accept;
    ip saddr @block4 drop
    ip6 saddr @block6 drop
  }
}
";

    async fn nft(args: &[&str]) -> Result<String, FwError> {
        let out = Command::new("nft").args(args).output().await.map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => FwError::Unsupported("nft가 설치되어 있지 않습니다 (apt install nftables)".into()),
            _ => FwError::Failed(format!("nft 실행 실패: {e}")),
        })?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(FwError::Failed(format!("nft {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())))
        }
    }

    /// Creates the table once (after boot it is gone, with its blocks).
    async fn ensure() -> Result<(), FwError> {
        if nft(&["list", "table", "inet", "vigil"]).await.is_ok() {
            return Ok(());
        }
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| FwError::Unsupported(format!("nft를 실행하지 못했습니다: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(TABLE.as_bytes()).await.map_err(|e| FwError::Failed(e.to_string()))?;
        }
        let out = child.wait_with_output().await.map_err(|e| FwError::Failed(e.to_string()))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(FwError::Failed(format!("nftables 테이블 생성 실패: {}", String::from_utf8_lossy(&out.stderr).trim())))
        }
    }

    fn set_of(ip: IpAddr) -> &'static str {
        if ip.is_ipv4() { "block4" } else { "block6" }
    }

    pub async fn block(ip: IpAddr, secs: u64) -> Result<String, FwError> {
        ensure().await?;
        let set = set_of(ip);
        // Delete first so a repeat block restarts its timer.
        let _ = nft(&["delete", "element", "inet", "vigil", set, &format!("{{ {ip} }}")]).await;
        nft(&["add", "element", "inet", "vigil", set, &format!("{{ {ip} timeout {secs}s }}")]).await?;
        Ok(format!("nftables inet vigil {set}에 {ip} 추가, {secs}초 뒤 자동 해제"))
    }

    pub async fn unblock(ip: IpAddr) -> Result<String, FwError> {
        ensure().await?;
        let set = set_of(ip);
        match nft(&["delete", "element", "inet", "vigil", set, &format!("{{ {ip} }}")]).await {
            Ok(_) => Ok(format!("nftables inet vigil {set}에서 {ip} 삭제")),
            // Already lifted (timed out, or the host rebooted): same result.
            Err(FwError::Failed(e)) if e.contains("No such file") || e.contains("not exist") => {
                Ok(format!("{ip}는 이미 차단 목록에 없습니다"))
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    const MSG: &str = "이 운영체제의 방화벽 차단은 아직 지원하지 않습니다 (Linux nftables만 가능)";

    pub async fn block(_ip: IpAddr, _secs: u64) -> Result<String, FwError> {
        Err(FwError::Unsupported(MSG.into()))
    }

    pub async fn unblock(_ip: IpAddr) -> Result<String, FwError> {
        Err(FwError::Unsupported(MSG.into()))
    }
}

pub use imp::{block, unblock};
