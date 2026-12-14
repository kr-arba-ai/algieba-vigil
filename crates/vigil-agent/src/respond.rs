//! Response commands: every few seconds ask the server for approved
//! commands (`POST /api/v1/agent/poll`), run them, and report the results
//! with the next poll (right away when there are any).
//!
//! The agent has the last word: it refuses expired commands, commands for
//! another agent, actions other than IP block/unblock, blocks longer than
//! `max_block_secs`, and blocks of protected addresses (loopback, its
//! server, `never_block`).

use std::net::IpAddr;
use std::time::Duration;

use anyhow::Result;
use tokio::sync::watch;
use tracing::{info, warn};
use vigil_common::Timestamp;
use vigil_common::command::{AgentPoll, CommandOutcome, CommandStatus, POLL_SECS, PollReply, ResponseAction, ResponseCommand};
use vigil_common::ids::AgentId;
use vigil_soar::guard::{Cidr, never_blockable};

use crate::config::AgentConfig;
use crate::firewall::{self, FwError};

pub struct Responder {
    client: reqwest::Client,
    url: String,
    agent_id: AgentId,
    keep: Vec<Cidr>,
    server_ips: Vec<IpAddr>,
    max_block_secs: u64,
}

impl Responder {
    pub async fn new(cfg: &AgentConfig, agent_id: AgentId) -> Result<Self> {
        let base = cfg.server.url.trim_end_matches('/');
        Ok(Self {
            client: crate::shipper::http_client(cfg)?,
            url: format!("{base}/api/v1/agent/poll"),
            agent_id,
            keep: cfg.response.never_block.iter().filter_map(|s| Cidr::parse(s).ok()).collect(),
            server_ips: server_ips(base).await,
            max_block_secs: cfg.response.max_block_secs,
        })
    }

    /// Local policy. `Err(reason)` refuses the command.
    fn allowed(&self, cmd: &ResponseCommand, now: Timestamp) -> Result<(), String> {
        if cmd.agent_id != self.agent_id {
            return Err("다른 에이전트에게 온 명령입니다".into());
        }
        if now > cmd.expires_at {
            return Err("만료된 명령입니다".into());
        }
        match &cmd.action {
            ResponseAction::BlockIp { ip, duration_secs } => {
                if let Some(why) = never_blockable(*ip) {
                    return Err(format!("{ip}는 {why}입니다"));
                }
                if self.server_ips.contains(ip) {
                    return Err(format!("{ip}는 Vigil 서버 주소입니다"));
                }
                if let Some(c) = self.keep.iter().find(|c| c.contains(*ip)) {
                    return Err(format!("{ip}는 never_block({c})에 있습니다"));
                }
                if *duration_secs == 0 || *duration_secs > self.max_block_secs {
                    return Err(format!("차단 시간 {duration_secs}초가 허용 범위(1~{}초)를 벗어납니다", self.max_block_secs));
                }
                Ok(())
            }
            ResponseAction::UnblockIp { .. } => Ok(()),
            other => Err(format!("이 에이전트는 IP 차단·해제만 실행합니다 ({})", other.kind())),
        }
    }

    async fn execute(&self, cmd: &ResponseCommand) -> CommandOutcome {
        let now = Timestamp::now();
        let (status, detail) = match self.allowed(cmd, now) {
            Err(why) => (CommandStatus::Rejected, why),
            Ok(()) => {
                let res = match &cmd.action {
                    ResponseAction::BlockIp { ip, duration_secs } => firewall::block(*ip, *duration_secs).await,
                    ResponseAction::UnblockIp { ip } => firewall::unblock(*ip).await,
                    _ => unreachable!("refused by allowed()"),
                };
                match res {
                    Ok(d) => (CommandStatus::Succeeded, d),
                    Err(FwError::Unsupported(d)) => (CommandStatus::Rejected, d),
                    Err(FwError::Failed(d)) => (CommandStatus::Failed, d),
                }
            }
        };
        match status {
            CommandStatus::Succeeded => info!(command = %cmd.id, action = %cmd.action.describe(), %detail, "command done"),
            _ => warn!(command = %cmd.id, action = %cmd.action.describe(), ?status, %detail, "command not done"),
        }
        CommandOutcome { command_id: cmd.id, finished_at: Timestamp::now(), status, detail }
    }
}

/// Addresses of the server host, so a block can never cut the agent off.
async fn server_ips(base: &str) -> Vec<IpAddr> {
    let Ok(url) = reqwest::Url::parse(base) else { return Vec::new() };
    let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else { return Vec::new() };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match tokio::net::lookup_host((host, port)).await {
        Ok(addrs) => addrs.map(|a| a.ip()).collect(),
        Err(e) => {
            warn!(%host, error = %e, "could not resolve the server; its address is not protected from blocks");
            Vec::new()
        }
    }
}

/// Polls until `stop` flips. Results not delivered stay for the next poll.
pub async fn run(r: Responder, mut stop: watch::Receiver<bool>) {
    let mut outcomes: Vec<CommandOutcome> = Vec::new();
    let mut failing = false;
    let mut again = false;
    loop {
        if !again {
            tokio::select! {
                _ = stop.changed() => return,
                _ = tokio::time::sleep(Duration::from_secs(POLL_SECS)) => {}
            }
        }
        again = false;
        let body = AgentPoll { agent_id: r.agent_id, outcomes: outcomes.clone() };
        let reply = match r.client.post(&r.url).json(&body).send().await {
            Ok(resp) if resp.status().is_success() => resp.json::<PollReply>().await.map_err(|e| e.to_string()),
            Ok(resp) => Err(resp.status().to_string()),
            Err(e) => Err(e.to_string()),
        };
        match reply {
            Ok(reply) => {
                if failing {
                    info!("command poll works again");
                }
                failing = false;
                outcomes.clear();
                for cmd in &reply.commands {
                    outcomes.push(r.execute(cmd).await);
                }
                again = !outcomes.is_empty();
            }
            Err(why) => {
                if !failing {
                    warn!(%why, "command poll failed; will keep trying");
                }
                failing = true;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigil_common::ids::CommandId;

    fn responder() -> Responder {
        Responder {
            client: reqwest::Client::new(),
            url: String::new(),
            agent_id: AgentId::new(),
            keep: vec![Cidr::parse("192.0.2.0/24").unwrap()],
            server_ips: vec!["198.51.100.5".parse().unwrap()],
            max_block_secs: 3600,
        }
    }

    fn cmd(r: &Responder, action: ResponseAction, expires_in: i64) -> ResponseCommand {
        let now = Timestamp::now();
        ResponseCommand {
            id: CommandId::new(),
            agent_id: r.agent_id,
            action,
            event_id: None,
            playbook_run: None,
            requested_at: now,
            approved_by: Some("admin".into()),
            expires_at: now.checked_add(jiff::SignedDuration::from_secs(expires_in)).unwrap(),
        }
    }

    #[test]
    fn local_policy() {
        let r = responder();
        let now = Timestamp::now();
        let block = |ip: &str, secs| ResponseAction::BlockIp { ip: ip.parse().unwrap(), duration_secs: secs };
        assert!(r.allowed(&cmd(&r, block("198.51.100.148", 3600), 60), now).is_ok());
        assert!(r.allowed(&cmd(&r, block("198.51.100.148", 3600), -1), now).unwrap_err().contains("만료"));
        assert!(r.allowed(&cmd(&r, block("198.51.100.148", 7200), 60), now).is_err());
        assert!(r.allowed(&cmd(&r, block("127.0.0.1", 60), 60), now).is_err());
        assert!(r.allowed(&cmd(&r, block("198.51.100.5", 60), 60), now).unwrap_err().contains("서버"));
        assert!(r.allowed(&cmd(&r, block("192.0.2.10", 60), 60), now).unwrap_err().contains("never_block"));
        assert!(r.allowed(&cmd(&r, ResponseAction::IsolateHost, 60), now).is_err());
        assert!(r.allowed(&cmd(&r, ResponseAction::UnblockIp { ip: "198.51.100.148".parse().unwrap() }, 60), now).is_ok());
        let mut other = cmd(&r, block("198.51.100.148", 60), 60);
        other.agent_id = AgentId::new();
        assert!(r.allowed(&other, now).is_err());
    }
}
