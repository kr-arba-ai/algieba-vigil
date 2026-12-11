//! /var/log/auth.log (Debian/Ubuntu) and /var/log/secure (RHEL).
//!
//! Line shape: `<time> <host> <program>[<pid>]: <message>`, where `<time>` is
//! RFC 3339 (Ubuntu 24 rsyslog default) or classic `Mon dd HH:MM:SS`.
//! Classic time has no year or zone, so the collection time is kept instead.
//!
//! Recognized messages:
//! - sshd failures and successes -> `event.category=[authentication]`,
//!   `event.action` `logon-failed` / `logon-success`
//! - sudo command lines -> `event.action=sudo-command`

use std::net::IpAddr;

use vigil_common::Timestamp;
use vigil_common::log::{Endpoint, LogRecord, Network, Outcome, Process, User};

pub fn parse(rec: &mut LogRecord, line: &str) {
    let Some(head) = split_header(line) else { return };
    if let Some(ts) = head.time {
        rec.timestamp = ts;
    }
    if !head.host.is_empty() {
        rec.host.name = head.host.to_owned();
    }
    rec.process = Some(Process {
        pid: head.pid,
        name: Some(head.program.to_owned()),
        executable: None,
        command_line: None,
        parent: None,
    });
    match head.program {
        "sshd" => sshd(rec, head.message),
        "sudo" => sudo(rec, head.message),
        _ => {}
    }
}

struct Header<'a> {
    time: Option<Timestamp>,
    host: &'a str,
    program: &'a str,
    pid: Option<u32>,
    message: &'a str,
}

fn split_header(line: &str) -> Option<Header<'_>> {
    let (time, rest) = if line.starts_with(|c: char| c.is_ascii_digit()) {
        let (t, rest) = line.split_once(' ')?;
        (t.parse::<Timestamp>().ok(), rest)
    } else if is_classic_time(line) {
        // "Dec 11 09:48:17 host ..." (day may be space padded: "Dec  1").
        (None, line.get(16..)?)
    } else {
        return None;
    };
    let (host, rest) = rest.split_once(' ')?;
    let (tag, message) = rest.split_once(": ")?;
    let (program, pid) = match tag.strip_suffix(']').and_then(|t| t.split_once('[')) {
        Some((p, pid)) => (p, pid.parse().ok()),
        None => (tag, None),
    };
    Some(Header { time, host, program, pid, message })
}

fn is_classic_time(line: &str) -> bool {
    let b = line.as_bytes();
    b.len() > 16
        && b[..3].iter().all(u8::is_ascii_alphabetic)
        && b[3] == b' '
        && b[9] == b':'
        && b[12] == b':'
        && b[15] == b' '
}

fn sshd(rec: &mut LogRecord, msg: &str) {
    // Failed password for [invalid user ]X from IP port N ssh2
    // Failed publickey for [invalid user ]X from IP port N ssh2: ...
    for method in ["password", "publickey", "keyboard-interactive/pam"] {
        if let Some(rest) = msg.strip_prefix(&format!("Failed {method} for ")) {
            let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
            if let Some((user, ip, port)) = user_from_ip_port(rest, " from ") {
                logon(rec, false, user, ip, port, Some(method));
            }
            return;
        }
    }
    // Accepted password|publickey for X from IP port N ssh2[: ...]
    if let Some(rest) = msg.strip_prefix("Accepted ") {
        if let Some((method, rest)) = rest.split_once(" for ")
            && let Some((user, ip, port)) = user_from_ip_port(rest, " from ")
        {
            logon(rec, true, user, ip, port, Some(method));
        }
        return;
    }
    // Invalid user X from IP port N
    if let Some(rest) = msg.strip_prefix("Invalid user ") {
        if let Some((user, ip, port)) = user_from_ip_port(rest, " from ") {
            logon(rec, false, user, ip, port, None);
        }
        return;
    }
    // Connection closed by (invalid|authenticating) user X IP port N [preauth]
    // This is how a refused public key shows up at the default log level.
    for kind in ["invalid user ", "authenticating user "] {
        if let Some(rest) = msg.strip_prefix(&format!("Connection closed by {kind}")) {
            if let Some((user, ip, port)) = user_from_ip_port(rest, " ") {
                logon(rec, false, user, ip, port, None);
            }
            return;
        }
    }
}

/// Parses `X<sep>IP port N...`. User names cannot contain spaces in sshd
/// output, so the last `<sep>` before `IP port` splits user from address.
fn user_from_ip_port<'a>(s: &'a str, sep: &str) -> Option<(&'a str, IpAddr, Option<u16>)> {
    let port_at = s.find(" port ")?;
    let (left, after) = s.split_at(port_at);
    let (user, ip) = left.rsplit_once(sep)?;
    let ip: IpAddr = ip.parse().ok()?;
    let port = after[" port ".len()..]
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|p| p.parse().ok());
    Some((user, ip, port))
}

fn logon(rec: &mut LogRecord, success: bool, user: &str, ip: IpAddr, port: Option<u16>, method: Option<&str>) {
    rec.event.category = vec!["authentication".into()];
    rec.event.action = Some(if success { "logon-success" } else { "logon-failed" }.into());
    rec.event.outcome = Some(if success { Outcome::Success } else { Outcome::Failure });
    rec.user = Some(User { name: user.to_owned(), domain: None });
    rec.source = Some(Endpoint { ip: Some(ip), port, domain: None });
    rec.network = Some(Network { transport: Some("tcp".into()), protocol: Some("ssh".into()) });
    if let Some(m) = method {
        rec.labels.insert("ssh.method".into(), m.to_owned());
    }
}

/// `  ubuntu : TTY=pts/0 ; PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/id`
fn sudo(rec: &mut LogRecord, msg: &str) {
    let Some((user, rest)) = msg.split_once(" : ") else { return };
    let Some((_, command)) = rest.split_once("COMMAND=") else { return };
    rec.event.category = vec!["process".into()];
    rec.event.action = Some("sudo-command".into());
    rec.event.outcome = Some(Outcome::Success);
    rec.user = Some(User { name: user.trim().to_owned(), domain: None });
    rec.labels.insert("process.command_line".into(), command.to_owned());
    for field in rest.split(" ; ") {
        if let Some(target) = field.strip_prefix("USER=") {
            rec.labels.insert("sudo.target_user".into(), target.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::normalize;
    use vigil_common::ids::AgentId;
    use vigil_common::raw::{RawLog, SourceKind};

    fn run(line: &str) -> LogRecord {
        let raw = RawLog {
            agent_id: AgentId::new(),
            source: SourceKind::LinuxAuthLog,
            collected_at: Timestamp::from_second(1_800_000_000).unwrap(),
            hostname: "agent-host".into(),
            payload: line.into(),
        };
        normalize(&raw, Timestamp::now())
    }

    fn ip(r: &LogRecord) -> String {
        r.source.as_ref().unwrap().ip.unwrap().to_string()
    }

    #[test]
    fn failed_password_invalid_user_rfc3339() {
        let r = run("2026-12-11T09:44:17.196300+00:00 arba-w1 sshd[953420]: Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2");
        assert_eq!(r.event.action.as_deref(), Some("logon-failed"));
        assert_eq!(r.user.as_ref().unwrap().name, "admin");
        assert_eq!(ip(&r), "203.0.113.45");
        assert_eq!(r.source.as_ref().unwrap().port, Some(51234));
        assert_eq!(r.labels["ssh.method"], "password");
        assert_eq!(r.host.name, "arba-w1");
        assert_eq!(r.process.as_ref().unwrap().pid, Some(953420));
        assert_eq!(r.timestamp.to_string(), "2026-12-11T09:44:17.1963Z");
    }

    #[test]
    fn accepted_publickey_with_bom() {
        let r = run("\u{feff}2026-12-11T09:49:05.824792+00:00 arba-w1 sshd[954711]: Accepted publickey for ubuntu from 192.168.1.50 port 61737 ssh2: ED25519 SHA256:abc");
        assert_eq!(r.event.action.as_deref(), Some("logon-success"));
        assert_eq!(r.event.outcome, Some(Outcome::Success));
        assert_eq!(r.labels["ssh.method"], "publickey");
        assert!(r.event.original.unwrap().starts_with('\u{feff}'), "original kept untouched");
    }

    #[test]
    fn invalid_user_and_connection_closed() {
        let a = run("Dec 11 09:48:17 arba-w1 sshd[1]: Invalid user nosuchuser from 127.0.0.1 port 40000");
        assert_eq!(a.event.action.as_deref(), Some("logon-failed"));
        assert_eq!(a.timestamp, Timestamp::from_second(1_800_000_000).unwrap(), "classic time keeps collected_at");
        let b = run("Dec  1 09:48:17 arba-w1 sshd[1]: Connection closed by invalid user nosuchuser 127.0.0.1 port 40000 [preauth]");
        assert_eq!(b.user.as_ref().unwrap().name, "nosuchuser");
        assert_eq!(ip(&b), "127.0.0.1");
        assert_eq!(b.source.as_ref().unwrap().port, Some(40000));
        let c = run("Dec 11 09:48:17 h sshd[1]: Connection closed by authenticating user ubuntu ::1 port 5 [preauth]");
        assert_eq!(ip(&c), "::1");
    }

    #[test]
    fn sudo_command() {
        let r = run("2026-12-11T09:49:06.790802+00:00 arba-w1 sudo:   ubuntu : PWD=/home/ubuntu ; USER=root ; COMMAND=/usr/bin/tail -n 15 /var/log/auth.log");
        assert_eq!(r.event.action.as_deref(), Some("sudo-command"));
        assert_eq!(r.user.as_ref().unwrap().name, "ubuntu");
        assert_eq!(r.labels["process.command_line"], "/usr/bin/tail -n 15 /var/log/auth.log");
        assert_eq!(r.labels["sudo.target_user"], "root");
    }

    #[test]
    fn unparsed_line_is_kept() {
        let r = run("garbage without structure");
        assert!(r.event.action.is_none());
        assert_eq!(r.host.name, "agent-host");
        assert_eq!(r.event.original.as_deref(), Some("garbage without structure"));
        let s = run("2026-12-11T09:44:17.199177+00:00 arba-w1 (systemd): pam_unix(systemd-user:session): session opened");
        assert_eq!(s.process.unwrap().name.as_deref(), Some("(systemd)"));
    }
}
