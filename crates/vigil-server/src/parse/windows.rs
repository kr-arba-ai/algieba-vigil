//! Windows Event Log records, rendered as XML by the agent (`EvtRender`).
//!
//! The XML is machine-written and well formed, so a small scanner is enough:
//! `<System>` gives time, event id, computer, channel and record id;
//! `<EventData>` gives `<Data Name='...'>` pairs.
//!
//! Recognized Security events:
//! - 4625 / 4624: logon failed / succeeded (`authentication`)
//! - 4688: process created
//! - 4720: user account created, 4732: member added to a local group
//! - 4740: account locked out, 1102: audit log cleared

use std::collections::HashMap;
use std::net::IpAddr;

use vigil_common::Timestamp;
use vigil_common::log::{Endpoint, LogRecord, Outcome, ParentProcess, Process, User};

pub fn parse(rec: &mut LogRecord, xml: &str) {
    let Some(system) = between(xml, "<System>", "</System>") else { return };
    if let Some(t) = attr(system, "TimeCreated", "SystemTime").and_then(|t| t.parse::<Timestamp>().ok()) {
        rec.timestamp = t;
    }
    if let Some(c) = element(system, "Computer") {
        rec.host.name = c;
    }
    let event_id = element(system, "EventID").unwrap_or_default();
    rec.event.code = Some(event_id.clone()).filter(|c| !c.is_empty());
    if let Some(ch) = element(system, "Channel") {
        rec.labels.insert("winlog.channel".into(), ch);
    }
    if let Some(p) = attr(system, "Provider", "Name") {
        rec.labels.insert("winlog.provider".into(), p);
    }
    if let Some(r) = element(system, "EventRecordID") {
        rec.labels.insert("winlog.record_id".into(), r);
    }
    let data = event_data(xml);
    let get = |k: &str| data.get(k).map(String::as_str).filter(|v| !v.is_empty() && *v != "-");

    match event_id.as_str() {
        "4625" | "4624" => {
            let ok = event_id == "4624";
            set_action(rec, "authentication", if ok { "logon-success" } else { "logon-failed" }, ok);
            rec.user = get("TargetUserName").map(|n| user(n, get("TargetDomainName")));
            let ip = get("IpAddress").and_then(|v| v.parse::<IpAddr>().ok());
            let port = get("IpPort").and_then(|p| p.parse::<u16>().ok()).filter(|p| *p != 0);
            if ip.is_some() || get("WorkstationName").is_some() {
                rec.source = Some(Endpoint { ip, port, domain: get("WorkstationName").map(str::to_owned) });
            }
            for (k, label) in [("LogonType", "winlog.logon_type"), ("Status", "winlog.status"), ("SubStatus", "winlog.sub_status"), ("AuthenticationPackageName", "winlog.auth_package")] {
                if let Some(v) = get(k) {
                    rec.labels.insert(label.into(), v.to_owned());
                }
            }
        }
        "4688" => {
            set_action(rec, "process", "process-created", true);
            rec.user = get("SubjectUserName").map(|n| user(n, get("SubjectDomainName")));
            let exe = get("NewProcessName").map(str::to_owned);
            rec.process = Some(Process {
                pid: get("NewProcessId").and_then(hex_pid),
                name: exe.as_deref().map(file_name),
                executable: exe,
                command_line: get("CommandLine").map(str::to_owned),
                parent: Some(ParentProcess {
                    pid: get("ProcessId").and_then(hex_pid),
                    name: get("ParentProcessName").map(file_name),
                    command_line: None,
                }),
            });
        }
        "4720" | "4732" | "4740" => {
            let action = match event_id.as_str() {
                "4720" => "user-created",
                "4732" => "group-member-added",
                _ => "account-locked-out",
            };
            set_action(rec, "iam", action, true);
            rec.user = get("TargetUserName").or(get("MemberName")).map(|n| user(n, get("TargetDomainName")));
            if let Some(actor) = get("SubjectUserName") {
                rec.labels.insert("winlog.subject_user".into(), actor.to_owned());
            }
        }
        "1102" => {
            set_action(rec, "configuration", "audit-log-cleared", true);
            rec.user = element(xml, "SubjectUserName").map(|n| User { name: n, domain: None });
        }
        _ => {}
    }
}

fn set_action(rec: &mut LogRecord, category: &str, action: &str, success: bool) {
    rec.event.category = vec![category.into()];
    rec.event.action = Some(action.into());
    rec.event.outcome = Some(if success { Outcome::Success } else { Outcome::Failure });
}

fn user(name: &str, domain: Option<&str>) -> User {
    User { name: name.to_owned(), domain: domain.map(str::to_owned) }
}

/// `0x1a2b` -> 6699.
fn hex_pid(v: &str) -> Option<u32> {
    u32::from_str_radix(v.trim_start_matches("0x"), 16).ok()
}

fn file_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_owned()
}

fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = s.find(open)? + open.len();
    let end = s[start..].find(close)? + start;
    Some(&s[start..end])
}

/// Text of `<tag>` or `<tag attr='..'>`, unescaped. `None` for `<tag/>`.
fn element(s: &str, tag: &str) -> Option<String> {
    let mut rest = s;
    loop {
        let i = rest.find(&format!("<{tag}"))?;
        rest = &rest[i + tag.len() + 1..];
        // Make sure we matched the whole tag name, not a prefix of a longer one.
        if rest.starts_with('>') || rest.starts_with(' ') {
            let gt = rest.find('>')?;
            if rest[..gt].ends_with('/') {
                return None;
            }
            let body = &rest[gt + 1..];
            let end = body.find(&format!("</{tag}>"))?;
            return Some(unescape(&body[..end]));
        }
    }
}

/// Value of `attr` on the first `<tag ...>`. Accepts both quote styles.
fn attr(s: &str, tag: &str, attr: &str) -> Option<String> {
    let i = s.find(&format!("<{tag} "))?;
    let head = &s[i..i + s[i..].find('>')?];
    for q in ['\'', '"'] {
        let key = format!("{attr}={q}");
        if let Some(j) = head.find(&key) {
            let v = &head[j + key.len()..];
            return Some(unescape(&v[..v.find(q)?]));
        }
    }
    None
}

/// `<Data Name='X'>v</Data>` pairs inside `<EventData>`.
fn event_data(xml: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Some(mut rest) = between(xml, "<EventData>", "</EventData>") else { return out };
    while let Some(i) = rest.find("<Data Name=") {
        rest = &rest[i + "<Data Name=".len()..];
        let Some(q) = rest.chars().next().filter(|c| *c == '\'' || *c == '"') else { break };
        let Some(name_end) = rest[1..].find(q) else { break };
        let name = rest[1..1 + name_end].to_owned();
        rest = &rest[1 + name_end + 1..];
        let Some(gt) = rest.find('>') else { break };
        if rest[..gt].ends_with('/') {
            rest = &rest[gt + 1..];
            continue;
        }
        let Some(end) = rest.find("</Data>") else { break };
        out.insert(name, unescape(&rest[gt + 1..end]));
        rest = &rest[end..];
    }
    out
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::normalize;
    use vigil_common::ids::AgentId;
    use vigil_common::raw::{RawLog, SourceKind};

    fn run(xml: &str) -> LogRecord {
        let raw = RawLog {
            agent_id: AgentId::new(),
            source: SourceKind::WindowsEventLog,
            collected_at: Timestamp::from_second(1_800_000_000).unwrap(),
            hostname: "agent-host".into(),
            payload: xml.into(),
        };
        normalize(&raw, Timestamp::now())
    }

    const HEAD: &str = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/>";

    fn system(id: &str) -> String {
        format!("{HEAD}<EventID>{id}</EventID><Version>0</Version><Level>0</Level><TimeCreated SystemTime='2026-12-11T13:20:00.1234567Z'/><EventRecordID>9876</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='8'/><Channel>Security</Channel><Computer>ARBA-PC</Computer><Security/></System>")
    }

    #[test]
    fn logon_failed_network() {
        let r = run(&format!("{}<EventData><Data Name='SubjectUserSid'>S-1-0-0</Data><Data Name='TargetUserName'>fakeuser</Data><Data Name='TargetDomainName'>ARBA-PC</Data><Data Name='Status'>0xc000006d</Data><Data Name='LogonType'>3</Data><Data Name='WorkstationName'>ARBA-PC</Data><Data Name='IpAddress'>192.168.1.77</Data><Data Name='IpPort'>0</Data></EventData></Event>", system("4625")));
        assert_eq!(r.event.action.as_deref(), Some("logon-failed"));
        assert_eq!(r.event.code.as_deref(), Some("4625"));
        assert_eq!(r.host.name, "ARBA-PC");
        assert_eq!(r.timestamp.to_string(), "2026-12-11T13:20:00.1234567Z");
        let u = r.user.unwrap();
        assert_eq!((u.name.as_str(), u.domain.as_deref()), ("fakeuser", Some("ARBA-PC")));
        let src = r.source.unwrap();
        assert_eq!(src.ip.unwrap().to_string(), "192.168.1.77");
        assert_eq!(src.port, None, "port 0 means unknown");
        assert_eq!(r.labels["winlog.logon_type"], "3");
        assert_eq!(r.labels["winlog.record_id"], "9876");
    }

    #[test]
    fn process_created_and_escapes() {
        let r = run(&format!("{}<EventData><Data Name='SubjectUserName'>arba</Data><Data Name='NewProcessId'>0x1a2b</Data><Data Name='NewProcessName'>C:\\Windows\\System32\\cmd.exe</Data><Data Name='ProcessId'>0x10</Data><Data Name='CommandLine'>cmd /c echo a &amp;&amp; echo &lt;b&gt;</Data><Data Name='ParentProcessName'>C:\\Windows\\explorer.exe</Data></EventData></Event>", system("4688")));
        assert_eq!(r.event.action.as_deref(), Some("process-created"));
        let p = r.process.unwrap();
        assert_eq!(p.pid, Some(0x1a2b));
        assert_eq!(p.name.as_deref(), Some("cmd.exe"));
        assert_eq!(p.command_line.as_deref(), Some("cmd /c echo a && echo <b>"));
        assert_eq!(p.parent.unwrap().name.as_deref(), Some("explorer.exe"));
    }

    #[test]
    fn unknown_event_keeps_system_fields() {
        let r = run(&format!("{}<EventData><Data Name='X'/></EventData></Event>", system("5379")));
        assert!(r.event.action.is_none());
        assert_eq!(r.event.code.as_deref(), Some("5379"));
        assert_eq!(r.labels["winlog.channel"], "Security");
        let qualified = run(&format!("{HEAD}<EventID Qualifiers='16384'>7036</EventID><Computer>X</Computer></System></Event>"));
        assert_eq!(qualified.event.code.as_deref(), Some("7036"));
    }
}
