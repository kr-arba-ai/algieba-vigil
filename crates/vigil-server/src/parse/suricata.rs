//! Suricata `eve.json`, one JSON object per line.
//!
//! Every event type gets the shared fields (time, 5-tuple, app protocol,
//! flow id). Recognized types add more:
//! - `alert`: `event.kind=alert`, signature id/name/category/severity and
//!   MITRE ids from rule metadata (labels); the detector turns these into alerts
//! - `dns`, `http`, `tls`, `flow`, `ssh`: protocol fields
//!
//! Lines that are not JSON stay unparsed records.

use std::net::IpAddr;

use serde_json::Value;
use vigil_common::Timestamp;
use vigil_common::log::{Dns, Endpoint, EventKind, LogRecord, Network, Outcome, Url};

pub fn parse(rec: &mut LogRecord, line: &str) {
    let Ok(v) = serde_json::from_str::<Value>(line) else { return };
    let s = |path: &[&str]| -> Option<String> {
        let mut cur = &v;
        for p in path {
            cur = cur.get(*p)?;
        }
        match cur {
            Value::String(x) => Some(x.clone()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    };

    if let Some(t) = s(&["timestamp"]).as_deref().and_then(parse_time) {
        rec.timestamp = t;
    }
    let event_type = s(&["event_type"]).unwrap_or_default();
    rec.labels.insert("suricata.event_type".into(), event_type.clone());
    if let Some(id) = s(&["flow_id"]) {
        rec.labels.insert("suricata.flow_id".into(), id);
    }
    if let Some(i) = s(&["in_iface"]) {
        rec.labels.insert("suricata.in_iface".into(), i);
    }
    rec.source = endpoint(s(&["src_ip"]), s(&["src_port"]));
    rec.destination = endpoint(s(&["dest_ip"]), s(&["dest_port"]));
    let transport = s(&["proto"]).map(|p| p.to_ascii_lowercase());
    let app = s(&["app_proto"]).filter(|a| a != "failed");
    if transport.is_some() || app.is_some() {
        rec.network = Some(Network { transport, protocol: app });
    }

    match event_type.as_str() {
        "alert" => {
            rec.event.kind = EventKind::Alert;
            rec.event.category = vec!["intrusion_detection".into()];
            rec.event.action = Some("ids-alert".into());
            rec.event.code = s(&["alert", "signature_id"]);
            // "allowed" in IDS mode, "blocked" when Suricata runs inline (IPS).
            rec.event.outcome = Some(match s(&["alert", "action"]).as_deref() {
                Some("blocked") => Outcome::Failure,
                _ => Outcome::Success,
            });
            for (path, label) in [
                (&["alert", "signature"][..], "suricata.signature"),
                (&["alert", "signature_id"][..], "suricata.signature_id"),
                (&["alert", "category"][..], "suricata.category"),
                (&["alert", "severity"][..], "suricata.severity"),
                (&["alert", "action"][..], "suricata.action"),
            ] {
                if let Some(x) = s(path) {
                    rec.labels.insert(label.into(), x);
                }
            }
            // ET rules carry `metadata: { mitre_technique_id: ["T1046"] }`.
            if let Some(Value::Array(ids)) = v.pointer("/alert/metadata/mitre_technique_id") {
                let ids: Vec<&str> = ids.iter().filter_map(Value::as_str).collect();
                if !ids.is_empty() {
                    rec.labels.insert("suricata.mitre_technique_id".into(), ids.join(","));
                }
            }
        }
        "dns" => {
            rec.event.category = vec!["network".into()];
            // eve v2 puts rrname at dns.rrname; Suricata 8 queries under dns.queries[].
            let name = s(&["dns", "rrname"]).or_else(|| v.pointer("/dns/queries/0/rrname").and_then(Value::as_str).map(str::to_owned));
            let kind = s(&["dns", "type"]).unwrap_or_default();
            rec.event.action = Some(if kind == "answer" { "dns-answer" } else { "dns-query" }.into());
            if let Some(n) = name {
                rec.dns = Some(Dns { question_name: n });
            }
        }
        "http" => {
            rec.event.category = vec!["network".into(), "web".into()];
            rec.event.action = Some("http-request".into());
            if let (Some(h), Some(u)) = (s(&["http", "hostname"]), s(&["http", "url"])) {
                rec.url = Some(Url { full: format!("http://{h}{u}") });
            }
            for (k, label) in [("http_method", "http.method"), ("status", "http.status"), ("http_user_agent", "http.user_agent")] {
                if let Some(x) = s(&["http", k]) {
                    rec.labels.insert(label.into(), x);
                }
            }
        }
        "tls" => {
            rec.event.category = vec!["network".into()];
            rec.event.action = Some("tls-handshake".into());
            for (k, label) in [("sni", "tls.sni"), ("version", "tls.version"), ("ja3s", "tls.ja3s")] {
                if let Some(x) = s(&["tls", k]) {
                    rec.labels.insert(label.into(), x);
                }
            }
        }
        "ssh" => {
            rec.event.category = vec!["network".into()];
            rec.event.action = Some("ssh-session".into());
            if let Some(x) = s(&["ssh", "client", "software_version"]) {
                rec.labels.insert("ssh.client".into(), x);
            }
        }
        "flow" => {
            rec.event.category = vec!["network".into()];
            rec.event.action = Some("flow".into());
            for (k, label) in [("bytes_toserver", "flow.bytes_toserver"), ("bytes_toclient", "flow.bytes_toclient"), ("state", "flow.state")] {
                if let Some(x) = s(&["flow", k]) {
                    rec.labels.insert(label.into(), x);
                }
            }
        }
        _ => {}
    }
}

/// Suricata writes `2026-12-11T13:20:00.123456+0000` (no colon in the offset).
fn parse_time(t: &str) -> Option<Timestamp> {
    if let Ok(ts) = t.parse() {
        return Some(ts);
    }
    let (head, off) = t.split_at(t.len().checked_sub(5)?);
    if (off.starts_with('+') || off.starts_with('-')) && off[1..].bytes().all(|b| b.is_ascii_digit()) {
        return format!("{head}{}:{}", &off[..3], &off[3..]).parse().ok();
    }
    None
}

fn endpoint(ip: Option<String>, port: Option<String>) -> Option<Endpoint> {
    let ip: IpAddr = ip?.parse().ok()?;
    Some(Endpoint { ip: Some(ip), port: port.and_then(|p| p.parse().ok()), domain: None })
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
            source: SourceKind::SuricataEve,
            collected_at: Timestamp::from_second(1_800_000_000).unwrap(),
            hostname: "sensor-1".into(),
            payload: line.into(),
        };
        normalize(&raw, Timestamp::now())
    }

    #[test]
    fn alert_with_mitre() {
        let r = run(r#"{"timestamp":"2026-12-11T13:20:00.123456+0000","flow_id":1234,"in_iface":"ens3","event_type":"alert","src_ip":"203.0.113.45","src_port":51515,"dest_ip":"198.51.100.128","dest_port":22,"proto":"TCP","app_proto":"ssh","alert":{"action":"allowed","gid":1,"signature_id":2001219,"rev":20,"signature":"ET SCAN Potential SSH Scan","category":"Attempted Information Leak","severity":2,"metadata":{"mitre_technique_id":["T1046"]}}}"#);
        assert_eq!(r.event.kind, EventKind::Alert);
        assert_eq!(r.event.action.as_deref(), Some("ids-alert"));
        assert_eq!(r.event.code.as_deref(), Some("2001219"));
        assert_eq!(r.timestamp.to_string(), "2026-12-11T13:20:00.123456Z");
        assert_eq!(r.source.unwrap().ip.unwrap().to_string(), "203.0.113.45");
        assert_eq!(r.destination.unwrap().port, Some(22));
        assert_eq!(r.network.unwrap().transport.as_deref(), Some("tcp"));
        assert_eq!(r.labels["suricata.signature"], "ET SCAN Potential SSH Scan");
        assert_eq!(r.labels["suricata.severity"], "2");
        assert_eq!(r.labels["suricata.mitre_technique_id"], "T1046");
        assert_eq!(r.host.name, "sensor-1");
    }

    #[test]
    fn dns_http_and_garbage() {
        let d = run(r#"{"timestamp":"2026-12-11T13:20:01.000000+0900","event_type":"dns","src_ip":"198.51.100.128","src_port":40000,"dest_ip":"8.8.8.8","dest_port":53,"proto":"UDP","dns":{"type":"query","rrname":"example.com"}}"#);
        assert_eq!(d.event.action.as_deref(), Some("dns-query"));
        assert_eq!(d.dns.unwrap().question_name, "example.com");
        assert_eq!(d.timestamp.to_string(), "2026-12-11T04:20:01Z");
        let h = run(r#"{"timestamp":"2026-12-11T13:20:02.000000+0000","event_type":"http","src_ip":"10.0.0.5","dest_ip":"198.51.100.128","proto":"TCP","http":{"hostname":"w1","url":"/login?x=1","http_method":"POST","status":401}}"#);
        assert_eq!(h.url.unwrap().full, "http://w1/login?x=1");
        assert_eq!(h.labels["http.status"], "401");
        let g = run("not json");
        assert!(g.event.action.is_none());
        assert_eq!(g.event.original.as_deref(), Some("not json"));
    }
}
