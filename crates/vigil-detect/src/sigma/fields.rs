//! The document a Sigma rule is evaluated against.
//!
//! Three layers, later ones never overwrite earlier ones:
//! 1. The normalized record as nested JSON (`event.action`, `source.ip`).
//! 2. Labels as flat dotted keys (`process.command_line`, `winlog.logon_type`).
//! 3. For Windows, the native names SigmaHQ rules use: `EventID`, `Channel`,
//!    every `<EventData>` field (`TargetUserName`, `LogonType`, ...), and for
//!    4688 the process-creation names `Image` and `ParentImage`.
//!
//! [`EventSource`] answers the rule's `logsource` (product, service, category).

use serde_json::{Map, Value};
use vigil_common::log::LogRecord;
use vigil_common::winxml;

pub fn fields(log: &LogRecord) -> Value {
    let mut doc = match serde_json::to_value(log) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    };
    for (k, v) in &log.labels {
        doc.entry(k.clone()).or_insert_with(|| Value::String(v.clone()));
    }
    if log.event.dataset == "windows.eventlog"
        && let Some(xml) = log.event.original.as_deref()
    {
        add_windows(&mut doc, xml);
    }
    Value::Object(doc)
}

fn add_windows(doc: &mut Map<String, Value>, xml: &str) {
    let Some(system) = winxml::between(xml, "<System>", "</System>") else { return };
    let mut put = |k: &str, v: Value| {
        doc.entry(k.to_owned()).or_insert(v);
    };
    let event_id = winxml::element(system, "EventID");
    if let Some(id) = &event_id {
        put("EventID", id.parse::<u64>().map(Value::from).unwrap_or_else(|_| Value::String(id.clone())));
    }
    for (tag, key) in [("Channel", "Channel"), ("Computer", "Computer")] {
        if let Some(v) = winxml::element(system, tag) {
            put(key, Value::String(v));
        }
    }
    if let Some(p) = winxml::attr(system, "Provider", "Name") {
        put("Provider_Name", Value::String(p));
    }
    let data = winxml::event_data(xml);
    if event_id.as_deref() == Some("4688") {
        // Sigma's windows-audit mapping for process creation.
        for (from, to) in [("NewProcessName", "Image"), ("ParentProcessName", "ParentImage")] {
            if let Some(v) = data.get(from) {
                put(to, Value::String(v.clone()));
            }
        }
    }
    for (k, v) in data {
        put(&k, Value::String(v));
    }
}

/// What a log offers to a rule's `logsource`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EventSource {
    pub product: String,
    pub services: Vec<String>,
    pub categories: Vec<String>,
}

impl EventSource {
    pub fn of(log: &LogRecord) -> Self {
        let mut services = Vec::new();
        let mut categories = Vec::new();
        let product = match log.event.dataset.as_str() {
            "linux.auth" => {
                services.push("auth".into());
                if let Some(name) = log.process.as_ref().and_then(|p| p.name.as_deref()) {
                    services.push(name.to_ascii_lowercase());
                }
                "linux"
            }
            "windows.eventlog" => {
                if let Some(ch) = log.labels.get("winlog.channel") {
                    services.push(ch.to_ascii_lowercase());
                }
                if log.event.code.as_deref() == Some("4688") {
                    categories.push("process_creation".into());
                }
                "windows"
            }
            "suricata.eve" => {
                services.push("eve".into());
                "suricata"
            }
            other => other,
        };
        Self { product: product.into(), services, categories }
    }

    /// True if every key the rule's logsource sets is offered.
    pub fn accepts(&self, product: Option<&str>, service: Option<&str>, category: Option<&str>) -> bool {
        let has = |list: &[String], want: &str| list.iter().any(|v| v.eq_ignore_ascii_case(want));
        product.is_none_or(|p| p.eq_ignore_ascii_case(&self.product))
            && service.is_none_or(|s| has(&self.services, s))
            && category.is_none_or(|c| has(&self.categories, c))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_log;

    #[test]
    fn windows_native_names() {
        let xml = "<Event><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4688</EventID>\
            <Channel>Security</Channel><Computer>pc1</Computer></System><EventData>\
            <Data Name='NewProcessName'>C:\\Windows\\System32\\whoami.exe</Data>\
            <Data Name='CommandLine'>whoami /all</Data></EventData></Event>";
        let mut log = test_log("windows.eventlog");
        log.event.original = Some(xml.into());
        log.event.code = Some("4688".into());
        log.labels.insert("winlog.channel".into(), "Security".into());
        let doc = fields(&log);
        assert_eq!(doc["EventID"], 4688);
        assert_eq!(doc["Image"], "C:\\Windows\\System32\\whoami.exe");
        assert_eq!(doc["CommandLine"], "whoami /all");
        assert_eq!(doc["Channel"], "Security");
        let src = EventSource::of(&log);
        assert!(src.accepts(Some("windows"), None, Some("process_creation")));
        assert!(src.accepts(Some("windows"), Some("security"), None));
        assert!(!src.accepts(Some("linux"), None, None));
    }
}
