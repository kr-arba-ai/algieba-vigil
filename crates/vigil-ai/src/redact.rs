//! Prompt module: replaces identifiers with stable placeholders before any
//! text leaves the server, and puts them back into the answer.
//!
//! - Known values (from event entities and log fields) are registered with
//!   their kind: `IP_n`, `USER_n`, `HOST_n`.
//! - IP addresses that appear anywhere in the text are found and added as
//!   `IP_n` even if nobody registered them.
//! - A value is only replaced as a whole token, so `10.0.0.1` does not hit
//!   inside `10.0.0.12`, and `root` does not hit inside `rootkit`.
//! - Public domain names (DNS questions, URLs to outside sites) are left as
//!   they are, because they are what the analysis is about.

use std::collections::HashMap;
use std::net::IpAddr;

use vigil_common::entity::Entity;
use vigil_common::module::{Redacted, Redactor};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Ip,
    User,
    Host,
}

impl Kind {
    fn prefix(self) -> &'static str {
        match self {
            Kind::Ip => "IP",
            Kind::User => "USER",
            Kind::Host => "HOST",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Pseudonymizer {
    /// Original value -> placeholder, in the order they were added.
    map: Vec<(String, String)>,
    index: HashMap<String, usize>,
    counters: HashMap<Kind, usize>,
}

impl Pseudonymizer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a value and returns its placeholder. The same value always
    /// gets the same placeholder. Empty values are ignored.
    pub fn add(&mut self, kind: Kind, value: &str) -> Option<String> {
        let value = value.trim();
        if value.is_empty() || value == "-" {
            return None;
        }
        if let Some(&i) = self.index.get(value) {
            return Some(self.map[i].1.clone());
        }
        let n = self.counters.entry(kind).or_insert(0);
        *n += 1;
        let placeholder = format!("{}_{}", kind.prefix(), n);
        self.index.insert(value.to_owned(), self.map.len());
        self.map.push((value.to_owned(), placeholder.clone()));
        Some(placeholder)
    }

    pub fn add_entity(&mut self, e: &Entity) {
        match e {
            Entity::Ip(ip) => self.add(Kind::Ip, &ip.to_string()),
            Entity::User(u) => self.add(Kind::User, u),
            Entity::Host(h) => self.add(Kind::Host, h),
            // Event numbers are our own ids, not personal data.
            Entity::Event(_) => None,
        };
    }

    /// Pseudonymizes `text`. IPs found in the text are registered first.
    pub fn redact_mut(&mut self, text: &str) -> Redacted {
        for token in text.split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':')) {
            // "::1" keeps its leading colons; "host:10.0.0.1" and a
            // sentence-ending "." do not belong to the address.
            let token = token.trim_end_matches(['.', ':']);
            let ip = [token, token.trim_start_matches(':')]
                .into_iter()
                .find(|t| t.len() >= 3 && t.parse::<IpAddr>().is_ok());
            if let Some(ip) = ip {
                self.add(Kind::Ip, ip);
            }
        }
        Redacted { text: replace_tokens(text, &self.map), mappings: self.map.clone() }
    }
}

impl Redactor for Pseudonymizer {
    fn redact(&self, text: &str) -> Redacted {
        self.clone().redact_mut(text)
    }
}

/// Puts the original values back into text written with placeholders.
pub fn restore(text: &str, mappings: &[(String, String)]) -> String {
    let reversed: Vec<(String, String)> = mappings.iter().map(|(o, p)| (p.clone(), o.clone())).collect();
    replace_tokens(text, &reversed)
}

/// One left-to-right pass: at each position the longest matching key that
/// stands as a whole token is replaced. Replaced text is never scanned
/// again, so a placeholder cannot be hit by another key.
fn replace_tokens(text: &str, pairs: &[(String, String)]) -> String {
    let mut keys: Vec<&(String, String)> = pairs.iter().filter(|(k, _)| !k.is_empty()).collect();
    keys.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    'outer: while i < text.len() {
        let rest = &text[i..];
        let before = text[..i].chars().next_back();
        if !before.is_some_and(is_word) {
            for (k, v) in &keys {
                if rest.starts_with(k.as_str()) && !rest[k.len()..].chars().next().is_some_and(is_word) {
                    out.push_str(v);
                    i += k.len();
                    continue 'outer;
                }
            }
        }
        let c = rest.chars().next().expect("i is a char boundary inside text");
        out.push(c);
        i += c.len_utf8();
    }
    out
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_whole_tokens_and_restores() {
        let mut p = Pseudonymizer::new();
        p.add(Kind::User, "root");
        p.add(Kind::Host, "arba-w1");
        let r = p.redact_mut("Failed password for root from 10.0.0.1 port 22 on arba-w1; rootkit at 10.0.0.12, v6 ::1.");
        assert_eq!(r.text, "Failed password for USER_1 from IP_1 port 22 on HOST_1; rootkit at IP_2, v6 IP_3.");
        assert_eq!(restore("IP_1 and IP_2 tried USER_1 on HOST_1", &r.mappings), "10.0.0.1 and 10.0.0.12 tried root on arba-w1");
    }

    #[test]
    fn same_value_same_placeholder_and_no_false_ips() {
        let mut p = Pseudonymizer::new();
        let a = p.add(Kind::Ip, "203.0.113.45");
        assert_eq!(a, p.add(Kind::Ip, "203.0.113.45"));
        let r = p.redact_mut(r#"{"ts":"2026-12-11T13:20:00.123Z","sid":2001219,"hash":"deadbeef","ip":"203.0.113.45"}"#);
        assert_eq!(r.mappings.len(), 1);
        assert!(r.text.ends_with(r#""ip":"IP_1"}"#));
        // Placeholders are tokens too: IP_1 does not hit inside IP_12.
        let many: Vec<(String, String)> = (1..=12).map(|n| (format!("10.0.0.{n}"), format!("IP_{n}"))).collect();
        assert_eq!(restore("IP_12 IP_1", &many), "10.0.0.12 10.0.0.1");
    }
}
