//! Small scanner for Windows Event Log XML as `EvtRender` writes it. The XML
//! is machine-written and well formed, so string search is enough. Used by
//! the server's parser and by the Sigma field builder in vigil-detect.

use std::collections::HashMap;

/// Text between the first `open` and the next `close`.
pub fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let start = s.find(open)? + open.len();
    let end = s[start..].find(close)? + start;
    Some(&s[start..end])
}

/// Text of `<tag>` or `<tag attr='..'>`, unescaped. `None` for `<tag/>`.
pub fn element(s: &str, tag: &str) -> Option<String> {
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
pub fn attr(s: &str, tag: &str, attr: &str) -> Option<String> {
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
pub fn event_data(xml: &str) -> HashMap<String, String> {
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

pub fn unescape(s: &str) -> String {
    s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}
