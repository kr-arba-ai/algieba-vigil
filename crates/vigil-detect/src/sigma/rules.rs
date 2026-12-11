//! Loading Sigma YAML into compiled rules.
//!
//! A rule directory is read recursively (`*.yml`, `*.yaml`). A file that
//! fails to parse, or a rule that fails to compile, is skipped and reported
//! in [`RuleSet::errors`]; the other rules still load. Correlation and
//! filter documents are reported as unsupported: thresholds and sequences
//! are the built-in rules in [`crate::bruteforce`] for now.

use std::path::{Path, PathBuf};

use rsigma_eval::CompiledRule;
use rsigma_eval::event::JsonEvent;
use rsigma_eval::explain::RuleExplanation;
use rsigma_parser::Level;
use serde::Serialize;
use serde_json::Value;
use vigil_common::alert::{RuleKind, RuleLevel};

use crate::catalog::{RuleInfo, RuleOrigin};
use crate::sigma::EventSource;

/// One loaded rule: what the screens show, and what the evaluator runs.
pub struct SigmaRule {
    pub info: RuleInfo,
    /// The YAML document as written in the file.
    pub yaml: String,
    pub compiled: CompiledRule,
}

impl SigmaRule {
    /// Logsource check, then the detection itself.
    pub fn matches(&self, src: &EventSource, event: &JsonEvent) -> bool {
        let ls = &self.compiled.logsource;
        src.accepts(ls.product.as_deref(), ls.service.as_deref(), ls.category.as_deref())
            && rsigma_eval::evaluate_rule(&self.compiled, event).is_some()
    }

    pub fn accepts(&self, src: &EventSource) -> bool {
        let ls = &self.compiled.logsource;
        src.accepts(ls.product.as_deref(), ls.service.as_deref(), ls.category.as_deref())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadError {
    /// File path relative to the rule directory, or `draft`.
    pub file: String,
    pub message: String,
}

#[derive(Default)]
pub struct RuleSet {
    pub dir: PathBuf,
    pub rules: Vec<SigmaRule>,
    pub errors: Vec<LoadError>,
}

impl RuleSet {
    pub fn load_dir(dir: &Path) -> Self {
        let mut set = RuleSet { dir: dir.to_owned(), ..Default::default() };
        let mut files = Vec::new();
        collect_files(dir, &mut files);
        files.sort();
        for path in files {
            let rel = path.strip_prefix(dir).unwrap_or(&path).to_string_lossy().replace('\\', "/");
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => {
                    set.errors.push(LoadError { file: rel, message: e.to_string() });
                    continue;
                }
            };
            let (rules, errors) = parse_rules(&text, &rel);
            set.errors.extend(errors);
            for r in rules {
                if set.rules.iter().any(|o| o.info.id == r.info.id) {
                    set.errors.push(LoadError { file: rel.clone(), message: format!("룰 id `{}`가 중복되어 건너뜀", r.info.id) });
                } else {
                    set.rules.push(r);
                }
            }
        }
        if !dir.is_dir() {
            set.errors.push(LoadError { file: dir.display().to_string(), message: "룰 디렉터리가 없습니다".into() });
        }
        set
    }

    pub fn get(&self, id: &str) -> Option<&SigmaRule> {
        self.rules.iter().find(|r| r.info.id == id)
    }
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_files(&p, out);
        } else if matches!(p.extension().and_then(|x| x.to_str()), Some("yml" | "yaml")) {
            out.push(p);
        }
    }
}

/// Parses one file (or a draft from the rule tester). `file` names it in
/// errors and in the rule's origin.
pub fn parse_rules(text: &str, file: &str) -> (Vec<SigmaRule>, Vec<LoadError>) {
    let err = |m: String| LoadError { file: file.to_owned(), message: m };
    let collection = match rsigma_parser::parse_sigma_yaml(text) {
        Ok(c) => c,
        Err(e) => return (Vec::new(), vec![err(e.to_string())]),
    };
    let mut errors: Vec<LoadError> = collection.diagnostics.iter().map(|d| err(d.message.clone())).collect();
    if !collection.correlations.is_empty() {
        errors.push(err(format!("상관 룰 {}개는 아직 지원하지 않아 건너뜀", collection.correlations.len())));
    }
    if !collection.filters.is_empty() {
        errors.push(err(format!("필터 {}개는 아직 지원하지 않아 건너뜀", collection.filters.len())));
    }
    let docs = documents(text);
    let stem = file.rsplit('/').next().unwrap_or(file).trim_end_matches(".yaml").trim_end_matches(".yml");
    let mut rules = Vec::new();
    let many = collection.rules.len() > 1;
    for (i, rule) in collection.rules.iter().enumerate() {
        let compiled = match rsigma_eval::compile_rule(rule) {
            Ok(c) => c,
            Err(e) => {
                errors.push(err(format!("{}: {e}", rule.title)));
                continue;
            }
        };
        let id = rule.id.clone().unwrap_or_else(|| if many { format!("sigma-{stem}-{}", i + 1) } else { format!("sigma-{stem}") });
        let (techniques, tactics) = attack_tags(&rule.tags);
        let ls = &rule.logsource;
        let logsource = [ls.product.as_deref(), ls.service.as_deref(), ls.category.as_deref()]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" / ");
        let info = RuleInfo {
            id,
            title: rule.title.clone(),
            level: level(rule.level),
            kind: RuleKind::Single,
            origin: RuleOrigin::Sigma { file: file.to_owned() },
            techniques,
            tactics,
            description: rule.description.clone(),
            logsource,
            falsepositives: rule.falsepositives.clone(),
            author: rule.author.clone(),
            status: rule.status.map(|s| format!("{s:?}").to_ascii_lowercase()),
            references: rule.references.clone(),
        };
        let yaml = docs.get(i).cloned().unwrap_or_else(|| text.to_owned());
        rules.push(SigmaRule { info, yaml, compiled });
    }
    (rules, errors)
}

/// Splits a multi-document file on `---` lines so each rule shows its own text.
fn documents(text: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    for line in text.lines() {
        if line.trim_end() == "---" {
            out.push(String::new());
        } else {
            let cur = out.last_mut().expect("never empty");
            cur.push_str(line);
            cur.push('\n');
        }
    }
    out.retain(|d| d.lines().any(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')));
    out
}

/// `attack.t1548.003` -> technique `T1548.003`; `attack.privilege_escalation` -> tactic.
fn attack_tags(tags: &[String]) -> (Vec<String>, Vec<String>) {
    let mut techniques = Vec::new();
    let mut tactics = Vec::new();
    for t in tags {
        let Some(rest) = t.strip_prefix("attack.") else { continue };
        if rest.len() > 1 && rest.starts_with(['t', 'T']) && rest[1..].starts_with(|c: char| c.is_ascii_digit()) {
            techniques.push(rest.to_ascii_uppercase());
        } else if !rest.starts_with(['g', 'G', 's', 'S']) || !rest[1..].starts_with(|c: char| c.is_ascii_digit()) {
            tactics.push(rest.to_owned());
        }
    }
    (techniques, tactics)
}

fn level(l: Option<Level>) -> RuleLevel {
    match l {
        Some(Level::Critical) => RuleLevel::Critical,
        Some(Level::High) => RuleLevel::High,
        Some(Level::Medium) => RuleLevel::Medium,
        Some(Level::Low) => RuleLevel::Low,
        _ => RuleLevel::Informational,
    }
}

/// Rule-tester trace: per condition and field, matched or why not.
#[derive(Debug, Serialize)]
pub struct Explained {
    /// False when the log's source is not what the rule's logsource asks for;
    /// the rule then never runs on it, whatever the trace says.
    pub logsource_ok: bool,
    pub matched: bool,
    pub trace: RuleExplanation,
}

pub fn explain(rule: &SigmaRule, src: &EventSource, doc: &Value) -> Explained {
    let event = JsonEvent::borrow(doc);
    let trace = rsigma_eval::explain::explain_rule(&rule.compiled, &event);
    let logsource_ok = rule.accepts(src);
    Explained { logsource_ok, matched: logsource_ok && trace.matched, trace }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO: &str = "title: A\nid: a-1\nlevel: high\ntags: [attack.t1548.003, attack.privilege_escalation]\n\
        logsource: {product: linux}\ndetection:\n  s: {event.action: x}\n  condition: s\n---\n\
        title: B\nlogsource: {product: linux}\ndetection:\n  s: {event.action: y}\n  condition: s\n";

    #[test]
    fn parses_documents_and_tags() {
        let (rules, errors) = parse_rules(TWO, "linux/two.yml");
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].info.techniques, vec!["T1548.003"]);
        assert_eq!(rules[0].info.tactics, vec!["privilege_escalation"]);
        assert_eq!(rules[0].info.level, RuleLevel::High);
        assert_eq!(rules[1].info.id, "sigma-two-2");
        assert!(rules[1].yaml.starts_with("title: B"));
    }

    #[test]
    fn bad_rule_is_reported() {
        let (rules, errors) = parse_rules("title: x\ndetection:\n  a: {b: 1}\n  condition: a and c\n", "draft");
        assert!(rules.is_empty());
        assert_eq!(errors.len(), 1);
    }
}
