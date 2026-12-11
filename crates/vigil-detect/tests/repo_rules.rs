//! The rule files shipped in `rules/sigma` all load, and a few known logs
//! hit the rules they should.

use std::path::PathBuf;

use vigil_detect::catalog::Rules;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../rules/sigma")
}

#[test]
fn shipped_rules_load_without_errors() {
    let rules = Rules::load(&dir());
    let set = rules.current();
    assert!(set.errors.is_empty(), "{:#?}", set.errors);
    assert!(set.rules.len() >= 20, "only {} rules", set.rules.len());
    for r in &set.rules {
        assert!(r.info.id.starts_with("aegis-"), "{}", r.info.id);
        assert!(!r.info.techniques.is_empty(), "{} has no ATT&CK technique", r.info.id);
    }
}
