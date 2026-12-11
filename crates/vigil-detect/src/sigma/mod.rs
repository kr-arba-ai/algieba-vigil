//! Aegis: Sigma rules from YAML files.
//!
//! - [`fields`]: a normalized log as the JSON document Sigma rules see
//!   (ECS paths, labels, and native Windows names such as `EventID`).
//! - [`rules`]: loading a rule directory into a [`RuleSet`], plus parsing a
//!   draft rule for the rule tester.
//! - [`detector`]: the [`SigmaDetector`] that runs enabled rules on each log.
//!
//! The evaluator is rsigma; it stays behind these types so it can be swapped.

pub mod detector;
pub mod fields;
pub mod rules;

pub use detector::SigmaDetector;
pub use fields::{EventSource, fields};
pub use rules::{LoadError, RuleSet, SigmaRule, explain, parse_rules};
