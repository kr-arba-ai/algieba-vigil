//! AI analysis for Vigil.
//!
//! Flow for "AI로 분석하기" on one event:
//! 1. [`context::build`] turns the event, its alerts and a sample of their
//!    logs into text, and lists the identifiers in it.
//! 2. [`redact::Pseudonymizer`] (the Prompt module) swaps IPs, accounts and
//!    host names for `IP_1`, `USER_1`, `HOST_1`. The mapping stays on the
//!    server.
//! 3. [`claude::ClaudeAnalyzer`] sends only the pseudonymized text to the
//!    Claude Messages API and gets a verdict back as JSON.
//! 4. [`redact::restore`] puts the real values back into the answer.
//!
//! Nothing here runs on its own: the server calls it when a user presses
//! the button.

pub mod claude;
pub mod context;
pub mod redact;
