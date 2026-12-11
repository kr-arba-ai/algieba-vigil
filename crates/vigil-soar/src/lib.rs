//! SOAR: playbooks turn an alert into a proposed response action. Nothing
//! runs on its own: every action that changes access waits for an analyst
//! (see `ResponseAction::needs_approval`), then the agent on the host runs it.
//!
//! - [`playbook`]: playbook files (`playbooks/*.yml`) and loading.
//! - [`guard`]: addresses that are never blocked (loopback, management hosts).
//! - [`propose`]: alert -> proposals (or a reason for skipping).

pub mod guard;
pub mod playbook;
pub mod propose;

pub use guard::Guard;
pub use playbook::{Playbook, PlaybookSet};
pub use propose::{Decision, propose};
