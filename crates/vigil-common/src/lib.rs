//! Shared types and module traits for Algieba Vigil.
//!
//! Every other crate depends on this one. It defines the three kinds of data
//! the product handles and the contracts modules use to talk to each other:
//!
//! - [`log::LogRecord`]: a normalized log line (an ECS subset), stored in ClickHouse.
//! - [`alert::Alert`]: a detection rule matched one or more logs.
//! - [`event::Event`]: alerts grouped into the unit an analyst works on (`EVT-0142`).
//!
//! Screens link to each other through the shared keys in [`entity::Entity`]
//! (host, IP, user, event id). Modules exchange data over the topics in
//! [`bus`], and plug in through the traits in [`module`].

pub mod alert;
pub mod bus;
pub mod command;
pub mod config;
pub mod entity;
pub mod error;
pub mod event;
pub mod heartbeat;
pub mod ids;
pub mod inventory;
pub mod log;
pub mod module;
pub mod raw;
pub mod risk;
pub mod winxml;

pub use error::{Error, Result};

/// Point in time, always UTC. Re-exported so every crate uses the same type.
pub type Timestamp = jiff::Timestamp;
