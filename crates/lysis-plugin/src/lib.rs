//! The Lysis plugin protocol, interface version 1 (see "The protocol,
//! interface version 1" in `docs/design.md`).
//!
//! A plugin is a separate program that reads DER messages on its standard
//! input and answers on its standard output. This crate holds:
//!
//! - [`proto`]: the messages and the checks every side applies to them;
//! - [`frame`]: reading and writing one message, with the protocol's
//!   ceiling checked before a message is read;
//! - [`host`]: starting a plugin, talking to it and holding it to its
//!   limits;
//! - [`serve`]: the plugin's side, for plugins written in Rust;
//! - [`set`]: the installed plugins, each accepted by its signed manifest,
//!   and which one serves an id. The host runs only an
//!   [`set::InstalledPlugin`].

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

pub mod error;
pub mod frame;
pub mod host;
mod pipes;
pub mod proto;
pub mod serve;
pub mod set;

pub use error::{Error, ErrorKind, Result};
/// The trust checks a plugin passes before it runs, for a host's settings.
pub use lysis_trust as trust;
