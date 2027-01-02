//! The workspace's Windows file-system calls, and nothing else.
//!
//! The Windows half of the config file check in `lysis-cli`: the file's
//! access list may grant write access only to the current user, SYSTEM and
//! Administrators ("Configurable values" in `docs/design.md`). And the
//! attributes extract sets back: read-only, hidden, system and archive.
//!
//! This crate holds the workspace's Win32 `unsafe` code: reading an access
//! list needs the Win32 security API, and setting attributes the file
//! information calls, and the safe wrappers on
//! crates.io have had no release since 2021. Every `unsafe` block says why
//! it is sound. It also reads and sets
//! the security descriptor extract records and applies (step 9f), and
//! holds the plain-Rust check of such a descriptor ([`winsd`]) that every
//! reader runs and [`set_security`] runs again, so no bytes reach Windows
//! unchecked. On other systems only that check is here.

#![cfg_attr(coverage_nightly, feature(coverage_attribute))]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

pub mod winsd;

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::*;
