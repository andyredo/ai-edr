//! Sentinel macOS sensor and responder.
//!
//! * `MacSensor`: Endpoint Security (ES) client. Notify events: EXEC, FORK, EXIT, CREATE, CLOSE
//!   (modified), WRITE, RENAME, UNLINK, KEXTLOAD, MMAP (optional). Optional AUTH_EXEC for prevent
//!   mode with an in-memory verdict (cdhash, sha256 cache, path, signing id, team id).
//! * `MacResponder`: kill, quarantine (move + chmod 000 + xattr), isolate via a pf anchor.
//!
//! The crate is empty on non-macOS targets; portable logic (block lists, script argument parsing,
//! filters, process table) is also compiled under `cfg(test)`.
#![cfg(any(target_os = "macos", test))]
#![allow(dead_code)]

pub mod blocklist;
pub mod common;
pub mod filter;
pub mod parse;
pub mod proctable;

#[cfg(target_os = "macos")]
mod ffi;
#[cfg(target_os = "macos")]
mod netext;
#[cfg(target_os = "macos")]
mod out;
#[cfg(target_os = "macos")]
mod responder;
#[cfg(target_os = "macos")]
mod standard;
#[cfg(target_os = "macos")]
mod sensor;

#[cfg(target_os = "macos")]
pub use responder::MacResponder;
#[cfg(target_os = "macos")]
pub use sensor::{MacSensor, MacSensorConfig, ModeRequest, NetControl, SensorMode};
