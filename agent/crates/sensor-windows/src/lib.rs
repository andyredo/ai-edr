//! Sentinel Windows sensor and responder.
//!
//! * `WindowsSensor` runs one real-time ETW session (user mode, via `ferrisetw`) with providers:
//!   Kernel-Process, Kernel-File, Kernel-Network, DNS-Client, Kernel-Registry, PowerShell (4104).
//! * `WindowsResponder` implements kill / quarantine / network isolation.
//!
//! The crate is empty on non-Windows targets. Portable helpers (filters, parsers, process table)
//! are additionally compiled under `cfg(test)` so they can be unit tested on any host.
#![cfg(any(windows, test))]
#![allow(dead_code)]

pub mod common;
pub mod filter;
pub mod proctable;

#[cfg(windows)]
mod etw;
#[cfg(windows)]
mod procinfo;
#[cfg(windows)]
mod responder;
#[cfg(windows)]
mod sensor;

#[cfg(windows)]
pub use responder::WindowsResponder;
#[cfg(windows)]
pub use sensor::{WindowsSensor, WindowsSensorConfig};
