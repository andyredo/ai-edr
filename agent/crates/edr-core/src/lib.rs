//! Sentinel agent core: OS-independent pieces of the endpoint agent.
//!
//! Data flow: `Sensor` -> channel -> `pipeline::Pipeline` (process table +
//! script following -> exclusions -> Sigma/IOC detection -> local response)
//! -> `queue::DiskQueue` -> `uploader::Uploader` -> server.

pub mod bundle;
pub mod csr;
pub mod detect;
pub mod event;
pub mod ioc;
pub mod logger;
pub mod pipeline;
pub mod policy;
pub mod proctable;
pub mod queue;
pub mod response;
pub mod rules_store;
pub mod script;
pub mod sensor;
pub mod sigma;
pub mod transport;
pub mod uploader;
pub mod util;

pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
