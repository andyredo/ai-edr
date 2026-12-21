//! Sensor and responder traits (docs/CONTRACTS.md section 7).
//!
//! Sensors should send with `try_send` on the (bounded) channel and count
//! drops rather than block: blocking a kernel event reader causes the kernel
//! to drop events anyway, and an agent must never stall the host.

pub trait Sensor: Send {
    /// Start producing raw events into `tx`. Must return quickly; spawn threads as needed.
    fn start(&mut self, tx: crossbeam_channel::Sender<crate::event::Event>) -> anyhow::Result<()>;
    fn stop(&mut self);
    fn name(&self) -> &'static str;
}

pub trait Responder: Send + Sync {
    fn kill_process(&self, pid: u32) -> anyhow::Result<()>;
    fn quarantine_file(&self, path: &std::path::Path, vault: &std::path::Path) -> anyhow::Result<std::path::PathBuf>;
    fn isolate_host(&self, allow: &[String]) -> anyhow::Result<()>;
    fn release_host(&self) -> anyhow::Result<()>;
}

/// Responder that refuses everything; used offline (`scan-file`, `test-rules`)
/// and on platforms without a responder.
pub struct NullResponder;

impl Responder for NullResponder {
    fn kill_process(&self, _pid: u32) -> anyhow::Result<()> {
        anyhow::bail!("responder disabled")
    }
    fn quarantine_file(&self, _path: &std::path::Path, _vault: &std::path::Path) -> anyhow::Result<std::path::PathBuf> {
        anyhow::bail!("responder disabled")
    }
    fn isolate_host(&self, _allow: &[String]) -> anyhow::Result<()> {
        anyhow::bail!("responder disabled")
    }
    fn release_host(&self) -> anyhow::Result<()> {
        anyhow::bail!("responder disabled")
    }
}
