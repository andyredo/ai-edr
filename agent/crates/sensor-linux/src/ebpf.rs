//! Phase-2 eBPF sensor stub (feature `ebpf`). See ../EBPF.md for the design.
//! Kept compiling so CI exercises the feature flag; it refuses to start.

use crossbeam_channel::Sender;
use edr_core::event::Event;
use edr_core::sensor::Sensor;

#[derive(Default)]
pub struct EbpfSensor;

impl Sensor for EbpfSensor {
    fn start(&mut self, _tx: Sender<Event>) -> anyhow::Result<()> {
        anyhow::bail!("eBPF sensor not implemented yet (phase 2); use LinuxSensor")
    }
    fn stop(&mut self) {}
    fn name(&self) -> &'static str {
        "linux-ebpf"
    }
}
