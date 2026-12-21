//! Picks the sensor and responder for the build target.

use std::path::Path;
use std::sync::Arc;

use edr_core::detect::DetectionContent;
use edr_core::policy::{Mode, Policy};
use edr_core::sensor::{Responder, Sensor};

use crate::config::Config;

#[cfg(target_os = "linux")]
pub fn sensor(cfg: &Config, _policy: &Policy) -> anyhow::Result<Box<dyn Sensor>> {
    let mut c = sensor_linux::LinuxSensorConfig { force_poll: cfg.linux.force_poll, network: cfg.linux.network, files: cfg.linux.files, ..Default::default() };
    if !cfg.linux.file_watch_paths.is_empty() {
        c.file_watch_paths = cfg.linux.file_watch_paths.clone();
    }
    Ok(Box::new(sensor_linux::LinuxSensor::new(c)))
}

#[cfg(target_os = "linux")]
pub fn responder(_data: &Path) -> Arc<dyn Responder> {
    Arc::new(sensor_linux::LinuxResponder::new())
}

#[cfg(windows)]
pub fn sensor(cfg: &Config, policy: &Policy) -> anyhow::Result<Box<dyn Sensor>> {
    let c = sensor_windows::WindowsSensorConfig {
        agent_id: cfg.agent_id.clone(),
        excerpt_bytes: policy.excerpt_bytes,
        script_capture: policy.script_capture,
        ..Default::default()
    };
    Ok(Box::new(sensor_windows::WindowsSensor::new(c)))
}

#[cfg(windows)]
pub fn responder(data: &Path) -> Arc<dyn Responder> {
    Arc::new(sensor_windows::WindowsResponder::new(data.to_path_buf()))
}

/// Network Extension blocklist handle of the running macOS sensor.
#[cfg(target_os = "macos")]
static MAC_NET: std::sync::OnceLock<sensor_macos::NetControl> = std::sync::OnceLock::new();

#[cfg(target_os = "macos")]
pub fn sensor(cfg: &Config, policy: &Policy) -> anyhow::Result<Box<dyn Sensor>> {
    let c = sensor_macos::MacSensorConfig {
        agent_id: cfg.agent_id.clone(),
        prevent: policy.mode == Mode::Prevent,
        excerpt_bytes: policy.excerpt_bytes,
        script_capture: policy.script_capture,
        // Endpoint Security when entitled, otherwise standard (polling +
        // FSEvents + process accounting) mode; reported via agent_status.
        mode: sensor_macos::ModeRequest::Auto,
        decoys: cfg.macos.decoys,
        ..Default::default()
    };
    let s = sensor_macos::MacSensor::new(c);
    let _ = MAC_NET.set(s.net_control());
    Ok(Box::new(s))
}

#[cfg(target_os = "macos")]
pub fn responder(data: &Path) -> Arc<dyn Responder> {
    Arc::new(sensor_macos::MacResponder::new(data.to_path_buf()))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn sensor(_cfg: &Config, _policy: &Policy) -> anyhow::Result<Box<dyn Sensor>> {
    anyhow::bail!("no sensor for this platform")
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn responder(_data: &Path) -> Arc<dyn Responder> {
    Arc::new(edr_core::sensor::NullResponder)
}

/// Called whenever detection content is (re)loaded: pushes IOC domains and
/// IPs to OS-level network blocking where the platform has it (macOS
/// Network Extension). The handle buffers the list until the extension
/// connects, so calling this before the sensor starts is fine.
pub fn on_content(c: &DetectionContent) {
    #[cfg(target_os = "macos")]
    if let Some(n) = MAC_NET.get() {
        n.set_blocklist(c.ioc.domains(), c.ioc.ips());
    }
    #[cfg(not(target_os = "macos"))]
    let _ = c;
}

#[allow(dead_code)]
fn _mode_used(m: Mode) -> bool {
    m == Mode::Prevent
}
