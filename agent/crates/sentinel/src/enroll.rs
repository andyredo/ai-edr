//! `sentinel enroll --server URL --token T`.

use std::path::Path;

use anyhow::Context;
use edr_core::csr;
use edr_core::transport::{Client, ClientOptions, Credentials, EnrollRequest};

use crate::config::Config;
use crate::sysinfo;

pub fn enroll(cfg_path: &Path, server: &str, token: &str, ca_file: Option<&str>) -> anyhow::Result<String> {
    let mut cfg = Config::load(cfg_path)?;
    cfg.server_url = server.trim_end_matches('/').to_string();
    if let Some(ca) = ca_file {
        cfg.ca_file = ca.to_string();
    }
    if cfg.server_url.starts_with("http://") && !cfg.allow_http {
        anyhow::bail!("refusing to enroll over http:// (set \"allow_http\": true in the config for development)");
    }
    let extra = if cfg.ca_file.is_empty() { String::new() } else { std::fs::read_to_string(&cfg.ca_file).with_context(|| format!("read {}", cfg.ca_file))? };
    let client = Client::new(&ClientOptions { server_url: cfg.server_url.clone(), extra_ca_pem: extra, timeout: std::time::Duration::from_secs(30) }, Credentials::default())?;

    let seed = edr_core::util::random_bytes::<32>()?;
    let key = ed25519_dalek_key(&seed);
    let hostname = sysinfo::hostname();
    let req = EnrollRequest {
        hostname: hostname.clone(),
        os: sysinfo::OS.into(),
        os_version: sysinfo::os_version(),
        arch: std::env::consts::ARCH.into(),
        agent_version: edr_core::AGENT_VERSION.into(),
        csr_pem: csr::build_csr_pem(&key, &hostname),
    };
    let resp = client.enroll(token, &req)?;

    let id_dir = cfg.identity_dir();
    crate::ensure_private_dir(&id_dir)?;
    crate::write_private(&id_dir.join("agent.key"), &csr::pkcs8_der(&key))?;
    crate::write_private(&id_dir.join("cert.pem"), resp.cert_pem.as_bytes())?;
    crate::write_private(&id_dir.join("ca.pem"), resp.ca_pem.as_bytes())?;
    if let Some(p) = &resp.policy {
        crate::write_private(&cfg.policy_cache(), &serde_json::to_vec(p)?)?;
    }
    cfg.agent_id = resp.agent_id.clone();
    cfg.agent_key = resp.agent_key.clone();
    cfg.save(cfg_path)?;
    Ok(resp.agent_id)
}

fn ed25519_dalek_key(seed: &[u8; 32]) -> edr_core::csr::SigningKey {
    edr_core::csr::SigningKey::from_bytes(seed)
}
