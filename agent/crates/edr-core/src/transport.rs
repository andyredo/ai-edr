//! Agent-to-server HTTP API (docs/CONTRACTS.md section 3). Blocking ureq
//! client with rustls; mTLS after enrollment, dev headers as a fallback.

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};

use crate::csr;
use crate::policy::Policy;
use crate::response::{Command, CommandResult};

/// Largest JSON response body the agent will read (bundles have their own cap).
const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
/// Bodies above this are zstd-compressed (contract: SHOULD over 1 KiB).
const COMPRESS_THRESHOLD: usize = 1024;

#[derive(Debug, Clone, Default)]
pub struct Credentials {
    pub agent_id: String,
    /// Dev/fallback auth (`X-Agent-Key`), if the server issued one.
    pub agent_key: String,
    pub cert_pem: String,
    pub key_pkcs8: Vec<u8>,
    pub ca_pem: String,
}

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub server_url: String,
    /// Extra CA bundle (PEM) trusted in addition to / instead of web roots.
    pub extra_ca_pem: String,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnrollRequest {
    pub hostname: String,
    pub os: String,
    pub os_version: String,
    pub arch: String,
    pub agent_version: String,
    pub csr_pem: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct EnrollResponse {
    pub agent_id: String,
    pub cert_pem: String,
    pub ca_pem: String,
    pub policy: Option<Policy>,
    /// Optional extension for dev deployments without mTLS.
    pub agent_key: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Heartbeat {
    pub agent_id: String,
    pub agent_version: String,
    pub rules_version: String,
    /// Optional: lets the server include `policy` only when it changed.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub policy_version: String,
    pub uptime_s: u64,
    pub queue_depth: u64,
    pub cpu_pct: f64,
    pub rss_bytes: u64,
    /// Optional extension: sensor backend in use (e.g. macOS "full" /
    /// "standard"). Servers ignore unknown fields.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sensor_mode: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
pub struct HeartbeatResponse {
    pub policy_version: serde_json::Value,
    pub rules_version: serde_json::Value,
    pub commands: Vec<Command>,
    /// Optional extension: full policy when it changed.
    pub policy: Option<Policy>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default)]
struct Accepted {
    accepted: u64,
}

#[derive(Debug, thiserror::Error)]
#[error("HTTP {status} from {path}: {body}")]
pub struct HttpStatusError {
    pub status: u16,
    pub path: String,
    pub body: String,
}

pub struct Client {
    agent: ureq::Agent,
    base: String,
    creds: Credentials,
}

fn root_store(pems: &[&str]) -> anyhow::Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    let mut added = 0;
    for pem in pems {
        for der in csr::pem_blocks(pem, "CERTIFICATE") {
            roots.add(rustls::pki_types::CertificateDer::from(der)).context("invalid CA certificate")?;
            added += 1;
        }
    }
    if added == 0 {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(roots)
}

fn tls_config(creds: &Credentials, extra_ca: &str) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    // ring keeps the agent small and C-toolchain-light; rustls deprecates it
    // only because it lacks post-quantum key exchange. Revisit with aws-lc-rs.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("TLS protocol versions")?
        .with_root_certificates(root_store(&[&creds.ca_pem, extra_ca])?);
    let certs = csr::pem_blocks(&creds.cert_pem, "CERTIFICATE");
    let cfg = if !certs.is_empty() && !creds.key_pkcs8.is_empty() {
        let chain = certs.into_iter().map(rustls::pki_types::CertificateDer::from).collect();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(creds.key_pkcs8.clone()));
        builder.with_client_auth_cert(chain, key).context("client certificate")?
    } else {
        builder.with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

impl Client {
    pub fn new(opts: &ClientOptions, creds: Credentials) -> anyhow::Result<Self> {
        let base = opts.server_url.trim_end_matches('/').to_string();
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            bail!("server_url must start with https:// (or http:// for development)");
        }
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout(opts.timeout)
            .tls_config(tls_config(&creds, &opts.extra_ca_pem)?)
            .try_proxy_from_env(true)
            .user_agent(concat!("sentinel/", env!("CARGO_PKG_VERSION")))
            .build();
        Ok(Client { agent, base, creds })
    }

    pub fn agent_id(&self) -> &str {
        &self.creds.agent_id
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v1{}", self.base, path)
    }

    fn authed(&self, req: ureq::Request) -> ureq::Request {
        let mut req = req;
        if !self.creds.agent_id.is_empty() {
            req = req.set("X-Agent-Id", &self.creds.agent_id);
        }
        if !self.creds.agent_key.is_empty() {
            req = req.set("X-Agent-Key", &self.creds.agent_key);
        }
        req
    }

    fn send(&self, req: ureq::Request, path: &str, body: Option<(&[u8], &str)>) -> anyhow::Result<ureq::Response> {
        let res = match body {
            Some((data, ctype)) => {
                let req = req.set("Content-Type", ctype);
                if data.len() > COMPRESS_THRESHOLD {
                    let z = zstd::bulk::compress(data, 3).context("zstd")?;
                    req.set("Content-Encoding", "zstd").send_bytes(&z)
                } else {
                    req.send_bytes(data)
                }
            }
            None => req.call(),
        };
        match res {
            Ok(r) => Ok(r),
            Err(ureq::Error::Status(code, r)) => {
                let body = read_limited(r, 512).unwrap_or_default();
                Err(HttpStatusError { status: code, path: path.to_string(), body: String::from_utf8_lossy(&body).into_owned() }.into())
            }
            Err(e) => Err(anyhow::anyhow!("{path}: {e}")),
        }
    }

    fn post_json<T: Serialize, R: for<'de> Deserialize<'de> + Default>(&self, path: &str, body: &T, authed: bool) -> anyhow::Result<R> {
        let data = serde_json::to_vec(body)?;
        let mut req = self.agent.post(&self.url(path));
        if authed {
            req = self.authed(req);
        }
        let resp = self.send(req, path, Some((&data, "application/json")))?;
        parse_json(resp)
    }

    pub fn enroll(&self, token: &str, req: &EnrollRequest) -> anyhow::Result<EnrollResponse> {
        let data = serde_json::to_vec(req)?;
        let r = self.agent.post(&self.url("/enroll")).set("Authorization", &format!("Bearer {token}"));
        let resp = self.send(r, "/enroll", Some((&data, "application/json")))?;
        let er: EnrollResponse = parse_json(resp)?;
        if er.agent_id.is_empty() {
            bail!("enrollment response has no agent_id");
        }
        Ok(er)
    }

    /// POST NDJSON events; returns the server's accepted count.
    pub fn post_events(&self, ndjson: &[u8]) -> anyhow::Result<u64> {
        let req = self.authed(self.agent.post(&self.url("/events")));
        let resp = self.send(req, "/events", Some((ndjson, "application/x-ndjson")))?;
        let a: Accepted = parse_json(resp)?;
        Ok(a.accepted)
    }

    pub fn heartbeat(&self, hb: &Heartbeat) -> anyhow::Result<HeartbeatResponse> {
        self.post_json("/heartbeat", hb, true)
    }

    /// `GET /api/v1/policy`.
    pub fn fetch_policy(&self) -> anyhow::Result<Policy> {
        let req = self.authed(self.agent.get(&self.url("/policy")));
        let resp = self.send(req, "/policy", None)?;
        parse_json(resp)
    }

    /// `Ok(None)` on 204 (already current).
    pub fn fetch_bundle(&self, current: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let req = self.authed(self.agent.get(&self.url("/rules/bundle")).query("current", current));
        let resp = self.send(req, "/rules/bundle", None)?;
        if resp.status() == 204 {
            return Ok(None);
        }
        let body = read_limited(resp, crate::bundle::MAX_BUNDLE_BYTES as u64)?;
        Ok(Some(body))
    }

    pub fn post_command_result(&self, id: &str, res: &CommandResult) -> anyhow::Result<()> {
        // Command ids come from the server; keep them path-safe.
        let safe: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
        if safe.is_empty() {
            bail!("invalid command id");
        }
        let _: serde_json::Value = self.post_json(&format!("/commands/{safe}/result"), res, true)?;
        Ok(())
    }
}

fn read_limited(resp: ureq::Response, limit: u64) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::new();
    resp.into_reader().take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        bail!("response exceeds {limit} bytes");
    }
    Ok(buf)
}

fn parse_json<R: for<'de> Deserialize<'de> + Default>(resp: ureq::Response) -> anyhow::Result<R> {
    let body = read_limited(resp, MAX_RESPONSE_BYTES)?;
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(R::default());
    }
    serde_json::from_slice(&body).context("invalid JSON response")
}
