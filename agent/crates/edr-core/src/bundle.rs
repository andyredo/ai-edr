//! Signed rule bundles (docs/CONTRACTS.md sections 3 and 6).
//!
//! Signature: Ed25519 over the canonical JSON of the bundle object without
//! its `signature` field. Canonical JSON here means: object keys sorted
//! lexicographically (byte order) at every level, no insignificant
//! whitespace, strings escaped minimally (as serde_json/RFC 8785 do). For
//! interoperability with Go's `encoding/json` (which HTML-escapes `<`, `>`
//! and `&` by default) the HTML-escaped variant is also accepted; both are
//! the same bytes when no such characters occur.

use std::cmp::Ordering;
use std::path::Path;

use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::ioc::IocLists;

/// Hard cap on bundle size accepted from the network or disk.
pub const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SigmaEntry {
    pub id: String,
    pub yaml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct YaraEntry {
    pub id: String,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Bundle {
    /// Number or string, compared with `compare_versions`.
    pub version: serde_json::Value,
    pub signed_at: String,
    pub sigma: Vec<SigmaEntry>,
    pub yara: Vec<YaraEntry>,
    pub ioc: IocLists,
}

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("bundle too large")]
    TooLarge,
    #[error("malformed bundle: {0}")]
    Malformed(String),
    #[error("bad signature")]
    BadSignature,
    #[error("rollback rejected: bundle version {offered} is lower than installed {installed}")]
    Rollback { offered: String, installed: String },
}

pub fn version_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Compare versions: numbers numerically; strings by their numeric runs
/// (`"2024.10.3"` < `"2024.11.1"`, `"v9"` < `"v10"`), falling back to plain
/// string order. An empty/null installed version is older than anything.
pub fn compare_versions(a: &serde_json::Value, b: &serde_json::Value) -> Ordering {
    let sa = version_string(a);
    let sb = version_string(b);
    if sa.is_empty() || sb.is_empty() {
        return sa.is_empty().cmp(&sb.is_empty()).reverse();
    }
    let na = numeric_runs(&sa);
    let nb = numeric_runs(&sb);
    if !na.is_empty() && !nb.is_empty() {
        match na.cmp(&nb) {
            Ordering::Equal => {}
            o => return o,
        }
    }
    sa.cmp(&sb)
}

fn numeric_runs(s: &str) -> Vec<u128> {
    s.split(|c: char| !c.is_ascii_digit()).filter(|p| !p.is_empty()).map(|p| p.parse::<u128>().unwrap_or(u128::MAX)).collect()
}

/// Parse a pinned public key file: raw 32 bytes, hex, base64, or a PEM
/// `PUBLIC KEY` (SPKI) block.
pub fn parse_public_key(data: &[u8]) -> anyhow::Result<VerifyingKey> {
    let bytes: Vec<u8> = if data.len() == 32 {
        data.to_vec()
    } else {
        let text = std::str::from_utf8(data).map_err(|_| anyhow::anyhow!("public key is neither 32 raw bytes nor text"))?.trim();
        if text.starts_with("-----BEGIN") {
            let b64: String = text.lines().filter(|l| !l.starts_with("-----")).collect::<Vec<_>>().join("");
            let der = base64::engine::general_purpose::STANDARD.decode(b64.trim())?;
            // SPKI for Ed25519 is 44 bytes: 12-byte header + 32-byte key.
            if der.len() != 44 || der[..12] != [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00] {
                anyhow::bail!("PEM public key is not Ed25519 SPKI");
            }
            der[12..].to_vec()
        } else if text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
            hex::decode(text)?
        } else {
            base64::engine::general_purpose::STANDARD.decode(text)?
        }
    };
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?;
    Ok(VerifyingKey::from_bytes(&arr)?)
}

pub fn load_public_key(path: &Path) -> anyhow::Result<VerifyingKey> {
    let data = std::fs::read(path).map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()))?;
    parse_public_key(&data)
}

/// Canonical JSON bytes (sorted keys, compact). `html_escape` mimics Go.
pub fn canonical_json(v: &serde_json::Value, html_escape: bool) -> Vec<u8> {
    let mut out = Vec::new();
    write_canonical(v, html_escape, &mut out);
    out
}

fn write_canonical(v: &serde_json::Value, html: bool, out: &mut Vec<u8>) {
    use serde_json::Value as V;
    match v {
        V::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            out.push(b'{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_string(k, html, out);
                out.push(b':');
                write_canonical(&m[*k], html, out);
            }
            out.push(b'}');
        }
        V::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(x, html, out);
            }
            out.push(b']');
        }
        V::String(s) => write_string(s, html, out),
        other => out.extend_from_slice(other.to_string().as_bytes()),
    }
}

fn write_string(s: &str, html: bool, out: &mut Vec<u8>) {
    if !html {
        // serde_json's string escaping is minimal and deterministic.
        out.extend_from_slice(serde_json::Value::String(s.to_string()).to_string().as_bytes());
        return;
    }
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '<' => out.extend_from_slice(b"\\u003c"),
            '>' => out.extend_from_slice(b"\\u003e"),
            '&' => out.extend_from_slice(b"\\u0026"),
            '\u{2028}' => out.extend_from_slice(b"\\u2028"),
            '\u{2029}' => out.extend_from_slice(b"\\u2029"),
            c if (c as u32) < 0x20 => out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes()),
            c => {
                let mut b = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// Verify signature, then parse. Does not check rollback.
pub fn verify(raw: &[u8], key: &VerifyingKey) -> Result<Bundle, BundleError> {
    if raw.len() > MAX_BUNDLE_BYTES {
        return Err(BundleError::TooLarge);
    }
    let mut v: serde_json::Value = serde_json::from_slice(raw).map_err(|e| BundleError::Malformed(e.to_string()))?;
    let obj = v.as_object_mut().ok_or_else(|| BundleError::Malformed("not an object".into()))?;
    let sig_b64 = match obj.remove("signature") {
        Some(serde_json::Value::String(s)) => s,
        _ => return Err(BundleError::Malformed("missing signature".into())),
    };
    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(sig_b64.trim()))
        .map_err(|_| BundleError::BadSignature)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| BundleError::BadSignature)?;
    let plain = canonical_json(&v, false);
    let ok = key.verify_strict(&plain, &sig).is_ok() || {
        let go = canonical_json(&v, true);
        go != plain && key.verify_strict(&go, &sig).is_ok()
    };
    if !ok {
        return Err(BundleError::BadSignature);
    }
    parse_fields(v)
}

fn parse_fields(v: serde_json::Value) -> Result<Bundle, BundleError> {
    #[derive(Deserialize)]
    struct Raw {
        version: serde_json::Value,
        #[serde(default)]
        signed_at: String,
        #[serde(default)]
        sigma: Vec<SigmaEntry>,
        #[serde(default)]
        yara: Vec<YaraEntry>,
        #[serde(default)]
        ioc: IocLists,
    }
    let r: Raw = serde_json::from_value(v).map_err(|e| BundleError::Malformed(e.to_string()))?;
    if r.version.is_null() {
        return Err(BundleError::Malformed("missing version".into()));
    }
    Ok(Bundle { version: r.version, signed_at: r.signed_at, sigma: r.sigma, yara: r.yara, ioc: r.ioc })
}

/// Verify and enforce rollback protection against the installed version.
pub fn verify_update(raw: &[u8], key: &VerifyingKey, installed: Option<&serde_json::Value>) -> Result<Bundle, BundleError> {
    let b = verify(raw, key)?;
    if let Some(cur) = installed {
        if compare_versions(&b.version, cur) == Ordering::Less {
            return Err(BundleError::Rollback { offered: version_string(&b.version), installed: version_string(cur) });
        }
    }
    Ok(b)
}

/// Sign a bundle object (any `signature` field is ignored). Used by tests and
/// by `sentinel sign-bundle` for lab setups; production signing lives on the
/// server with the private key offline.
pub fn sign(unsigned: &serde_json::Value, key: &ed25519_dalek::SigningKey) -> anyhow::Result<serde_json::Value> {
    use ed25519_dalek::Signer;
    let mut v = unsigned.clone();
    let obj = v.as_object_mut().ok_or_else(|| anyhow::anyhow!("bundle must be a JSON object"))?;
    obj.remove("signature");
    let sig = key.sign(&canonical_json(&v, false));
    if let Some(obj) = v.as_object_mut() {
        obj.insert("signature".into(), serde_json::Value::String(base64::engine::general_purpose::STANDARD.encode(sig.to_bytes())));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn unsigned(version: serde_json::Value) -> serde_json::Value {
        json!({
            "version": version,
            "signed_at": "2026-12-01T00:00:00Z",
            "sigma": [{"id": "r1", "yaml": "title: a & <b>\nid: r1\n"}],
            "yara": [],
            "ioc": {"sha256": [], "domains": ["evil.example"], "ips": []}
        })
    }

    #[test]
    fn valid_signature_verifies() {
        let k = key();
        let signed = sign(&unsigned(json!(5)), &k).unwrap();
        let raw = serde_json::to_vec_pretty(&signed).unwrap();
        let b = verify(&raw, &k.verifying_key()).unwrap();
        assert_eq!(b.version, json!(5));
        assert_eq!(b.sigma.len(), 1);
        assert_eq!(b.ioc.domains, vec!["evil.example"]);
    }

    #[test]
    fn tampered_or_wrong_key_rejected() {
        let k = key();
        let mut signed = sign(&unsigned(json!(5)), &k).unwrap();
        signed["ioc"]["domains"] = json!([]);
        let raw = serde_json::to_vec(&signed).unwrap();
        assert!(matches!(verify(&raw, &k.verifying_key()), Err(BundleError::BadSignature)));

        let signed = sign(&unsigned(json!(5)), &k).unwrap();
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let raw = serde_json::to_vec(&signed).unwrap();
        assert!(matches!(verify(&raw, &other.verifying_key()), Err(BundleError::BadSignature)));

        let mut nosig = signed.clone();
        nosig.as_object_mut().unwrap().remove("signature");
        assert!(matches!(verify(&serde_json::to_vec(&nosig).unwrap(), &k.verifying_key()), Err(BundleError::Malformed(_))));
        assert!(verify(b"not json", &k.verifying_key()).is_err());
    }

    #[test]
    fn go_html_escaped_signature_accepted() {
        // Simulate a Go signer: sign the HTML-escaped canonical form.
        use ed25519_dalek::Signer;
        let k = key();
        let mut v = unsigned(json!("2026.12.01-1"));
        let sig = k.sign(&canonical_json(&v, true));
        v["signature"] = json!(base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()));
        let b = verify(&serde_json::to_vec(&v).unwrap(), &k.verifying_key()).unwrap();
        assert_eq!(version_string(&b.version), "2026.12.01-1");
    }

    #[test]
    fn rollback_rejected_equal_and_newer_accepted() {
        let k = key();
        let raw = serde_json::to_vec(&sign(&unsigned(json!(4)), &k).unwrap()).unwrap();
        let r = verify_update(&raw, &k.verifying_key(), Some(&json!(5)));
        assert!(matches!(r, Err(BundleError::Rollback { .. })), "{r:?}");
        assert!(verify_update(&raw, &k.verifying_key(), Some(&json!(4))).is_ok());
        assert!(verify_update(&raw, &k.verifying_key(), Some(&json!(3))).is_ok());
        assert!(verify_update(&raw, &k.verifying_key(), None).is_ok());
    }

    #[test]
    fn version_ordering() {
        assert_eq!(compare_versions(&json!(10), &json!(9)), Ordering::Greater);
        assert_eq!(compare_versions(&json!("v10"), &json!("v9")), Ordering::Greater);
        assert_eq!(compare_versions(&json!("2024.10.3"), &json!("2024.11.1")), Ordering::Less);
        assert_eq!(compare_versions(&json!("7"), &json!(7)), Ordering::Equal);
        assert_eq!(compare_versions(&json!(1), &json!(null)), Ordering::Greater);
        assert_eq!(compare_versions(&json!("2026-12-01T10:00:00Z"), &json!("2026-12-01T09:59:59Z")), Ordering::Greater);
    }

    #[test]
    fn public_key_formats() {
        let vk = key().verifying_key();
        let raw = vk.to_bytes();
        assert_eq!(parse_public_key(&raw).unwrap(), vk);
        assert_eq!(parse_public_key(hex::encode(raw).as_bytes()).unwrap(), vk);
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
        assert_eq!(parse_public_key(format!("{b64}\n").as_bytes()).unwrap(), vk);
        let mut spki = vec![0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
        spki.extend_from_slice(&raw);
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", base64::engine::general_purpose::STANDARD.encode(&spki));
        assert_eq!(parse_public_key(pem.as_bytes()).unwrap(), vk);
        assert!(parse_public_key(b"short").is_err());
    }
}
