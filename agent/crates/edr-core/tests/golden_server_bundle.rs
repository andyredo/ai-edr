//! Golden vector: a bundle produced by the Go server (`edr-server keygen` +
//! `edr-server sign-rules --dir ../rules`) must verify on the agent, and its
//! Sigma rules must all compile. Regenerate with the commands in
//! `agent/testdata/golden/README.md` whenever the server signing changes.

use std::path::PathBuf;

use edr_core::bundle::{self, BundleError};
use edr_core::detect::DetectionContent;

fn golden(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/golden").join(name)
}

fn load() -> (Vec<u8>, ed25519_dalek::VerifyingKey) {
    let raw = std::fs::read(golden("server_bundle.json")).expect("golden bundle present");
    let key = bundle::load_public_key(&golden("server_rules.pub")).expect("golden key parses");
    (raw, key)
}

#[test]
fn server_bundle_verifies() {
    let (raw, key) = load();
    let b = bundle::verify(&raw, &key).expect("server-signed bundle must verify");
    assert!(b.version.is_u64(), "server emits integer version");
    assert!(!b.sigma.is_empty());
    let (content, errors) = DetectionContent::from_bundle(&b);
    assert!(errors.is_empty(), "all server rules compile on the agent: {errors:?}");
    assert_eq!(content.rules.len(), b.sigma.len());
}

#[test]
fn server_bundle_tamper_is_rejected() {
    let (raw, key) = load();
    let mut v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let first = v["sigma"][0]["yaml"].as_str().unwrap().replace("level: high", "level: low");
    v["sigma"][0]["yaml"] = serde_json::Value::String(first + "\n# tampered\n");
    let bad = serde_json::to_vec(&v).unwrap();
    assert!(matches!(bundle::verify(&bad, &key), Err(BundleError::BadSignature)));

    // A different key must not verify either.
    let other = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]).verifying_key();
    assert!(matches!(bundle::verify(&raw, &other), Err(BundleError::BadSignature)));
}

#[test]
fn server_bundle_rollback_is_rejected() {
    let (raw, key) = load();
    let b = bundle::verify(&raw, &key).unwrap();
    let newer = serde_json::json!(b.version.as_u64().unwrap() + 1);
    assert!(matches!(bundle::verify_update(&raw, &key, Some(&newer)), Err(BundleError::Rollback { .. })));
    assert!(bundle::verify_update(&raw, &key, Some(&b.version)).is_ok(), "same version is accepted (re-install)");
}

#[test]
fn server_bundle_reordered_keys_still_verify() {
    // The agent canonicalises before verifying, so pretty-printed or
    // re-ordered JSON from a proxy or a manual copy still verifies.
    let (raw, key) = load();
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let pretty = serde_json::to_vec_pretty(&v).unwrap();
    assert!(bundle::verify(&pretty, &key).is_ok());
}
