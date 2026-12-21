//! On-disk store for the installed, verified rule bundle.

use std::path::{Path, PathBuf};

use ed25519_dalek::VerifyingKey;

use crate::bundle::{self, Bundle, BundleError};

pub struct RulesStore {
    dir: PathBuf,
    key: Option<VerifyingKey>,
    installed: Option<serde_json::Value>,
}

impl RulesStore {
    pub fn new(dir: &Path, key: Option<VerifyingKey>) -> Self {
        RulesStore { dir: dir.to_path_buf(), key, installed: None }
    }

    fn bundle_path(&self) -> PathBuf {
        self.dir.join("bundle.json")
    }

    pub fn has_key(&self) -> bool {
        self.key.is_some()
    }

    pub fn installed_version(&self) -> String {
        self.installed.as_ref().map(bundle::version_string).unwrap_or_default()
    }

    /// Load and re-verify the installed bundle (tamper check at startup).
    pub fn load_installed(&mut self) -> anyhow::Result<Option<Bundle>> {
        let p = self.bundle_path();
        let raw = match std::fs::read(&p) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let key = self.key.as_ref().ok_or_else(|| anyhow::anyhow!("no pinned rules public key; refusing installed bundle"))?;
        let b = bundle::verify(&raw, key)?;
        self.installed = Some(b.version.clone());
        Ok(Some(b))
    }

    /// Verify (signature + rollback) and persist atomically.
    pub fn apply(&mut self, raw: &[u8]) -> Result<Bundle, anyhow::Error> {
        let key = self.key.as_ref().ok_or_else(|| anyhow::anyhow!("no pinned rules public key; refusing bundle"))?;
        let b = bundle::verify_update(raw, key, self.installed.as_ref())?;
        if self.installed.as_ref().is_some_and(|cur| bundle::compare_versions(&b.version, cur).is_eq()) {
            return Ok(b);
        }
        std::fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join("bundle.json.tmp");
        std::fs::write(&tmp, raw)?;
        std::fs::rename(&tmp, self.bundle_path())?;
        self.installed = Some(b.version.clone());
        Ok(b)
    }

    pub fn is_rollback(err: &anyhow::Error) -> bool {
        matches!(err.downcast_ref::<BundleError>(), Some(BundleError::Rollback { .. }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    fn signed(v: i64, k: &SigningKey) -> Vec<u8> {
        let b = json!({"version": v, "signed_at": "", "sigma": [], "yara": [], "ioc": {"sha256": [], "domains": [], "ips": []}});
        serde_json::to_vec(&bundle::sign(&b, k).unwrap()).unwrap()
    }

    #[test]
    fn persists_and_rejects_rollback_across_restart() {
        let dir = std::env::temp_dir().join(format!("edr-rs-{}-{}", std::process::id(), crate::util::now_ns()));
        let k = SigningKey::from_bytes(&[1u8; 32]);
        let mut s = RulesStore::new(&dir, Some(k.verifying_key()));
        assert!(s.load_installed().unwrap().is_none());
        s.apply(&signed(5, &k)).unwrap();
        assert_eq!(s.installed_version(), "5");

        let mut s2 = RulesStore::new(&dir, Some(k.verifying_key()));
        assert!(s2.load_installed().unwrap().is_some());
        let err = s2.apply(&signed(4, &k)).unwrap_err();
        assert!(RulesStore::is_rollback(&err), "{err:#}");
        assert_eq!(s2.installed_version(), "5");
        s2.apply(&signed(6, &k)).unwrap();
        assert_eq!(s2.installed_version(), "6");

        // Tampered file on disk is refused at load.
        std::fs::write(dir.join("bundle.json"), br#"{"version":99,"signature":"AAAA"}"#).unwrap();
        let mut s3 = RulesStore::new(&dir, Some(k.verifying_key()));
        assert!(s3.load_installed().is_err());
        // No pinned key: refuse.
        let mut s4 = RulesStore::new(&dir, None);
        assert!(s4.apply(&signed(7, &k)).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
