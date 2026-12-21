//! Minimal DER encoding for an Ed25519 PKCS#10 CSR and PKCS#8 private key.
//! Hand-rolled to avoid pulling a full X.509 stack into the agent.

use base64::Engine as _;
pub use ed25519_dalek::SigningKey;
use ed25519_dalek::Signer;

const OID_ED25519: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
const OID_CN: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let bytes = (n as u64).to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (8 - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn spki(pk: &[u8; 32]) -> Vec<u8> {
    let alg = seq(&[OID_ED25519]);
    let mut bits = vec![0u8];
    bits.extend_from_slice(pk);
    seq(&[&alg, &tlv(0x03, &bits)])
}

/// DER CSR with subject `CN=<common_name>`.
pub fn build_csr_der(key: &SigningKey, common_name: &str) -> Vec<u8> {
    let pk = key.verifying_key().to_bytes();
    let atv = seq(&[OID_CN, &tlv(0x0c, common_name.as_bytes())]);
    let rdn = tlv(0x31, &atv);
    let name = seq(&[&rdn]);
    let version = tlv(0x02, &[0x00]);
    let attrs = tlv(0xa0, &[]);
    let cri = seq(&[&version, &name, &spki(&pk), &attrs]);
    let sig = key.sign(&cri).to_bytes();
    let mut bits = vec![0u8];
    bits.extend_from_slice(&sig);
    seq(&[&cri, &seq(&[OID_ED25519]), &tlv(0x03, &bits)])
}

pub fn pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        s.push('\n');
    }
    s.push_str(&format!("-----END {label}-----\n"));
    s
}

pub fn build_csr_pem(key: &SigningKey, common_name: &str) -> String {
    pem("CERTIFICATE REQUEST", &build_csr_der(key, common_name))
}

/// PKCS#8 v1 encoding of an Ed25519 private key (RFC 8410).
pub fn pkcs8_der(key: &SigningKey) -> Vec<u8> {
    let mut out = vec![0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    out.extend_from_slice(&key.to_bytes());
    out
}

pub fn signing_key_from_pkcs8(der: &[u8]) -> anyhow::Result<SigningKey> {
    if der.len() != 48 || der[..16] != pkcs8_der(&SigningKey::from_bytes(&[0u8; 32]))[..16] {
        anyhow::bail!("not an Ed25519 PKCS#8 key");
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&der[16..]);
    Ok(SigningKey::from_bytes(&seed))
}

/// All DER blocks with the given PEM label.
pub fn pem_blocks(text: &str, label: &str) -> Vec<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(b) = rest.find(&begin) {
        let after = &rest[b + begin.len()..];
        let Some(e) = after.find(&end) else { break };
        let body: String = after[..e].chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(body) {
            out.push(der);
        }
        rest = &after[e + end.len()..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier};

    #[test]
    fn csr_structure_and_signature() {
        let k = SigningKey::from_bytes(&[3u8; 32]);
        let der = build_csr_der(&k, "host-a");
        assert_eq!(der[0], 0x30);
        // Extract CRI: outer SEQUENCE header, then inner SEQUENCE TLV.
        let (hdr, _) = header(&der);
        let inner = &der[hdr..];
        let (ch, clen) = header(inner);
        let cri = &inner[..ch + clen];
        let sig_bits = &der[der.len() - 64..];
        let sig = Signature::from_slice(sig_bits).unwrap();
        assert!(k.verifying_key().verify(cri, &sig).is_ok());
        let pem = build_csr_pem(&k, "host-a");
        assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----\n"));
        assert_eq!(pem_blocks(&pem, "CERTIFICATE REQUEST"), vec![der]);
    }

    fn header(b: &[u8]) -> (usize, usize) {
        if b[1] < 0x80 {
            (2, b[1] as usize)
        } else {
            let n = (b[1] & 0x7f) as usize;
            let mut len = 0usize;
            for x in &b[2..2 + n] {
                len = (len << 8) | *x as usize;
            }
            (2 + n, len)
        }
    }

    #[test]
    fn pkcs8_roundtrip() {
        let k = SigningKey::from_bytes(&[5u8; 32]);
        let der = pkcs8_der(&k);
        assert_eq!(der.len(), 48);
        assert_eq!(signing_key_from_pkcs8(&der).unwrap().to_bytes(), k.to_bytes());
        assert!(signing_key_from_pkcs8(&der[..40]).is_err());
    }
}
