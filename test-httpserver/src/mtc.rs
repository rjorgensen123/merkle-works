#![allow(deprecated)] // krypto's P-256 helpers are deprecated in 0.10 but fine for a test leaf key

//! The demo PKI: a tiny in-memory issuance log, one cosigner (ML-DSA-65 via krypto), and a
//! standalone MTC for the server's P-256 leaf key — built entirely with merkle-works.

// ┌────────────────────────────────────────────────────────────────────────────┐
// │  SETTINGS — THIS IS THE ONLY THING YOU NORMALLY NEED TO CHANGE.            │
// │  Set SERVER_NAME to the domain the certificate is for (e.g.               │
// │  "example.com"), then run `cargo run -- issue` and `cargo run --     │
// │  server`. The port lives in src/server.rs (BIND_ADDR).                     │
// └────────────────────────────────────────────────────────────────────────────┘
/// The domain the demo certificate is issued for (goes into the subject CN).
pub const SERVER_NAME: &str = "mtc.test"; // ← CHANGE THIS to your domain, e.g. "example.com"

use merkle_works::{
    Cosignature, CosignedSubtree, MerkleTree, MtcCertParams, MtcLogEntry, MtcLogEntryType,
    TbsCertificateLogEntry, TrustAnchorId, TrustAnchors, TrustedCosigner, build_standalone_cert,
    sign_mldsa65,
};
use rustls_pki_types::CertificateDer;

use crate::derx;

/// Everything the demo needs: the MTC certificate, the leaf private key, and the trust
/// anchors a client verifies against.
pub struct DemoPki {
    pub mtc_cert: CertificateDer<'static>,
    pub leaf_key_pkcs8: Vec<u8>,
    pub cosigner_key_pkcs8: Vec<u8>,
    pub anchors: TrustAnchors,
    pub server_name: &'static str,
}

/// The file the server writes and the client reads, so both sides share one PKI.
/// Binary: u32-LE lengths + bytes for cert, leaf key, cosigner pub key, log ID, cosigner ID.
pub const PKI_FILE: &str = "demo-pki.bin";

/// Absolute path of the demo PKI file, anchored to this crate's directory (not the CWD),
/// so `cargo run --manifest-path test-httpserver/Cargo.toml -- server` works from anywhere.
pub fn pki_file() -> String {
    format!("{}/{PKI_FILE}", env!("CARGO_MANIFEST_DIR"))
}

/// Absolute path of the repository's public `test-pki/` directory.
pub fn test_pki_dir() -> String {
    format!("{}/../test-pki", env!("CARGO_MANIFEST_DIR"))
}

/// Write the full demo PKI, private keys included, to `path`. On unix the file gets mode
/// 0600, also when it existed before.
pub fn save(pki: &DemoPki, path: &str) -> std::io::Result<()> {
    let mut out = Vec::new();
    let put = |out: &mut Vec<u8>, b: &[u8]| {
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    };
    put(&mut out, pki.mtc_cert.as_ref());
    put(&mut out, &pki.leaf_key_pkcs8);
    put(&mut out, &pki.anchors.cosigners[0].public_key);
    put(&mut out, pki.anchors.log_id.as_bytes());
    put(&mut out, pki.anchors.cosigners[0].id.as_bytes());
    put(&mut out, &pki.cosigner_key_pkcs8);
    write_private_file(path, &out)
}

/// Write `bytes` to a new file with mode 0600 in the directory of `path`, created exclusively,
/// and rename it over `path`. An existing file is replaced, never written to, so a handle
/// opened on it earlier does not see the new bytes. If a step fails, the new file is removed
/// and `path` is left as it was.
#[cfg(unix)]
fn write_private_file(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let target = std::path::Path::new(path);
    let file_name = target.file_name().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{path} does not name a file"),
        )
    })?;
    let mut new_name = std::ffi::OsString::from(".");
    new_name.push(file_name);
    new_name.push(format!(".{}.tmp", std::process::id()));
    let new_path = target.with_file_name(new_name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new_path)?;
    let result = file
        .set_permissions(std::fs::Permissions::from_mode(0o600))
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| std::fs::rename(&new_path, target));
    if result.is_err() {
        let _ = std::fs::remove_file(&new_path);
    }
    result
}

/// Write `bytes` to `path`. Outside unix a new file gets the platform's default permissions
/// and an existing file keeps the permissions it has.
#[cfg(not(unix))]
fn write_private_file(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

pub fn load(path: &str) -> std::io::Result<DemoPki> {
    let data = std::fs::read(path)?;
    let mut rest = data.as_slice();
    let get = |rest: &mut &[u8]| -> std::io::Result<Vec<u8>> {
        if rest.len() < 4 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "short pki file",
            ));
        }
        let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        if rest.len() < 4 + len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated pki file",
            ));
        }
        let (b, r) = rest[4..].split_at(len);
        *rest = r;
        Ok(b.to_vec())
    };
    let mtc_cert = get(&mut rest)?;
    let leaf_key_pkcs8 = get(&mut rest)?;
    let cosigner_pub = get(&mut rest)?;
    let log_id = TrustAnchorId::from_binary(&get(&mut rest)?)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    let cosigner_id = TrustAnchorId::from_binary(&get(&mut rest)?)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    // Absent in older files; present-but-truncated is an error, not an empty key.
    let cosigner_key_pkcs8 = if rest.is_empty() {
        Vec::new()
    } else {
        get(&mut rest)?
    };
    let anchors = TrustAnchors::new(
        log_id,
        vec![TrustedCosigner {
            id: cosigner_id,
            public_key: cosigner_pub,
        }],
        1,
    )
    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(DemoPki {
        mtc_cert: CertificateDer::from(mtc_cert),
        leaf_key_pkcs8,
        cosigner_key_pkcs8,
        anchors,
        server_name: SERVER_NAME,
    })
}

/// Issue the demo certificate: one log entry, one cosignature (quorum 1 of 1).
pub fn issue() -> DemoPki {
    let server_name = SERVER_NAME;
    let ca_id = TrustAnchorId::from_oid_dotted("32473.100").unwrap();
    let log_id = TrustAnchorId::from_oid_dotted(&format!("{}.0.1", ca_id.to_oid_dotted())).unwrap();
    let cosigner_id = TrustAnchorId::from_oid_dotted("32473.1").unwrap();

    // The leaf TLS key (P-256) and the cosigner key (ML-DSA-65).
    let (leaf_key, leaf_pub) = krypto::sign::ecdsa_p256_keypair().unwrap();
    let (cosigner_key, cosigner_pub) = krypto::sign::mldsa65_keypair().unwrap();
    let leaf_key_pkcs8 = leaf_key.expose(|b| b.to_vec());
    let cosigner_key_pkcs8 = cosigner_key.expose(|b| b.to_vec());
    let spki = derx::spki_p256(&leaf_pub);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // The log entry for the certificate being issued.
    let entry_tbs = TbsCertificateLogEntry {
        version: Some(vec![0xa0, 0x03, 0x02, 0x01, 0x02]), // v3, same as the certificate
        issuer: derx::dn("Test MTC CA"),
        validity: derx::validity(now - 60, now + 86400),
        subject: derx::dn(server_name),
        subject_public_key_algorithm: derx::alg_p256(),
        subject_public_key_info_hash: krypto::sha256(&spki).to_vec(),
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    };
    let log_entry = MtcLogEntry {
        extensions: vec![],
        entry_type: MtcLogEntryType::TbsCert,
        tbs_cert_entry_data: entry_tbs.encode(),
    };

    let mut tree = MerkleTree::new();
    tree.append(&log_entry.encode().unwrap());
    let n = tree.tree_size();
    let index = 0u64;
    let mut inclusion_proof = Vec::new();
    for h in &tree.inclusion_proof(index, 0, n).unwrap() {
        inclusion_proof.extend_from_slice(h);
    }
    let subtree_hash = tree.mth(0, n).unwrap();

    let subtree = CosignedSubtree {
        cosigner_name: merkle_works::cosign::oid_name(&cosigner_id),
        timestamp: 0, // embedded in an MTCProof the timestamp is zero (draft §6.2)
        log_origin: merkle_works::cosign::oid_name(&log_id),
        start: 0,
        end: n,
        subtree_hash,
    };
    let signature = sign_mldsa65(&cosigner_key, &subtree).unwrap();

    let params = MtcCertParams {
        log_number: 1,
        index,
        issuer_der: derx::dn("Test MTC CA"),
        validity_der: derx::validity(now - 60, now + 86400),
        subject_der: derx::dn(server_name),
        spki_der: spki,
        extensions_der: None,
        log_entry_extensions: vec![],
        subtree_start: 0,
        subtree_end: n,
        inclusion_proof,
        cosignatures: vec![Cosignature {
            cosigner_id: cosigner_id.clone(),
            signature,
        }],
    };
    let mtc_cert = build_standalone_cert(&params).unwrap();

    let anchors = TrustAnchors::new(
        log_id,
        vec![TrustedCosigner {
            id: cosigner_id,
            public_key: cosigner_pub,
        }],
        1,
    )
    .unwrap();

    DemoPki {
        mtc_cert,
        leaf_key_pkcs8,
        cosigner_key_pkcs8,
        anchors,
        server_name,
    }
}

/// Write the public half of this PKI (trust anchors + sample MTC) into a directory,
/// e.g. the `test-pki/` directory of the merkle-works repository.
pub fn write_public(pki: &DemoPki, dir: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::write(format!("{dir}/mtc.der"), pki.mtc_cert.as_ref())?;
    // SPKI for ML-DSA-65 (id-ml-dsa-65 = 2.16.840.1.101.3.4.3.17), parameters absent.
    let alg = derx::tlv(
        0x30,
        &derx::tlv(0x06, &derx::oid_content("2.16.840.1.101.3.4.3.17")),
    );
    let mut bit = vec![0x00];
    bit.extend_from_slice(&pki.anchors.cosigners[0].public_key);
    let spki = derx::tlv(0x30, &[&alg[..], &derx::tlv(0x03, &bit)[..]].concat());
    std::fs::write(format!("{dir}/cosigner-pub.der"), spki)?;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    std::fs::write(
        format!("{dir}/anchors.txt"),
        format!(
            "# Public trust anchors for the merkle-works demo PKI (test data only, no private keys).\n\
             log_id = {}  # dotted: {}\n\
             cosigner_id = {}  # dotted: {}\n\
             quorum = 1\n\
             cosigner_public_key = cosigner-pub.der (SPKI, ML-DSA-65)\n\
             sample_certificate = mtc.der (standalone MTC, id-alg-mtcProof)\n",
            hex(pki.anchors.log_id.as_bytes()),
            pki.anchors.log_id.to_oid_dotted(),
            hex(pki.anchors.cosigners[0].id.as_bytes()),
            pki.anchors.cosigners[0].id.to_oid_dotted(),
        ),
    )?;
    Ok(())
}

/// A demo PKI whose private keys and certificate are placeholder bytes, so a test that
/// writes the PKI file writes no private key and no certificate. The file still holds the
/// freshly generated cosigner public key and the log and cosigner IDs.
#[cfg(test)]
pub(crate) fn placeholder_pki() -> DemoPki {
    let mut pki = issue();
    pki.mtc_cert = CertificateDer::from(b"placeholder certificate".to_vec());
    pki.leaf_key_pkcs8 = b"placeholder leaf key".to_vec();
    pki.cosigner_key_pkcs8 = b"placeholder cosigner key".to_vec();
    pki
}

/// The directory `test-httpserver-<process id>-<name>` under the system temporary directory
/// for one test's files, created when missing. A directory left there by an earlier run with
/// the same process id is reused as it is.
#[cfg(test)]
pub(crate) fn scratch_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("test-httpserver-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create the test's scratch directory");
    dir
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn save_writes_mode_0600_also_over_an_existing_file() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = |path: &str| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let inode = |path: &str| std::fs::metadata(path).unwrap().ino();
        let dir = scratch_dir("save-mode");
        let path_buf = dir.join(PKI_FILE);
        let path = path_buf.to_str().expect("scratch path is UTF-8");
        let pki = placeholder_pki();

        save(&pki, path).unwrap();
        assert_eq!(mode(path), 0o600);
        let written = std::fs::read(path).unwrap();

        // An existing, longer file with another mode.
        std::fs::write(path, vec![0xaa; written.len() + 100]).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let inode_before = inode(path);
        save(&pki, path).unwrap();
        assert_eq!(mode(path), 0o600);
        assert_ne!(
            inode(path),
            inode_before,
            "the existing file must be replaced"
        );
        assert_eq!(std::fs::read(path).unwrap(), written);

        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn issue_and_verify_roundtrip() {
        let pki = issue();
        let v = merkle_works::verify_standalone_mtc(pki.mtc_cert.as_ref(), &pki.anchors)
            .expect("demo MTC must verify");
        assert_eq!(v.log_number, 1);
        assert_eq!(v.index, 0);
    }

    #[test]
    fn tampered_cert_is_rejected() {
        let pki = issue();
        let mut bad = pki.mtc_cert.as_ref().to_vec();
        let n = bad.len();
        bad[n - 1] ^= 0x01; // flip a bit inside the MTCProof cosignature
        assert!(merkle_works::verify_standalone_mtc(&bad, &pki.anchors).is_err());
    }

    #[test]
    fn wrong_cosigner_key_is_rejected() {
        let pki = issue();
        let (_, other_pub) = krypto::sign::mldsa65_keypair().unwrap();
        let anchors = merkle_works::TrustAnchors::new(
            pki.anchors.log_id.clone(),
            vec![merkle_works::TrustedCosigner {
                id: pki.anchors.cosigners[0].id.clone(),
                public_key: other_pub,
            }],
            1,
        )
        .unwrap();
        assert!(merkle_works::verify_standalone_mtc(pki.mtc_cert.as_ref(), &anchors).is_err());
    }

    #[test]
    fn plain_x509_cert_is_not_an_mtc() {
        // A normal certificate (here: the log entry's own DER blob is not a cert at all,
        // so build a minimal ordinary X.509-shaped blob) must fail MTC parsing.
        let pki = issue();
        let mut not_mtc = pki.mtc_cert.as_ref().to_vec();
        // Corrupt the outer algorithm OID so it is no longer id-alg-mtcProof.
        // Find the first OID tag 0x06 after the TBS start and change its last arc byte.
        let pos = not_mtc.windows(2).position(|w| w == [0x06, 0x08]).unwrap();
        not_mtc[pos + 1 + 7] = 0x42; // last arc 67 -> 66: OID 1.3.6.1.5.5.7.66.67, not id-alg-mtcProof
        assert!(merkle_works::verify_standalone_mtc(&not_mtc, &pki.anchors).is_err());
    }
}
