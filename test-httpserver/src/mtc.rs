#![allow(deprecated)] // krypto's P-256 helpers are deprecated in 0.10 but fine for a test leaf key

//! The demo PKI: a tiny in-memory issuance log, one cosigner (ML-DSA-65 via krypto), and a
//! standalone MTC for the server's P-256 leaf key — built entirely with merkle-works. Also the
//! configuration file that holds the host name the demo certificate is issued for.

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

/// The configuration file of the demo server: the host name the demo certificate is issued
/// for, the address and port the server listens on, and how long a newly issued certificate
/// is valid.
/// `demo-server.sh` in the repository root makes it from [`CONFIG_EXAMPLE_FILE`].
pub const CONFIG_FILE: &str = "server.conf";

/// The example configuration file kept in git, next to [`CONFIG_FILE`].
pub const CONFIG_EXAMPLE_FILE: &str = "server.conf.example";

/// The keys of the configuration file, each required exactly once.
const CONFIG_KEYS: [&str; 4] = ["hostname", "address", "port", "validity_hours"];

/// The last second the UTCTime of [`derx::utc_time`] can hold, 2049-12-31T23:59:59Z. A later
/// time is written with a two-digit year that reads back as 19xx.
pub const LAST_UTC_TIME: u64 = 2_524_607_999;

/// The settings in the configuration file.
#[derive(Debug, PartialEq, Eq)]
pub struct ServerConfig {
    /// The host name the demo certificate is issued for (its subject CN).
    pub hostname: String,
    /// The IP address the server binds to, and the client connects to; for the unspecified
    /// address the client connects to the loopback address of the same family.
    pub address: std::net::IpAddr,
    /// The TCP port the server listens on, and the client connects to.
    pub port: u16,
    /// For how many hours a newly issued certificate is valid.
    pub validity_hours: u64,
}

/// Absolute path of the configuration file, anchored to this crate's directory like
/// [`pki_file`].
pub fn config_file() -> String {
    format!("{}/{CONFIG_FILE}", env!("CARGO_MANIFEST_DIR"))
}

/// The current time in unix seconds.
fn unix_now() -> Result<u64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|e| format!("the system clock is before 1970: {e}"))
}

/// Read the settings from the configuration file at `path`. A missing file, a file that
/// cannot be read and a file that [`parse_config`] refuses are each an error that names the
/// file.
pub fn load_config(path: &str) -> Result<ServerConfig, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(format!(
                "{path} does not exist; run ./demo-server.sh from the repository root, \
                 or copy {CONFIG_EXAMPLE_FILE} to {CONFIG_FILE} in the same directory"
            ));
        }
        Err(e) => return Err(format!("cannot read {path}: {e}")),
    };
    parse_config(&text, path, unix_now()?)
}

/// The settings in `text`, the content of the configuration file `path` (named in errors),
/// read at `now` (unix seconds). Lines have the form `key = value`, with the whitespace around
/// key and value trimmed; blank lines and lines whose first non-blank character is `#` are
/// skipped. Each of [`CONFIG_KEYS`] must be set exactly once: `hostname` to a name
/// [`check_dns_hostname`] accepts, `address` to an IPv4 or IPv6 address, `port` to a whole
/// number from 1 to 65535, and
/// `validity_hours` to a whole number from 1 upward for which [`validity_end`] at `now` holds.
fn parse_config(text: &str, path: &str, now: u64) -> Result<ServerConfig, String> {
    // (key, value, line number) of each setting, in the order of the file.
    let mut settings: Vec<(&str, &str, usize)> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!(
                "{path}:{number}: the line has no '=', expected 'key = value'"
            ));
        };
        let (key, value) = (key.trim(), value.trim());
        if !CONFIG_KEYS.contains(&key) {
            return Err(format!(
                "{path}:{number}: unknown key '{}', the keys are 'hostname', 'address', 'port' and 'validity_hours'",
                key.escape_debug()
            ));
        }
        if let Some((_, _, first)) = settings.iter().find(|(seen, _, _)| *seen == key) {
            return Err(format!(
                "{path}:{number}: '{key}' is set a second time, it is first set on line {first}"
            ));
        }
        settings.push((key, value, number));
    }
    let setting = |key: &str| {
        settings
            .iter()
            .find(|(seen, _, _)| *seen == key)
            .map(|(_, value, number)| (*value, *number))
            .ok_or_else(|| format!("{path}: no line '{key} = <value>'"))
    };

    let (hostname, number) = setting("hostname")?;
    check_dns_hostname(hostname).map_err(|reason| {
        format!(
            "{path}:{number}: hostname '{}' is not a valid DNS host name: {reason}",
            hostname.escape_debug()
        )
    })?;

    let (address, number) = setting("address")?;
    let address = address.parse::<std::net::IpAddr>().map_err(|_| {
        format!(
            "{path}:{number}: address '{}' is not an IPv4 or IPv6 address",
            address.escape_debug()
        )
    })?;

    let (port, number) = setting("port")?;
    let port = whole_number(port)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|value| *value >= 1)
        .ok_or_else(|| {
            format!(
                "{path}:{number}: port '{}' is not a whole number from 1 to 65535",
                port.escape_debug()
            )
        })?;

    let (validity_hours, number) = setting("validity_hours")?;
    let Some(hours) = whole_number(validity_hours).filter(|value| *value >= 1) else {
        return Err(format!(
            "{path}:{number}: validity_hours '{}' is not a whole number from 1 upward",
            validity_hours.escape_debug()
        ));
    };
    validity_end(now, hours).map_err(|reason| {
        format!("{path}:{number}: validity_hours '{validity_hours}' is too large: {reason}")
    })?;

    Ok(ServerConfig {
        hostname: hostname.to_string(),
        address,
        port,
        validity_hours: hours,
    })
}

/// `text` as a whole number: one or more ASCII digits and nothing else. A number past
/// `u64::MAX` gives `u64::MAX`, which the callers refuse as too large.
fn whole_number(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Only ASCII digits are left, so the parse can fail only by being past u64::MAX.
    Some(text.parse().unwrap_or(u64::MAX))
}

/// The notAfter, in unix seconds, of a certificate issued at `now` and valid for
/// `validity_hours`, computed with checked arithmetic. An error when the hours are 0, or when
/// the end does not fit or is after [`LAST_UTC_TIME`].
pub fn validity_end(now: u64, validity_hours: u64) -> Result<u64, String> {
    if validity_hours == 0 {
        return Err("a certificate must be valid for at least 1 hour".to_string());
    }
    validity_hours
        .checked_mul(3600)
        .and_then(|seconds| now.checked_add(seconds))
        .filter(|end| *end <= LAST_UTC_TIME)
        .ok_or_else(|| {
            "the certificate would end after 2049-12-31T23:59:59Z, the last time its UTCTime \
             encoding can hold"
                .to_string()
        })
}

/// Check that `name` is a DNS host name: dot-separated labels of 1 to 63 ASCII letters, digits
/// and hyphens, no label starting or ending with a hyphen, at most 253 characters in all, and
/// a last label that is not all digits, so that an IPv4 address is not taken for a name. The
/// error says what is wrong.
fn check_dns_hostname(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("it is empty".to_string());
    }
    if name.parse::<std::net::IpAddr>().is_ok() {
        return Err("it is an IP address".to_string());
    }
    if let Some(c) = name
        .chars()
        .find(|c| !c.is_ascii_alphanumeric() && *c != '-' && *c != '.')
    {
        return Err(format!(
            "it contains the character {c:?}, only ASCII letters, digits, hyphens and dots are allowed"
        ));
    }
    // Only ASCII is left, so the length in bytes is the length in characters.
    if name.len() > 253 {
        return Err(format!(
            "it is {} characters long, the most is 253",
            name.len()
        ));
    }
    let labels: Vec<&str> = name.split('.').collect();
    for label in &labels {
        if label.is_empty() {
            return Err("it has an empty label (a leading, trailing or double dot)".to_string());
        }
        if label.len() > 63 {
            return Err(format!(
                "the label '{label}' is {} characters long, the most is 63",
                label.len()
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(format!("the label '{label}' starts or ends with a hyphen"));
        }
    }
    if labels
        .last()
        .is_some_and(|label| label.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("its last label is all digits, as in an IPv4 address".to_string());
    }
    Ok(())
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
    })
}

/// Issue the demo certificate for `server_name` (its subject CN), valid from 60 seconds ago
/// until `validity_hours` from now: one log entry, one cosignature (quorum 1 of 1). An error
/// when [`validity_end`] refuses the hours.
pub fn issue(server_name: &str, validity_hours: u64) -> Result<DemoPki, String> {
    let ca_id = TrustAnchorId::from_oid_dotted("32473.100").unwrap();
    let log_id = TrustAnchorId::from_oid_dotted(&format!("{}.0.1", ca_id.to_oid_dotted())).unwrap();
    let cosigner_id = TrustAnchorId::from_oid_dotted("32473.1").unwrap();

    // The leaf TLS key (P-256) and the cosigner key (ML-DSA-65).
    let (leaf_key, leaf_pub) = krypto::sign::ecdsa_p256_keypair().unwrap();
    let (cosigner_key, cosigner_pub) = krypto::sign::mldsa65_keypair().unwrap();
    let leaf_key_pkcs8 = leaf_key.expose(|b| b.to_vec());
    let cosigner_key_pkcs8 = cosigner_key.expose(|b| b.to_vec());
    let spki = derx::spki_p256(&leaf_pub);

    let now = unix_now()?;
    let not_after = validity_end(now, validity_hours)?;

    // The log entry for the certificate being issued.
    let entry_tbs = TbsCertificateLogEntry {
        version: Some(vec![0xa0, 0x03, 0x02, 0x01, 0x02]), // v3, same as the certificate
        issuer: derx::dn("Test MTC CA"),
        validity: derx::validity(now - 60, not_after),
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
        validity_der: derx::validity(now - 60, not_after),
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

    Ok(DemoPki {
        mtc_cert,
        leaf_key_pkcs8,
        cosigner_key_pkcs8,
        anchors,
    })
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
pub(crate) fn placeholder_pki(server_name: &str, validity_hours: u64) -> Result<DemoPki, String> {
    let mut pki = issue(server_name, validity_hours)?;
    pki.mtc_cert = CertificateDer::from(b"placeholder certificate".to_vec());
    pki.leaf_key_pkcs8 = b"placeholder leaf key".to_vec();
    pki.cosigner_key_pkcs8 = b"placeholder cosigner key".to_vec();
    Ok(pki)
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
        let pki = placeholder_pki("mtc.test", 24).expect("issue the demo PKI");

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
        let pki = issue("mtc.test", 24).expect("issue the demo PKI");
        let v = merkle_works::verify_standalone_mtc(pki.mtc_cert.as_ref(), &pki.anchors)
            .expect("demo MTC must verify");
        assert_eq!(v.log_number, 1);
        assert_eq!(v.index, 0);
    }

    #[test]
    fn tampered_cert_is_rejected() {
        let pki = issue("mtc.test", 24).expect("issue the demo PKI");
        let mut bad = pki.mtc_cert.as_ref().to_vec();
        let n = bad.len();
        bad[n - 1] ^= 0x01; // flip a bit inside the MTCProof cosignature
        assert!(merkle_works::verify_standalone_mtc(&bad, &pki.anchors).is_err());
    }

    #[test]
    fn wrong_cosigner_key_is_rejected() {
        let pki = issue("mtc.test", 24).expect("issue the demo PKI");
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
        let pki = issue("mtc.test", 24).expect("issue the demo PKI");
        let mut not_mtc = pki.mtc_cert.as_ref().to_vec();
        // Corrupt the outer algorithm OID so it is no longer id-alg-mtcProof.
        // Find the first OID tag 0x06 after the TBS start and change its last arc byte.
        let pos = not_mtc.windows(2).position(|w| w == [0x06, 0x08]).unwrap();
        not_mtc[pos + 1 + 7] = 0x42; // last arc 67 -> 66: OID 1.3.6.1.5.5.7.66.67, not id-alg-mtcProof
        assert!(merkle_works::verify_standalone_mtc(&not_mtc, &pki.anchors).is_err());
    }

    /// The path the configuration tests name in their errors; nothing is read from it.
    const CONFIG_PATH: &str = "example/server.conf";

    /// The time the configuration tests read at: 2026-01-01T00:00:00Z.
    const NOW: u64 = 1_767_225_600;

    /// A configuration text with the four keys set to these values.
    fn config_text(hostname: &str, address: &str, port: &str, validity_hours: &str) -> String {
        format!(
            "hostname = {hostname}\naddress = {address}\nport = {port}\nvalidity_hours = {validity_hours}\n"
        )
    }

    /// The error `parse_config` gives for `text`, checked to name the file.
    fn config_error(text: &str) -> String {
        let err =
            parse_config(text, CONFIG_PATH, NOW).expect_err("the configuration must be refused");
        assert!(err.contains(CONFIG_PATH), "error must name the file: {err}");
        err
    }

    #[test]
    fn config_with_all_keys_gives_the_settings() {
        assert_eq!(
            parse_config(
                &config_text("mtc.test", "192.0.2.1", "8443", "48"),
                CONFIG_PATH,
                NOW
            ),
            Ok(ServerConfig {
                hostname: "mtc.test".to_string(),
                address: "192.0.2.1".parse().unwrap(),
                port: 8443,
                validity_hours: 48,
            })
        );
    }

    #[test]
    fn config_with_an_ipv6_address_gives_the_address() {
        let config = parse_config(
            &config_text("mtc.test", "2001:db8::1", "8443", "24"),
            CONFIG_PATH,
            NOW,
        )
        .expect("an IPv6 address is accepted");
        assert_eq!(
            config.address,
            "2001:db8::1".parse::<std::net::IpAddr>().unwrap()
        );
    }

    #[test]
    fn config_comments_and_blank_lines_are_skipped() {
        let text = "# the demo host\n\n   \n  # indented comment\n\thostname=example.test  \n\
                    address = 0.0.0.0\nport = 8443\n\nvalidity_hours = 24\n";
        assert_eq!(
            parse_config(text, CONFIG_PATH, NOW).map(|config| config.hostname),
            Ok("example.test".to_string())
        );
    }

    #[test]
    fn example_config_file_gives_the_example_settings() {
        let text = include_str!("../server.conf.example");
        assert_eq!(
            parse_config(text, CONFIG_EXAMPLE_FILE, NOW),
            Ok(ServerConfig {
                hostname: "mtc.test".to_string(),
                address: "0.0.0.0".parse().unwrap(),
                port: 18443,
                validity_hours: 24,
            })
        );
    }

    #[test]
    fn config_without_a_key_is_an_error() {
        let full = config_text("mtc.test", "0.0.0.0", "8443", "24");
        for key in CONFIG_KEYS {
            let text: String = full
                .lines()
                .filter(|line| !line.starts_with(&format!("{key} =")))
                .map(|line| format!("{line}\n"))
                .collect();
            let err = config_error(&text);
            assert!(err.contains(&format!("no line '{key} = <value>'")), "{err}");
        }
    }

    #[test]
    fn config_with_an_unknown_key_is_an_error() {
        let text = format!(
            "{}color = blue\n",
            config_text("mtc.test", "0.0.0.0", "8443", "24")
        );
        let err = config_error(&text);
        assert!(err.contains(":5: unknown key 'color'"), "{err}");
    }

    #[test]
    fn config_with_a_repeated_key_is_an_error() {
        let text = format!(
            "{}port = 8444\n",
            config_text("mtc.test", "0.0.0.0", "8443", "24")
        );
        let err = config_error(&text);
        assert!(
            err.contains(":5: 'port' is set a second time, it is first set on line 3"),
            "{err}"
        );
    }

    #[test]
    fn config_line_without_an_equals_sign_is_an_error() {
        let err = config_error("hostname mtc.test\n");
        assert!(err.contains(":1: the line has no '='"), "{err}");
    }

    #[test]
    fn config_with_an_invalid_host_name_is_an_error() {
        for name in [
            "bad name!",
            "-mtc.test",
            "mtc-.test",
            "mtc..test",
            "mtc.test.",
            "",
        ] {
            let err = config_error(&config_text(name, "0.0.0.0", "8443", "24"));
            assert!(
                err.contains(&format!("hostname '{name}' is not a valid DNS host name")),
                "{err}"
            );
        }
    }

    #[test]
    fn config_with_an_ip_address_as_host_name_is_an_error() {
        for address in ["192.0.2.1", "2001:db8::1"] {
            let err = config_error(&config_text(address, "0.0.0.0", "8443", "24"));
            assert!(err.contains("it is an IP address"), "{err}");
        }
    }

    #[test]
    fn config_address_that_is_not_an_ip_address_is_an_error() {
        for address in ["mtc.test", "not an address", "192.0.2.256", "[::1]", ""] {
            let err = config_error(&config_text("mtc.test", address, "8443", "24"));
            assert!(
                err.contains(&format!(
                    "address '{address}' is not an IPv4 or IPv6 address"
                )),
                "{err}"
            );
        }
    }

    #[test]
    fn config_port_that_is_not_a_number_is_an_error() {
        for port in ["https", "84 43", "+8443", "-1", ""] {
            let err = config_error(&config_text("mtc.test", "0.0.0.0", port, "24"));
            assert!(
                err.contains(&format!(
                    "port '{port}' is not a whole number from 1 to 65535"
                )),
                "{err}"
            );
        }
    }

    #[test]
    fn config_port_outside_1_to_65535_is_an_error() {
        for port in ["0", "65536"] {
            let err = config_error(&config_text("mtc.test", "0.0.0.0", port, "24"));
            assert!(
                err.contains(&format!(
                    "port '{port}' is not a whole number from 1 to 65535"
                )),
                "{err}"
            );
        }
    }

    #[test]
    fn config_validity_hours_that_is_not_a_number_is_an_error() {
        for hours in ["a day", "2.5", "+24", ""] {
            let err = config_error(&config_text("mtc.test", "0.0.0.0", "8443", hours));
            assert!(
                err.contains(&format!(
                    "validity_hours '{hours}' is not a whole number from 1 upward"
                )),
                "{err}"
            );
        }
    }

    #[test]
    fn config_validity_hours_of_zero_is_an_error() {
        let err = config_error(&config_text("mtc.test", "0.0.0.0", "8443", "0"));
        assert!(
            err.contains("validity_hours '0' is not a whole number from 1 upward"),
            "{err}"
        );
    }

    #[test]
    fn config_validity_hours_past_the_last_utc_time_is_an_error() {
        // The most hours that still end at or before LAST_UTC_TIME when issued at NOW.
        let most = (LAST_UTC_TIME - NOW) / 3600;
        let at_most = config_text("mtc.test", "0.0.0.0", "8443", &most.to_string());
        assert!(parse_config(&at_most, CONFIG_PATH, NOW).is_ok());
        for hours in [
            (most + 1).to_string(),
            u64::MAX.to_string(),
            "18446744073709551616".to_string(),
        ] {
            let err = config_error(&config_text("mtc.test", "0.0.0.0", "8443", &hours));
            assert!(err.contains(&format!("validity_hours '{hours}'")), "{err}");
        }
    }

    #[test]
    fn last_utc_time_is_the_end_of_2049() {
        assert_eq!(
            derx::utc_time(LAST_UTC_TIME),
            derx::tlv(0x17, b"491231235959Z")
        );
        // One second later the two-digit year is 50, which reads back as 1950.
        assert_eq!(
            derx::utc_time(LAST_UTC_TIME + 1),
            derx::tlv(0x17, b"500101000000Z")
        );
    }

    #[test]
    fn issued_certificate_is_valid_for_the_given_hours() {
        let pki = issue("mtc.test", 5).expect("issue the demo PKI");
        let (cn, not_before, not_after) =
            derx::cert_cn_and_validity(pki.mtc_cert.as_ref()).expect("read the certificate");
        assert_eq!(cn, "mtc.test");
        // notBefore is set back 60 seconds from the time of issue.
        assert_eq!(not_after - not_before, 5 * 3600 + 60);
    }

    #[test]
    fn missing_config_file_is_an_error_that_says_how_to_make_it() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/no-such-directory/server.conf");
        let err = load_config(path).expect_err("a missing file must be refused");
        assert!(err.contains(path), "error must name the file: {err}");
        assert!(err.contains("./demo-server.sh"), "{err}");
        assert!(
            err.contains("copy server.conf.example to server.conf"),
            "{err}"
        );
    }
}
