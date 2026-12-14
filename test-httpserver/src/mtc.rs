#![allow(deprecated)] // krypto's P-256 helpers, for the test leaf key

//! The demo CA and the demo PKI, built entirely with merkle-works. The CA has one CA cosigner
//! (ML-DSA-65 via krypto) and one issuance log, kept in [`CA_DIR`]; each certificate it issues
//! is a new entry in that log and a standalone MTC for a new P-256 leaf key. Also the
//! configuration file that holds the host name the demo certificate is issued for.

use merkle_works::{
    Cosignature, CosignedSubtree, MerkleTree, MtcCertParams, MtcLogEntry, MtcLogEntryType,
    TbsCertificateLogEntry, TrustAnchorId, TrustAnchors, TrustedCosigner, build_standalone_cert,
    sign_mldsa65,
};
use rustls_pki_types::CertificateDer;

use crate::derx;

/// A certificate issued by the demo CA, as the `issue` command writes it to [`PKI_FILE`] and
/// the server reads it: the MTC certificate, the leaf private key, and the CA's trust anchors.
/// The CA's private key is not part of it. The server presents the certificate with the leaf
/// key, and verifies it against the trust anchors in `test-pki/`, not against these.
/// [`write_public`] writes the public files from the anchors of a newly issued PKI; the
/// anchors read from [`PKI_FILE`] are checked when the file is read and used for nothing else.
pub struct DemoPki {
    pub mtc_cert: CertificateDer<'static>,
    pub leaf_key_pkcs8: Vec<u8>,
    pub anchors: TrustAnchors,
}

/// The file the `issue` command writes and the server reads.
/// Binary: u32-LE lengths + bytes for cert, leaf key, cosigner pub key, log ID, cosigner ID.
pub const PKI_FILE: &str = "demo-pki.bin";

/// The demo CA's ID (draft §5.1). Its CA cosigner has the same ID (draft §5.4).
pub const CA_ID: &str = "32473.100";

/// The number of the CA's current issuance log. Its log ID is the CA ID, then `0`, then this
/// number (draft §5.2).
pub const LOG_NUMBER: u16 = 1;

/// The most entries an issuance log holds, 2^48-1, as the draft gives it; with indices
/// counted from 0, the largest index is 2^48-2.
const MAX_LOG_ENTRIES: u64 = (1 << 48) - 1;

/// The directory of the CA's state, in this crate's directory: [`CA_KEY_FILE`] and
/// [`CA_LOG_FILE`]. A new CA is built in `.ca.tmp` beside it and renamed to it when complete.
pub const CA_DIR: &str = "ca";

/// The CA cosigner's ML-DSA-65 private key, PKCS#8 DER in the seed form of RFC 9881; on unix
/// with mode 0600.
pub const CA_KEY_FILE: &str = "cosigner-key.der";

/// The entries of log [`LOG_NUMBER`] in index order, each an encoded `MTCLogEntry` after its
/// length as u32 little-endian. Entries are only ever appended to this file.
pub const CA_LOG_FILE: &str = "log-1.bin";

/// The public file with the log ID, the cosigner ID and the quorum, written by
/// [`write_public`] and read by [`load_public_anchors`].
pub(crate) const ANCHORS_FILE: &str = "anchors.txt";

/// The public file with the CA cosigner's public key as a SubjectPublicKeyInfo, written by
/// [`write_public`] and read by [`load_public_anchors`].
pub(crate) const COSIGNER_PUBLIC_KEY_FILE: &str = "cosigner-pub.der";

/// The file in the public directory that holds the sample certificate: the one issued last.
pub(crate) const SAMPLE_CERTIFICATE_FILE: &str = "mtc.der";

/// Absolute path of the demo PKI file, anchored to this crate's directory (not the CWD),
/// so `cargo run --manifest-path test-httpserver/Cargo.toml -- server` works from anywhere.
pub fn pki_file() -> String {
    format!("{}/{PKI_FILE}", env!("CARGO_MANIFEST_DIR"))
}

/// Absolute path of the repository's public `test-pki/` directory.
pub fn test_pki_dir() -> String {
    format!("{}/../test-pki", env!("CARGO_MANIFEST_DIR"))
}

/// Absolute path of the CA directory [`CA_DIR`], anchored to this crate's directory like
/// [`pki_file`].
pub fn ca_dir() -> String {
    format!("{}/{CA_DIR}", env!("CARGO_MANIFEST_DIR"))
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

/// Write the demo PKI, the leaf private key included, to `path`. On unix the file gets mode
/// 0600, also when it existed before.
pub fn save(pki: &DemoPki, path: &str) -> std::io::Result<()> {
    write_private_file(path, &encode_pki(pki))
}

/// The content of [`PKI_FILE`] for `pki`: its five fields, each after its length as u32
/// little-endian. The log ID is that of the CA's current log, [`log_id`].
fn encode_pki(pki: &DemoPki) -> Vec<u8> {
    let mut out = Vec::new();
    let put = |out: &mut Vec<u8>, b: &[u8]| {
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    };
    put(&mut out, pki.mtc_cert.as_ref());
    put(&mut out, &pki.leaf_key_pkcs8);
    put(&mut out, &pki.anchors.cosigners[0].public_key);
    put(&mut out, log_id().as_bytes());
    put(&mut out, pki.anchors.cosigners[0].id.as_bytes());
    out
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

/// Read the demo PKI from `path`, a file [`save`] wrote. A file that does not exist is an
/// error of kind `NotFound`; see [`parse_pki`] for the content.
pub fn load(path: &str) -> std::io::Result<DemoPki> {
    parse_pki(&std::fs::read(path)?)
}

/// The demo PKI in `data`, the content of [`PKI_FILE`]: exactly the five fields of
/// [`encode_pki`]. Content after them is an error that says the file is in an earlier
/// format, which also held the CA cosigner's private key.
fn parse_pki(data: &[u8]) -> std::io::Result<DemoPki> {
    let mut rest = data;
    let get = |rest: &mut &[u8]| -> std::io::Result<Vec<u8>> {
        if rest.len() < 4 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "short pki file",
            ));
        }
        let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
        if 4usize.checked_add(len).is_none_or(|end| rest.len() < end) {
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
    if !rest.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the file is in an earlier format, with content after the five fields of this \
             format; delete it and run ./demo-server.sh from the repository root, which \
             issues a new one",
        ));
    }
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
        anchors,
    })
}

/// The CA ID, [`CA_ID`].
pub fn ca_id() -> TrustAnchorId {
    TrustAnchorId::from_oid_dotted(CA_ID).expect("CA_ID is a trust anchor ID")
}

/// The log ID of the CA's current log: the CA ID, then `0`, then [`LOG_NUMBER`] (draft §5.2).
pub fn log_id() -> TrustAnchorId {
    TrustAnchorId::from_oid_dotted(&format!("{CA_ID}.0.{LOG_NUMBER}"))
        .expect("the log ID is a trust anchor ID")
}

/// The CA ID within `log_id`: the arcs before the last two, which must be `0` and a log number
/// from 1 to 65535 (draft §5.2).
fn ca_id_of_log_id(log_id: &TrustAnchorId) -> Result<TrustAnchorId, String> {
    let dotted = log_id.to_oid_dotted();
    let mut arcs = dotted.rsplitn(3, '.');
    match (arcs.next(), arcs.next(), arcs.next()) {
        (Some(number), Some("0"), Some(ca)) if number.parse::<u16>().is_ok_and(|n| n >= 1) => {
            TrustAnchorId::from_oid_dotted(ca)
                .map_err(|e| format!("the CA ID {ca} of the log ID {dotted} is not valid: {e}"))
        }
        _ => Err(format!(
            "the log ID {dotted} is not a CA ID followed by 0 and a log number from 1 to 65535"
        )),
    }
}

/// The demo CA in memory: its CA cosigner key, whose cosigner ID is the CA ID (draft §5.4),
/// and its current log, log [`LOG_NUMBER`]. [`open_or_create_ca`] keeps it in [`CA_DIR`].
pub struct DemoCa {
    cosigner_key: krypto::SecretBuf,
    cosigner_public_key: Vec<u8>,
    log: MerkleTree,
}

/// A certificate issued by [`DemoCa::issue`]: the demo PKI that holds it, its index in the
/// log, and its log entry as [`OpenCa::append_log_entry`] writes it to [`CA_LOG_FILE`].
pub struct Issued {
    pub pki: DemoPki,
    pub index: u64,
    pub log_entry: Vec<u8>,
}

impl DemoCa {
    /// A new CA: a new ML-DSA-65 CA cosigner key and an empty log.
    pub fn create() -> Result<Self, String> {
        let (cosigner_key, cosigner_public_key) = krypto::sign::mldsa65_keypair()
            .map_err(|e| format!("cannot make the CA cosigner key: {e}"))?;
        Ok(Self {
            cosigner_key,
            cosigner_public_key,
            log: MerkleTree::new(),
        })
    }

    /// The CA with the CA cosigner key `cosigner_key` and the log entries `entries`, in index
    /// order. An error when the key is not an ML-DSA-65 private key in the PKCS#8 seed form.
    fn from_state(cosigner_key: krypto::SecretBuf, entries: &[&[u8]]) -> Result<Self, String> {
        let cosigner_public_key = krypto::sign::mldsa65_public(&cosigner_key).map_err(|e| {
            format!("not an ML-DSA-65 private key in the PKCS#8 seed form of RFC 9881: {e}")
        })?;
        let mut log = MerkleTree::new();
        for entry in entries {
            log.append(entry);
        }
        Ok(Self {
            cosigner_key,
            cosigner_public_key,
            log,
        })
    }

    /// The trust anchors of this CA: its log ID, and its CA cosigner with quorum 1.
    pub fn anchors(&self) -> Result<TrustAnchors, String> {
        TrustAnchors::new(
            log_id(),
            vec![TrustedCosigner {
                id: ca_id(),
                public_key: self.cosigner_public_key.clone(),
            }],
            1,
        )
        .map_err(|e| format!("cannot build the CA's trust anchors: {e}"))
    }

    /// Issue a certificate for `server_name` (its subject CN) and a new P-256 leaf key, valid
    /// from 60 seconds ago until `validity_hours` from now (draft §6.3): append its entry to
    /// the log at the next index, have the CA cosigner sign the subtree `[index, index + 1)`
    /// with timestamp zero, and build the standalone certificate, serial
    /// `(LOG_NUMBER << 48) | index`. An error when [`validity_end`] refuses the hours, or when
    /// the log is full: it already holds [`MAX_LOG_ENTRIES`] entries, 2^48-1, so its largest
    /// index is 2^48-2. The entry is in the log in memory from the moment it is appended, also
    /// when a later step fails; the callers stop on an error, so such an entry is not written
    /// to [`CA_LOG_FILE`].
    pub fn issue(&mut self, server_name: &str, validity_hours: u64) -> Result<Issued, String> {
        let index = next_index(self.log.tree_size())?;
        let issuer = ca_id().to_name_der();
        let log_id = log_id();
        let cosigner_id = ca_id();

        let (leaf_key, leaf_pub) = krypto::sign::ecdsa_p256_keypair()
            .map_err(|e| format!("cannot make the leaf key: {e}"))?;
        let leaf_key_pkcs8 = leaf_key.expose(|b| b.to_vec());
        let spki = derx::spki_p256(&leaf_pub);

        let now = unix_now()?;
        let not_after = validity_end(now, validity_hours)?;

        // The log entry for the certificate being issued.
        let entry_tbs = TbsCertificateLogEntry {
            version: Some(vec![0xa0, 0x03, 0x02, 0x01, 0x02]), // v3, same as the certificate
            issuer: issuer.clone(),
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
        }
        .encode()
        .map_err(|e| format!("cannot encode the log entry: {e}"))?;

        // The subtree that covers the one new entry is [index, index + 1) (draft §4.5).
        self.log.append(&log_entry);
        let (start, end) = (index, index + 1);
        let mut inclusion_proof = Vec::new();
        for h in &self
            .log
            .inclusion_proof(index, start, end)
            .map_err(|e| format!("cannot make the inclusion proof: {e}"))?
        {
            inclusion_proof.extend_from_slice(h);
        }
        let subtree_hash = self
            .log
            .mth(start, end)
            .map_err(|e| format!("cannot hash the subtree [{start}, {end}): {e}"))?;

        let subtree = CosignedSubtree {
            cosigner_name: merkle_works::cosign::oid_name(&cosigner_id),
            timestamp: 0, // embedded in an MTCProof the timestamp is zero (draft §6.2)
            log_origin: merkle_works::cosign::oid_name(&log_id),
            start,
            end,
            subtree_hash,
        };
        let signature = sign_mldsa65(&self.cosigner_key, &subtree)
            .map_err(|e| format!("the CA cosigner cannot sign the subtree: {e}"))?;

        let params = MtcCertParams {
            log_number: LOG_NUMBER,
            index,
            issuer_der: issuer,
            validity_der: derx::validity(now - 60, not_after),
            subject_der: derx::dn(server_name),
            spki_der: spki,
            extensions_der: None,
            log_entry_extensions: vec![],
            subtree_start: start,
            subtree_end: end,
            inclusion_proof,
            cosignatures: vec![Cosignature {
                cosigner_id,
                signature,
            }],
        };
        let mtc_cert = build_standalone_cert(&params)
            .map_err(|e| format!("cannot build the certificate: {e}"))?;

        Ok(Issued {
            pki: DemoPki {
                mtc_cert,
                leaf_key_pkcs8,
                anchors: self.anchors()?,
            },
            index,
            log_entry,
        })
    }
}

/// The index of the next entry of a log that holds `entries` entries, which is `entries`. An
/// error when the log is full: it holds at most [`MAX_LOG_ENTRIES`] entries, so its largest
/// index is 2^48-2.
fn next_index(entries: u64) -> Result<u64, String> {
    if entries >= MAX_LOG_ENTRIES {
        return Err(format!(
            "log {LOG_NUMBER} is full: it holds {entries} entries, and a log holds at most \
             2^48-1 ({MAX_LOG_ENTRIES}), so its largest index is 2^48-2"
        ));
    }
    Ok(entries)
}

/// The demo CA opened from its directory by [`open_or_create_ca`], with an exclusive lock on
/// its log file for as long as this value lives, so that one `issue` at a time reads and
/// appends to the log.
pub struct OpenCa {
    /// The CA, with the entries its log file held when the lock was taken.
    pub ca: DemoCa,
    /// Whether this run created the CA directory.
    pub created: bool,
    log_file: std::fs::File,
    log_path: String,
}

impl OpenCa {
    /// Append `log_entry`, made by [`DemoCa::issue`], to the log file after the entries in it,
    /// and flush the file to disk. The file is open in append mode, so every write goes to its
    /// end and the entries before it stay as they are.
    pub fn append_log_entry(&mut self, log_entry: &[u8]) -> Result<(), String> {
        use std::io::Write;
        let path = &self.log_path;
        let record = log_record(log_entry)?;
        self.log_file
            .write_all(&record)
            .map_err(|e| format!("cannot append to {path}: {e}"))?;
        self.log_file
            .sync_all()
            .map_err(|e| format!("cannot flush {path} to disk: {e}"))
    }
}

/// Open the demo CA in `dir`, after creating it with [`create_ca`] when `dir` does not exist,
/// and lock its log file. A directory that exists is never replaced: a file in it that cannot
/// be opened, locked, read or parsed is an error that names the file.
pub fn open_or_create_ca(dir: &str) -> Result<OpenCa, String> {
    let created = match std::path::Path::new(dir).try_exists() {
        Ok(true) => false,
        Ok(false) => {
            create_ca(dir)?;
            true
        }
        Err(e) => return Err(format!("cannot tell whether {dir} exists: {e}")),
    };
    open_ca(dir, created)
}

/// The directory a new CA for `dir` is built in: `.<name>.tmp` beside `dir`, so `.ca.tmp`
/// for [`CA_DIR`].
fn ca_creation_dir(dir: &str) -> Result<String, String> {
    let path = std::path::Path::new(dir);
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| {
            path.with_file_name(format!(".{name}.tmp"))
                .to_str()
                .map(String::from)
        })
        .ok_or_else(|| format!("{dir} does not name a directory"))
}

/// Create a new CA for `dir`, which does not exist, all at once: build it complete, its key in
/// [`CA_KEY_FILE`] with mode 0600 on unix and an empty [`CA_LOG_FILE`], in
/// [`ca_creation_dir`], then rename that directory to `dir`. A creation that stops halfway
/// leaves no `dir`. A creation directory that exists already, left by a run that stopped or in
/// use by one that runs, is an error that names it; a `dir` that another run created
/// meanwhile is an error that says to run again. On an error the files this run wrote are
/// removed.
fn create_ca(dir: &str) -> Result<(), String> {
    let new_dir = ca_creation_dir(dir)?;
    std::fs::create_dir(&new_dir).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{new_dir} exists: another issue is creating the CA, or one stopped while \
                 creating it; when no issue is running, delete {new_dir} and run again"
            )
        } else {
            format!("cannot create {new_dir}: {e}")
        }
    })?;
    let key_path = format!("{new_dir}/{CA_KEY_FILE}");
    let log_path = format!("{new_dir}/{CA_LOG_FILE}");
    let result = DemoCa::create()
        .and_then(|ca| {
            ca.cosigner_key
                .expose(|key| write_private_file(&key_path, key))
                .map_err(|e| format!("cannot write {key_path}: {e}"))
        })
        .and_then(|()| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&log_path)
                .map(drop)
                .map_err(|e| format!("cannot create {log_path}: {e}"))
        })
        .and_then(|()| {
            std::fs::rename(&new_dir, dir).map_err(|e| {
                if std::path::Path::new(dir).exists() {
                    format!("{dir} was created by another run meanwhile; run again")
                } else {
                    format!("cannot rename {new_dir} to {dir}: {e}")
                }
            })
        });
    if result.is_err() {
        let _ = std::fs::remove_file(&key_path);
        let _ = std::fs::remove_file(&log_path);
        let _ = std::fs::remove_dir(&new_dir);
    }
    result?;
    sync_parent_dir(dir)
}

/// Flush the directory that holds `dir` to disk, so that a rename to `dir` is on disk before
/// anything that rests on it is written.
#[cfg(unix)]
fn sync_parent_dir(dir: &str) -> Result<(), String> {
    let parent = std::path::Path::new(dir)
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    std::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|e| {
            format!(
                "cannot flush the directory {} to disk after creating {dir}: {e}",
                parent.display()
            )
        })
}

/// Outside unix a directory is not opened to be flushed; the rename stands as the platform
/// leaves it.
#[cfg(not(unix))]
fn sync_parent_dir(_dir: &str) -> Result<(), String> {
    Ok(())
}

/// Open the CA in the existing directory `dir`: open its log file, lock it exclusively, and
/// read the log and the key. `created` says whether this run created `dir`. The error names
/// the file at fault.
fn open_ca(dir: &str, created: bool) -> Result<OpenCa, String> {
    use std::io::Read;
    let key_path = format!("{dir}/{CA_KEY_FILE}");
    let log_path = format!("{dir}/{CA_LOG_FILE}");
    let mut log_file = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| format!("cannot open {log_path}: {e}"))?;
    log_file
        .lock()
        .map_err(|e| format!("cannot lock {log_path}: {e}"))?;
    let mut log = Vec::new();
    log_file
        .read_to_end(&mut log)
        .map_err(|e| format!("cannot read {log_path}: {e}"))?;
    let entries = parse_log(&log).map_err(|e| format!("{log_path}: {e}"))?;
    let key = std::fs::read(&key_path).map_err(|e| format!("cannot read {key_path}: {e}"))?;
    let key = krypto::SecretBuf::from_vec(key)
        .map_err(|e| format!("cannot hold the key of {key_path}: {e}"))?;
    let ca = DemoCa::from_state(key, &entries).map_err(|e| format!("{key_path}: {e}"))?;
    Ok(OpenCa {
        ca,
        created,
        log_file,
        log_path,
    })
}

/// `log_entry` as it stands in [`CA_LOG_FILE`]: its length as u32 little-endian, then the
/// entry.
fn log_record(log_entry: &[u8]) -> Result<Vec<u8>, String> {
    let len = u32::try_from(log_entry.len())
        .map_err(|_| format!("a log entry of {} bytes is too long", log_entry.len()))?;
    Ok([&len.to_le_bytes()[..], log_entry].concat())
}

/// The entries in `log`, the content of [`CA_LOG_FILE`], in index order. Each must be complete
/// and decode as an `MTCLogEntry`, and the `TBSCertificateLogEntry` of a `tbs_cert_entry` must
/// decode as well. The error names the entry by its index.
fn parse_log(log: &[u8]) -> Result<Vec<&[u8]>, String> {
    let mut entries = Vec::new();
    let mut rest = log;
    while !rest.is_empty() {
        let index = entries.len();
        let Some((len, after)) = rest.split_first_chunk::<4>() else {
            return Err(format!("entry {index} is cut off in its length"));
        };
        let len = u32::from_le_bytes(*len) as usize;
        if after.len() < len {
            return Err(format!(
                "entry {index} is cut off: its length is {len} bytes, {} are left",
                after.len()
            ));
        }
        let (entry, after) = after.split_at(len);
        let decoded = MtcLogEntry::decode(entry)
            .map_err(|e| format!("entry {index} is not an MTCLogEntry: {e}"))?;
        if decoded.entry_type == MtcLogEntryType::TbsCert {
            TbsCertificateLogEntry::decode(&decoded.tbs_cert_entry_data).map_err(|e| {
                format!("entry {index} does not hold a TBSCertificateLogEntry: {e}")
            })?;
        }
        entries.push(entry);
        rest = after;
    }
    Ok(entries)
}

/// The SubjectPublicKeyInfo of the ML-DSA-65 public key `public_key`: id-ml-dsa-65
/// (2.16.840.1.101.3.4.3.17) with parameters absent, and the key as the BIT STRING.
fn cosigner_spki(public_key: &[u8]) -> Vec<u8> {
    let alg = derx::tlv(
        0x30,
        &derx::tlv(0x06, &derx::oid_content("2.16.840.1.101.3.4.3.17")),
    );
    let mut bit = vec![0x00];
    bit.extend_from_slice(public_key);
    derx::tlv(0x30, &[&alg[..], &derx::tlv(0x03, &bit)[..]].concat())
}

/// The ML-DSA-65 public key in `spki`, which must be exactly what [`cosigner_spki`] makes for
/// a key of `krypto::sign::MLDSA65_PUBLIC_LEN` bytes.
fn cosigner_key_from_spki(spki: &[u8]) -> Result<Vec<u8>, String> {
    let len = krypto::sign::MLDSA65_PUBLIC_LEN;
    spki.len()
        .checked_sub(len)
        .map(|start| &spki[start..])
        .filter(|key| cosigner_spki(key) == spki)
        .map(<[u8]>::to_vec)
        .ok_or_else(|| {
            format!(
                "not the SubjectPublicKeyInfo of an ML-DSA-65 public key (id-ml-dsa-65 with \
                 parameters absent, a key of {len} bytes)"
            )
        })
}

/// Write the public half of this PKI (trust anchors + sample MTC) into a directory,
/// e.g. the `test-pki/` directory of the merkle-works repository. Each file is replaced with
/// [`write_public_file`], so a reader never sees an empty or partial file.
pub fn write_public(pki: &DemoPki, dir: &str) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    write_public_file(
        &format!("{dir}/{SAMPLE_CERTIFICATE_FILE}"),
        pki.mtc_cert.as_ref(),
    )?;
    write_public_file(
        &format!("{dir}/{COSIGNER_PUBLIC_KEY_FILE}"),
        &cosigner_spki(&pki.anchors.cosigners[0].public_key),
    )?;
    write_public_file(
        &format!("{dir}/{ANCHORS_FILE}"),
        anchors_text(&pki.anchors).as_bytes(),
    )?;
    Ok(())
}

/// Write `bytes` to a new file `.<file name>.<process id>.tmp` in the directory of `path`,
/// created exclusively, and rename it over `path`, so a reader sees the old file or the whole
/// new one, never an empty or partial file. The new file gets the platform's default
/// permissions. If a step fails, the new file is removed and `path` is left as it was.
fn write_public_file(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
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
        .open(&new_path)?;
    let result = file
        .write_all(bytes)
        .and_then(|()| std::fs::rename(&new_path, target));
    if result.is_err() {
        let _ = std::fs::remove_file(&new_path);
    }
    result
}

/// The content of `anchors.txt` for `anchors`, with the log ID of the CA's current log,
/// [`log_id`].
fn anchors_text(anchors: &TrustAnchors) -> String {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let log_id = log_id();
    format!(
        "# Public trust anchors for the merkle-works demo PKI (test data only, no private keys).\n\
         log_id = {}  # dotted: {}\n\
         cosigner_id = {}  # dotted: {}\n\
         quorum = 1\n\
         cosigner_public_key = cosigner-pub.der (SPKI, ML-DSA-65)\n\
         sample_certificate = mtc.der (standalone MTC, id-alg-mtcProof)\n",
        hex(log_id.as_bytes()),
        log_id.to_oid_dotted(),
        hex(anchors.cosigners[0].id.as_bytes()),
        anchors.cosigners[0].id.to_oid_dotted(),
    )
}

/// The trust anchors in the public files in `dir`, as [`write_public`] writes them: the log ID
/// and the cosigner ID from `anchors.txt`, the cosigner public key from `cosigner-pub.der`,
/// and quorum 1, so the CA cosigner's signature is required. The error names the file at
/// fault.
pub fn load_public_anchors(dir: &str) -> Result<TrustAnchors, String> {
    let anchors_path = format!("{dir}/{ANCHORS_FILE}");
    let key_path = format!("{dir}/{COSIGNER_PUBLIC_KEY_FILE}");
    let text = std::fs::read_to_string(&anchors_path)
        .map_err(|e| format!("cannot read {anchors_path}: {e}"))?;
    let (log_id, cosigner_id) =
        parse_anchor_ids(&text).map_err(|e| format!("{anchors_path}: {e}"))?;
    let spki = std::fs::read(&key_path).map_err(|e| format!("cannot read {key_path}: {e}"))?;
    let public_key = cosigner_key_from_spki(&spki).map_err(|e| format!("{key_path}: {e}"))?;
    TrustAnchors::new(
        log_id,
        vec![TrustedCosigner {
            id: cosigner_id,
            public_key,
        }],
        1,
    )
    .map_err(|e| format!("cannot build the trust anchors from {dir}: {e}"))
}

/// The log ID and the cosigner ID in `text`, the content of `anchors.txt`: lines
/// `log_id = <hex>` and `cosigner_id = <hex>`, each exactly once, in lowercase hex of the
/// binary form; a `#` starts a comment, and the other lines are not read. The cosigner ID must
/// be the CA ID of the log ID, as the CA cosigner's ID is its CA ID (draft §5.4).
fn parse_anchor_ids(text: &str) -> Result<(TrustAnchorId, TrustAnchorId), String> {
    let mut log_id = None;
    let mut cosigner_id = None;
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        let line = line.split('#').next().unwrap_or_default().trim();
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let slot = match key.trim() {
            "log_id" => &mut log_id,
            "cosigner_id" => &mut cosigner_id,
            _ => continue,
        };
        let key = key.trim();
        if slot.is_some() {
            return Err(format!("line {number}: '{key}' is set a second time"));
        }
        let id = krypto::hex::decode(value.trim())
            .map_err(|e| e.to_string())
            .and_then(|bytes| TrustAnchorId::from_binary(&bytes).map_err(|e| e.to_string()))
            .map_err(|e| {
                format!(
                    "line {number}: {key} '{}' is not a trust anchor ID in lowercase hex: {e}",
                    value.trim().escape_debug()
                )
            })?;
        *slot = Some(id);
    }
    let log_id = log_id.ok_or("no line 'log_id = <hex>'")?;
    let cosigner_id = cosigner_id.ok_or("no line 'cosigner_id = <hex>'")?;
    let ca_id = ca_id_of_log_id(&log_id)?;
    if cosigner_id != ca_id {
        return Err(format!(
            "the cosigner ID {} is not the CA ID {} of the log ID {}; the CA cosigner's ID is \
             its CA ID",
            cosigner_id.to_oid_dotted(),
            ca_id.to_oid_dotted(),
            log_id.to_oid_dotted()
        ));
    }
    Ok((log_id, cosigner_id))
}

/// One certificate from a new CA in memory, for the tests that need a real certificate.
#[cfg(test)]
pub(crate) fn issue_with_new_ca(server_name: &str, validity_hours: u64) -> Result<DemoPki, String> {
    Ok(DemoCa::create()?.issue(server_name, validity_hours)?.pki)
}

/// A demo PKI whose leaf private key and certificate are placeholder bytes, so a test that
/// writes the PKI file writes no private key and no certificate. The file still holds the
/// freshly generated cosigner public key and the log and cosigner IDs.
#[cfg(test)]
pub(crate) fn placeholder_pki(server_name: &str, validity_hours: u64) -> Result<DemoPki, String> {
    let mut pki = issue_with_new_ca(server_name, validity_hours)?;
    pki.mtc_cert = CertificateDer::from(b"placeholder certificate".to_vec());
    pki.leaf_key_pkcs8 = b"placeholder leaf key".to_vec();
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
    fn public_file_is_replaced_whole_and_leaves_no_temporary_file() {
        use std::os::unix::fs::MetadataExt;
        let dir = scratch_dir("public-file");
        let path_buf = dir.join(ANCHORS_FILE);
        let path = path_buf.to_str().expect("scratch path is UTF-8");
        std::fs::write(path, b"earlier placeholder content").unwrap();
        let inode_before = std::fs::metadata(path).unwrap().ino();

        write_public_file(path, b"new placeholder content").unwrap();
        assert_eq!(std::fs::read(path).unwrap(), b"new placeholder content");
        assert_ne!(
            std::fs::metadata(path).unwrap().ino(),
            inode_before,
            "the file must be replaced, not written in place"
        );
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            1,
            "no temporary file may be left"
        );

        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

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
        let pki = issue_with_new_ca("mtc.test", 24).expect("issue the demo PKI");
        let v = merkle_works::verify_standalone_mtc(pki.mtc_cert.as_ref(), &pki.anchors)
            .expect("demo MTC must verify");
        assert_eq!(v.log_number, 1);
        assert_eq!(v.index, 0);
    }

    #[test]
    fn tampered_cert_is_rejected() {
        let pki = issue_with_new_ca("mtc.test", 24).expect("issue the demo PKI");
        let mut bad = pki.mtc_cert.as_ref().to_vec();
        let n = bad.len();
        bad[n - 1] ^= 0x01; // flip a bit inside the MTCProof cosignature
        assert!(merkle_works::verify_standalone_mtc(&bad, &pki.anchors).is_err());
    }

    #[test]
    fn wrong_cosigner_key_is_rejected() {
        let pki = issue_with_new_ca("mtc.test", 24).expect("issue the demo PKI");
        let (_, other_pub) = krypto::sign::mldsa65_keypair().unwrap();
        let anchors = merkle_works::TrustAnchors::new(
            log_id(),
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
        let pki = issue_with_new_ca("mtc.test", 24).expect("issue the demo PKI");
        let mut not_mtc = pki.mtc_cert.as_ref().to_vec();
        // Corrupt the outer algorithm OID so it is no longer id-alg-mtcProof.
        // Find the first OID tag 0x06 after the TBS start and change its last arc byte.
        let pos = not_mtc.windows(2).position(|w| w == [0x06, 0x08]).unwrap();
        not_mtc[pos + 1 + 7] = 0x42; // last arc 67 -> 66: OID 1.3.6.1.5.5.7.66.67, not id-alg-mtcProof
        assert!(merkle_works::verify_standalone_mtc(&not_mtc, &pki.anchors).is_err());
    }

    #[test]
    fn ca_issuing_twice_gives_entries_0_and_1_under_the_same_anchors() {
        let mut ca = DemoCa::create().expect("create a CA");
        let first = ca
            .issue("mtc.test", 24)
            .expect("issue the first certificate");
        let second = ca
            .issue("mtc.test", 24)
            .expect("issue the second certificate");
        let anchors = ca.anchors().expect("the CA's trust anchors");
        for (issued, index) in [(&first, 0), (&second, 1)] {
            assert_eq!(issued.index, index);
            assert_eq!(issued.pki.anchors.ca_id, anchors.ca_id);
            assert_eq!(issued.pki.anchors.cosigners[0].id, anchors.cosigners[0].id);
            assert_eq!(
                issued.pki.anchors.cosigners[0].public_key,
                anchors.cosigners[0].public_key
            );
            let verified =
                merkle_works::verify_standalone_mtc(issued.pki.mtc_cert.as_ref(), &anchors)
                    .expect("the certificate verifies against the CA's trust anchors");
            assert_eq!(verified.log_number, LOG_NUMBER);
            assert_eq!(verified.index, index);
            assert_eq!(verified.serial, (1 << 48) | index);
        }
    }

    #[test]
    fn ca_cosigner_id_is_the_ca_id() {
        let mut ca = DemoCa::create().expect("create a CA");
        let issued = ca.issue("mtc.test", 24).expect("issue a certificate");
        assert_eq!(ca_id().to_oid_dotted(), "32473.100");
        assert_eq!(log_id().to_oid_dotted(), "32473.100.0.1");
        assert_eq!(issued.pki.anchors.cosigners[0].id, ca_id());
        let parsed = merkle_works::parse_mtc(issued.pki.mtc_cert.as_ref()).expect("parse");
        let signers: Vec<TrustAnchorId> = parsed
            .proof
            .signatures
            .iter()
            .map(|signature| signature.cosigner_id.clone())
            .collect();
        assert_eq!(signers, vec![ca_id()]);
    }

    #[test]
    fn issuer_is_the_ca_id_as_a_distinguished_name() {
        let mut ca = DemoCa::create().expect("create a CA");
        let issued = ca.issue("mtc.test", 24).expect("issue a certificate");
        let name = ca_id().to_name_der();
        let parsed = merkle_works::parse_mtc(issued.pki.mtc_cert.as_ref()).expect("parse");
        assert_eq!(parsed.issuer_der, name);
        let entry = MtcLogEntry::decode(&issued.log_entry).expect("decode the log entry");
        let tbs = TbsCertificateLogEntry::decode(&entry.tbs_cert_entry_data)
            .expect("decode the TBSCertificateLogEntry");
        assert_eq!(tbs.issuer, name);
    }

    #[test]
    fn reopened_ca_keeps_its_key_and_appends_to_its_log() {
        let mut ca = DemoCa::create().expect("create a CA");
        let first = ca
            .issue("mtc.test", 24)
            .expect("issue the first certificate");
        // The CA's state as its directory holds it: the key, and the log file's content.
        let key = ca
            .cosigner_key
            .expose(|b| krypto::SecretBuf::from_vec(b.to_vec()))
            .expect("copy the key");
        let log = log_record(&first.log_entry).expect("the log record");
        let entries = parse_log(&log).expect("the log parses");
        assert_eq!(entries, vec![first.log_entry.as_slice()]);

        let mut reopened = DemoCa::from_state(key, &entries).expect("the CA reopens");
        let second = reopened
            .issue("mtc.test", 24)
            .expect("issue the second certificate");
        assert_eq!(second.index, 1);
        let verified =
            merkle_works::verify_standalone_mtc(second.pki.mtc_cert.as_ref(), &first.pki.anchors)
                .expect("the second certificate verifies against the first one's anchors");
        assert_eq!(verified.serial, (1 << 48) | 1);
    }

    #[test]
    fn damaged_log_is_an_error_that_names_the_entry() {
        let mut ca = DemoCa::create().expect("create a CA");
        let first = ca.issue("mtc.test", 24).expect("issue a certificate");
        let mut log = log_record(&first.log_entry).expect("the log record");
        // Entry 1: a length of 16 bytes, followed by 1 byte.
        log.extend_from_slice(&[0x10, 0x00, 0x00, 0x00, 0x01]);
        let err = parse_log(&log).expect_err("a cut-off entry must be refused");
        assert!(err.contains("entry 1 is cut off"), "{err}");
    }

    #[test]
    fn existing_ca_directory_that_cannot_be_read_is_an_error_and_left_as_it_is() {
        let dir = scratch_dir("ca-without-files");
        let path = dir.to_str().expect("scratch path is UTF-8");
        let Err(err) = open_or_create_ca(path) else {
            panic!("a CA directory without its files must be an error");
        };
        assert!(
            err.contains(&format!("{path}/{CA_LOG_FILE}")),
            "error must name the file: {err}"
        );
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "nothing may be written into the directory"
        );
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn leftover_creation_directory_is_an_error_that_names_it() {
        let parent = scratch_dir("ca-creation-left");
        let ca_path = parent.join(CA_DIR);
        let ca_path = ca_path.to_str().expect("scratch path is UTF-8");
        let leftover = parent.join(".ca.tmp");
        std::fs::create_dir(&leftover).unwrap();

        let Err(err) = open_or_create_ca(ca_path) else {
            panic!("a leftover creation directory must be an error");
        };
        let leftover_path = leftover.to_str().expect("scratch path is UTF-8");
        assert!(
            err.contains(&format!("delete {leftover_path} and run again")),
            "{err}"
        );
        assert!(!std::path::Path::new(ca_path).exists(), "no CA directory");
        assert_eq!(
            std::fs::read_dir(&leftover).unwrap().count(),
            0,
            "nothing may be written into the leftover directory"
        );
        std::fs::remove_dir(&leftover).unwrap();
        std::fs::remove_dir(&parent).unwrap();
    }

    #[test]
    fn log_is_full_at_2_pow_48_minus_1_entries() {
        assert_eq!(next_index(0), Ok(0));
        assert_eq!(next_index((1 << 48) - 2), Ok((1 << 48) - 2));
        let err = next_index((1 << 48) - 1).expect_err("a full log must be refused");
        assert!(err.contains("log 1 is full"), "{err}");
    }

    #[test]
    fn pki_file_in_the_earlier_format_is_an_error_that_says_how_to_issue_a_new_one() {
        let pki = placeholder_pki("mtc.test", 24).expect("issue the demo PKI");
        let mut data = encode_pki(&pki);
        assert!(parse_pki(&data).is_ok());
        // The earlier format had a sixth field, the CA cosigner's private key.
        let sixth = b"placeholder cosigner key";
        data.extend_from_slice(&(sixth.len() as u32).to_le_bytes());
        data.extend_from_slice(sixth);
        let Err(err) = parse_pki(&data) else {
            panic!("a PKI file in the earlier format must be an error");
        };
        let err = err.to_string();
        assert!(err.contains("in an earlier format"), "{err}");
        assert!(err.contains("delete it and run ./demo-server.sh"), "{err}");
    }

    #[test]
    fn public_anchor_files_give_the_log_id_and_the_ca_cosigner() {
        let ca = DemoCa::create().expect("create a CA");
        let anchors = ca.anchors().expect("the CA's trust anchors");
        let (log, cosigner) =
            parse_anchor_ids(&anchors_text(&anchors)).expect("anchors.txt parses");
        assert_eq!(log, log_id());
        assert_eq!(cosigner, ca_id());
        let key = cosigner_key_from_spki(&cosigner_spki(&ca.cosigner_public_key))
            .expect("cosigner-pub.der parses");
        assert_eq!(key, ca.cosigner_public_key);
    }

    #[test]
    fn public_anchors_with_a_cosigner_id_other_than_the_ca_id_are_an_error() {
        // Log ID 32473.100.0.1, cosigner ID 32473.1.
        let text = "log_id = 81fd59640001\ncosigner_id = 81fd5901\nquorum = 1\n";
        let err = parse_anchor_ids(text).expect_err("another cosigner ID must be refused");
        assert!(
            err.contains("the cosigner ID 32473.1 is not the CA ID 32473.100"),
            "{err}"
        );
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
        let pki = issue_with_new_ca("mtc.test", 5).expect("issue the demo PKI");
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
