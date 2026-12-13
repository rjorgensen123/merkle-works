// SPDX-License-Identifier: MIT OR Apache-2.0
//! Standalone pure-Rust Windows test client for Merkle Tree Certificates
//! (`draft-ietf-plants-merkle-tree-certs-09`), part of `merkle-works`. Uses `sha2`,
//! `ml-dsa`, `rustls`, and `rustls-rustcrypto` instead of `krypto` and `nettls`.

mod mtc;

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme, StreamOwned};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use crate::mtc::anchor::TrustAnchorId;
use crate::mtc::cert::{
    ID_ALG_MTC_PROOF_OID, InspectedMtc, TrustAnchors, TrustedCosigner, VerifiedMtc, inspect_mtc,
    parse_spki, verify_standalone_mtc,
};
use crate::mtc::cosign::{oid_name, verify_mldsa65_raw};
use crate::mtc::der;
use crate::mtc::error::MtcError;

/// TLS 1.3 SignatureScheme code point for ML-DSA-65 (draft-ietf-tls-mldsa).
const SIG_SCHEME_MLDSA65: SignatureScheme = SignatureScheme::Unknown(0x0905);

/// Version of this standalone Windows client, from `windows-client/Cargo.toml`.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded fallback copy of the repository's public `test-pki/` anchors and cosigner key,
/// compiled in automatically by `build.rs` when `../test-pki/` is present at build time.
#[cfg(has_embedded_test_pki)]
const EMBEDDED_ANCHORS_TXT: &str = include_str!("../../test-pki/anchors.txt");
#[cfg(has_embedded_test_pki)]
const EMBEDDED_COSIGNER_PUB_DER: &[u8] = include_bytes!("../../test-pki/cosigner-pub.der");

struct Args {
    target: Option<String>,
    sni: Option<String>,
    anchors_dir: Option<PathBuf>,
    log_id: Option<String>,
    cosigners: Vec<(String, String)>,
    quorum: Option<usize>,
    inspect: bool,
    dump_cert: Option<PathBuf>,
    verify_cert: Option<PathBuf>,
    timeout_secs: u64,
    insecure_skip_tls_sig: bool,
}

#[derive(Default)]
struct CertReport {
    raw_cert_der: Option<Vec<u8>>,
    cert_chain_len: usize,
    inspected: Option<InspectedMtc>,
    verified: Option<VerifiedMtc>,
    mtc_error: Option<MtcError>,
    tls_sig_scheme: Option<SignatureScheme>,
    tls_sig_verified: bool,
}

struct MtcServerCertVerifier {
    anchors: Option<TrustAnchors>,
    inspect_only: bool,
    insecure_skip_tls_sig: bool,
    algs: WebPkiSupportedAlgorithms,
    report: Arc<Mutex<CertReport>>,
}

impl std::fmt::Debug for MtcServerCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtcServerCertVerifier")
            .field("inspect_only", &self.inspect_only)
            .field("has_anchors", &self.anchors.is_some())
            .finish()
    }
}

impl ServerCertVerifier for MtcServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let mut rep = self.report.lock().unwrap();
        rep.raw_cert_der = Some(end_entity.as_ref().to_vec());
        rep.cert_chain_len = 1 + intermediates.len();

        if let Some(anchors) = &self.anchors {
            match verify_standalone_mtc(end_entity.as_ref(), anchors) {
                Ok(verified) => {
                    rep.inspected = Some(verified.inspected.clone());
                    rep.verified = Some(verified);
                    Ok(ServerCertVerified::assertion())
                }
                Err(err) => {
                    // Still populate inspection info if parsing/inclusion succeeded.
                    if let Ok(insp) = inspect_mtc(end_entity.as_ref()) {
                        rep.inspected = Some(insp);
                    }
                    rep.mtc_error = Some(err.clone());
                    Err(TlsError::General(format!("MTC verification failed: {err}")))
                }
            }
        } else {
            match inspect_mtc(end_entity.as_ref()) {
                Ok(insp) => {
                    rep.inspected = Some(insp);
                    if self.inspect_only {
                        Ok(ServerCertVerified::assertion())
                    } else {
                        Err(TlsError::General(
                            "no trust anchors configured (pass --log-id and --cosigner, or use --inspect)".into(),
                        ))
                    }
                }
                Err(err) => {
                    rep.mtc_error = Some(err.clone());
                    if self.inspect_only {
                        Ok(ServerCertVerified::assertion())
                    } else {
                        Err(TlsError::General(format!("not a valid MTC certificate: {err}")))
                    }
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.verify_handshake_sig(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.verify_handshake_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let mut schemes = self.algs.supported_schemes();
        if !schemes.contains(&SIG_SCHEME_MLDSA65) {
            schemes.push(SIG_SCHEME_MLDSA65);
        }
        schemes
    }
}

impl MtcServerCertVerifier {
    fn verify_handshake_sig(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        {
            let mut rep = self.report.lock().unwrap();
            rep.tls_sig_scheme = Some(dss.scheme);
        }
        let spki_der = extract_spki_from_x509(cert.as_ref())
            .map_err(|e| TlsError::General(format!("failed to extract SPKI from certificate: {e}")))?;
        let (_oid, pk_bytes) = parse_spki(&spki_der)
            .map_err(|e| TlsError::General(format!("failed to parse SPKI: {e}")))?;

        let verified = if dss.scheme == SIG_SCHEME_MLDSA65 {
            verify_mldsa65_raw(&pk_bytes, message, dss.signature()).is_ok()
        } else {
            let mut ok = false;
            for (scheme, alg_list) in self.algs.mapping {
                if *scheme == dss.scheme {
                    for alg in *alg_list {
                        if alg.verify_signature(&pk_bytes, message, dss.signature()).is_ok() {
                            ok = true;
                            break;
                        }
                    }
                }
            }
            ok
        };

        if verified {
            self.report.lock().unwrap().tls_sig_verified = true;
            return Ok(HandshakeSignatureValid::assertion());
        }

        if self.insecure_skip_tls_sig {
            eprintln!(
                "WARNING: TLS handshake signature ({:?}) did not verify; continuing due to --insecure-skip-tls-sig",
                dss.scheme
            );
            return Ok(HandshakeSignatureValid::assertion());
        }

        Err(TlsError::General(format!(
            "TLS handshake signature verification failed for scheme {:?}",
            dss.scheme
        )))
    }
}

/// Extract the `SubjectPublicKeyInfo` DER TLV from any X.509 Certificate (MTC or standard).
fn extract_spki_from_x509(cert_der: &[u8]) -> Result<Vec<u8>, MtcError> {
    let (cert_tlv, rest) = der::read_tlv(cert_der)?;
    if cert_tlv.tag != der::TAG_SEQUENCE || !rest.is_empty() {
        return Err(MtcError::InvalidCertificate);
    }
    let (tbs_tlv, _) = der::read_tlv(cert_tlv.content)?;
    if tbs_tlv.tag != der::TAG_SEQUENCE {
        return Err(MtcError::InvalidCertificate);
    }
    let mut tbs = tbs_tlv.content;
    if let Ok((tlv, r)) = der::read_tlv(tbs)
        && tlv.tag == der::TAG_CTX_0
    {
        tbs = r;
    }
    // serialNumber, signature, issuer, validity, subject
    for _ in 0..5 {
        let (_, r) = der::read_tlv(tbs)?;
        tbs = r;
    }
    let (spki, _) = der::read_tlv(tbs)?;
    if spki.tag != der::TAG_SEQUENCE {
        return Err(MtcError::InvalidCertificate);
    }
    Ok(der::tlv(der::TAG_SEQUENCE, spki.content))
}

fn print_usage() {
    eprintln!(
        "\
mtc-client {} — Windows test client for Merkle Tree Certificates ({})

USAGE:
  mtc-client <URL|host:port> [OPTIONS]
  mtc-client --verify-cert <cert.der|cert.pem> [OPTIONS]

OPTIONS:
  --sni <name>               Override TLS SNI and HTTP Host header
  --anchors-dir <dir>        Load trust anchors from <dir>/anchors.txt + cosigner key
                             (default: auto-discover test-pki/, or embedded test-pki)
  --log-id <oid|hex>         Override issuance log trust anchor ID (e.g. 32473.100.0.1)
  --cosigner <oid|hex>=<key> Override trusted ML-DSA-65 cosigner(s) (repeatable).
                             <key> is a file path (raw 1952B, hex, or PEM/DER SPKI)
                             or an inline hex string.
  --quorum <n>               Override required trusted cosignatures
  --inspect                  Connect and inspect the server's MTC without verifying
                             cosignatures against trusted keys
  --dump-cert <path>         Save the server's leaf certificate DER to <path>
  --verify-cert <path>       Offline verify/inspect a DER or PEM certificate file
  --timeout <secs>           Socket timeout in seconds (default: 10)
  --insecure-skip-tls-sig    Skip TLS handshake CertificateVerify check (diagnostic only)
  -V, --version              Show client version
  -h, --help                 Show this help

EXAMPLES:
  mtc-client https://mtc.test:18443
  mtc-client https://mtc.test:18443 --inspect
  mtc-client https://mtc.test:18443 --log-id 32473.100.0.1 --cosigner 32473.1=test-pki/cosigner-pub.der
  mtc-client --verify-cert test-pki/mtc.der
",
        VERSION, mtc::DRAFT
    );
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        target: None,
        sni: None,
        anchors_dir: None,
        log_id: None,
        cosigners: Vec::new(),
        quorum: None,
        inspect: false,
        dump_cert: None,
        verify_cert: None,
        timeout_secs: 10,
        insecure_skip_tls_sig: false,
    };

    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("mtc-client {VERSION} ({})", mtc::DRAFT);
                std::process::exit(0);
            }
            "--sni" => args.sni = Some(it.next().ok_or("--sni requires a value")?),
            "--anchors-dir" => {
                args.anchors_dir = Some(PathBuf::from(
                    it.next().ok_or("--anchors-dir requires a directory path")?,
                ));
            }
            "--log-id" => args.log_id = Some(it.next().ok_or("--log-id requires a value")?),
            "--cosigner" => {
                let spec = it.next().ok_or("--cosigner requires <oid>=<key>")?;
                let (oid, key) = spec
                    .split_once('=')
                    .ok_or("--cosigner must be formatted as <oid>=<path-or-hex>")?;
                args.cosigners.push((oid.to_string(), key.to_string()));
            }
            "--quorum" => {
                let v = it.next().ok_or("--quorum requires a number")?;
                args.quorum = Some(v.parse().map_err(|_| "--quorum must be a positive integer")?);
            }
            "--inspect" => args.inspect = true,
            "--dump-cert" => {
                args.dump_cert = Some(PathBuf::from(
                    it.next().ok_or("--dump-cert requires a file path")?,
                ));
            }
            "--verify-cert" => {
                args.verify_cert = Some(PathBuf::from(
                    it.next().ok_or("--verify-cert requires a file path")?,
                ));
            }
            "--timeout" => {
                let v = it.next().ok_or("--timeout requires seconds")?;
                args.timeout_secs = v.parse().map_err(|_| "--timeout must be an integer")?;
            }
            "--insecure-skip-tls-sig" => args.insecure_skip_tls_sig = true,
            other if other.starts_with('-') => return Err(format!("unknown flag: {other}")),
            positional => {
                if args.target.is_some() {
                    return Err(format!("unexpected extra argument: {positional}"));
                }
                args.target = Some(positional.to_string());
            }
        }
    }
    Ok(args)
}

fn parse_target(raw: &str) -> Result<(String, u16, String), String> {
    let stripped = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    let (authority, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], stripped[idx..].to_string()),
        None => (stripped, "/".to_string()),
    };
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (h, p) = rest
            .split_once(']')
            .ok_or("invalid IPv6 address in target")?;
        let port = if let Some(p_str) = p.strip_prefix(':') {
            p_str.parse::<u16>().map_err(|_| "invalid port")?
        } else {
            443
        };
        (h.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str.parse::<u16>().map_err(|_| "invalid port")?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() {
        return Err("empty host in target".into());
    }
    Ok((host, port, path))
}

fn load_key_bytes(spec: &str) -> Result<Vec<u8>, String> {
    let path = PathBuf::from(spec);
    let raw = if path.exists() {
        fs::read(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?
    } else {
        return decode_hex(spec).ok_or_else(|| {
            format!("'{spec}' is neither an existing file nor a valid hex string")
        });
    };

    if raw.len() == 1952 {
        return Ok(raw);
    }

    if let Ok(text) = std::str::from_utf8(&raw) {
        let trimmed = text.trim();
        if trimmed.contains("-----BEGIN ") {
            let der_bytes = decode_pem_first(trimmed)?;
            if der_bytes.len() == 1952 {
                return Ok(der_bytes);
            }
            if let Ok((_oid, pk)) = parse_spki(&der_bytes) {
                return Ok(pk);
            }
            return Ok(der_bytes);
        }
        if let Some(hex_bytes) = decode_hex(trimmed) {
            return Ok(hex_bytes);
        }
    }

    if let Ok((_oid, pk)) = parse_spki(&raw) {
        return Ok(pk);
    }
    Ok(raw)
}

fn load_cert_der(path: &PathBuf) -> Result<Vec<u8>, String> {
    let raw = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if let Ok(text) = std::str::from_utf8(&raw)
        && text.contains("-----BEGIN ")
    {
        return decode_pem_first(text);
    }
    Ok(raw)
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    let clean = clean.strip_prefix("0x").unwrap_or(&clean);
    if clean.is_empty() || clean.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

fn decode_pem_first(pem: &str) -> Result<Vec<u8>, String> {
    let mut in_body = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let l = line.trim();
        if l.starts_with("-----BEGIN ") {
            in_body = true;
            continue;
        }
        if l.starts_with("-----END ") {
            break;
        }
        if in_body {
            b64.push_str(l);
        }
    }
    if b64.is_empty() {
        return Err("empty PEM block".into());
    }
    decode_base64(&b64).ok_or_else(|| "invalid base64 in PEM".into())
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(input.len() * 3 / 4);
    let mut val = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let d = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        };
        val = (val << 6) | u32::from(d);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            buf.push(((val >> bits) & 0xff) as u8);
        }
    }
    Some(buf)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

struct ParsedAnchorsTxt {
    log_id: TrustAnchorId,
    cosigner_id: TrustAnchorId,
    quorum: usize,
    cosigner_key_file: String,
}

fn parse_trust_anchor_id(raw: &str) -> Result<TrustAnchorId, String> {
    let trimmed = raw.trim();
    if trimmed.contains('.') {
        TrustAnchorId::from_oid_dotted(trimmed)
            .map_err(|e| format!("invalid dotted trust anchor ID '{trimmed}': {e}"))
    } else if let Some(bytes) = decode_hex(trimmed) {
        TrustAnchorId::from_binary(&bytes)
            .map_err(|e| format!("invalid hex trust anchor ID '{trimmed}': {e}"))
    } else {
        TrustAnchorId::from_oid_dotted(trimmed)
            .map_err(|e| format!("invalid trust anchor ID '{trimmed}': {e}"))
    }
}

fn parse_anchors_txt(text: &str) -> Result<ParsedAnchorsTxt, String> {
    let mut log_id = None;
    let mut cosigner_id = None;
    let mut quorum = None;
    let mut cosigner_key_file = None;

    for line in text.lines() {
        let no_comment = line.split('#').next().unwrap_or("").trim();
        if no_comment.is_empty() {
            continue;
        }
        let Some((k, v)) = no_comment.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "log_id" => log_id = Some(parse_trust_anchor_id(val)?),
            "cosigner_id" => cosigner_id = Some(parse_trust_anchor_id(val)?),
            "quorum" => {
                quorum = Some(
                    val.parse::<usize>()
                        .map_err(|_| format!("invalid quorum '{val}' in anchors.txt"))?,
                );
            }
            "cosigner_public_key" => {
                let fname = val
                    .split_whitespace()
                    .next()
                    .ok_or("empty cosigner_public_key in anchors.txt")?;
                cosigner_key_file = Some(fname.to_string());
            }
            _ => {}
        }
    }

    Ok(ParsedAnchorsTxt {
        log_id: log_id.ok_or("missing log_id in anchors.txt")?,
        cosigner_id: cosigner_id.ok_or("missing cosigner_id in anchors.txt")?,
        quorum: quorum.unwrap_or(1),
        cosigner_key_file: cosigner_key_file.unwrap_or_else(|| "cosigner-pub.der".to_string()),
    })
}

#[cfg(has_embedded_test_pki)]
fn extract_mldsa65_pub(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() == 1952 {
        return Ok(raw.to_vec());
    }
    if let Ok((_oid, pk)) = parse_spki(raw) {
        return Ok(pk);
    }
    Err(format!(
        "unexpected cosigner public key format ({} bytes; expected 1952-byte raw key or DER SPKI)",
        raw.len()
    ))
}

fn load_anchors_from_dir(dir: &Path) -> Result<(TrustAnchors, String), String> {
    let anchors_path = dir.join("anchors.txt");
    let txt = fs::read_to_string(&anchors_path)
        .map_err(|e| format!("failed to read {}: {e}", anchors_path.display()))?;
    let parsed = parse_anchors_txt(&txt)?;
    let key_path = dir.join(&parsed.cosigner_key_file);
    let key_spec = key_path.to_string_lossy().into_owned();
    let public_key = load_key_bytes(&key_spec)?;
    let anchors = TrustAnchors::new(
        parsed.log_id,
        vec![TrustedCosigner {
            id: parsed.cosigner_id,
            public_key,
        }],
        parsed.quorum,
    )
    .map_err(|e| format!("invalid anchors in {}: {e}", anchors_path.display()))?;
    Ok((anchors, anchors_path.display().to_string()))
}

#[cfg(has_embedded_test_pki)]
fn load_embedded_anchors() -> Result<(TrustAnchors, String), String> {
    let parsed = parse_anchors_txt(EMBEDDED_ANCHORS_TXT)?;
    let public_key = extract_mldsa65_pub(EMBEDDED_COSIGNER_PUB_DER)?;
    let anchors = TrustAnchors::new(
        parsed.log_id,
        vec![TrustedCosigner {
            id: parsed.cosigner_id,
            public_key,
        }],
        parsed.quorum,
    )
    .map_err(|e| format!("invalid embedded test-pki anchors: {e}"))?;
    Ok((anchors, "embedded test-pki".to_string()))
}

#[cfg(not(has_embedded_test_pki))]
fn load_embedded_anchors() -> Result<(TrustAnchors, String), String> {
    Err("no test-pki/ directory found on disk and no embedded test-pki compiled in; pass --anchors-dir, --log-id + --cosigner, or --inspect".into())
}

fn discover_test_pki_dir() -> Option<PathBuf> {
    let mut candidates = vec![
        PathBuf::from("test-pki"),
        PathBuf::from("../test-pki"),
        PathBuf::from("../../test-pki"),
    ];
    if let Ok(exe) = env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        let mut cur = Some(exe_dir);
        for _ in 0..6 {
            if let Some(d) = cur {
                candidates.push(d.join("test-pki"));
                cur = d.parent();
            }
        }
    }
    candidates
        .into_iter()
        .find(|p| p.join("anchors.txt").is_file())
}

fn describe_anchors(anchors: &TrustAnchors, source: &str) -> String {
    let cosigner_ids: Vec<String> = anchors
        .cosigners
        .iter()
        .map(|c| c.id.to_oid_dotted())
        .collect();
    format!(
        "{source} (log={}, cosigners=[{}], quorum={})",
        anchors.log_id.to_oid_dotted(),
        cosigner_ids.join(", "),
        anchors.quorum
    )
}

fn resolve_anchors(args: &Args) -> Result<(Option<TrustAnchors>, String), String> {
    let has_manual = args.anchors_dir.is_some()
        || args.log_id.is_some()
        || !args.cosigners.is_empty()
        || args.quorum.is_some();

    if args.inspect && !has_manual {
        return Ok((None, "skipped (--inspect)".to_string()));
    }

    // If both --log-id and --cosigner are provided without --anchors-dir, build directly
    // from CLI flags without requiring test-pki/ to exist on disk.
    if args.anchors_dir.is_none() && args.log_id.is_some() && !args.cosigners.is_empty() {
        let log_id = parse_trust_anchor_id(args.log_id.as_deref().unwrap())?;
        let mut cosigners = Vec::new();
        for (oid, key_spec) in &args.cosigners {
            let id = parse_trust_anchor_id(oid)?;
            let public_key = load_key_bytes(key_spec)?;
            cosigners.push(TrustedCosigner { id, public_key });
        }
        let quorum = args.quorum.unwrap_or(1);
        let anchors = TrustAnchors::new(log_id, cosigners, quorum)
            .map_err(|e| format!("invalid trust anchor configuration: {e}"))?;
        let desc = describe_anchors(&anchors, "CLI flags");
        return Ok((Some(anchors), desc));
    }

    let (base, mut source) = if let Some(dir) = &args.anchors_dir {
        load_anchors_from_dir(dir)?
    } else if let Some(dir) = discover_test_pki_dir() {
        load_anchors_from_dir(&dir)?
    } else {
        load_embedded_anchors()?
    };

    let mut log_id = base.log_id;
    let mut cosigners = base.cosigners;
    let mut quorum = base.quorum;
    let mut overridden = Vec::new();

    if let Some(log_id_str) = &args.log_id {
        log_id = parse_trust_anchor_id(log_id_str)?;
        overridden.push("--log-id");
    }
    if !args.cosigners.is_empty() {
        let mut manual_cosigners = Vec::new();
        for (oid, key_spec) in &args.cosigners {
            let id = parse_trust_anchor_id(oid)?;
            let public_key = load_key_bytes(key_spec)?;
            manual_cosigners.push(TrustedCosigner { id, public_key });
        }
        cosigners = manual_cosigners;
        overridden.push("--cosigner");
    }
    if let Some(q) = args.quorum {
        quorum = q;
        overridden.push("--quorum");
    }

    if !overridden.is_empty() {
        if args.log_id.is_some() && !args.cosigners.is_empty() && args.anchors_dir.is_none() {
            source = "CLI flags".to_string();
        } else {
            source = format!("{source} + {}", overridden.join(", "));
        }
    }

    let anchors = TrustAnchors::new(log_id, cosigners, quorum)
        .map_err(|e| format!("invalid trust anchor configuration: {e}"))?;
    let desc = describe_anchors(&anchors, &source);
    Ok((Some(anchors), desc))
}

fn print_inspected(insp: &InspectedMtc) {
    println!("=== Merkle Tree Certificate ({}) ===", mtc::DRAFT);
    println!("  Signature Algorithm : id-alg-mtcProof ({ID_ALG_MTC_PROOF_OID})");
    println!("  Serial              : 0x{:016x}", insp.parsed.serial);
    println!("  Log Number          : {}", insp.log_number);
    println!("  Log Entry Index     : {}", insp.index);
    println!("  Issuer              : {}", der::format_dn(&insp.parsed.issuer_der));
    println!("  Subject             : {}", der::format_dn(&insp.parsed.subject_der));
    println!("  Validity            : {}", der::format_validity(&insp.parsed.validity_der));
    println!("  SPKI Algorithm OID  : {}", insp.spki_alg_oid);
    println!("  SPKI SHA-256        : {}", hex(&insp.spki_hash));
    println!("  Leaf Hash           : {}", hex(&insp.leaf_hash));
    println!(
        "  Subtree Interval    : [{}, {}) ({} inclusion proof hashes)",
        insp.parsed.proof.start, insp.parsed.proof.end, insp.inclusion_proof_hashes
    );
    println!("  Computed SubtreeHash: {}", hex(&insp.subtree_hash));
    println!(
        "  Cosignatures ({})   :",
        insp.parsed.proof.signatures.len()
    );
    for (i, sig) in insp.parsed.proof.signatures.iter().enumerate() {
        let name_bytes = oid_name(&sig.cosigner_id);
        let name = String::from_utf8_lossy(&name_bytes);
        println!(
            "    [{i}] id={} ({name}), sig_len={} bytes",
            sig.cosigner_id.to_oid_dotted(),
            sig.signature.len()
        );
    }
}

fn run_offline(
    cert_path: &PathBuf,
    anchors: Option<&TrustAnchors>,
    anchors_desc: &str,
) -> Result<(), String> {
    let der_bytes = load_cert_der(cert_path)?;
    println!("Loaded {} bytes from {}", der_bytes.len(), cert_path.display());
    println!("Trust Anchors       : {anchors_desc}");
    if let Some(a) = anchors {
        match verify_standalone_mtc(&der_bytes, a) {
            Ok(v) => {
                print_inspected(&v.inspected);
                println!(
                    "VERIFICATION: OK ({} trusted cosignature(s) verified, quorum={})",
                    v.verified_cosigners.len(),
                    a.quorum
                );
                Ok(())
            }
            Err(e) => {
                if let Ok(insp) = inspect_mtc(&der_bytes) {
                    print_inspected(&insp);
                }
                Err(format!("MTC verification FAILED: {e}"))
            }
        }
    } else {
        let insp = inspect_mtc(&der_bytes).map_err(|e| format!("failed to parse MTC: {e}"))?;
        print_inspected(&insp);
        println!("VERIFICATION: SKIPPED (inspect mode; omit --inspect to verify)");
        Ok(())
    }
}

fn run_network(
    args: &Args,
    anchors: Option<TrustAnchors>,
    anchors_desc: &str,
) -> Result<(), String> {
    let target_str = args
        .target
        .as_deref()
        .ok_or("missing target URL or host:port (use --help for usage)")?;
    let (host, port, path) = parse_target(target_str)?;
    let sni_str = args.sni.clone().unwrap_or_else(|| host.clone());
    let server_name = if let Ok(ip) = sni_str.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(sni_str.clone())
            .map_err(|_| format!("invalid server name '{sni_str}'"))?
    };

    let inspect_only = anchors.is_none();
    let provider = rustls_rustcrypto::provider();
    let report = Arc::new(Mutex::new(CertReport::default()));
    let verifier = Arc::new(MtcServerCertVerifier {
        anchors,
        inspect_only,
        insecure_skip_tls_sig: args.insecure_skip_tls_sig,
        algs: provider.signature_verification_algorithms,
        report: Arc::clone(&report),
    });

    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let addr_str = format!("{host}:{port}");
    println!("Connecting to {addr_str} (SNI={sni_str}, path={path}) ...");
    println!("Trust Anchors       : {anchors_desc}");
    let timeout = Duration::from_secs(args.timeout_secs);
    let sock_addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("DNS/address resolution failed for '{addr_str}': {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address resolved for '{addr_str}'"))?;
    let tcp = TcpStream::connect_timeout(&sock_addr, timeout)
        .map_err(|e| format!("TCP connect to {addr_str} failed: {e}"))?;
    tcp.set_read_timeout(Some(timeout)).ok();
    tcp.set_write_timeout(Some(timeout)).ok();

    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("TLS client init failed: {e}"))?;
    let mut tls = StreamOwned::new(conn, tcp);

    let host_header = if port == 443 {
        sni_str.clone()
    } else {
        format!("{sni_str}:{port}")
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: mtc-windows-client/{VERSION}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );

    let handshake_and_write = tls.write_all(req.as_bytes()).and_then(|_| tls.flush());

    // Dump cert if requested even if handshake/verification failed.
    {
        let rep = report.lock().unwrap();
        if let (Some(dump_path), Some(cert_der)) = (&args.dump_cert, &rep.raw_cert_der) {
            if let Err(e) = fs::write(dump_path, cert_der) {
                eprintln!("WARNING: failed to write {}: {e}", dump_path.display());
            } else {
                println!("Saved leaf certificate DER ({} bytes) to {}", cert_der.len(), dump_path.display());
            }
        }
    }

    if let Err(e) = handshake_and_write {
        let rep = report.lock().unwrap();
        print_report(&rep, inspect_only);
        return Err(format!("TLS handshake / HTTP write failed: {e}"));
    }

    let proto = tls.conn.protocol_version();
    let cipher = tls.conn.negotiated_cipher_suite();

    let mut response = Vec::new();
    match tls.read_to_end(&mut response) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !response.is_empty() => {}
        Err(e) => {
            if response.is_empty() {
                return Err(format!("TLS read failed: {e}"));
            }
        }
    }

    println!("TLS Handshake       : {:?} / {:?}", proto, cipher.map(|c| c.suite()));
    {
        let rep = report.lock().unwrap();
        print_report(&rep, inspect_only);
    }

    println!("=== HTTP Response ({} bytes) ===", response.len());
    println!("{}", String::from_utf8_lossy(&response));
    Ok(())
}

fn print_report(rep: &CertReport, inspect_only: bool) {
    println!("Certificates sent   : {}", rep.cert_chain_len);
    if let Some(scheme) = rep.tls_sig_scheme {
        println!(
            "TLS Handshake Sig   : {:?} ({})",
            scheme,
            if rep.tls_sig_verified {
                "VERIFIED"
            } else {
                "NOT VERIFIED"
            }
        );
    }
    if let Some(insp) = &rep.inspected {
        print_inspected(insp);
    } else if let Some(raw) = &rep.raw_cert_der {
        println!(
            "Leaf certificate    : {} bytes (not a valid MTC: {:?})",
            raw.len(),
            rep.mtc_error
        );
    }
    if let Some(ver) = &rep.verified {
        println!(
            "MTC VERIFICATION    : OK ({} trusted cosignature(s) verified)",
            ver.verified_cosigners.len()
        );
    } else if inspect_only {
        println!(
            "MTC VERIFICATION    : SKIPPED (inspect mode; pass --log-id and --cosigner to verify cosignatures)"
        );
    } else if let Some(err) = &rep.mtc_error {
        println!("MTC VERIFICATION    : FAILED ({err})");
    }
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {e}\n");
            print_usage();
            std::process::exit(2);
        }
    };
    let (anchors, anchors_desc) = match resolve_anchors(&args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(2);
        }
    };
    let res = if let Some(cert_path) = &args.verify_cert {
        run_offline(cert_path, anchors.as_ref(), &anchors_desc)
    } else {
        run_network(&args, anchors, &anchors_desc)
    };
    if let Err(e) = res {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changelog_has_entry_for_current_version() {
        let changelog = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/CHANGELOG.md"))
            .expect("windows-client/CHANGELOG.md must exist");
        let heading = format!("## [{}]", env!("CARGO_PKG_VERSION"));
        assert!(
            changelog.contains(&heading),
            "windows-client/CHANGELOG.md has no `{heading}` entry"
        );
    }

    #[test]
    fn parse_anchors_txt_accepts_hex_and_dotted() {
        let sample = "\
# demo anchors
log_id = 81fd59640001  # dotted: 32473.100.0.1
cosigner_id = 32473.1
quorum = 1
cosigner_public_key = cosigner-pub.der (SPKI, ML-DSA-65)
";
        let parsed = parse_anchors_txt(sample).expect("parse sample anchors.txt");
        assert_eq!(parsed.log_id.to_oid_dotted(), "32473.100.0.1");
        assert_eq!(parsed.cosigner_id.to_oid_dotted(), "32473.1");
        assert_eq!(parsed.quorum, 1);
        assert_eq!(parsed.cosigner_key_file, "cosigner-pub.der");
    }

    #[cfg(has_embedded_test_pki)]
    #[test]
    fn shipped_test_pki_verifies_with_default_anchors() {
        let (anchors, _) = load_embedded_anchors().expect("embedded test-pki anchors");
        assert_eq!(anchors.log_id.to_oid_dotted(), "32473.100.0.1");
        assert_eq!(anchors.cosigners.len(), 1);
        assert_eq!(anchors.cosigners[0].id.to_oid_dotted(), "32473.1");
        assert_eq!(anchors.cosigners[0].public_key.len(), 1952);
        assert_eq!(anchors.quorum, 1);

        let cert = include_bytes!("../../test-pki/mtc.der");
        let verified = verify_standalone_mtc(cert, &anchors).expect("sample MTC must verify");
        assert_eq!(verified.inspected.log_number, 1);
        assert_eq!(verified.inspected.index, 0);
        assert_eq!(verified.verified_cosigners.len(), 1);
    }

    #[cfg(has_embedded_test_pki)]
    #[test]
    fn manual_cli_overrides_replace_defaults() {
        let test_pki = Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-pki");
        let args = Args {
            target: None,
            sni: None,
            anchors_dir: Some(test_pki.clone()),
            log_id: Some("32473.100.0.1".to_string()),
            cosigners: vec![(
                "81fd5901".to_string(),
                test_pki.join("cosigner-pub.der").to_string_lossy().into_owned(),
            )],
            quorum: Some(1),
            inspect: false,
            dump_cert: None,
            verify_cert: None,
            timeout_secs: 10,
            insecure_skip_tls_sig: false,
        };
        let (anchors, _) = resolve_anchors(&args).expect("manual override anchors");
        let anchors = anchors.expect("anchors present");
        assert_eq!(anchors.log_id.to_oid_dotted(), "32473.100.0.1");
        assert_eq!(anchors.cosigners[0].id.to_oid_dotted(), "32473.1");
        let cert = include_bytes!("../../test-pki/mtc.der");
        verify_standalone_mtc(cert, &anchors).expect("override anchors verify sample MTC");
    }
}
