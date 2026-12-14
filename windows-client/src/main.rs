// SPDX-License-Identifier: MIT OR Apache-2.0
//! Standalone pure-Rust Windows test client for Merkle Tree Certificates
//! (`draft-ietf-plants-merkle-tree-certs-09`), part of `merkle-works`. Uses `sha2`,
//! `ml-dsa`, `rustls`, and `rustls-rustcrypto`.

mod mtc;

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, RootCertStore,
    SignatureScheme, StreamOwned,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};

use crate::mtc::anchor::TrustAnchorId;
use crate::mtc::cert::{
    ID_ALG_MTC_PROOF_OID, InspectedMtc, TrustAnchors, TrustedCosigner, VerifiedMtc, inspect_mtc,
    parse_spki, split_log_id, verify_standalone_mtc,
};
use crate::mtc::cosign::{oid_name, verify_mldsa65_raw};
use crate::mtc::der;
use crate::mtc::error::MtcError;

/// TLS 1.3 SignatureScheme code point for ML-DSA-65 (draft-ietf-tls-mldsa).
const SIG_SCHEME_MLDSA65: SignatureScheme = SignatureScheme::ML_DSA_65;

/// Algorithm OID of an ML-DSA-65 key in a `SubjectPublicKeyInfo` (`id-ml-dsa-65`).
const ID_ML_DSA_65_OID: &str = "2.16.840.1.101.3.4.3.18";

/// Version of this standalone Windows client, from `windows-client/Cargo.toml`.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The only two paths permitted during Mode 1 HTTPS trust-anchor bootstrap.
const BOOTSTRAP_ANCHORS_PATH: &str = "/test-pki/anchors.txt";
const BOOTSTRAP_COSIGNER_PUB_PATH: &str = "/test-pki/cosigner-pub.der";
const MAX_BOOTSTRAP_BODY_BYTES: usize = 16 * 1024;
/// The error for a Merkle Tree Certificate on a connection without trust anchors, which a
/// binary built without `test-pki/` has when no anchor option is given.
const NO_TRUST_ANCHORS_FOR_MTC: &str = "MTC refused: no trust anchors are configured, and this binary has no built-in trust anchors; configure them with --anchors-dir <dir> and a copy of test-pki/, or with --log-id and --cosigner";
const MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const BODY_PREVIEW_BYTES: usize = 2048;
const MLDSA65_PUBKEY_LEN: usize = 1952;

/// Copy of the repository's public `test-pki/` anchors and cosigner key built into the
/// binary: used in Mode 2 when the server does not publish `/test-pki/` (or `--no-bootstrap`
/// is given) and no anchor option is specified, and for offline `--verify-cert` when no
/// local `test-pki/` directory is found.
#[cfg(has_embedded_test_pki)]
const EMBEDDED_ANCHORS_TXT: &str = include_str!("../../test-pki/anchors.txt");
#[cfg(has_embedded_test_pki)]
const EMBEDDED_COSIGNER_PUB_DER: &[u8] = include_bytes!("../../test-pki/cosigner-pub.der");

struct Args {
    target: Option<String>,
    sni: Option<String>,
    anchors_dir: Option<PathBuf>,
    ca_bundle: Option<PathBuf>,
    log_id: Option<String>,
    cosigners: Vec<(String, String)>,
    quorum: Option<usize>,
    no_bootstrap: bool,
    mtc_only: bool,
    inspect: bool,
    full_body: bool,
    dump_cert: Option<PathBuf>,
    verify_cert: Option<PathBuf>,
    timeout_secs: u64,
    insecure_skip_tls_sig: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CertMode {
    #[default]
    Unknown,
    Mtc,
    StandardX509,
}

#[derive(Clone, Debug)]
struct X509Summary {
    sig_alg_oid: String,
    issuer_der: Vec<u8>,
    validity_der: Vec<u8>,
    subject_der: Vec<u8>,
    spki_alg_oid: String,
}

#[derive(Default)]
struct CertReport {
    mode: CertMode,
    raw_cert_der: Option<Vec<u8>>,
    cert_chain_len: usize,
    x509_summary: Option<X509Summary>,
    x509_verified: bool,
    x509_error: Option<String>,
    inspected: Option<InspectedMtc>,
    verified: Option<VerifiedMtc>,
    mtc_error: Option<MtcError>,
    /// An MTC was refused because the connection has no trust anchors.
    no_trust_anchors: bool,
    tls_sig_scheme: Option<SignatureScheme>,
    tls_sig_verified: bool,
}

struct HybridCertVerifier {
    anchors: Option<TrustAnchors>,
    webpki: Option<Arc<WebPkiServerVerifier>>,
    inspect_only: bool,
    mtc_only: bool,
    insecure_skip_tls_sig: bool,
    algs: WebPkiSupportedAlgorithms,
    report: Arc<Mutex<CertReport>>,
}

impl std::fmt::Debug for HybridCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridCertVerifier")
            .field("inspect_only", &self.inspect_only)
            .field("has_anchors", &self.anchors.is_some())
            .field("has_webpki", &self.webpki.is_some())
            .field("mtc_only", &self.mtc_only)
            .finish()
    }
}

impl ServerCertVerifier for HybridCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let summary = parse_x509_summary(end_entity.as_ref()).ok();
        let is_mtc = summary
            .as_ref()
            .is_some_and(|s| s.sig_alg_oid == ID_ALG_MTC_PROOF_OID);

        {
            let mut rep = self.report.lock().unwrap();
            rep.raw_cert_der = Some(end_entity.as_ref().to_vec());
            rep.cert_chain_len = 1 + intermediates.len();
            rep.x509_summary = summary;
            rep.mode = if is_mtc {
                CertMode::Mtc
            } else {
                CertMode::StandardX509
            };
        }

        if !is_mtc {
            if self.mtc_only {
                let msg = "server presented a standard X.509 certificate, but --mtc-only was set";
                self.report.lock().unwrap().x509_error = Some(msg.to_string());
                return Err(TlsError::General(msg.into()));
            }
            if self.inspect_only {
                return Ok(ServerCertVerified::assertion());
            }
            let Some(webpki) = &self.webpki else {
                return Err(TlsError::General(
                    "standard X.509 certificate received, but no WebPKI verifier is configured"
                        .into(),
                ));
            };
            return match webpki.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ) {
                Ok(v) => {
                    self.report.lock().unwrap().x509_verified = true;
                    Ok(v)
                }
                Err(e) => {
                    self.report.lock().unwrap().x509_error = Some(e.to_string());
                    Err(e)
                }
            };
        }

        // Merkle Tree Certificate (`id-alg-mtcProof`) path.
        let mut rep = self.report.lock().unwrap();
        if let Some(anchors) = &self.anchors {
            match verify_standalone_mtc(end_entity.as_ref(), anchors) {
                Ok(verified) => {
                    rep.inspected = Some(verified.inspected.clone());
                    // The relying party's own checks: the name, then the validity time.
                    let parsed = &verified.inspected.parsed;
                    check_mtc_server_name(&parsed.subject_der, &server_name.to_str())
                        .and_then(|()| check_mtc_validity(&parsed.validity_der, now.as_secs()))
                        .map_err(TlsError::General)?;
                    rep.verified = Some(verified);
                    Ok(ServerCertVerified::assertion())
                }
                Err(err) => {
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
                        rep.no_trust_anchors = true;
                        Err(TlsError::General(NO_TRUST_ANCHORS_FOR_MTC.into()))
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
        self.verify_handshake_sig(message, cert, dss, false)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.verify_handshake_sig(message, cert, dss, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let mut schemes = self.algs.supported_schemes();
        if !schemes.contains(&SIG_SCHEME_MLDSA65) {
            schemes.push(SIG_SCHEME_MLDSA65);
        }
        schemes
    }
}

impl HybridCertVerifier {
    fn verify_handshake_sig(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
        is_tls13: bool,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let mode = {
            let mut rep = self.report.lock().unwrap();
            rep.tls_sig_scheme = Some(dss.scheme);
            rep.mode
        };

        // For standard X.509 certificates, delegate handshake signature verification directly
        // to WebPkiServerVerifier when available.
        if mode == CertMode::StandardX509
            && let Some(webpki) = &self.webpki
        {
            let res = if is_tls13 {
                webpki.verify_tls13_signature(message, cert, dss)
            } else {
                webpki.verify_tls12_signature(message, cert, dss)
            };
            if res.is_ok() {
                self.report.lock().unwrap().tls_sig_verified = true;
                return res;
            }
            if self.insecure_skip_tls_sig {
                eprintln!(
                    "WARNING: TLS handshake signature ({:?}) did not verify; continuing due to --insecure-skip-tls-sig",
                    dss.scheme
                );
                return Ok(HandshakeSignatureValid::assertion());
            }
            return res;
        }

        let spki_der = extract_spki_from_x509(cert.as_ref()).map_err(|e| {
            TlsError::General(format!("failed to extract SPKI from certificate: {e}"))
        })?;
        let (spki_alg_oid, pk_bytes) = parse_spki(&spki_der)
            .map_err(|e| TlsError::General(format!("failed to parse SPKI: {e}")))?;

        // ML-DSA-65 is checked here. rustls checks every other scheme: it rejects one the TLS
        // version does not allow, and verifies with the key and the algorithm of the SPKI.
        let res = if dss.scheme == SIG_SCHEME_MLDSA65 {
            verify_mldsa65_handshake_sig(message, dss, &spki_alg_oid, &pk_bytes, is_tls13)
        } else if is_tls13 {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
        } else {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
        };

        if res.is_ok() {
            self.report.lock().unwrap().tls_sig_verified = true;
            return res;
        }

        if self.insecure_skip_tls_sig {
            eprintln!(
                "WARNING: TLS handshake signature ({:?}) did not verify; continuing due to --insecure-skip-tls-sig",
                dss.scheme
            );
            return Ok(HandshakeSignatureValid::assertion());
        }

        res
    }
}

/// Verifies an ML-DSA-65 handshake signature with the `ml-dsa` crate; rustls verifies every
/// other scheme. It is accepted in TLS 1.3 only, and only from a certificate whose
/// `SubjectPublicKeyInfo` algorithm is ML-DSA-65.
fn verify_mldsa65_handshake_sig(
    message: &[u8],
    dss: &DigitallySignedStruct,
    spki_alg_oid: &str,
    public_key: &[u8],
    is_tls13: bool,
) -> Result<HandshakeSignatureValid, TlsError> {
    if !is_tls13 {
        return Err(TlsError::General(
            "ML-DSA-65 handshake signature rejected in TLS 1.2: the scheme is accepted in TLS 1.3 only"
                .into(),
        ));
    }
    if spki_alg_oid != ID_ML_DSA_65_OID {
        return Err(TlsError::General(format!(
            "ML-DSA-65 handshake signature rejected: the certificate's SubjectPublicKeyInfo algorithm is {spki_alg_oid}, not ML-DSA-65 ({ID_ML_DSA_65_OID})"
        )));
    }
    verify_mldsa65_raw(public_key, message, dss.signature())
        .map(|()| HandshakeSignatureValid::assertion())
        .map_err(|_| {
            TlsError::General(format!(
                "TLS handshake signature verification failed for scheme {:?}",
                dss.scheme
            ))
        })
}

/// Extract basic X.509 metadata from any Certificate DER (standard X.509 or MTC).
fn parse_x509_summary(cert_der: &[u8]) -> Result<X509Summary, MtcError> {
    let (cert_tlv, rest) = der::read_tlv(cert_der)?;
    if cert_tlv.tag != der::TAG_SEQUENCE || !rest.is_empty() {
        return Err(MtcError::InvalidCertificate);
    }
    let (tbs_tlv, after_tbs) = der::read_tlv(cert_tlv.content)?;
    if tbs_tlv.tag != der::TAG_SEQUENCE {
        return Err(MtcError::InvalidCertificate);
    }
    let (sig_alg_tlv, _) = der::read_tlv(after_tbs)?;
    if sig_alg_tlv.tag != der::TAG_SEQUENCE {
        return Err(MtcError::InvalidCertificate);
    }
    let (oid_tlv, _) = der::read_tlv(sig_alg_tlv.content)?;
    if oid_tlv.tag != 0x06 {
        return Err(MtcError::InvalidCertificate);
    }
    let sig_alg_oid = der::oid_dotted(oid_tlv.content)?;

    let mut tbs = tbs_tlv.content;
    if let Ok((tlv, r)) = der::read_tlv(tbs)
        && tlv.tag == der::TAG_CTX_0
    {
        tbs = r;
    }
    // Skip serialNumber and TBSCertificate.signature.
    let (_, r) = der::read_tlv(tbs)?;
    let (_, r) = der::read_tlv(r)?;
    let (issuer_tlv, r) = der::read_tlv(r)?;
    let (validity_tlv, r) = der::read_tlv(r)?;
    let (subject_tlv, r) = der::read_tlv(r)?;
    let (spki_tlv, _) = der::read_tlv(r)?;
    let spki_der = der::tlv(spki_tlv.tag, spki_tlv.content);
    let (spki_alg_oid, _) = parse_spki(&spki_der)?;

    Ok(X509Summary {
        sig_alg_oid,
        issuer_der: der::tlv(issuer_tlv.tag, issuer_tlv.content),
        validity_der: der::tlv(validity_tlv.tag, validity_tlv.content),
        subject_der: der::tlv(subject_tlv.tag, subject_tlv.content),
        spki_alg_oid,
    })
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

fn build_webpki_verifier(
    provider: &Arc<CryptoProvider>,
    ca_bundle: Option<&Path>,
) -> Result<Arc<WebPkiServerVerifier>, String> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(path) = ca_bundle {
        let pem_text = fs::read_to_string(path)
            .map_err(|e| format!("failed to read --ca-bundle {}: {e}", path.display()))?;
        let certs = decode_all_pem_certs(&pem_text)?;
        let (added, _ignored) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(format!(
                "no valid X.509 CA certificates found in {}",
                path.display()
            ));
        }
    }

    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider))
        .build()
        .map_err(|e| format!("failed to build WebPKI verifier: {e}"))
}

fn decode_all_pem_certs(pem: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let mut certs = Vec::new();
    let mut in_cert = false;
    let mut b64 = String::new();
    for line in pem.lines() {
        let l = line.trim();
        if l == "-----BEGIN CERTIFICATE-----" {
            in_cert = true;
            b64.clear();
            continue;
        }
        if l == "-----END CERTIFICATE-----" && in_cert {
            in_cert = false;
            let der = decode_base64(&b64).ok_or("invalid base64 in --ca-bundle PEM")?;
            certs.push(CertificateDer::from(der));
            continue;
        }
        if in_cert {
            b64.push_str(l);
        }
    }
    Ok(certs)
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
  --anchors-dir <dir>        Load MTC trust anchors from <dir>/anchors.txt + cosigner key
  --ca-bundle <pem>          Add extra X.509 root CA certificates (PEM) for standard X.509
  --log-id <oid|hex>         Override MTC issuance log trust anchor ID (e.g. 32473.100.0.1)
  --cosigner <oid|hex>=<key> Override trusted ML-DSA-65 cosigner(s) (repeatable).
                             <key> is a file path (raw 1952B, hex, or PEM/DER SPKI)
                             or an inline hex string.
  --quorum <n>               Override required trusted cosignatures
  --no-bootstrap             Skip Mode 1 (/test-pki/ fetch); go straight to Mode 2/3
  --bootstrap-test-pki       Explicitly enable Mode 1 (/test-pki/ fetch; default)
  --mtc-only                 Reject standard X.509 certificates (require id-alg-mtcProof)
  --inspect                  Inspect MTC or standard X.509 without enforcing trust anchors.
                             On a connection it is ignored when --anchors-dir, or
                             --log-id with --cosigner, is given; else it applies and a
                             lone --log-id, --cosigner or --quorum is ignored. With
                             --verify-cert it is ignored when any of --anchors-dir,
                             --log-id, --cosigner or --quorum is given.
  --full-body                Print the entire HTTP response body without truncation
  --dump-cert <path>         Save the server's leaf certificate DER to <path>
  --verify-cert <path>       Offline verify/inspect a DER or PEM certificate file
  --timeout <secs>           Time limit per request in seconds (default: 10)
  --insecure-skip-tls-sig    Skip TLS handshake CertificateVerify check (diagnostic only)
  -V, --version              Show client version
  -h, --help                 Show this help

VERIFICATION MODES (in order):
  1. Server /test-pki/ bootstrap (default unless --no-bootstrap, --anchors-dir,
     --log-id + --cosigner, or --inspect is given): tries fetching strictly
     /test-pki/anchors.txt and /test-pki/cosigner-pub.der over HTTPS. If both are
     present and valid, verifies the server's MTC against those anchors.
  2. Configured/built-in MTC: if /test-pki/ is not served, connects directly and,
     when the server presents an id-alg-mtcProof certificate, verifies it against
     --log-id + --cosigner, --anchors-dir, or the built-in test-pki/ anchors.
  3. Standard X.509 WebPKI: if the server presents a standard X.509 certificate
     (and --mtc-only is not set), verifies it against Mozilla WebPKI roots
     (webpki-roots) plus any --ca-bundle PEM roots.

EXAMPLES:
  mtc-client https://www.cloudflare.com
  mtc-client https://mtc.test:18443
  mtc-client https://mtc.test:18443 --mtc-only
  mtc-client https://mtc.test:18443 --anchors-dir test-pki
  mtc-client --verify-cert test-pki/mtc.der
",
        VERSION, mtc::DRAFT
    );
}

/// Parses the command-line arguments, without the program name.
fn parse_args(raw_args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut args = Args {
        target: None,
        sni: None,
        anchors_dir: None,
        ca_bundle: None,
        log_id: None,
        cosigners: Vec::new(),
        quorum: None,
        no_bootstrap: false,
        mtc_only: false,
        inspect: false,
        full_body: false,
        dump_cert: None,
        verify_cert: None,
        timeout_secs: 10,
        insecure_skip_tls_sig: false,
    };

    let mut it = raw_args.into_iter();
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
            "--ca-bundle" => {
                args.ca_bundle = Some(PathBuf::from(
                    it.next().ok_or("--ca-bundle requires a PEM file path")?,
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
            "--no-bootstrap" => args.no_bootstrap = true,
            "--bootstrap-test-pki" => args.no_bootstrap = false,
            "--mtc-only" => args.mtc_only = true,
            "--inspect" => args.inspect = true,
            "--full-body" => args.full_body = true,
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

/// Decodes hex text, ignoring whitespace, `:` separators and a leading `0x`. Only ASCII hex
/// digits are accepted, so the byte slicing below never cuts inside a character.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    let clean = clean.strip_prefix("0x").unwrap_or(&clean);
    if clean.is_empty()
        || !clean.len().is_multiple_of(2)
        || !clean.bytes().all(|b| b.is_ascii_hexdigit())
    {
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

/// Make text from the remote party safe to print. Every character outside printable ASCII
/// (0x20-0x7E) becomes `\u{<hex>}` and the backslash becomes `\\`, so the text cannot carry
/// control characters or terminal escapes. With `keep_line_feeds` a line feed stays a line
/// feed, and a carriage return followed by a line feed becomes a line feed.
fn escape_remote_text(text: &str, keep_line_feeds: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            '\n' if keep_line_feeds => out.push(c),
            '\r' if keep_line_feeds && chars.peek() == Some(&'\n') => {}
            _ => out.push_str(&format!("\\u{{{:x}}}", u32::from(c))),
        }
    }
    out
}

/// The first commonName (2.5.4.3) attribute value of a DER `Name`.
fn extract_cn(name_der: &[u8]) -> Option<String> {
    let (name, _) = der::read_tlv(name_der).ok()?;
    if name.tag != 0x30 {
        return None;
    }
    let mut rest = name.content;
    while let Ok((set, r)) = der::read_tlv(rest) {
        if set.tag != 0x31 {
            break;
        }
        rest = r;
        let mut s = set.content;
        while let Ok((atv, r)) = der::read_tlv(s) {
            if atv.tag != 0x30 {
                break;
            }
            s = r;
            if let Ok((oid, r2)) = der::read_tlv(atv.content)
                && oid.tag == 0x06
                && oid.content == [0x55, 0x04, 0x03]
                && let Ok((val, _)) = der::read_tlv(r2)
                && matches!(val.tag, 0x0c | 0x13 | 0x14 | 0x16)
            {
                return String::from_utf8(val.content.to_vec()).ok();
            }
        }
    }
    None
}

/// notBefore/notAfter of a DER `Validity` as unix seconds.
fn parse_validity(validity_der: &[u8]) -> Option<(u64, u64)> {
    let (validity, _) = der::read_tlv(validity_der).ok()?;
    if validity.tag != 0x30 {
        return None;
    }
    let (not_before, r) = der::read_tlv(validity.content).ok()?;
    let (not_after, _) = der::read_tlv(r).ok()?;
    Some((
        time_to_unix(not_before.tag, not_before.content)?,
        time_to_unix(not_after.tag, not_after.content)?,
    ))
}

/// UTCTime (`YYMMDDHHMMSSZ`) or GeneralizedTime (`YYYYMMDDHHMMSSZ`) as unix seconds. The
/// digits are checked to be ASCII digits before they are sliced and parsed.
fn time_to_unix(tag: u8, s: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(s).ok()?;
    let all_digits = |digits: &[u8]| digits.iter().all(u8::is_ascii_digit);
    let (y, rest) = match tag {
        0x17 if s.len() == 13 && s.as_bytes()[12] == b'Z' && all_digits(&s.as_bytes()[..12]) => {
            let yy: u32 = s[..2].parse().ok()?;
            (
                (if yy < 50 { 2000 + yy } else { 1900 + yy }) as i64,
                &s[2..12],
            )
        }
        0x18 if s.len() == 15 && s.as_bytes()[14] == b'Z' && all_digits(&s.as_bytes()[..14]) => {
            (s[..4].parse::<i64>().ok()?, &s[4..14])
        }
        _ => return None,
    };
    let mo: i64 = rest[..2].parse().ok()?;
    let d: i64 = rest[2..4].parse().ok()?;
    let h: i64 = rest[4..6].parse().ok()?;
    let mi: i64 = rest[6..8].parse().ok()?;
    let sec: i64 = rest[8..10].parse().ok()?;
    let days = days_from_civil(y, mo, d);
    u64::try_from(days * 86400 + h * 3600 + mi * 60 + sec).ok()
}

/// Days since 1970-01-01 (Howard Hinnant's days_from_civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// The name check of a verified MTC: the subject's commonName equals `server_name`,
/// compared without regard to ASCII case. The error quotes the CN unescaped; it reaches the
/// user as a handshake error, which [`RequestDeadline::io_error`] escapes.
fn check_mtc_server_name(subject_der: &[u8], server_name: &str) -> Result<(), String> {
    match extract_cn(subject_der) {
        Some(cn) if cn.eq_ignore_ascii_case(server_name) => Ok(()),
        Some(cn) => Err(format!(
            "MTC name check failed: certificate subject CN '{cn}' does not match the server name '{server_name}'"
        )),
        None => Err(format!(
            "MTC name check failed: no commonName could be read from the certificate subject; server name is '{server_name}'"
        )),
    }
}

/// The time check of a verified MTC: `now_secs` (unix seconds) lies between notBefore and
/// notAfter, both inclusive.
fn check_mtc_validity(validity_der: &[u8], now_secs: u64) -> Result<(), String> {
    match parse_validity(validity_der) {
        Some((not_before, not_after)) if not_before <= now_secs && now_secs <= not_after => Ok(()),
        Some((not_before, not_after)) => Err(format!(
            "MTC validity check failed: current time {now_secs} (unix seconds) is outside the certificate validity [{not_before}, {not_after}]"
        )),
        None => Err(
            "MTC validity check failed: the certificate validity field cannot be parsed"
                .to_string(),
        ),
    }
}

struct ParsedAnchorsTxt {
    log_id: TrustAnchorId,
    cosigner_id: TrustAnchorId,
    quorum: usize,
    cosigner_key_file: String,
}

fn parse_trust_anchor_id(raw: &str) -> Result<TrustAnchorId, String> {
    let trimmed = raw.trim();
    let shown = escape_remote_text(trimmed, false);
    if trimmed.contains('.') {
        TrustAnchorId::from_oid_dotted(trimmed)
            .map_err(|e| format!("invalid dotted trust anchor ID '{shown}': {e}"))
    } else if let Some(bytes) = decode_hex(trimmed) {
        TrustAnchorId::from_binary(&bytes)
            .map_err(|e| format!("invalid hex trust anchor ID '{shown}': {e}"))
    } else {
        TrustAnchorId::from_oid_dotted(trimmed)
            .map_err(|e| format!("invalid trust anchor ID '{shown}': {e}"))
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
                quorum = Some(val.parse::<usize>().map_err(|_| {
                    format!(
                        "invalid quorum '{}' in anchors.txt",
                        escape_remote_text(val, false)
                    )
                })?);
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

fn extract_mldsa65_pub_from_spki(spki_der: &[u8]) -> Result<Vec<u8>, String> {
    let (_oid, pk) = parse_spki(spki_der)
        .map_err(|e| format!("cosigner-pub.der is not a valid DER SubjectPublicKeyInfo: {e}"))?;
    if pk.len() != MLDSA65_PUBKEY_LEN {
        return Err(format!(
            "unexpected ML-DSA-65 public key length in SPKI ({} bytes; expected {MLDSA65_PUBKEY_LEN})",
            pk.len()
        ));
    }
    Ok(pk)
}

/// How the response stream of a request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamEnd {
    /// The stream ended with a proper close (for TLS, the peer's `close_notify`).
    Closed,
    /// The connection ended without a proper TLS close (`UnexpectedEof` after the first data).
    UnexpectedEof,
}

/// The error of a response with neither `Content-Length` nor chunked transfer coding whose
/// connection ended without a proper TLS close: its end cannot be told from a cut.
const UNFRAMED_RESPONSE_WITHOUT_CLOSE: &str = "incomplete HTTP response: it has neither Content-Length nor chunked transfer coding, and the connection ended without a TLS close_notify";

fn decode_chunked_body(mut input: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("malformed chunked encoding: missing chunk size CRLF")?;
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "malformed chunked encoding: non-UTF-8 chunk size")?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| {
            format!(
                "malformed chunked encoding: invalid size '{}'",
                escape_remote_text(size_hex, false)
            )
        })?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(format!("chunked body exceeds {max_bytes} bytes"));
        }
        if input.len() < chunk_len + 2 || &input[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err("malformed chunked encoding: truncated chunk".into());
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len + 2..];
    }
    Ok(out)
}

/// Checks that the final response of the main request is complete, before any of it is
/// printed. Interim 1xx header blocks at the start are skipped, each of them complete. For
/// the final response: the header block ends with an empty line; a 204 or 304 response has
/// no body; a chunked body has its terminating chunk; a body with `Content-Length` is at
/// least that long; a body with neither ended with a proper TLS close.
fn check_http_response_complete(response: &[u8], end: StreamEnd) -> Result<(), String> {
    let mut rest = response;
    let mut after_interim = false;
    let (header_text, body) = loop {
        if after_interim && rest.is_empty() {
            return Err(
                "incomplete HTTP response: the stream ends after an interim 1xx response, without a final response"
                    .into(),
            );
        }
        let sep = rest
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("incomplete HTTP response: the header block does not end with an empty line")?;
        let header_text = String::from_utf8_lossy(&rest[..sep]);
        let body = &rest[sep + 4..];
        let status_line = header_text.split("\r\n").next().unwrap_or("");
        let code = status_line.split_whitespace().nth(1).unwrap_or("");
        let is_code = code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit());
        if is_code && code.starts_with('1') {
            rest = body;
            after_interim = true;
            continue;
        }
        if is_code && (code == "204" || code == "304") {
            return Ok(());
        }
        break (header_text, body);
    };

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in header_text.split("\r\n").skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            let name = name.trim();
            let v = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(v.parse::<usize>().map_err(|_| {
                    format!("invalid Content-Length '{}'", escape_remote_text(v, false))
                })?);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    if chunked {
        decode_chunked_body(body, MAX_HTTP_RESPONSE_BYTES).map_err(|e| {
            format!("incomplete HTTP response: the chunked body has no terminating chunk ({e})")
        })?;
    } else if let Some(cl) = content_length {
        if body.len() < cl {
            return Err(format!(
                "incomplete HTTP response: the body has {} of the {cl} bytes given by Content-Length",
                body.len()
            ));
        }
    } else if end == StreamEnd::UnexpectedEof {
        return Err(UNFRAMED_RESPONSE_WITHOUT_CLOSE.into());
    }
    Ok(())
}

/// Time left from `now` until `deadline`; `None` once the deadline has been reached.
fn time_remaining(deadline: Instant, now: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(now)
        .filter(|left| !left.is_zero())
}

/// Whether an I/O error is a timeout: `WouldBlock` or `TimedOut`, depending on the platform
/// and the call.
fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// The time limit (`--timeout`) of one request as a whole: TCP connect, TLS handshake,
/// sending the request and reading the response.
#[derive(Clone, Copy)]
struct RequestDeadline {
    at: Instant,
    limit: Duration,
}

impl RequestDeadline {
    /// Starts the limit now; refuses a limit the clock cannot represent.
    fn start(limit: Duration) -> Result<Self, String> {
        let at = Instant::now().checked_add(limit).ok_or_else(|| {
            format!(
                "--timeout {} is too large to be used as a time limit",
                limit.as_secs()
            )
        })?;
        Ok(Self { at, limit })
    }

    fn remaining(&self) -> Option<Duration> {
        time_remaining(self.at, Instant::now())
    }

    /// The error of a request that did not complete within the limit.
    fn exceeded(&self) -> String {
        format!(
            "request did not complete within the time limit of {} s set by --timeout",
            self.limit.as_secs()
        )
    }

    /// The error of a failed socket read or write of this request: the time-limit error
    /// when the call timed out, since the socket's timeout is set from the deadline;
    /// otherwise `{what}: {e}`, with the text of `e` escaped, since the error of a failed
    /// TLS handshake can quote the peer's certificate.
    fn io_error(&self, what: &str, e: std::io::Error) -> String {
        if is_timeout(&e) {
            self.exceeded()
        } else {
            format!("{what}: {}", escape_remote_text(&e.to_string(), false))
        }
    }

    /// The error of a failed TCP connect of this request: the time-limit error when the
    /// connect timed out and the deadline has passed; otherwise `{what}: {e}`.
    fn connect_error(&self, what: &str, e: std::io::Error) -> String {
        if is_timeout(&e) && self.remaining().is_none() {
            self.exceeded()
        } else {
            format!("{what}: {e}")
        }
    }
}

/// A TCP stream whose reads and writes each wait at most until the request's deadline.
struct DeadlineStream {
    tcp: TcpStream,
    deadline: RequestDeadline,
}

impl DeadlineStream {
    /// The time left, or a `TimedOut` error once the deadline has been reached.
    fn time_left(&self) -> std::io::Result<Duration> {
        self.deadline.remaining().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "request time limit reached")
        })
    }
}

/// A failure to set the socket timeout before a read or write, carried inside the
/// `io::Error` so that callers can tell it apart from other I/O errors.
#[derive(Debug)]
struct SocketTimeoutSetupError {
    direction: &'static str,
    source: std::io::Error,
}

impl std::fmt::Display for SocketTimeoutSetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "setting the socket {} timeout failed: {}",
            self.direction, self.source
        )
    }
}

impl std::error::Error for SocketTimeoutSetupError {}

/// Whether an I/O error is a failure to set the socket timeout.
fn is_socket_timeout_setup_failure(e: &std::io::Error) -> bool {
    e.get_ref()
        .is_some_and(|inner| inner.is::<SocketTimeoutSetupError>())
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.time_left()?;
        self.tcp.set_read_timeout(Some(left)).map_err(|source| {
            std::io::Error::other(SocketTimeoutSetupError {
                direction: "read",
                source,
            })
        })?;
        self.tcp.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let left = self.time_left()?;
        self.tcp.set_write_timeout(Some(left)).map_err(|source| {
            std::io::Error::other(SocketTimeoutSetupError {
                direction: "write",
                source,
            })
        })?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// Connects the TCP stream of one request, with the time left of its deadline.
fn connect_with_deadline(
    sock_addr: std::net::SocketAddr,
    deadline: RequestDeadline,
    what: &str,
) -> Result<DeadlineStream, String> {
    // With no time left (`--timeout 0`) the zero duration goes to `connect_timeout`,
    // which refuses it.
    let connect_time = deadline.remaining().unwrap_or(Duration::ZERO);
    let tcp = TcpStream::connect_timeout(&sock_addr, connect_time)
        .map_err(|e| deadline.connect_error(what, e))?;
    Ok(DeadlineStream { tcp, deadline })
}

/// Reads the response until the stream ends, at most `max_bytes`. A read error is an error,
/// except `UnexpectedEof` after the first data, which ends the stream and is returned as
/// [`StreamEnd::UnexpectedEof`] for the caller to judge.
fn read_bounded(
    stream: &mut impl Read,
    max_bytes: usize,
    deadline: RequestDeadline,
) -> Result<(Vec<u8>, StreamEnd), String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return Ok((out, StreamEnd::Closed)),
            Ok(n) => {
                if out.len() + n > max_bytes {
                    return Err(format!("HTTP response exceeded {max_bytes} byte safety limit"));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => {
                return Ok((out, StreamEnd::UnexpectedEof));
            }
            Err(e) if is_timeout(&e) => return Err(deadline.exceeded()),
            Err(e) if is_socket_timeout_setup_failure(&e) => {
                return Err(format!("TLS read failed: {e}"));
            }
            Err(e) => {
                return Err(format!(
                    "TLS read failed: {}",
                    escape_remote_text(&e.to_string(), false)
                ));
            }
        }
    }
}

fn is_allowed_bootstrap_path(path: &str) -> bool {
    matches!(path, BOOTSTRAP_ANCHORS_PATH | BOOTSTRAP_COSIGNER_PUB_PATH)
}

fn parse_http_200_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response: missing header terminator")?;
    let header_text = std::str::from_utf8(&raw[..sep])
        .map_err(|_| "malformed HTTP response: non-UTF-8 headers")?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().ok_or("malformed HTTP response: empty status line")?;
    let mut status_parts = status_line.split_whitespace();
    let proto = status_parts.next().unwrap_or("");
    let code = status_parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") || code != "200" {
        return Err(escape_remote_text(status_line, false));
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let lname = name.trim();
            let v = val.trim();
            if lname.eq_ignore_ascii_case("content-length") {
                content_length = Some(v.parse::<usize>().map_err(|_| {
                    format!("invalid Content-Length '{}'", escape_remote_text(v, false))
                })?);
            } else if lname.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let raw_body = &raw[sep + 4..];
    let body = if chunked {
        decode_chunked_body(raw_body, MAX_BOOTSTRAP_BODY_BYTES)?
    } else if let Some(cl) = content_length {
        if cl > MAX_BOOTSTRAP_BODY_BYTES {
            return Err(format!(
                "bootstrap response too large ({cl} bytes > {MAX_BOOTSTRAP_BODY_BYTES})"
            ));
        }
        if raw_body.len() < cl {
            return Err(format!(
                "truncated HTTP body (got {} bytes, expected {cl})",
                raw_body.len()
            ));
        }
        raw_body[..cl].to_vec()
    } else {
        if raw_body.len() > MAX_BOOTSTRAP_BODY_BYTES {
            return Err(format!(
                "bootstrap response too large ({} bytes > {MAX_BOOTSTRAP_BODY_BYTES})",
                raw_body.len()
            ));
        }
        raw_body.to_vec()
    };

    if body.is_empty() {
        return Err("empty HTTP response body".into());
    }
    Ok(body)
}

enum BootstrapFetchError {
    Connect(String),
    Unavailable(String),
}

enum BootstrapOutcome {
    Loaded {
        anchors: TrustAnchors,
        log_id: TrustAnchorId,
        source: String,
    },
    NotAvailable(String),
    ConnectError(String),
}

fn fetch_bootstrap_file(
    sock_addr: std::net::SocketAddr,
    server_name: ServerName<'static>,
    host_header: &str,
    path: &str,
    timeout: Duration,
    provider: &Arc<CryptoProvider>,
    insecure_skip_tls_sig: bool,
) -> Result<Vec<u8>, BootstrapFetchError> {
    if !is_allowed_bootstrap_path(path) {
        return Err(BootstrapFetchError::Unavailable(format!(
            "refusing disallowed bootstrap path '{path}'"
        )));
    }

    let report = Arc::new(Mutex::new(CertReport::default()));
    let verifier = Arc::new(HybridCertVerifier {
        anchors: None,
        webpki: None,
        inspect_only: true,
        mtc_only: false,
        insecure_skip_tls_sig,
        algs: provider.signature_verification_algorithms,
        report,
    });
    let config = ClientConfig::builder_with_provider(Arc::clone(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| BootstrapFetchError::Unavailable(format!("TLS config error: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let deadline = RequestDeadline::start(timeout).map_err(BootstrapFetchError::Connect)?;
    let tcp = connect_with_deadline(
        sock_addr,
        deadline,
        &format!("TCP connect to {sock_addr} failed"),
    )
    .map_err(BootstrapFetchError::Connect)?;

    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| BootstrapFetchError::Unavailable(format!("TLS client init failed: {e}")))?;
    let mut tls = StreamOwned::new(conn, tcp);

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: mtc-windows-client/{VERSION}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())
        .and_then(|_| tls.flush())
        .map_err(|e| {
            BootstrapFetchError::Unavailable(
                deadline.io_error(&format!("bootstrap request {path} failed"), e),
            )
        })?;

    let (raw, _end) = read_bounded(&mut tls, MAX_BOOTSTRAP_BODY_BYTES + 8192, deadline)
        .map_err(BootstrapFetchError::Unavailable)?;
    parse_http_200_body(&raw).map_err(BootstrapFetchError::Unavailable)
}

/// Mode 1: try fetching strictly `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der`
/// from the target HTTPS server. If both are present and valid, returns `BootstrapOutcome::Loaded`;
/// otherwise returns `NotAvailable` so the caller proceeds to Mode 2 (MTC) -> Mode 3 (X.509).
fn try_bootstrap_anchors_over_https(
    sock_addr: std::net::SocketAddr,
    server_name: &ServerName<'static>,
    host_header: &str,
    timeout: Duration,
    provider: &Arc<CryptoProvider>,
    insecure_skip_tls_sig: bool,
) -> BootstrapOutcome {
    let anchors_bytes = match fetch_bootstrap_file(
        sock_addr,
        server_name.clone(),
        host_header,
        BOOTSTRAP_ANCHORS_PATH,
        timeout,
        provider,
        insecure_skip_tls_sig,
    ) {
        Ok(b) => b,
        Err(BootstrapFetchError::Connect(e)) => return BootstrapOutcome::ConnectError(e),
        Err(BootstrapFetchError::Unavailable(r)) => return BootstrapOutcome::NotAvailable(r),
    };

    let Ok(anchors_txt) = std::str::from_utf8(&anchors_bytes) else {
        return BootstrapOutcome::NotAvailable("anchors.txt is not valid UTF-8".into());
    };
    let parsed = match parse_anchors_txt(anchors_txt) {
        Ok(p) => p,
        Err(r) => return BootstrapOutcome::NotAvailable(r),
    };

    // Always fetch strictly `/test-pki/cosigner-pub.der` — never any other path from `/test-pki/`.
    let spki_bytes = match fetch_bootstrap_file(
        sock_addr,
        server_name.clone(),
        host_header,
        BOOTSTRAP_COSIGNER_PUB_PATH,
        timeout,
        provider,
        insecure_skip_tls_sig,
    ) {
        Ok(b) => b,
        Err(BootstrapFetchError::Connect(e)) => return BootstrapOutcome::ConnectError(e),
        Err(BootstrapFetchError::Unavailable(r)) => return BootstrapOutcome::NotAvailable(r),
    };

    let public_key = match extract_mldsa65_pub_from_spki(&spki_bytes) {
        Ok(k) => k,
        Err(r) => return BootstrapOutcome::NotAvailable(r),
    };

    match TrustAnchors::new(
        parsed.log_id.clone(),
        vec![TrustedCosigner {
            id: parsed.cosigner_id,
            public_key,
        }],
        parsed.quorum,
    ) {
        Ok(anchors) => BootstrapOutcome::Loaded {
            anchors,
            log_id: parsed.log_id,
            source: format!("https://{host_header}/test-pki/{{anchors.txt,cosigner-pub.der}}"),
        },
        Err(e) => BootstrapOutcome::NotAvailable(anchor_config_error(
            "invalid bootstrapped anchors",
            &parsed.log_id,
            e,
        )),
    }
}

/// The trust anchors in `<dir>/anchors.txt`, with the log ID they were built from and the
/// path of the file.
fn load_anchors_from_dir(dir: &Path) -> Result<(TrustAnchors, TrustAnchorId, String), String> {
    let anchors_path = dir.join("anchors.txt");
    let txt = fs::read_to_string(&anchors_path)
        .map_err(|e| format!("failed to read {}: {e}", anchors_path.display()))?;
    let parsed = parse_anchors_txt(&txt)?;
    let key_path = dir.join(&parsed.cosigner_key_file);
    let key_spec = key_path.to_string_lossy().into_owned();
    let public_key = load_key_bytes(&key_spec)?;
    let anchors = TrustAnchors::new(
        parsed.log_id.clone(),
        vec![TrustedCosigner {
            id: parsed.cosigner_id,
            public_key,
        }],
        parsed.quorum,
    )
    .map_err(|e| {
        let context = format!("invalid anchors in {}", anchors_path.display());
        anchor_config_error(&context, &parsed.log_id, e)
    })?;
    Ok((anchors, parsed.log_id, anchors_path.display().to_string()))
}

/// The trust anchors built into the binary, with the log ID they were built from and their
/// source.
#[cfg(has_embedded_test_pki)]
fn load_embedded_anchors() -> Result<(TrustAnchors, TrustAnchorId, String), String> {
    let parsed = parse_anchors_txt(EMBEDDED_ANCHORS_TXT)?;
    let public_key = extract_mldsa65_pub_from_spki(EMBEDDED_COSIGNER_PUB_DER)?;
    let anchors = TrustAnchors::new(
        parsed.log_id.clone(),
        vec![TrustedCosigner {
            id: parsed.cosigner_id,
            public_key,
        }],
        parsed.quorum,
    )
    .map_err(|e| anchor_config_error("invalid embedded test-pki anchors", &parsed.log_id, e))?;
    Ok((anchors, parsed.log_id, "embedded test-pki".to_string()))
}

#[cfg(not(has_embedded_test_pki))]
fn load_embedded_anchors() -> Result<(TrustAnchors, TrustAnchorId, String), String> {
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

/// The description of `anchors`, built from the log ID `log_id`, for the report.
fn describe_anchors(log_id: &TrustAnchorId, anchors: &TrustAnchors, source: &str) -> String {
    let cosigner_ids: Vec<String> = anchors
        .cosigners
        .iter()
        .map(|c| c.id.to_oid_dotted())
        .collect();
    format!(
        "{source} (log={}, cosigners=[{}], quorum={})",
        log_id.to_oid_dotted(),
        cosigner_ids.join(", "),
        anchors.quorum
    )
}

/// The error `e` of `TrustAnchors::new` for the log `log_id`, after `context`, saying what is
/// wrong with the configuration; `TrustAnchors::new` gives `MtcError::InvalidConfig` only
/// when no cosigner has the CA ID.
fn anchor_config_error(context: &str, log_id: &TrustAnchorId, e: MtcError) -> String {
    match (e, split_log_id(log_id)) {
        (MtcError::InvalidConfig, Ok((ca_id, _))) => format!(
            "{context}: no cosigner has the CA ID {} of the log ID {}; the CA cosigner, whose ID is the CA ID of the log ID, must be among the cosigners",
            ca_id.to_oid_dotted(),
            log_id.to_oid_dotted()
        ),
        (e, _) => format!("{context}: {e}"),
    }
}

/// The trust anchors of the log `log_id` from the anchor options, by `TrustAnchors::new`.
/// The error says what is wrong with the configuration.
fn anchors_from_options(
    log_id: &TrustAnchorId,
    cosigners: Vec<TrustedCosigner>,
    quorum: usize,
) -> Result<TrustAnchors, String> {
    TrustAnchors::new(log_id.clone(), cosigners, quorum)
        .map_err(|e| anchor_config_error("invalid trust anchor configuration", log_id, e))
}

fn apply_cli_overrides(
    args: &Args,
    base: TrustAnchors,
    base_log_id: TrustAnchorId,
    mut source: String,
) -> Result<(TrustAnchors, String), String> {
    let mut log_id = base_log_id;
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

    let anchors = anchors_from_options(&log_id, cosigners, quorum)?;
    let desc = describe_anchors(&log_id, &anchors, &source);
    Ok((anchors, desc))
}

fn resolve_direct_cli_anchors(args: &Args) -> Result<Option<(TrustAnchors, String)>, String> {
    if args.anchors_dir.is_none() && args.log_id.is_some() && !args.cosigners.is_empty() {
        let log_id = parse_trust_anchor_id(args.log_id.as_deref().unwrap())?;
        let mut cosigners = Vec::new();
        for (oid, key_spec) in &args.cosigners {
            let id = parse_trust_anchor_id(oid)?;
            let public_key = load_key_bytes(key_spec)?;
            cosigners.push(TrustedCosigner { id, public_key });
        }
        let quorum = args.quorum.unwrap_or(1);
        let anchors = anchors_from_options(&log_id, cosigners, quorum)?;
        let desc = describe_anchors(&log_id, &anchors, "CLI flags");
        return Ok(Some((anchors, desc)));
    }
    Ok(None)
}

fn resolve_offline_anchors(args: &Args) -> Result<(Option<TrustAnchors>, String), String> {
    let has_manual = args.anchors_dir.is_some()
        || args.log_id.is_some()
        || !args.cosigners.is_empty()
        || args.quorum.is_some();

    if args.inspect && !has_manual {
        return Ok((None, "skipped (--inspect)".to_string()));
    }
    if let Some((anchors, desc)) = resolve_direct_cli_anchors(args)? {
        return Ok((Some(anchors), desc));
    }
    let (base, base_log_id, source) = if let Some(dir) = &args.anchors_dir {
        load_anchors_from_dir(dir)?
    } else if let Some(dir) = discover_test_pki_dir() {
        load_anchors_from_dir(&dir)?
    } else {
        load_embedded_anchors()?
    };
    let (anchors, desc) = apply_cli_overrides(args, base, base_log_id, source)?;
    Ok((Some(anchors), desc))
}

/// The MTC trust anchors of a connection, with their description: `--log-id` with
/// `--cosigner`, then `--anchors-dir`, otherwise the anchors built into the binary, with
/// the other anchor options applied. `None` when neither of the first two is given and
/// either `--inspect` is given or the binary has no built-in anchors.
fn resolve_network_anchors(args: &Args) -> Result<Option<(TrustAnchors, String)>, String> {
    if let Some(direct) = resolve_direct_cli_anchors(args)? {
        return Ok(Some(direct));
    }
    let (base, base_log_id, source) = if let Some(dir) = &args.anchors_dir {
        load_anchors_from_dir(dir)?
    } else if args.inspect || !cfg!(has_embedded_test_pki) {
        return Ok(None);
    } else {
        load_embedded_anchors()?
    };
    apply_cli_overrides(args, base, base_log_id, source).map(Some)
}

fn print_inspected(insp: &InspectedMtc) {
    println!("=== Merkle Tree Certificate ({}) ===", mtc::DRAFT);
    println!("  Signature Algorithm : id-alg-mtcProof ({ID_ALG_MTC_PROOF_OID})");
    println!("  Serial              : 0x{:016x}", insp.parsed.serial);
    println!("  Log Number          : {}", insp.log_number);
    println!("  Log Entry Index     : {}", insp.index);
    println!(
        "  Issuer              : {}",
        escape_remote_text(&der::format_dn(&insp.parsed.issuer_der), false)
    );
    println!(
        "  Subject             : {}",
        escape_remote_text(&der::format_dn(&insp.parsed.subject_der), false)
    );
    println!(
        "  Validity            : {}",
        escape_remote_text(&der::format_validity(&insp.parsed.validity_der), false)
    );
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

struct HttpsGetResult {
    proto: Option<rustls::ProtocolVersion>,
    cipher: Option<rustls::CipherSuite>,
    response: Vec<u8>,
}

fn execute_https_get(
    sock_addr: std::net::SocketAddr,
    server_name: ServerName<'static>,
    host_header: &str,
    path: &str,
    timeout: Duration,
    provider: &Arc<CryptoProvider>,
    verifier: Arc<HybridCertVerifier>,
) -> Result<HttpsGetResult, String> {
    let config = ClientConfig::builder_with_provider(Arc::clone(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let deadline = RequestDeadline::start(timeout)?;
    let tcp = connect_with_deadline(
        sock_addr,
        deadline,
        &format!("TCP connect to {sock_addr} failed"),
    )?;

    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("TLS client init failed: {e}"))?;
    let mut tls = StreamOwned::new(conn, tcp);

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: mtc-windows-client/{VERSION}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())
        .and_then(|_| tls.flush())
        .map_err(|e| deadline.io_error("TLS handshake / HTTP write failed", e))?;

    let proto = tls.conn.protocol_version();
    let cipher = tls.conn.negotiated_cipher_suite().map(|c| c.suite());
    let (response, end) = read_bounded(&mut tls, MAX_HTTP_RESPONSE_BYTES, deadline)?;
    check_http_response_complete(&response, end)?;
    Ok(HttpsGetResult {
        proto,
        cipher,
        response,
    })
}

fn dump_cert_if_requested(args: &Args, rep: &CertReport) {
    if let (Some(dump_path), Some(cert_der)) = (&args.dump_cert, &rep.raw_cert_der) {
        if let Err(e) = fs::write(dump_path, cert_der) {
            eprintln!("WARNING: failed to write {}: {e}", dump_path.display());
        } else {
            println!(
                "Saved leaf certificate DER ({} bytes) to {}",
                cert_der.len(),
                dump_path.display()
            );
        }
    }
}

fn print_http_response(response: &[u8], full_body: bool) {
    println!("=== HTTP Response ({} bytes) ===", response.len());
    if full_body || response.len() <= BODY_PREVIEW_BYTES {
        println!(
            "{}",
            escape_remote_text(&String::from_utf8_lossy(response), true)
        );
        return;
    }
    if let Some(sep) = response.windows(4).position(|w| w == b"\r\n\r\n") {
        let headers = escape_remote_text(&String::from_utf8_lossy(&response[..sep]), true);
        let body = &response[sep + 4..];
        println!("{headers}\r\n");
        let preview_len = body.len().min(BODY_PREVIEW_BYTES);
        println!(
            "{}",
            escape_remote_text(&String::from_utf8_lossy(&body[..preview_len]), true)
        );
        if body.len() > preview_len {
            println!(
                "... [body truncated: showed {preview_len} of {} bytes; pass --full-body to print all]",
                body.len()
            );
        }
    } else {
        println!(
            "{}\n... [truncated: showed {BODY_PREVIEW_BYTES} of {} bytes; pass --full-body to print all]",
            escape_remote_text(
                &String::from_utf8_lossy(&response[..BODY_PREVIEW_BYTES]),
                true
            ),
            response.len()
        );
    }
}

fn run_network(args: &Args) -> Result<(), String> {
    let target_str = args
        .target
        .as_deref()
        .ok_or("missing target URL or host:port (use --help for usage)")?;
    let (host, port, path) = parse_target(target_str)?;
    let sni_str = args.sni.clone().unwrap_or_else(|| host.clone());
    let server_name: ServerName<'static> = if let Ok(ip) = sni_str.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(sni_str.clone())
            .map_err(|_| format!("invalid server name '{sni_str}'"))?
    };

    let addr_str = format!("{host}:{port}");
    let host_header = if port == 443 {
        sni_str.clone()
    } else {
        format!("{sni_str}:{port}")
    };
    let timeout = Duration::from_secs(args.timeout_secs);
    let sock_addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("DNS/address resolution failed for '{addr_str}': {e}"))?
        .next()
        .ok_or_else(|| format!("no socket address resolved for '{addr_str}'"))?;

    let provider = Arc::new(rustls_rustcrypto::provider());
    let webpki = build_webpki_verifier(&provider, args.ca_bundle.as_deref())?;

    let has_explicit_source = args.anchors_dir.is_some()
        || (args.log_id.is_some() && !args.cosigners.is_empty());

    let mut used_bootstrap = false;
    let configured_anchors = if !args.no_bootstrap && !args.inspect && !has_explicit_source {
        // Mode 1: try fetching strictly /test-pki/anchors.txt and /test-pki/cosigner-pub.der
        // from the target server first. If present and valid, verify the server's MTC against
        // them; otherwise fall through to Mode 2 (MTC) -> Mode 3 (standard X.509).
        match try_bootstrap_anchors_over_https(
            sock_addr,
            &server_name,
            &host_header,
            timeout,
            &provider,
            args.insecure_skip_tls_sig,
        ) {
            BootstrapOutcome::Loaded {
                anchors,
                log_id,
                source,
            } => {
                used_bootstrap = true;
                Some(apply_cli_overrides(args, anchors, log_id, source)?)
            }
            BootstrapOutcome::ConnectError(err) => return Err(err),
            BootstrapOutcome::NotAvailable(reason) => {
                println!(
                    "Mode 1 (/test-pki/) : not available ({reason}); trying Mode 2 (MTC) -> Mode 3 (X.509)"
                );
                resolve_network_anchors(args)?
            }
        }
    } else {
        resolve_network_anchors(args)?
    };

    let inspect_only = args.inspect && configured_anchors.is_none();
    let anchors_desc = match &configured_anchors {
        Some((_, desc)) => desc.clone(),
        None if inspect_only => "skipped (--inspect)".to_string(),
        None => {
            "none: this binary has no built-in trust anchors (WebPKI for X.509; an MTC is refused)"
                .to_string()
        }
    };

    println!("Connecting to {addr_str} (SNI={sni_str}, path={path}) ...");
    println!("Trust Policy        : {anchors_desc}");

    let report = Arc::new(Mutex::new(CertReport::default()));
    let verifier = Arc::new(HybridCertVerifier {
        anchors: configured_anchors.map(|(a, _)| a),
        webpki: Some(webpki),
        inspect_only,
        mtc_only: args.mtc_only,
        insecure_skip_tls_sig: args.insecure_skip_tls_sig,
        algs: provider.signature_verification_algorithms,
        report: Arc::clone(&report),
    });

    match execute_https_get(
        sock_addr,
        server_name,
        &host_header,
        &path,
        timeout,
        &provider,
        verifier,
    ) {
        Ok(res) => {
            let rep = report.lock().unwrap();
            dump_cert_if_requested(args, &rep);
            println!("TLS Handshake       : {:?} / {:?}", res.proto, res.cipher);
            print_report(&rep, inspect_only, used_bootstrap);
            print_http_response(&res.response, args.full_body);
            Ok(())
        }
        Err(err) => {
            let rep = report.lock().unwrap();
            dump_cert_if_requested(args, &rep);
            print_report(&rep, inspect_only, used_bootstrap);
            Err(err)
        }
    }
}

fn print_x509_summary(summary: &X509Summary) {
    println!("=== Standard X.509 Certificate ===");
    println!("  Signature Algorithm : {}", summary.sig_alg_oid);
    println!(
        "  Issuer              : {}",
        escape_remote_text(&der::format_dn(&summary.issuer_der), false)
    );
    println!(
        "  Subject             : {}",
        escape_remote_text(&der::format_dn(&summary.subject_der), false)
    );
    println!(
        "  Validity            : {}",
        escape_remote_text(&der::format_validity(&summary.validity_der), false)
    );
    println!("  SPKI Algorithm OID  : {}", summary.spki_alg_oid);
}

fn print_report(rep: &CertReport, inspect_only: bool, used_bootstrap: bool) {
    let mode_label = match rep.mode {
        CertMode::Mtc if used_bootstrap => {
            "Mode 1 — Merkle Tree Certificate (server /test-pki/ bootstrap)"
        }
        CertMode::Mtc => "Mode 2 — Merkle Tree Certificate (configured/built-in anchors)",
        CertMode::StandardX509 => "Mode 3 — Standard X.509 (WebPKI)",
        CertMode::Unknown => "Unknown",
    };
    println!("Certificate Mode    : {mode_label}");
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

    match rep.mode {
        CertMode::StandardX509 => {
            if let Some(summary) = &rep.x509_summary {
                print_x509_summary(summary);
            }
            if rep.x509_verified {
                println!("X.509 VERIFICATION  : OK (verified via WebPKI root store)");
            } else if inspect_only {
                println!("X.509 VERIFICATION  : SKIPPED (--inspect)");
            } else if let Some(err) = &rep.x509_error {
                println!(
                    "X.509 VERIFICATION  : FAILED ({})",
                    escape_remote_text(err, false)
                );
            }
        }
        CertMode::Mtc => {
            if let Some(insp) = &rep.inspected {
                print_inspected(insp);
            }
            if let Some(ver) = &rep.verified {
                println!(
                    "MTC VERIFICATION    : OK ({} trusted cosignature(s) verified)",
                    ver.verified_cosigners.len()
                );
            } else if inspect_only {
                println!(
                    "MTC VERIFICATION    : SKIPPED (inspect mode; omit --inspect to verify)"
                );
            } else if rep.no_trust_anchors {
                println!("MTC VERIFICATION    : FAILED (no trust anchors are configured)");
            } else if let Some(err) = &rep.mtc_error {
                println!("MTC VERIFICATION    : FAILED ({err})");
            }
        }
        CertMode::Unknown => {
            if let Some(raw) = &rep.raw_cert_der {
                println!("Leaf certificate    : {} bytes", raw.len());
            }
        }
    }
}

fn main() {
    let args = match parse_args(env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {e}\n");
            print_usage();
            std::process::exit(2);
        }
    };
    let res = if let Some(cert_path) = &args.verify_cert {
        match resolve_offline_anchors(&args) {
            Ok((anchors, anchors_desc)) => run_offline(cert_path, anchors.as_ref(), &anchors_desc),
            Err(e) => {
                eprintln!("Error: {e}");
                std::process::exit(2);
            }
        }
    } else {
        run_network(&args)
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
    fn bootstrap_allowlist_permits_only_two_files() {
        assert!(is_allowed_bootstrap_path("/test-pki/anchors.txt"));
        assert!(is_allowed_bootstrap_path("/test-pki/cosigner-pub.der"));
        assert!(!is_allowed_bootstrap_path("/test-pki/mtc.der"));
        assert!(!is_allowed_bootstrap_path("/test-pki/../demo-pki.bin"));
        assert!(!is_allowed_bootstrap_path("/test-pki/private.key"));
        assert!(!is_allowed_bootstrap_path("/"));
    }

    #[test]
    fn parse_http_200_body_handles_plain_chunked_and_errors() {
        let plain = b"HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncontent-length: 4\r\n\r\n\x00\x01\xff\xfe";
        assert_eq!(
            parse_http_200_body(plain).unwrap(),
            vec![0x00, 0x01, 0xff, 0xfe]
        );

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_http_200_body(chunked).unwrap(), b"abcde");

        let redirect = b"HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_http_200_body(redirect).is_err());

        let not_found = b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope";
        assert!(parse_http_200_body(not_found).is_err());
    }

    #[test]
    fn bootstrap_and_no_bootstrap_flags_parse() {
        let a = parse_args(["https://mtc.test:18443", "--no-bootstrap"].map(String::from))
            .expect("parse --no-bootstrap");
        assert!(a.no_bootstrap);
        let b = parse_args(["https://mtc.test:18443", "--bootstrap-test-pki"].map(String::from))
            .expect("parse --bootstrap-test-pki");
        assert!(!b.no_bootstrap);
    }

    /// The arguments of a connection to the demo server with `anchors_dir` as
    /// `--anchors-dir` and no other option.
    fn network_args(anchors_dir: Option<PathBuf>) -> Args {
        Args {
            target: Some("https://mtc.test:18443".to_string()),
            sni: None,
            anchors_dir,
            ca_bundle: None,
            log_id: None,
            cosigners: Vec::new(),
            quorum: None,
            no_bootstrap: false,
            mtc_only: false,
            inspect: false,
            full_body: false,
            dump_cert: None,
            verify_cert: None,
            timeout_secs: 10,
            insecure_skip_tls_sig: false,
        }
    }

    #[cfg(has_embedded_test_pki)]
    #[test]
    fn network_anchors_are_the_built_in_ones_without_an_anchor_option() {
        let (anchors, desc) = resolve_network_anchors(&network_args(None))
            .expect("network anchors")
            .expect("anchors present");
        let (built_in, built_in_log_id, source) =
            load_embedded_anchors().expect("embedded test-pki anchors");
        assert_eq!(desc, describe_anchors(&built_in_log_id, &built_in, &source));
        assert_eq!(anchors.ca_id, built_in.ca_id);
        assert_eq!(anchors.revoked_ranges, built_in.revoked_ranges);
        assert_eq!(anchors.cosigners.len(), 1);
        assert_eq!(anchors.cosigners[0].id, built_in.cosigners[0].id);
        assert_eq!(
            anchors.cosigners[0].public_key,
            built_in.cosigners[0].public_key
        );
        assert_eq!(anchors.quorum, built_in.quorum);
    }

    #[test]
    fn anchors_dir_is_used_instead_of_the_built_in_anchors() {
        // A directory without anchors.txt: the error names the file in that directory, so
        // the anchors are read from it, and the built-in ones are not used in its place.
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let err = resolve_network_anchors(&network_args(Some(dir.clone())))
            .expect_err("no anchors.txt in the directory");
        let expected = format!("failed to read {}: ", dir.join("anchors.txt").display());
        assert!(err.starts_with(&expected), "{err}");
    }

    #[test]
    fn decode_hex_rejects_text_that_is_not_ascii_hex() {
        assert_eq!(decode_hex("aé1"), None);
        assert_eq!(decode_hex("12g4"), None);
        assert_eq!(decode_hex("+f"), None);
        assert_eq!(decode_hex("0x81:fd 59"), Some(vec![0x81, 0xfd, 0x59]));
        let err = parse_anchors_txt("log_id = aé1\ncosigner_id = 32473.1\n")
            .err()
            .expect("a log_id that is not hex is an error");
        assert!(err.contains("'a\\u{e9}1'"), "{err}");
    }

    #[test]
    fn remote_text_is_escaped_before_it_is_printed() {
        let text = "a\u{1b}[31mb\rc\u{9b}d\\e\nf";
        assert_eq!(
            escape_remote_text(text, true),
            "a\\u{1b}[31mb\\u{d}c\\u{9b}d\\\\e\nf"
        );
        assert_eq!(
            escape_remote_text(text, false),
            "a\\u{1b}[31mb\\u{d}c\\u{9b}d\\\\e\\u{a}f"
        );
        assert_eq!(escape_remote_text("a\r\nb", true), "a\nb");
        assert_eq!(escape_remote_text("a\rb", true), "a\\u{d}b");
        assert_eq!(escape_remote_text("a\r\nb", false), "a\\u{d}\\u{a}b");
    }

    #[test]
    fn incomplete_responses_are_errors() {
        let no_header_end = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n";
        assert!(check_http_response_complete(no_header_end, StreamEnd::Closed).is_err());

        let short_body = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort";
        assert_eq!(
            check_http_response_complete(short_body, StreamEnd::Closed),
            Err(
                "incomplete HTTP response: the body has 5 of the 10 bytes given by Content-Length"
                    .to_string()
            )
        );

        let no_last_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n";
        let err = check_http_response_complete(no_last_chunk, StreamEnd::Closed)
            .expect_err("a chunked body without its terminating chunk");
        assert!(
            err.starts_with(
                "incomplete HTTP response: the chunked body has no terminating chunk ("
            ),
            "{err}"
        );

        let unframed = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody";
        assert_eq!(
            check_http_response_complete(unframed, StreamEnd::UnexpectedEof),
            Err(UNFRAMED_RESPONSE_WITHOUT_CLOSE.to_string())
        );

        let hints_then_short_body =
            b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort";
        assert_eq!(
            check_http_response_complete(hints_then_short_body, StreamEnd::Closed),
            Err(
                "incomplete HTTP response: the body has 5 of the 10 bytes given by Content-Length"
                    .to_string()
            )
        );

        let only_hints = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\n";
        assert_eq!(
            check_http_response_complete(only_hints, StreamEnd::Closed),
            Err("incomplete HTTP response: the stream ends after an interim 1xx response, without a final response".to_string())
        );
    }

    #[test]
    fn complete_responses_are_accepted() {
        let with_length = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
        assert_eq!(
            check_http_response_complete(with_length, StreamEnd::UnexpectedEof),
            Ok(())
        );

        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n";
        assert_eq!(
            check_http_response_complete(chunked, StreamEnd::UnexpectedEof),
            Ok(())
        );

        let unframed = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody";
        assert_eq!(
            check_http_response_complete(unframed, StreamEnd::Closed),
            Ok(())
        );

        let no_content = b"HTTP/1.1 204 No Content\r\n\r\n";
        assert_eq!(
            check_http_response_complete(no_content, StreamEnd::UnexpectedEof),
            Ok(())
        );

        let hints_then_complete =
            b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
        assert_eq!(
            check_http_response_complete(hints_then_complete, StreamEnd::Closed),
            Ok(())
        );
    }

    /// A DER `Name` with one commonName attribute of `cn`.
    fn subject_with_cn(cn: &str) -> Vec<u8> {
        let oid_cn = der::tlv(0x06, &[0x55, 0x04, 0x03]);
        let value = der::tlv(0x0c, cn.as_bytes());
        let attribute = der::tlv(0x30, &[oid_cn, value].concat());
        der::tlv(0x30, &der::tlv(0x31, &attribute))
    }

    #[test]
    fn mtc_name_check_compares_the_subject_cn_with_the_server_name() {
        let subject = subject_with_cn("Example.TEST");
        assert_eq!(check_mtc_server_name(&subject, "example.test"), Ok(()));

        assert_eq!(
            check_mtc_server_name(&subject_with_cn("other.test"), "example.test"),
            Err("MTC name check failed: certificate subject CN 'other.test' does not match the server name 'example.test'".to_string())
        );

        let empty_name = der::tlv(0x30, &[]);
        assert!(check_mtc_server_name(&empty_name, "example.test").is_err());
    }

    #[test]
    fn mtc_validity_check_accepts_only_times_inside_the_window() {
        // 2026-01-01T00:00:00Z as UTCTime and 2027-01-01T00:00:00Z as GeneralizedTime.
        let not_before = 1_767_225_600;
        let not_after = 1_798_761_600;
        let validity = der::tlv(
            0x30,
            &[
                der::tlv(0x17, b"260101000000Z"),
                der::tlv(0x18, b"20270101000000Z"),
            ]
            .concat(),
        );
        assert!(check_mtc_validity(&validity, not_before - 1).is_err());
        assert_eq!(check_mtc_validity(&validity, not_before), Ok(()));
        assert_eq!(check_mtc_validity(&validity, not_before + 86_400), Ok(()));
        assert_eq!(check_mtc_validity(&validity, not_after), Ok(()));
        assert_eq!(
            check_mtc_validity(&validity, not_after + 1),
            Err(format!(
                "MTC validity check failed: current time {} (unix seconds) is outside the certificate validity [{not_before}, {not_after}]",
                not_after + 1
            ))
        );

        let unparsable = der::tlv(
            0x30,
            &[
                der::tlv(0x17, b"2601010000x0Z"),
                der::tlv(0x18, b"20270101000000Z"),
            ]
            .concat(),
        );
        assert_eq!(
            check_mtc_validity(&unparsable, not_before + 86_400),
            Err(
                "MTC validity check failed: the certificate validity field cannot be parsed"
                    .to_string()
            )
        );

        // Exactly 12 (UTCTime) or 14 (GeneralizedTime) digits and `Z`: no bytes after the
        // `Z`, no other zone, no short form.
        for (tag, field) in [
            (0x17, &b"260101000000Z0"[..]),
            (0x17, b"260101000000+0100"),
            (0x17, b"260101000000+"),
            (0x17, b"2601010000Z"),
            (0x18, b"20260101000000Z0"),
            (0x18, b"20260101000000+0100"),
            (0x18, b"20260101000000+"),
            (0x18, b"202601010000Z"),
        ] {
            assert_eq!(
                time_to_unix(tag, field),
                None,
                "{}",
                String::from_utf8_lossy(field)
            );
        }
    }

    /// The DER content of the OID `id-ml-dsa-65`, 2.16.840.1.101.3.4.3.18.
    const ML_DSA_65_OID_DER: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];

    /// The DER content of the OID `id-Ed25519`, 1.3.101.112.
    const ED25519_OID_DER: [u8; 3] = [0x2b, 0x65, 0x70];

    /// The content a TLS 1.3 server signs in `CertificateVerify`, as a stand-in.
    const HANDSHAKE_MESSAGE: &[u8] = b"example TLS 1.3 CertificateVerify content";

    /// A `SubjectPublicKeyInfo` with the algorithm `oid`, without parameters, and the key
    /// `public_key`.
    fn spki_with(oid: &[u8], public_key: &[u8]) -> Vec<u8> {
        let algorithm = der::tlv(0x30, &der::tlv(0x06, oid));
        let key = der::tlv(0x03, &[&[0x00][..], public_key].concat());
        der::tlv(0x30, &[algorithm, key].concat())
    }

    /// A Merkle Tree Certificate for `example.test` with the subject key `spki_der`, built in
    /// memory.
    fn mtc_with_spki(spki_der: &[u8]) -> CertificateDer<'static> {
        let validity = der::tlv(
            0x30,
            &[
                der::tlv(0x17, b"260101000000Z"),
                der::tlv(0x17, b"270101000000Z"),
            ]
            .concat(),
        );
        crate::mtc::cert::build_standalone_cert_for_test(
            1,
            0,
            &subject_with_cn("Example MTC CA"),
            &validity,
            &subject_with_cn("example.test"),
            spki_der,
            0,
            1,
            Vec::new(),
            Vec::new(),
        )
        .expect("certificate bytes")
    }

    /// The public key of an ML-DSA-65 key from a fixed seed, and its signature over `message`.
    fn mldsa65_key_and_signature(message: &[u8]) -> (Vec<u8>, Vec<u8>) {
        use ml_dsa::{Keypair, MlDsa65, SigningKey};
        use signature::Signer;
        let signing_key = SigningKey::<MlDsa65>::from_seed(&[0x42u8; 32].into());
        let public_key = signing_key.verifying_key().encode().to_vec();
        let signature = signing_key.sign(message).encode().to_vec();
        (public_key, signature)
    }

    /// A `DigitallySignedStruct` with the code point of `scheme` and `signature`, as rustls
    /// reads it from its TLS encoding.
    fn signed_struct(scheme: SignatureScheme, signature: &[u8]) -> DigitallySignedStruct {
        use rustls::internal::msgs::codec::Codec;
        let mut encoded = u16::from(scheme).to_be_bytes().to_vec();
        let length = u16::try_from(signature.len()).expect("signature length");
        encoded.extend_from_slice(&length.to_be_bytes());
        encoded.extend_from_slice(signature);
        DigitallySignedStruct::read_bytes(&encoded).expect("DigitallySignedStruct")
    }

    /// A verifier without a WebPKI verifier, so every handshake signature takes the client's
    /// own path.
    fn verifier_without_webpki() -> HybridCertVerifier {
        HybridCertVerifier {
            anchors: None,
            webpki: None,
            inspect_only: true,
            mtc_only: false,
            insecure_skip_tls_sig: false,
            algs: rustls_rustcrypto::provider().signature_verification_algorithms,
            report: Arc::new(Mutex::new(CertReport::default())),
        }
    }

    #[test]
    fn mtc_on_a_connection_without_trust_anchors_is_refused() {
        // No trust anchors and no --inspect: a binary built without test-pki/, given no
        // anchor option.
        let verifier = HybridCertVerifier {
            inspect_only: false,
            ..verifier_without_webpki()
        };
        let cert = mtc_with_spki(&spki_with(&ED25519_OID_DER, &[0x01; 32]));
        let server_name = ServerName::try_from("example.test").expect("server name");
        let err = verifier
            .verify_server_cert(&cert, &[], &server_name, &[], UnixTime::now())
            .expect_err("an MTC without trust anchors");
        assert_eq!(err, TlsError::General(NO_TRUST_ANCHORS_FOR_MTC.into()));
        // The report gives the same reason, not a verification error.
        let rep = verifier.report.lock().unwrap();
        assert!(rep.no_trust_anchors);
        assert!(rep.mtc_error.is_none());
    }

    #[test]
    fn mldsa65_handshake_signature_verifies_in_tls13_against_an_mldsa65_key() {
        // rustls reads the code point `09 05` as the scheme the client compares with.
        let decoded = {
            use rustls::internal::msgs::codec::Codec;
            DigitallySignedStruct::read_bytes(&[0x09, 0x05, 0x00, 0x00]).expect("code point 0x0905")
        };
        assert_eq!(decoded.scheme, SIG_SCHEME_MLDSA65);

        let (public_key, signature) = mldsa65_key_and_signature(HANDSHAKE_MESSAGE);
        let cert = mtc_with_spki(&spki_with(&ML_DSA_65_OID_DER, &public_key));
        let dss = signed_struct(SIG_SCHEME_MLDSA65, &signature);
        let verifier = verifier_without_webpki();
        assert!(
            verifier
                .verify_tls13_signature(HANDSHAKE_MESSAGE, &cert, &dss)
                .is_ok()
        );
        assert!(verifier.report.lock().unwrap().tls_sig_verified);

        let err = verifier
            .verify_tls13_signature(b"other content", &cert, &dss)
            .expect_err("a signature over other content");
        assert_eq!(
            err,
            TlsError::General(format!(
                "TLS handshake signature verification failed for scheme {SIG_SCHEME_MLDSA65:?}"
            ))
        );
    }

    #[test]
    fn mldsa65_handshake_signature_against_a_key_that_is_not_mldsa65_is_rejected() {
        // The ML-DSA-65 key and a valid signature by it, under the algorithm OID of Ed25519.
        let (public_key, signature) = mldsa65_key_and_signature(HANDSHAKE_MESSAGE);
        let cert = mtc_with_spki(&spki_with(&ED25519_OID_DER, &public_key));
        let dss = signed_struct(SIG_SCHEME_MLDSA65, &signature);
        let err = verifier_without_webpki()
            .verify_tls13_signature(HANDSHAKE_MESSAGE, &cert, &dss)
            .expect_err("an SPKI algorithm other than ML-DSA-65");
        assert_eq!(
            err,
            TlsError::General(
                "ML-DSA-65 handshake signature rejected: the certificate's SubjectPublicKeyInfo algorithm is 1.3.101.112, not ML-DSA-65 (2.16.840.1.101.3.4.3.18)"
                    .into()
            )
        );
    }

    #[test]
    fn mldsa65_handshake_signature_is_rejected_in_tls12() {
        let (public_key, signature) = mldsa65_key_and_signature(HANDSHAKE_MESSAGE);
        let cert = mtc_with_spki(&spki_with(&ML_DSA_65_OID_DER, &public_key));
        let dss = signed_struct(SIG_SCHEME_MLDSA65, &signature);
        let err = verifier_without_webpki()
            .verify_tls12_signature(HANDSHAKE_MESSAGE, &cert, &dss)
            .expect_err("ML-DSA-65 in TLS 1.2");
        assert_eq!(
            err,
            TlsError::General(
                "ML-DSA-65 handshake signature rejected in TLS 1.2: the scheme is accepted in TLS 1.3 only"
                    .into()
            )
        );
    }

    #[test]
    fn rsa_pkcs1_handshake_signature_is_rejected_in_tls13() {
        let cert = mtc_with_spki(&spki_with(&ED25519_OID_DER, &[0x01; 32]));
        let dss = signed_struct(SignatureScheme::RSA_PKCS1_SHA256, &[0x01; 256]);
        let verifier = verifier_without_webpki();
        let err = verifier
            .verify_tls13_signature(HANDSHAKE_MESSAGE, &cert, &dss)
            .expect_err("RSA PKCS#1 in TLS 1.3");
        assert_eq!(
            err,
            TlsError::PeerMisbehaved(
                rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme
            )
        );
        // In TLS 1.2 the scheme is allowed, and the check of the signature is what fails.
        let err = verifier
            .verify_tls12_signature(HANDSHAKE_MESSAGE, &cert, &dss)
            .expect_err("an RSA PKCS#1 signature from an Ed25519 key");
        assert!(matches!(err, TlsError::InvalidCertificate(_)), "{err:?}");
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
        let (anchors, log_id, _) = load_embedded_anchors().expect("embedded test-pki anchors");
        assert_eq!(log_id.to_oid_dotted(), "32473.100.0.1");
        assert_eq!(anchors.ca_id.to_oid_dotted(), "32473.100");
        assert_eq!(anchors.cosigners.len(), 1);
        assert_eq!(anchors.cosigners[0].id.to_oid_dotted(), "32473.100");
        assert_eq!(anchors.cosigners[0].public_key.len(), 1952);
        assert_eq!(anchors.quorum, 1);

        // The sample is the certificate the demo CA issued last, at any index of log 1.
        let cert = include_bytes!("../../test-pki/mtc.der");
        let verified = verify_standalone_mtc(cert, &anchors).expect("sample MTC must verify");
        assert_eq!(verified.inspected.log_number, 1);
        let cosigners: Vec<String> = verified
            .verified_cosigners
            .iter()
            .map(TrustAnchorId::to_oid_dotted)
            .collect();
        assert_eq!(cosigners, ["32473.100"]);
    }

    #[cfg(has_embedded_test_pki)]
    #[test]
    fn manual_cli_overrides_replace_defaults() {
        let test_pki = Path::new(env!("CARGO_MANIFEST_DIR")).join("../test-pki");
        let args = Args {
            target: None,
            sni: None,
            anchors_dir: Some(test_pki.clone()),
            ca_bundle: None,
            log_id: Some("32473.100.0.1".to_string()),
            cosigners: vec![(
                "81fd5964".to_string(),
                test_pki.join("cosigner-pub.der").to_string_lossy().into_owned(),
            )],
            quorum: Some(1),
            no_bootstrap: false,
            mtc_only: false,
            inspect: false,
            full_body: false,
            dump_cert: None,
            verify_cert: None,
            timeout_secs: 10,
            insecure_skip_tls_sig: false,
        };
        let (anchors, desc) = resolve_offline_anchors(&args).expect("manual override anchors");
        let anchors = anchors.expect("anchors present");
        assert!(desc.contains("log=32473.100.0.1,"), "{desc}");
        assert_eq!(anchors.ca_id.to_oid_dotted(), "32473.100");
        assert_eq!(anchors.cosigners[0].id.to_oid_dotted(), "32473.100");
        let cert = include_bytes!("../../test-pki/mtc.der");
        verify_standalone_mtc(cert, &anchors).expect("override anchors verify sample MTC");
    }

    #[test]
    fn an_override_that_leaves_no_ca_cosigner_is_a_configuration_error() {
        let expected = "invalid trust anchor configuration: no cosigner has the CA ID 32473.100 of the log ID 32473.100.0.1; the CA cosigner, whose ID is the CA ID of the log ID, must be among the cosigners";
        // --log-id with --cosigner of another ID; the key is inline hex.
        let mut args = network_args(None);
        args.log_id = Some("32473.100.0.1".to_string());
        args.cosigners = vec![("32473.1".to_string(), "00112233".to_string())];
        let err = resolve_network_anchors(&args)
            .map(|_| ())
            .expect_err("no cosigner has the CA ID");
        assert_eq!(err, expected);
        let err = resolve_offline_anchors(&args)
            .map(|_| ())
            .expect_err("no cosigner has the CA ID");
        assert_eq!(err, expected);
        // --cosigner of another ID alone, over the built-in anchors.
        if cfg!(has_embedded_test_pki) {
            args.log_id = None;
            let err = resolve_network_anchors(&args)
                .map(|_| ())
                .expect_err("no cosigner has the CA ID");
            assert_eq!(err, expected);
        }
    }

    #[test]
    fn remaining_time_counts_down_to_none() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(3);
        assert_eq!(time_remaining(deadline, now), Some(Duration::from_secs(3)));
        assert_eq!(
            time_remaining(deadline, now + Duration::from_secs(1)),
            Some(Duration::from_secs(2))
        );
        assert_eq!(time_remaining(deadline, deadline), None);
        assert_eq!(
            time_remaining(deadline, deadline + Duration::from_secs(1)),
            None
        );
    }

    #[test]
    fn connect_error_is_the_time_limit_error_only_for_a_timeout_after_the_deadline() {
        let passed = RequestDeadline {
            at: Instant::now(),
            limit: Duration::from_secs(1),
        };
        let pending = RequestDeadline::start(Duration::from_secs(60)).expect("deadline");
        let timed_out =
            || std::io::Error::new(std::io::ErrorKind::TimedOut, "connection timed out");
        assert_eq!(
            passed.connect_error("TCP connect to 127.0.0.1:9 failed", timed_out()),
            "request did not complete within the time limit of 1 s set by --timeout"
        );
        assert_eq!(
            pending.connect_error("TCP connect to 127.0.0.1:9 failed", timed_out()),
            "TCP connect to 127.0.0.1:9 failed: connection timed out"
        );
        // The zero connect timeout of `--timeout 0`.
        let zero_timeout = std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot set a 0 duration timeout",
        );
        assert_eq!(
            passed.connect_error("TCP connect to 127.0.0.1:9 failed", zero_timeout),
            "TCP connect to 127.0.0.1:9 failed: cannot set a 0 duration timeout"
        );
    }

    #[test]
    fn request_fails_when_its_time_limit_runs_out() {
        // A listener that accepts the TCP connection and never sends anything.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let sock_addr = listener.local_addr().expect("listener address");
        let silent_server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("accept the client");
            let _ = peer.read_to_end(&mut Vec::new());
        });
        let provider = Arc::new(rustls_rustcrypto::provider());
        let verifier = Arc::new(HybridCertVerifier {
            anchors: None,
            webpki: None,
            inspect_only: true,
            mtc_only: false,
            insecure_skip_tls_sig: false,
            algs: provider.signature_verification_algorithms,
            report: Arc::new(Mutex::new(CertReport::default())),
        });
        let server_name = ServerName::IpAddress(sock_addr.ip().into());

        let started = Instant::now();
        let result = execute_https_get(
            sock_addr,
            server_name,
            "127.0.0.1",
            "/",
            Duration::from_secs(1),
            &provider,
            verifier,
        );
        let elapsed = started.elapsed();

        assert_eq!(
            result.err().as_deref(),
            Some("request did not complete within the time limit of 1 s set by --timeout")
        );
        assert!(
            elapsed >= Duration::from_millis(900),
            "failed after {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(5), "failed after {elapsed:?}");
        silent_server.join().expect("silent server thread");
    }

    #[test]
    fn request_fails_when_a_slow_server_outlasts_its_time_limit() {
        // A listener that discards what the client sends, then announces a 16384-byte
        // handshake record and sends one zero byte of it every 200 ms, for at most 6 s.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let sock_addr = listener.local_addr().expect("listener address");
        let slow_server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("accept the client");
            peer.set_read_timeout(Some(Duration::from_millis(100)))
                .expect("server read timeout");
            let mut discard = [0u8; 4096];
            while matches!(peer.read(&mut discard), Ok(n) if n > 0) {}
            let started = Instant::now();
            let mut sent = peer.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
            while sent.is_ok() && started.elapsed() < Duration::from_secs(6) {
                std::thread::sleep(Duration::from_millis(200));
                sent = peer.write_all(&[0]);
            }
        });
        let provider = Arc::new(rustls_rustcrypto::provider());
        let verifier = Arc::new(HybridCertVerifier {
            anchors: None,
            webpki: None,
            inspect_only: true,
            mtc_only: false,
            insecure_skip_tls_sig: false,
            algs: provider.signature_verification_algorithms,
            report: Arc::new(Mutex::new(CertReport::default())),
        });
        let server_name = ServerName::IpAddress(sock_addr.ip().into());

        let started = Instant::now();
        let result = execute_https_get(
            sock_addr,
            server_name,
            "127.0.0.1",
            "/",
            Duration::from_secs(1),
            &provider,
            verifier,
        );
        let elapsed = started.elapsed();

        assert_eq!(
            result.err().as_deref(),
            Some("request did not complete within the time limit of 1 s set by --timeout")
        );
        assert!(
            elapsed >= Duration::from_millis(900),
            "failed after {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(5), "failed after {elapsed:?}");
        slow_server.join().expect("slow server thread");
    }

    /// Yields `data` on the first read and fails the next read with `error`.
    struct DataThenError {
        data: Option<Vec<u8>>,
        error: Option<std::io::Error>,
    }

    impl Read for DataThenError {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if let Some(data) = self.data.take() {
                buf[..data.len()].copy_from_slice(&data);
                return Ok(data.len());
            }
            Err(self.error.take().expect("one read after the data"))
        }
    }

    #[test]
    fn read_bounded_returns_a_socket_timeout_setup_failure_after_partial_data() {
        let deadline = RequestDeadline::start(Duration::from_secs(10)).expect("deadline");
        let setup_failure = std::io::Error::other(SocketTimeoutSetupError {
            direction: "read",
            source: std::io::Error::from(std::io::ErrorKind::InvalidInput),
        });
        let mut reader = DataThenError {
            data: Some(b"HTTP/1.1".to_vec()),
            error: Some(setup_failure),
        };
        let err = read_bounded(&mut reader, 1024, deadline).expect_err("setup failure");
        assert!(
            err.starts_with("TLS read failed: setting the socket read timeout failed: "),
            "{err}"
        );

        // Any other read error after the first data is an error too.
        let mut reader = DataThenError {
            data: Some(b"HTTP/1.1".to_vec()),
            error: Some(std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
        };
        let err = read_bounded(&mut reader, 1024, deadline).expect_err("connection reset");
        assert!(err.starts_with("TLS read failed: "), "{err}");
    }

    #[test]
    fn read_bounded_reports_an_unexpected_eof_after_partial_data() {
        let deadline = RequestDeadline::start(Duration::from_secs(10)).expect("deadline");
        let mut reader = DataThenError {
            data: Some(b"HTTP/1.1".to_vec()),
            error: Some(std::io::Error::from(std::io::ErrorKind::UnexpectedEof)),
        };
        assert_eq!(
            read_bounded(&mut reader, 1024, deadline),
            Ok((b"HTTP/1.1".to_vec(), StreamEnd::UnexpectedEof))
        );
    }
}
