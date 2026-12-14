// SPDX-License-Identifier: MIT OR Apache-2.0
// Author: Roger Jørgensen <rogerj@gmail.com>
// Co-Authored-By: Antigravity (agy) <antigravity@google.com>
//! Pure-Rust JNI core for the Android MTC test app (`android-test/`).
//!
//! 3-stage resolution order for live MTC fetches:
//! 1. First attempts to fetch ONLY `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der`
//!    over HTTPS (or uses cached anchors for that server origin) and validates the server's
//!    MTC strictly against them if present.
//! 2. If those files are not published on the server, attempts to verify the server's
//!    certificate as an MTC using the app's bundled/configured trust anchors.
//! 3. If the server does not present a valid MTC (e.g. `www.cloudflare.com`), reports
//!    `isMtcCert=false` / verification failure so the Android Auto mode falls back to
//!    standard platform X.509 CA verification.

pub mod mtc;

use std::ffi::c_void;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    StreamOwned,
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

/// Version of the Android Rust core crate.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The ONLY two HTTPS paths permitted when fetching public test anchors from a server.
pub const BOOTSTRAP_ANCHORS_PATH: &str = "/test-pki/anchors.txt";
pub const BOOTSTRAP_COSIGNER_KEY_PATH: &str = "/test-pki/cosigner-pub.der";

/// Maximum size accepted for each bootstrap file (public test-pki files are a few KB).
const MAX_BOOTSTRAP_FILE_BYTES: usize = 64 * 1024;

/// The source of the bundled trust anchors of a network fetch, as `anchorsDesc` gives it.
const BUNDLED_ANCHORS_SOURCE: &str = "bundled with the app at build time";

/// Embedded copy of the public `test-pki/` files: fallback trust anchors when the server
/// does not publish `/test-pki/`, and the sample certificate of the offline self-test.
const EMBEDDED_ANCHORS_TXT: &str = include_str!("../../test-pki/anchors.txt");
const EMBEDDED_COSIGNER_PUB_DER: &[u8] = include_bytes!("../../test-pki/cosigner-pub.der");
const EMBEDDED_SAMPLE_MTC_DER: &[u8] = include_bytes!("../../test-pki/mtc.der");

const MAX_BODY_PREVIEW_BYTES: usize = 256 * 1024;

/// Maximum size of the raw HTTP response of the main fetch (status line, headers and body);
/// a response that exceeds it is an error.
const MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Minimal zero-dependency JNI bindings (standard JNI Specification table slots)
// ---------------------------------------------------------------------------

type JniEnv = *mut *const *const c_void;
type JObject = *mut c_void;
type JByteArray = *mut c_void;
type JSize = i32;

const SLOT_GET_ARRAY_LENGTH: usize = 171;
const SLOT_NEW_BYTE_ARRAY: usize = 176;
const SLOT_GET_BYTE_ARRAY_REGION: usize = 200;
const SLOT_SET_BYTE_ARRAY_REGION: usize = 208;

unsafe fn read_jbyte_array(env: JniEnv, array: JByteArray) -> Vec<u8> {
    if env.is_null() || array.is_null() {
        return Vec::new();
    }
    let vtable = unsafe { *env };
    let get_len: unsafe extern "system" fn(JniEnv, JByteArray) -> JSize =
        unsafe { std::mem::transmute(*vtable.add(SLOT_GET_ARRAY_LENGTH)) };
    let len = unsafe { get_len(env, array) };
    if len <= 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; len as usize];
    let get_region: unsafe extern "system" fn(JniEnv, JByteArray, JSize, JSize, *mut i8) =
        unsafe { std::mem::transmute(*vtable.add(SLOT_GET_BYTE_ARRAY_REGION)) };
    unsafe { get_region(env, array, 0, len, buf.as_mut_ptr() as *mut i8) };
    buf
}

unsafe fn write_jbyte_array(env: JniEnv, data: &[u8]) -> JByteArray {
    if env.is_null() {
        return std::ptr::null_mut();
    }
    let vtable = unsafe { *env };
    let new_arr: unsafe extern "system" fn(JniEnv, JSize) -> JByteArray =
        unsafe { std::mem::transmute(*vtable.add(SLOT_NEW_BYTE_ARRAY)) };
    let len = i32::try_from(data.len()).unwrap_or(0);
    let arr = unsafe { new_arr(env, len) };
    if arr.is_null() || len == 0 {
        return arr;
    }
    let set_region: unsafe extern "system" fn(JniEnv, JByteArray, JSize, JSize, *const i8) =
        unsafe { std::mem::transmute(*vtable.add(SLOT_SET_BYTE_ARRAY_REGION)) };
    unsafe { set_region(env, arr, 0, len, data.as_ptr() as *const i8) };
    arr
}

/// Fetches ONLY `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` over HTTPS from
/// the target server and returns the validated `TrustAnchors` metadata as JSON.
///
/// # Safety
/// Called by the Android JVM via JNI with valid `JNIEnv` and `jbyteArray` handles.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_io_github_rjorgensen123_merkleworks_mtc_MtcNative_bootstrapAnchors(
    env: JniEnv,
    _class: JObject,
    request_utf8: JByteArray,
) -> JByteArray {
    let req_bytes = unsafe { read_jbyte_array(env, request_utf8) };
    let req_str = String::from_utf8_lossy(&req_bytes);
    let response_json = match std::panic::catch_unwind(|| handle_bootstrap_request(&req_str)) {
        Ok(json) => json,
        Err(_) => bootstrap_error_json("Internal panic inside native anchor bootstrapper", 0),
    };
    unsafe { write_jbyte_array(env, response_json.as_bytes()) }
}

/// # Safety
/// Called by the Android JVM via JNI with valid `JNIEnv` and `jbyteArray` handles.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_io_github_rjorgensen123_merkleworks_mtc_MtcNative_fetchMtc(
    env: JniEnv,
    _class: JObject,
    request_utf8: JByteArray,
) -> JByteArray {
    let req_bytes = unsafe { read_jbyte_array(env, request_utf8) };
    let req_str = String::from_utf8_lossy(&req_bytes);
    let response_json = match std::panic::catch_unwind(|| handle_fetch_request(&req_str)) {
        Ok(json) => json,
        Err(_) => error_json("Internal panic inside native MTC verifier", 0),
    };
    unsafe { write_jbyte_array(env, response_json.as_bytes()) }
}

/// # Safety
/// Called by the Android JVM via JNI with valid `JNIEnv` handle.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_io_github_rjorgensen123_merkleworks_mtc_MtcNative_verifyBundledSample(
    env: JniEnv,
    _class: JObject,
) -> JByteArray {
    let response_json = match std::panic::catch_unwind(verify_bundled_sample_json) {
        Ok(json) => json,
        Err(_) => error_json("Internal panic inside native sample verifier", 0),
    };
    unsafe { write_jbyte_array(env, response_json.as_bytes()) }
}

/// # Safety
/// Called by the Android JVM via JNI with valid `JNIEnv` handle.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_io_github_rjorgensen123_merkleworks_mtc_MtcNative_getEngineInfo(
    env: JniEnv,
    _class: JObject,
) -> JByteArray {
    let json = engine_info_json();
    unsafe { write_jbyte_array(env, json.as_bytes()) }
}

// ---------------------------------------------------------------------------
// Request parsing & certificate type detection
// ---------------------------------------------------------------------------

struct FetchRequest {
    url: String,
    sni: Option<String>,
    log_id: Option<String>,
    cosigner_id: Option<String>,
    cosigner_key_hex: Option<String>,
    quorum: Option<usize>,
    anchors_source: Option<String>,
    inspect_only: bool,
    force_bootstrap: bool,
    allow_test_pki_bootstrap: bool,
    timeout_secs: u64,
}

impl Default for FetchRequest {
    fn default() -> Self {
        Self {
            url: String::new(),
            sni: None,
            log_id: None,
            cosigner_id: None,
            cosigner_key_hex: None,
            quorum: None,
            anchors_source: None,
            inspect_only: false,
            force_bootstrap: false,
            allow_test_pki_bootstrap: true,
            timeout_secs: 10,
        }
    }
}

fn parse_request_kv(raw: &str) -> FetchRequest {
    let mut req = FetchRequest::default();
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "url" => req.url = val.to_string(),
            "sni" => req.sni = Some(val.to_string()),
            "log_id" => req.log_id = Some(val.to_string()),
            "cosigner_id" => req.cosigner_id = Some(val.to_string()),
            "cosigner_key_hex" => req.cosigner_key_hex = Some(val.to_string()),
            "quorum" => {
                if let Ok(q) = val.parse::<usize>() {
                    req.quorum = Some(q);
                }
            }
            "anchors_source" => req.anchors_source = Some(val.to_string()),
            "inspect_only" => {
                req.inspect_only = matches!(val, "1" | "true" | "yes");
            }
            "force_bootstrap" => {
                req.force_bootstrap = matches!(val, "1" | "true" | "yes");
            }
            "allow_test_pki_bootstrap" => {
                req.allow_test_pki_bootstrap = !matches!(val, "0" | "false" | "no");
            }
            "timeout_secs" => {
                if let Ok(t) = val.parse::<u64>() {
                    req.timeout_secs = t.clamp(1, 60);
                }
            }
            _ => {}
        }
    }
    req
}

/// Extract the outer `signatureAlgorithm` OID from any DER X.509 Certificate.
pub fn extract_cert_sig_alg_oid(cert_der: &[u8]) -> Result<String, MtcError> {
    let (cert_tlv, rest) = der::read_tlv(cert_der)?;
    if cert_tlv.tag != der::TAG_SEQUENCE || !rest.is_empty() {
        return Err(MtcError::InvalidCertificate);
    }
    let (tbs_tlv, after_tbs) = der::read_tlv(cert_tlv.content)?;
    if tbs_tlv.tag != der::TAG_SEQUENCE {
        return Err(MtcError::InvalidCertificate);
    }
    let (alg_tlv, _) = der::read_tlv(after_tbs)?;
    if alg_tlv.tag != der::TAG_SEQUENCE {
        return Err(MtcError::InvalidCertificate);
    }
    let (oid_tlv, _) = der::read_tlv(alg_tlv.content)?;
    if oid_tlv.tag != 0x06 {
        return Err(MtcError::InvalidCertificate);
    }
    der::oid_dotted(oid_tlv.content)
}

/// Returns `(is_mtc, outer_sig_alg_oid)` for a DER certificate.
pub fn classify_certificate(cert_der: &[u8]) -> (bool, Option<String>) {
    match extract_cert_sig_alg_oid(cert_der) {
        Ok(oid) => (oid == ID_ALG_MTC_PROOF_OID, Some(oid)),
        Err(_) => (false, None),
    }
}

struct ProbedCert {
    leaf_der: Vec<u8>,
    cert_chain_len: usize,
    is_mtc: bool,
    sig_alg_oid: Option<String>,
}

/// Verifier used solely to inspect the server's `Certificate` message and abort the
/// handshake immediately (never sends application data over an unverified connection).
struct ProbeCertVerifier {
    algs: WebPkiSupportedAlgorithms,
    captured: Arc<Mutex<Option<ProbedCert>>>,
}

impl std::fmt::Debug for ProbeCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProbeCertVerifier").finish()
    }
}

impl ServerCertVerifier for ProbeCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let (is_mtc, sig_alg_oid) = classify_certificate(end_entity.as_ref());
        *self.captured.lock().unwrap() = Some(ProbedCert {
            leaf_der: end_entity.as_ref().to_vec(),
            cert_chain_len: 1 + intermediates.len(),
            is_mtc,
            sig_alg_oid,
        });
        Err(TlsError::General("certificate probe complete".into()))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("probe verifier does not complete handshake".into()))
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("probe verifier does not complete handshake".into()))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        supported_schemes_with_mldsa65(&self.algs)
    }
}

/// Connects to `host:port`, reads only the TLS `Certificate` message, and aborts the handshake.
fn probe_server_certificate(
    host: &str,
    port: u16,
    sni_str: &str,
    timeout: Duration,
) -> Result<ProbedCert, String> {
    let server_name = make_server_name(sni_str)?;
    let provider = rustls_rustcrypto::provider();
    let captured = Arc::new(Mutex::new(None));
    let verifier = Arc::new(ProbeCertVerifier {
        algs: provider.signature_verification_algorithms,
        captured: Arc::clone(&captured),
    });

    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let mut tcp = connect_tcp(host, port, timeout)?;
    let deadline = tcp.deadline;
    let mut conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("TLS client init failed: {e}"))?;

    let handshake_res = conn.complete_io(&mut tcp);
    if let Some(probed) = captured.lock().unwrap().take() {
        return Ok(probed);
    }

    match handshake_res {
        Ok(_) => Err("Server did not present a certificate during TLS handshake".into()),
        Err(e) => Err(deadline.io_error("TLS certificate probe failed", e)),
    }
}

// ---------------------------------------------------------------------------
// Handshake signatures, bundled trust anchors and the retired anchor bootstrap
// ---------------------------------------------------------------------------

fn supported_schemes_with_mldsa65(algs: &WebPkiSupportedAlgorithms) -> Vec<SignatureScheme> {
    let mut schemes = algs.supported_schemes();
    if !schemes.contains(&SIG_SCHEME_MLDSA65) {
        schemes.push(SIG_SCHEME_MLDSA65);
    }
    schemes
}

fn verify_tls_handshake_sig_raw(
    algs: &WebPkiSupportedAlgorithms,
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    is_tls13: bool,
) -> Result<HandshakeSignatureValid, TlsError> {
    let spki_der = extract_spki_from_x509(cert.as_ref())
        .map_err(|e| TlsError::General(format!("Failed to extract SPKI: {e}")))?;
    let (spki_alg_oid, pk_bytes) =
        parse_spki(&spki_der).map_err(|e| TlsError::General(format!("Invalid SPKI: {e}")))?;

    // ML-DSA-65 is checked here. rustls checks every other scheme: it rejects one the TLS
    // version does not allow, and verifies with the key and the algorithm of the SPKI.
    if dss.scheme == SIG_SCHEME_MLDSA65 {
        verify_mldsa65_handshake_sig(message, dss, &spki_alg_oid, &pk_bytes, is_tls13)
    } else if is_tls13 {
        rustls::crypto::verify_tls13_signature(message, cert, dss, algs)
    } else {
        rustls::crypto::verify_tls12_signature(message, cert, dss, algs)
    }
}

/// Verifies an ML-DSA-65 handshake signature in the app's own code, with the `ml-dsa` crate;
/// every other scheme goes to rustls. It is accepted in TLS 1.3 only, and only from a
/// certificate whose `SubjectPublicKeyInfo` algorithm is ML-DSA-65.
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

/// Builds the bundled `TrustAnchors` strictly from the contents of `anchors.txt` and
/// `cosigner-pub.der` (SPKI), the files bundled from `test-pki/`. Returns the anchors, the
/// log ID they were built from, and the cosigner's public key.
pub fn build_bundled_anchors(
    anchors_txt_bytes: &[u8],
    cosigner_spki_der: &[u8],
) -> Result<(TrustAnchors, TrustAnchorId, Vec<u8>), String> {
    let anchors_txt = std::str::from_utf8(anchors_txt_bytes)
        .map_err(|_| "anchors.txt is not valid UTF-8".to_string())?;

    let mut log_id = None;
    let mut cosigner_id = None;
    let mut quorum = 1usize;

    for line in anchors_txt.lines() {
        let no_comment = line.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = no_comment.split_once('=') else {
            continue;
        };
        match k.trim() {
            "log_id" => log_id = Some(parse_trust_anchor_id(v.trim())?),
            "cosigner_id" => cosigner_id = Some(parse_trust_anchor_id(v.trim())?),
            "quorum" => {
                quorum = v
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| format!("Invalid quorum '{}' in anchors.txt", v.trim()))?;
            }
            _ => {}
        }
    }

    let (_alg_oid, public_key) = parse_spki(cosigner_spki_der)
        .map_err(|e| format!("cosigner-pub.der is not a valid DER SPKI: {e}"))?;
    if public_key.len() != 1952 {
        return Err(format!(
            "cosigner-pub.der SPKI key length is {} bytes (expected 1952-byte ML-DSA-65 public key)",
            public_key.len()
        ));
    }

    let log_id = log_id.ok_or("Missing log_id in the bundled anchors.txt")?;
    let anchors = TrustAnchors::new(
        log_id.clone(),
        vec![TrustedCosigner {
            id: cosigner_id.ok_or("Missing cosigner_id in the bundled anchors.txt")?,
            public_key: public_key.clone(),
        }],
        quorum,
    )
    .map_err(|e| {
        anchor_config_error(
            "Invalid trust anchors built from the bundled test-pki files",
            &log_id,
            e,
        )
    })?;

    Ok((anchors, log_id, public_key))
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

/// The trust anchors of a network fetch: the ones bundled at build time from `test-pki/`,
/// with the request's overrides of log ID, cosigner ID and quorum applied. Trust anchors
/// from the app's cache and the request's bootstrap fields are not used. Returns the
/// anchors and their description.
fn bundled_anchors_for_network(req: &FetchRequest) -> Result<(TrustAnchors, String), String> {
    let (bundled, bundled_log_id, _public_key) =
        build_bundled_anchors(EMBEDDED_ANCHORS_TXT.as_bytes(), EMBEDDED_COSIGNER_PUB_DER)?;
    let mut log_id = bundled_log_id;
    let mut cosigners = bundled.cosigners;
    let mut quorum = bundled.quorum;
    let mut src = BUNDLED_ANCHORS_SOURCE.to_string();

    if let Some(lid) = &req.log_id {
        log_id = parse_trust_anchor_id(lid)?;
        src.push_str(" + custom log_id");
    }
    if let Some(cid) = &req.cosigner_id {
        let parsed_cid = parse_trust_anchor_id(cid)?;
        if let Some(first) = cosigners.first_mut() {
            first.id = parsed_cid;
        }
        src.push_str(" + custom cosigner_id");
    }
    if let Some(q) = req.quorum {
        quorum = q;
        src.push_str(" + custom quorum");
    }

    let anchors = TrustAnchors::new(log_id.clone(), cosigners, quorum)
        .map_err(|e| anchor_config_error("Invalid trust anchors", &log_id, e))?;
    let desc = describe_anchors(&log_id, &anchors, &src);
    Ok((anchors, desc))
}

/// Only `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` are permitted during
/// server trust-anchor bootstrap.
pub fn is_allowed_bootstrap_path(path: &str) -> bool {
    path == BOOTSTRAP_ANCHORS_PATH || path == BOOTSTRAP_COSIGNER_KEY_PATH
}

struct BootstrappedAnchors {
    origin: String,
    log_id: TrustAnchorId,
    anchors: TrustAnchors,
    cosigner_key_hex: String,
    cosigner_key_sha256: String,
}

/// Verifier used exclusively when attempting to fetch `/test-pki/anchors.txt` and
/// `/test-pki/cosigner-pub.der` from a server. Still cryptographically verifies the
/// TLS 1.3/1.2 `CertificateVerify` handshake signature and captures the leaf certificate
/// so we know immediately whether the server presented an MTC or standard X.509.
struct BootstrapServerCertVerifier {
    algs: WebPkiSupportedAlgorithms,
    captured: Arc<Mutex<Option<ProbedCert>>>,
}

impl std::fmt::Debug for BootstrapServerCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootstrapServerCertVerifier").finish()
    }
}

impl ServerCertVerifier for BootstrapServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let (is_mtc, sig_alg_oid) = classify_certificate(end_entity.as_ref());
        *self.captured.lock().unwrap() = Some(ProbedCert {
            leaf_der: end_entity.as_ref().to_vec(),
            cert_chain_len: 1 + intermediates.len(),
            is_mtc,
            sig_alg_oid,
        });
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls_handshake_sig_raw(&self.algs, message, cert, dss, false)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls_handshake_sig_raw(&self.algs, message, cert, dss, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        supported_schemes_with_mldsa65(&self.algs)
    }
}

fn format_origin(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("https://[{host}]:{port}")
    } else if port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{port}")
    }
}

fn fetch_bootstrap_file(
    host: &str,
    port: u16,
    sni_str: &str,
    path: &str,
    timeout: Duration,
) -> (Result<Vec<u8>, String>, Option<ProbedCert>) {
    if !is_allowed_bootstrap_path(path) {
        return (
            Err(format!(
                "Refused disallowed bootstrap path '{path}'; only {BOOTSTRAP_ANCHORS_PATH} and {BOOTSTRAP_COSIGNER_KEY_PATH} are permitted"
            )),
            None,
        );
    }

    let server_name = match make_server_name(sni_str) {
        Ok(sn) => sn,
        Err(e) => return (Err(e), None),
    };
    let provider = rustls_rustcrypto::provider();
    let captured = Arc::new(Mutex::new(None));
    let verifier = Arc::new(BootstrapServerCertVerifier {
        algs: provider.signature_verification_algorithms,
        captured: Arc::clone(&captured),
    });
    let config = match ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
    {
        Ok(b) => b
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
        Err(e) => return (Err(format!("TLS config error: {e}")), None),
    };

    let tcp = match connect_tcp(host, port, timeout) {
        Ok(s) => s,
        Err(e) => return (Err(e), None),
    };
    let deadline = tcp.deadline;
    let conn = match ClientConnection::new(Arc::new(config), server_name) {
        Ok(c) => c,
        Err(e) => return (Err(format!("TLS client init failed: {e}")), None),
    };
    let mut tls = StreamOwned::new(conn, tcp);

    let host_header = format_host_header(sni_str, port);
    let http_req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: mtc-android-test/{VERSION}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    if let Err(e) = tls.write_all(http_req.as_bytes()).and_then(|_| tls.flush()) {
        let probed = captured.lock().unwrap().take();
        return (
            Err(deadline.io_error(&format!("HTTPS bootstrap request for {path} failed"), e)),
            probed,
        );
    }

    let probed = captured.lock().unwrap().take();
    let http_parsed = read_bounded(&mut tls, MAX_BOOTSTRAP_FILE_BYTES + 16 * 1024, deadline)
        .and_then(|(raw_resp, end)| {
            check_http_response_complete(&raw_resp, end)?;
            split_http_response(&raw_resp)
        });
    let (status_line, http_status, _headers, body) = match http_parsed {
        Ok(parsed) => parsed,
        Err(e) => return (Err(e), probed),
    };
    if http_status != 200 {
        return (
            Err(format!(
                "Bootstrap fetch {path} returned unexpected HTTP status: {status_line}"
            )),
            probed,
        );
    }
    if body.is_empty() || body.len() > MAX_BOOTSTRAP_FILE_BYTES {
        return (
            Err(format!(
                "Bootstrap file {path} has invalid size ({} bytes)",
                body.len()
            )),
            probed,
        );
    }
    (Ok(body), probed)
}

fn bootstrap_anchors_from_server(
    host: &str,
    port: u16,
    sni_str: &str,
    timeout: Duration,
) -> (Result<BootstrappedAnchors, String>, Option<ProbedCert>) {
    let (anchors_res, probed1) =
        fetch_bootstrap_file(host, port, sni_str, BOOTSTRAP_ANCHORS_PATH, timeout);
    let anchors_txt = match anchors_res {
        Ok(b) => b,
        Err(e) => return (Err(e), probed1),
    };
    let (key_res, probed2) =
        fetch_bootstrap_file(host, port, sni_str, BOOTSTRAP_COSIGNER_KEY_PATH, timeout);
    let probed = probed2.or(probed1);
    let cosigner_spki = match key_res {
        Ok(b) => b,
        Err(e) => return (Err(e), probed),
    };
    let (anchors, log_id, raw_pk) = match build_bundled_anchors(&anchors_txt, &cosigner_spki) {
        Ok(v) => v,
        Err(e) => return (Err(e), probed),
    };
    let cosigner_key_sha256 = hex(&mtc::sha256(&raw_pk));
    let cosigner_key_hex = hex(&raw_pk);
    let origin = format_origin(host, port);
    (
        Ok(BootstrappedAnchors {
            origin,
            log_id,
            anchors,
            cosigner_key_hex,
            cosigner_key_sha256,
        }),
        probed,
    )
}

fn extract_mldsa65_pub(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() == 1952 {
        return Ok(raw.to_vec());
    }
    if let Ok((_oid, pk)) = parse_spki(raw)
        && pk.len() == 1952
    {
        return Ok(pk);
    }
    Err(format!(
        "Unexpected cosigner key format ({} bytes; expected 1952-byte raw ML-DSA-65 key or DER SPKI)",
        raw.len()
    ))
}

/// Builds `TrustAnchors` from cached/provided request parameters (`log_id`, `cosigner_id`,
/// `cosigner_key_hex`, optional `quorum`).
fn anchors_from_provided(req: &FetchRequest) -> Result<(TrustAnchors, String), String> {
    let log_id = parse_trust_anchor_id(req.log_id.as_deref().ok_or("Missing log_id")?)?;
    let cosigner_id =
        parse_trust_anchor_id(req.cosigner_id.as_deref().ok_or("Missing cosigner_id")?)?;
    let key_bytes = decode_hex(
        req.cosigner_key_hex
            .as_deref()
            .ok_or("Missing cosigner_key_hex")?,
    )
    .ok_or_else(|| "Invalid hex string for cosigner public key".to_string())?;
    let public_key = extract_mldsa65_pub(&key_bytes)?;
    let quorum = req.quorum.unwrap_or(1);
    let anchors = TrustAnchors::new(
        log_id.clone(),
        vec![TrustedCosigner {
            id: cosigner_id,
            public_key,
        }],
        quorum,
    )
    .map_err(|e| anchor_config_error("Invalid trust anchors", &log_id, e))?;
    let src = req
        .anchors_source
        .as_deref()
        .unwrap_or("cached HTTPS bootstrap");
    let desc = describe_anchors(&log_id, &anchors, src);
    Ok((anchors, desc))
}

/// Fetches ONLY `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` over HTTPS from
/// the target server and returns JSON with the parsed `TrustAnchors` metadata.
pub fn handle_bootstrap_request(raw_kv: &str) -> String {
    let started = Instant::now();
    let req = parse_request_kv(raw_kv);
    let (host, port, _path) = match parse_target(&req.url) {
        Ok(v) => v,
        Err(e) => return bootstrap_error_json(&e, started.elapsed().as_millis()),
    };
    let sni_str = req.sni.clone().unwrap_or_else(|| host.clone());
    let timeout = Duration::from_secs(req.timeout_secs);

    let (res, _probed) = bootstrap_anchors_from_server(&host, port, &sni_str, timeout);
    match res {
        Ok(b) => {
            let mut out = String::new();
            out.push('{');
            push_kv_bool(&mut out, "ok", true, false);
            push_kv_str(&mut out, "origin", &b.origin, true);
            push_kv_str(&mut out, "logId", &b.log_id.to_oid_dotted(), true);
            let cid = b
                .anchors
                .cosigners
                .first()
                .map(|c| c.id.to_oid_dotted())
                .unwrap_or_default();
            push_kv_str(&mut out, "cosignerId", &cid, true);
            push_kv_num(&mut out, "quorum", b.anchors.quorum, true);
            push_kv_str(&mut out, "cosignerKeyHex", &b.cosigner_key_hex, true);
            push_kv_str(&mut out, "cosignerKeySha256", &b.cosigner_key_sha256, true);
            push_kv_num(&mut out, "elapsedMs", started.elapsed().as_millis(), true);
            out.push('}');
            out
        }
        Err(e) => bootstrap_error_json(&e, started.elapsed().as_millis()),
    }
}

// ---------------------------------------------------------------------------
// Strict MTC verification engine
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CertReport {
    raw_cert_der: Option<Vec<u8>>,
    cert_chain_len: usize,
    is_mtc_cert: Option<bool>,
    leaf_sig_alg_oid: Option<String>,
    inspected: Option<InspectedMtc>,
    verified: Option<VerifiedMtc>,
    mtc_error: Option<MtcError>,
    tls_sig_scheme: Option<SignatureScheme>,
    tls_sig_verified: bool,
}

struct MtcServerCertVerifier {
    anchors: Option<TrustAnchors>,
    /// The server name (SNI) the subject CN of a verified MTC must equal.
    expect_name: String,
    inspect_only: bool,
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
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let mut rep = self.report.lock().unwrap();
        rep.raw_cert_der = Some(end_entity.as_ref().to_vec());
        rep.cert_chain_len = 1 + intermediates.len();
        let (is_mtc, sig_oid) = classify_certificate(end_entity.as_ref());
        rep.is_mtc_cert = Some(is_mtc);
        rep.leaf_sig_alg_oid = sig_oid.clone();

        if let Some(anchors) = &self.anchors {
            if !is_mtc {
                rep.mtc_error = Some(MtcError::InvalidCertificate);
                let oid_txt = sig_oid.as_deref().unwrap_or("unknown");
                return Err(TlsError::General(format!(
                    "Server presented a standard X.509 certificate (sigAlg OID {oid_txt}), not an MTC ({ID_ALG_MTC_PROOF_OID})"
                )));
            }
            match verify_standalone_mtc(end_entity.as_ref(), anchors) {
                Ok(verified) => {
                    rep.inspected = Some(verified.inspected.clone());
                    // The relying party's own checks: name binding, then the validity window.
                    let parsed = &verified.inspected.parsed;
                    check_server_name(&parsed.subject_der, &self.expect_name)
                        .map_err(TlsError::General)?;
                    check_validity_window(&parsed.validity_der, now.as_secs())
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
                        Err(TlsError::General("No trust anchors configured".into()))
                    }
                }
                Err(err) => {
                    rep.mtc_error = Some(err.clone());
                    if self.inspect_only {
                        Ok(ServerCertVerified::assertion())
                    } else {
                        Err(TlsError::General(format!("Not a valid MTC certificate: {err}")))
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
        supported_schemes_with_mldsa65(&self.algs)
    }
}

impl MtcServerCertVerifier {
    fn verify_handshake_sig(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
        is_tls13: bool,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        {
            let mut rep = self.report.lock().unwrap();
            rep.tls_sig_scheme = Some(dss.scheme);
        }
        let res = verify_tls_handshake_sig_raw(&self.algs, message, cert, dss, is_tls13);
        if res.is_ok() {
            self.report.lock().unwrap().tls_sig_verified = true;
        }
        res
    }
}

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

/// Name binding of a verified MTC: the subject CN equals `want`, without regard to ASCII case.
fn check_server_name(subject_der: &[u8], want: &str) -> Result<(), String> {
    let cn = extract_cn(subject_der);
    let ok = cn
        .as_deref()
        .map(|c| c.eq_ignore_ascii_case(want))
        .unwrap_or(false);
    if !ok {
        return Err(format!(
            "hostname mismatch: certificate CN is {:?}, expected '{want}'",
            cn
        ));
    }
    Ok(())
}

/// Validity window of a verified MTC: `now_secs` lies between notBefore and notAfter, both
/// inclusive.
fn check_validity_window(validity_der: &[u8], now_secs: u64) -> Result<(), String> {
    match parse_validity(validity_der) {
        Some((nb, na)) => {
            if nb <= now_secs && now_secs <= na {
                Ok(())
            } else {
                Err(format!(
                    "certificate outside its validity window (unix {now_secs} not in [{nb}, {na}])"
                ))
            }
        }
        None => Err("cannot parse the validity field".to_string()),
    }
}

/// One DER TLV as `(tag, content, rest)`, read with [`der::read_tlv`].
fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tlv, rest) = der::read_tlv(input).ok()?;
    Some((tlv.tag, tlv.content, rest))
}

/// The first commonName (2.5.4.3) attribute value of a DER `Name`.
fn extract_cn(name_der: &[u8]) -> Option<String> {
    let (tag, content, _) = read_tlv(name_der)?;
    if tag != 0x30 {
        return None;
    }
    let mut rest = content;
    while let Some((tag, set, r)) = read_tlv(rest) {
        if tag != 0x31 {
            break;
        }
        rest = r;
        let mut s = set;
        while let Some((tag, atv, r)) = read_tlv(s) {
            if tag != 0x30 {
                break;
            }
            s = r;
            if let Some((otag, oid, r2)) = read_tlv(atv)
                && otag == 0x06
                && oid == [0x55, 0x04, 0x03]
                && let Some((vtag, val, _)) = read_tlv(r2)
                && matches!(vtag, 0x0c | 0x13 | 0x14 | 0x16)
            {
                return String::from_utf8(val.to_vec()).ok();
            }
        }
    }
    None
}

/// notBefore/notAfter of a DER `Validity` as unix seconds.
fn parse_validity(validity_der: &[u8]) -> Option<(u64, u64)> {
    let (tag, content, _) = read_tlv(validity_der)?;
    if tag != 0x30 {
        return None;
    }
    let (t1, c1, r) = read_tlv(content)?;
    let (t2, c2, _) = read_tlv(r)?;
    Some((time_to_unix(t1, c1)?, time_to_unix(t2, c2)?))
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

fn parse_target(raw: &str) -> Result<(String, u16, String), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL is empty".into());
    }
    let stripped = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let (authority, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], stripped[idx..].to_string()),
        None => (stripped, "/".to_string()),
    };
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (h, p) = rest
            .split_once(']')
            .ok_or("Invalid IPv6 address in URL")?;
        let port = if let Some(p_str) = p.strip_prefix(':') {
            p_str.parse::<u16>().map_err(|_| "Invalid port number")?
        } else {
            443
        };
        (h.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let port = p_str.parse::<u16>().map_err(|_| "Invalid port number")?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() {
        return Err("Empty host in URL".into());
    }
    Ok((host, port, path))
}

fn format_host_header(sni_str: &str, port: u16) -> String {
    if port == 443 {
        sni_str.to_string()
    } else {
        format!("{sni_str}:{port}")
    }
}

fn make_server_name(sni_str: &str) -> Result<ServerName<'static>, String> {
    if let Ok(ip) = sni_str.parse::<IpAddr>() {
        Ok(ServerName::IpAddress(ip.into()))
    } else {
        ServerName::try_from(sni_str.to_string())
            .map_err(|_| format!("Invalid SNI / server name '{sni_str}'"))
    }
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

/// The time limit (`timeout_secs`) of one request as a whole: TCP connect, TLS handshake,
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
                "Time limit of {} s is too large to be used as a time limit",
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
            "Request did not complete within the time limit of {} s",
            self.limit.as_secs()
        )
    }

    /// The error of a failed socket read or write of this request: the time-limit error
    /// when the call timed out, since the socket's timeout is set from the deadline;
    /// otherwise `{what}: {e}`.
    fn io_error(&self, what: &str, e: std::io::Error) -> String {
        if is_timeout(&e) {
            self.exceeded()
        } else {
            format!("{what}: {e}")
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
    // With no time left the zero duration goes to `connect_timeout`, which refuses it.
    let connect_time = deadline.remaining().unwrap_or(Duration::ZERO);
    let tcp = TcpStream::connect_timeout(&sock_addr, connect_time)
        .map_err(|e| deadline.connect_error(what, e))?;
    Ok(DeadlineStream { tcp, deadline })
}

/// Resolves `host:port`, without a time limit, then connects the TCP stream of one request.
/// The request's time limit `timeout` starts at the connect.
fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<DeadlineStream, String> {
    let addr_str = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let sock_addr = addr_str
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{addr_str}': {e}"))?
        .next()
        .ok_or_else(|| format!("DNS lookup returned no addresses for '{addr_str}'"))?;
    let deadline = RequestDeadline::start(timeout)?;
    connect_with_deadline(
        sock_addr,
        deadline,
        &format!("TCP connect to {addr_str} failed"),
    )
}

/// Reads the response until the stream ends, at most `max_bytes`. An interrupted read is
/// retried. A read error is an error, except `UnexpectedEof` after the first data, which
/// ends the stream and is returned as [`StreamEnd::UnexpectedEof`] for the caller to judge.
/// A read that ends on the request's time limit is the time-limit error.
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
                    return Err(format!(
                        "HTTP response exceeded {max_bytes} byte safety limit"
                    ));
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !out.is_empty() => {
                return Ok((out, StreamEnd::UnexpectedEof));
            }
            Err(e) if is_timeout(&e) => return Err(deadline.exceeded()),
            Err(e) if is_socket_timeout_setup_failure(&e) => {
                return Err(format!("TLS read failed: {e}"));
            }
            Err(e) => return Err(format!("TLS read failed: {e}")),
        }
    }
}

/// Decodes hex text, ignoring whitespace, `:` separators and a leading `0x`. Returns `None`
/// unless what remains is a non-empty, even number of ASCII hex digits.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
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

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn parse_trust_anchor_id(raw: &str) -> Result<TrustAnchorId, String> {
    let trimmed = raw.trim();
    if trimmed.contains('.') {
        TrustAnchorId::from_oid_dotted(trimmed)
            .map_err(|e| format!("Invalid dotted trust anchor ID '{trimmed}': {e}"))
    } else if let Some(bytes) = decode_hex(trimmed) {
        TrustAnchorId::from_binary(&bytes)
            .map_err(|e| format!("Invalid hex trust anchor ID '{trimmed}': {e}"))
    } else {
        TrustAnchorId::from_oid_dotted(trimmed)
            .map_err(|e| format!("Invalid trust anchor ID '{trimmed}': {e}"))
    }
}

/// The description of `anchors`, built from the log ID `log_id`, for the result.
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

enum AnchorPlan {
    Ready(Option<TrustAnchors>, String, Option<BootstrappedAnchors>),
    EarlyResult(String),
}

fn resolve_anchors_for_network(
    req: &FetchRequest,
    host: &str,
    port: u16,
    sni_str: &str,
    timeout: Duration,
    started: Instant,
) -> Result<AnchorPlan, String> {
    if req.inspect_only {
        return Ok(AnchorPlan::Ready(
            None,
            "skipped (inspect mode)".to_string(),
            None,
        ));
    }

    let has_full_provided =
        req.log_id.is_some() && req.cosigner_id.is_some() && req.cosigner_key_hex.is_some();

    // Stage 1a: If we already have cached server anchors for this origin and are not forced
    // to re-fetch, use them first.
    if has_full_provided && !req.force_bootstrap {
        let (anchors, desc) = anchors_from_provided(req)?;
        return Ok(AnchorPlan::Ready(Some(anchors), desc, None));
    }

    // Stage 1b: Try fetching ONLY /test-pki/anchors.txt and /test-pki/cosigner-pub.der from
    // the server FIRST. If they exist and are valid, validate the server's MTC against them.
    let mut captured_probe: Option<ProbedCert> = None;
    if req.allow_test_pki_bootstrap {
        let (boot_res, probed) = bootstrap_anchors_from_server(host, port, sni_str, timeout);
        captured_probe = probed;
        if let Ok(bootstrapped) = boot_res {
            let mut log_id = bootstrapped.log_id.clone();
            let mut cosigners = bootstrapped.anchors.cosigners.clone();
            let mut quorum = bootstrapped.anchors.quorum;
            let mut src = format!("{}/test-pki/ (HTTPS bootstrap)", bootstrapped.origin);

            if let Some(lid) = &req.log_id {
                log_id = parse_trust_anchor_id(lid)?;
                src.push_str(" + custom log_id");
            }
            if let Some(cid) = &req.cosigner_id {
                let parsed_cid = parse_trust_anchor_id(cid)?;
                if let Some(first) = cosigners.first_mut() {
                    first.id = parsed_cid;
                }
                src.push_str(" + custom cosigner_id");
            }
            if let Some(q) = req.quorum {
                quorum = q;
                src.push_str(" + custom quorum");
            }

            let anchors = TrustAnchors::new(log_id.clone(), cosigners, quorum)
                .map_err(|e| anchor_config_error("Invalid trust anchors", &log_id, e))?;
            let desc = describe_anchors(&log_id, &anchors, &src);
            return Ok(AnchorPlan::Ready(Some(anchors), desc, Some(bootstrapped)));
        }
    }

    // Stage 2: The server did not publish /test-pki/ anchors (or bootstrap was disabled).
    // Check whether the server presented an MTC (reusing the certificate already captured in
    // Stage 1 when available, otherwise probing once).
    let probed = match captured_probe {
        Some(p) => p,
        None => probe_server_certificate(host, port, sni_str, timeout)?,
    };
    if !probed.is_mtc {
        let oid_txt = probed.sig_alg_oid.as_deref().unwrap_or("unknown");
        let err_msg = format!(
            "Server presented a standard X.509 certificate (sigAlg OID {oid_txt}), not an MTC ({ID_ALG_MTC_PROOF_OID})"
        );
        let rep = CertReport {
            raw_cert_der: Some(probed.leaf_der),
            cert_chain_len: probed.cert_chain_len,
            is_mtc_cert: Some(false),
            leaf_sig_alg_oid: probed.sig_alg_oid,
            ..CertReport::default()
        };
        return Ok(AnchorPlan::EarlyResult(build_result_json(
            false,
            "none (no /test-pki/ on server; certificate is not an MTC)",
            false,
            &rep,
            None,
            None,
            None,
            Some(&err_msg),
            None,
            started.elapsed().as_millis(),
        )));
    }

    // The server presented an MTC without publishing /test-pki/ — try verifying it against
    // the bundled/configured MTC trust anchors.
    let (anchors, desc) = bundled_anchors_for_network(req)?;
    Ok(AnchorPlan::Ready(Some(anchors), desc, None))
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

/// The error of a response whose header block does not end with an empty line.
const HEADER_BLOCK_WITHOUT_END: &str =
    "incomplete HTTP response: the header block does not end with an empty line";

/// How the body of a response is delimited, as given by its header block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyFraming {
    /// A 204 or 304 response, which has no body.
    NoBody,
    /// Chunked transfer coding, which wins over `Content-Length`.
    Chunked,
    /// `Content-Length`, with its value.
    ContentLength(usize),
    /// Neither: the body runs until the stream ends.
    UntilStreamEnd,
}

/// Reads the framing of a response from its header block (the status line and the header
/// lines, separated by CRLF). An invalid `Content-Length` is an error.
fn body_framing(header_text: &str) -> Result<BodyFraming, String> {
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let code = status_line.split_whitespace().nth(1).unwrap_or("");
    if code == "204" || code == "304" {
        return Ok(BodyFraming::NoBody);
    }

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let name = name.trim();
            let v = val.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    v.parse::<usize>()
                        .map_err(|_| format!("invalid Content-Length '{v}'"))?,
                );
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    Ok(if chunked {
        BodyFraming::Chunked
    } else if let Some(cl) = content_length {
        BodyFraming::ContentLength(cl)
    } else {
        BodyFraming::UntilStreamEnd
    })
}

/// The error of a body shorter than its `Content-Length`.
fn short_body_error(got: usize, content_length: usize) -> String {
    format!(
        "incomplete HTTP response: the body has {got} of the {content_length} bytes given by Content-Length"
    )
}

/// The final response of a response stream, after the interim 1xx header blocks at the start,
/// each of which must be complete: its header block, without the empty line that ends it, and
/// the bytes after that line. A header block that does not end with an empty line, or a stream
/// that ends after the interim blocks, is an error.
fn final_response(response: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let mut rest = response;
    let mut after_interim = false;
    loop {
        if after_interim && rest.is_empty() {
            return Err(
                "incomplete HTTP response: the stream ends after an interim 1xx response, without a final response"
                    .into(),
            );
        }
        let sep = rest
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or(HEADER_BLOCK_WITHOUT_END)?;
        let (head, body) = (&rest[..sep], &rest[sep + 4..]);
        let header_text = String::from_utf8_lossy(head);
        let status_line = header_text.split("\r\n").next().unwrap_or("");
        let code = status_line.split_whitespace().nth(1).unwrap_or("");
        let is_code = code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit());
        if !(is_code && code.starts_with('1')) {
            return Ok((head, body));
        }
        rest = body;
        after_interim = true;
    }
}

/// Checks that the final response of a request is complete, before any of it is used.
/// Interim 1xx header blocks at the start are skipped by [`final_response`], each of them
/// complete. For the final response: the header block ends with an empty line; a 204 or 304
/// response has no body; a chunked body has its terminating chunk; a body with
/// `Content-Length` is at least that long; a body with neither ended with a proper TLS close.
fn check_http_response_complete(response: &[u8], end: StreamEnd) -> Result<(), String> {
    let (head, body) = final_response(response)?;
    let header_text = String::from_utf8_lossy(head);

    match body_framing(&header_text)? {
        BodyFraming::NoBody => {}
        BodyFraming::Chunked => {
            decode_chunked_body(body, MAX_HTTP_RESPONSE_BYTES).map_err(|e| {
                format!("incomplete HTTP response: the chunked body has no terminating chunk ({e})")
            })?;
        }
        BodyFraming::ContentLength(cl) => {
            if body.len() < cl {
                return Err(short_body_error(body.len(), cl));
            }
        }
        BodyFraming::UntilStreamEnd => {
            if end == StreamEnd::UnexpectedEof {
                return Err(UNFRAMED_RESPONSE_WITHOUT_CLOSE.into());
            }
        }
    }
    Ok(())
}

/// Splits a response, after [`check_http_response_complete`] has accepted it, into the status
/// line, status code, header lines and body of its final response, found by
/// [`final_response`]. The body is taken by the framing of that response's header block: none
/// for a 204 or 304 response, the decoded chunks with chunked transfer coding, the first
/// `Content-Length` bytes with `Content-Length`, and otherwise the rest of the stream. A body
/// that does not hold what its framing gives is an error.
fn split_http_response(raw: &[u8]) -> Result<(String, i32, String, Vec<u8>), String> {
    let (head_bytes, body_raw) = final_response(raw)?;
    let head_text = String::from_utf8_lossy(head_bytes).into_owned();
    let mut lines = head_text.lines();
    let status_line = lines.next().unwrap_or("").trim().to_string();
    let http_status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(0);

    let mut headers_clean = String::new();
    for line in lines {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            if !headers_clean.is_empty() {
                headers_clean.push('\n');
            }
            headers_clean.push_str(trimmed);
        }
    }

    let body = match body_framing(&head_text)? {
        BodyFraming::NoBody => Vec::new(),
        BodyFraming::Chunked => decode_chunked(body_raw)
            .ok_or("incomplete HTTP response: the chunked body has no terminating chunk")?,
        BodyFraming::ContentLength(cl) => body_raw
            .get(..cl)
            .ok_or_else(|| short_body_error(body_raw.len(), cl))?
            .to_vec(),
        BodyFraming::UntilStreamEnd => body_raw.to_vec(),
    };

    Ok((status_line, http_status, headers_clean, body))
}

/// Decodes a chunked body that ends with its terminating chunk; `None` when it is malformed,
/// lacks its terminating chunk or exceeds [`MAX_HTTP_RESPONSE_BYTES`].
fn decode_chunked(input: &[u8]) -> Option<Vec<u8>> {
    decode_chunked_body(input, MAX_HTTP_RESPONSE_BYTES).ok()
}

/// Decodes a chunked body of at most `max_bytes`. Each chunk must be complete and followed by
/// CRLF, and the body must end with its terminating chunk; otherwise the error says what is
/// wrong.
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
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("malformed chunked encoding: invalid size '{size_hex}'"))?;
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

pub fn handle_fetch_request(raw_kv: &str) -> String {
    let started = Instant::now();
    let req = parse_request_kv(raw_kv);
    let (host, port, path) = match parse_target(&req.url) {
        Ok(v) => v,
        Err(e) => return error_json(&e, started.elapsed().as_millis()),
    };
    let sni_str = req.sni.clone().unwrap_or_else(|| host.clone());
    let timeout = Duration::from_secs(req.timeout_secs);

    let (anchors, anchors_desc, bootstrapped) =
        match resolve_anchors_for_network(&req, &host, port, &sni_str, timeout, started) {
            Ok(AnchorPlan::Ready(a, desc, b)) => (a, desc, b),
            Ok(AnchorPlan::EarlyResult(json)) => return json,
            Err(e) => return error_json(&e, started.elapsed().as_millis()),
        };

    let server_name = match make_server_name(&sni_str) {
        Ok(sn) => sn,
        Err(e) => return error_json(&e, started.elapsed().as_millis()),
    };

    let inspect_only = anchors.is_none();
    let provider = rustls_rustcrypto::provider();
    let report = Arc::new(Mutex::new(CertReport::default()));
    let verifier = Arc::new(MtcServerCertVerifier {
        anchors,
        expect_name: sni_str.clone(),
        inspect_only,
        algs: provider.signature_verification_algorithms,
        report: Arc::clone(&report),
    });

    let config = match ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
    {
        Ok(b) => b
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
        Err(e) => return error_json(&format!("TLS config error: {e}"), started.elapsed().as_millis()),
    };

    let tcp = match connect_tcp(&host, port, timeout) {
        Ok(s) => s,
        Err(e) => return error_json(&e, started.elapsed().as_millis()),
    };
    let deadline = tcp.deadline;

    let conn = match ClientConnection::new(Arc::new(config), server_name) {
        Ok(c) => c,
        Err(e) => {
            return error_json(
                &format!("TLS client init failed: {e}"),
                started.elapsed().as_millis(),
            );
        }
    };
    let mut tls = StreamOwned::new(conn, tcp);

    let host_header = format_host_header(&sni_str, port);
    let http_req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: mtc-android-test/{VERSION}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );

    if let Err(e) = tls.write_all(http_req.as_bytes()).and_then(|_| tls.flush()) {
        let rep = report.lock().unwrap();
        return build_result_json(
            false,
            &anchors_desc,
            inspect_only,
            &rep,
            None,
            None,
            None,
            Some(&deadline.io_error("TLS handshake / request failed", e)),
            bootstrapped.as_ref(),
            started.elapsed().as_millis(),
        );
    }

    let proto = tls.conn.protocol_version().map(|p| format!("{p:?}"));
    let cipher = tls
        .conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()));

    // The response is used only once it is complete; an incomplete one fails the request.
    let http_parsed =
        read_bounded(&mut tls, MAX_HTTP_RESPONSE_BYTES, deadline).and_then(|(raw_resp, end)| {
            check_http_response_complete(&raw_resp, end)?;
            split_http_response(&raw_resp)
        });
    let http_parsed = match http_parsed {
        Ok(parsed) => parsed,
        Err(e) => {
            let rep = report.lock().unwrap();
            return build_result_json(
                false,
                &anchors_desc,
                inspect_only,
                &rep,
                proto.as_deref(),
                cipher.as_deref(),
                None,
                Some(&e),
                bootstrapped.as_ref(),
                started.elapsed().as_millis(),
            );
        }
    };

    let rep = report.lock().unwrap();
    let ok = rep.verified.is_some() || inspect_only;
    build_result_json(
        ok,
        &anchors_desc,
        inspect_only,
        &rep,
        proto.as_deref(),
        cipher.as_deref(),
        Some(http_parsed),
        None,
        bootstrapped.as_ref(),
        started.elapsed().as_millis(),
    )
}

pub fn verify_bundled_sample_json() -> String {
    let started = Instant::now();
    let (anchors, log_id, _pk) =
        match build_bundled_anchors(EMBEDDED_ANCHORS_TXT.as_bytes(), EMBEDDED_COSIGNER_PUB_DER) {
            Ok(v) => v,
            Err(e) => return error_json(&e, started.elapsed().as_millis()),
        };
    let anchors_desc = describe_anchors(&log_id, &anchors, "offline sample test-pki");
    let (is_mtc, sig_oid) = classify_certificate(EMBEDDED_SAMPLE_MTC_DER);

    let mut rep = CertReport {
        raw_cert_der: Some(EMBEDDED_SAMPLE_MTC_DER.to_vec()),
        cert_chain_len: 1,
        is_mtc_cert: Some(is_mtc),
        leaf_sig_alg_oid: sig_oid,
        ..CertReport::default()
    };

    match verify_standalone_mtc(EMBEDDED_SAMPLE_MTC_DER, &anchors) {
        Ok(v) => {
            rep.inspected = Some(v.inspected.clone());
            rep.verified = Some(v);
            build_result_json(
                true,
                &anchors_desc,
                false,
                &rep,
                Some("Offline (test-pki/mtc.der)"),
                Some("ML-DSA-65 + SHA-256"),
                Some((
                    "OFFLINE SELF-TEST OK".to_string(),
                    200,
                    format!(
                        "Source: bundled test-pki/mtc.der ({} bytes)",
                        EMBEDDED_SAMPLE_MTC_DER.len()
                    ),
                    b"Offline cryptographic verification of bundled test-pki/mtc.der succeeded!\n\nMerkle inclusion proof (RFC 9162) and ML-DSA-65 cosignature (FIPS 204) verified natively on this Android device."
                        .to_vec(),
                )),
                None,
                None,
                started.elapsed().as_millis(),
            )
        }
        Err(e) => {
            if let Ok(insp) = inspect_mtc(EMBEDDED_SAMPLE_MTC_DER) {
                rep.inspected = Some(insp);
            }
            rep.mtc_error = Some(e.clone());
            build_result_json(
                false,
                &anchors_desc,
                false,
                &rep,
                Some("Offline (test-pki/mtc.der)"),
                None,
                None,
                Some(&format!("Offline sample verification failed: {e}")),
                None,
                started.elapsed().as_millis(),
            )
        }
    }
}

pub fn engine_info_json() -> String {
    let mut out = String::new();
    out.push('{');
    push_kv_str(&mut out, "version", VERSION, false);
    push_kv_str(&mut out, "draft", mtc::DRAFT, true);
    push_kv_str(&mut out, "oid", ID_ALG_MTC_PROOF_OID, true);
    push_kv_str(&mut out, "bootstrapAnchorsPath", BOOTSTRAP_ANCHORS_PATH, true);
    push_kv_str(
        &mut out,
        "bootstrapCosignerKeyPath",
        BOOTSTRAP_COSIGNER_KEY_PATH,
        true,
    );
    out.push('}');
    out
}

// ---------------------------------------------------------------------------
// Minimal dependency-free JSON serializer
// ---------------------------------------------------------------------------

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn push_kv_str(out: &mut String, key: &str, val: &str, comma: bool) {
    if comma {
        out.push(',');
    }
    out.push_str(&json_escape(key));
    out.push(':');
    out.push_str(&json_escape(val));
}

fn push_kv_bool(out: &mut String, key: &str, val: bool, comma: bool) {
    if comma {
        out.push(',');
    }
    out.push_str(&json_escape(key));
    out.push(':');
    out.push_str(if val { "true" } else { "false" });
}

fn push_kv_num<N: std::fmt::Display>(out: &mut String, key: &str, val: N, comma: bool) {
    if comma {
        out.push(',');
    }
    out.push_str(&json_escape(key));
    out.push(':');
    let _ = write!(out, "{val}");
}

fn bootstrap_error_json(msg: &str, elapsed_ms: u128) -> String {
    let mut out = String::new();
    out.push('{');
    push_kv_bool(&mut out, "ok", false, false);
    push_kv_num(&mut out, "elapsedMs", elapsed_ms, true);
    push_kv_str(&mut out, "error", msg, true);
    out.push('}');
    out
}

fn error_json(msg: &str, elapsed_ms: u128) -> String {
    let mut out = String::new();
    out.push('{');
    push_kv_bool(&mut out, "ok", false, false);
    push_kv_str(&mut out, "mode", "MTC", true);
    push_kv_str(&mut out, "draft", mtc::DRAFT, true);
    push_kv_num(&mut out, "elapsedMs", elapsed_ms, true);
    push_kv_str(&mut out, "error", msg, true);
    out.push('}');
    out
}

#[allow(clippy::too_many_arguments)]
fn build_result_json(
    ok: bool,
    anchors_desc: &str,
    inspect_only: bool,
    rep: &CertReport,
    tls_version: Option<&str>,
    cipher_suite: Option<&str>,
    http: Option<(String, i32, String, Vec<u8>)>,
    error: Option<&str>,
    bootstrapped: Option<&BootstrappedAnchors>,
    elapsed_ms: u128,
) -> String {
    let mut out = String::new();
    out.push('{');
    push_kv_bool(&mut out, "ok", ok, false);
    push_kv_str(&mut out, "mode", "MTC", true);
    push_kv_str(&mut out, "draft", mtc::DRAFT, true);
    push_kv_num(&mut out, "elapsedMs", elapsed_ms, true);
    push_kv_str(&mut out, "anchorsDesc", anchors_desc, true);
    push_kv_bool(&mut out, "inspectOnly", inspect_only, true);
    // A result that is not `ok` never says the MTC was verified.
    push_kv_bool(&mut out, "mtcVerified", ok && rep.verified.is_some(), true);
    push_kv_num(&mut out, "certChainLen", rep.cert_chain_len, true);
    push_kv_bool(&mut out, "tlsSigVerified", rep.tls_sig_verified, true);

    if let Some(is_mtc) = rep.is_mtc_cert {
        push_kv_bool(&mut out, "isMtcCert", is_mtc, true);
    }
    if let Some(oid) = &rep.leaf_sig_alg_oid {
        push_kv_str(&mut out, "leafSigAlgOid", oid, true);
    }
    if let Some(scheme) = rep.tls_sig_scheme {
        push_kv_str(&mut out, "tlsSigScheme", &format!("{scheme:?}"), true);
    }
    if let Some(v) = tls_version {
        push_kv_str(&mut out, "tlsVersion", v, true);
    }
    if let Some(c) = cipher_suite {
        push_kv_str(&mut out, "cipherSuite", c, true);
    }
    if let Some(raw) = &rep.raw_cert_der {
        push_kv_num(&mut out, "leafCertBytes", raw.len(), true);
    }
    if let Some(err) = error {
        push_kv_str(&mut out, "error", err, true);
    } else if let Some(merr) = &rep.mtc_error {
        push_kv_str(&mut out, "error", &merr.to_string(), true);
    }
    if let Some(merr) = &rep.mtc_error {
        push_kv_str(&mut out, "mtcError", &merr.to_string(), true);
    }
    if let Some(ver) = &rep.verified {
        push_kv_num(&mut out, "verifiedCosigners", ver.verified_cosigners.len(), true);
    }

    if let Some(b) = bootstrapped {
        out.push_str(",\"bootstrappedAnchors\":{");
        push_kv_str(&mut out, "origin", &b.origin, false);
        push_kv_str(&mut out, "logId", &b.log_id.to_oid_dotted(), true);
        let cid = b
            .anchors
            .cosigners
            .first()
            .map(|c| c.id.to_oid_dotted())
            .unwrap_or_default();
        push_kv_str(&mut out, "cosignerId", &cid, true);
        push_kv_num(&mut out, "quorum", b.anchors.quorum, true);
        push_kv_str(&mut out, "cosignerKeyHex", &b.cosigner_key_hex, true);
        push_kv_str(&mut out, "cosignerKeySha256", &b.cosigner_key_sha256, true);
        out.push('}');
    }

    if let Some(insp) = &rep.inspected {
        out.push_str(",\"mtc\":{");
        push_kv_str(&mut out, "sigAlgOid", ID_ALG_MTC_PROOF_OID, false);
        push_kv_str(
            &mut out,
            "serialHex",
            &format!("0x{:016x}", insp.parsed.serial),
            true,
        );
        push_kv_num(&mut out, "logNumber", insp.log_number, true);
        push_kv_num(&mut out, "index", insp.index, true);
        push_kv_str(&mut out, "issuer", &der::format_dn(&insp.parsed.issuer_der), true);
        push_kv_str(
            &mut out,
            "subject",
            &der::format_dn(&insp.parsed.subject_der),
            true,
        );
        push_kv_str(
            &mut out,
            "validity",
            &der::format_validity(&insp.parsed.validity_der),
            true,
        );
        push_kv_str(&mut out, "spkiAlgOid", &insp.spki_alg_oid, true);
        push_kv_str(&mut out, "spkiHash", &hex(&insp.spki_hash), true);
        push_kv_str(&mut out, "leafHash", &hex(&insp.leaf_hash), true);
        push_kv_num(&mut out, "subtreeStart", insp.parsed.proof.start, true);
        push_kv_num(&mut out, "subtreeEnd", insp.parsed.proof.end, true);
        push_kv_num(
            &mut out,
            "inclusionProofHashes",
            insp.inclusion_proof_hashes,
            true,
        );
        push_kv_str(&mut out, "subtreeHash", &hex(&insp.subtree_hash), true);

        out.push_str(",\"cosignatures\":[");
        for (i, sig) in insp.parsed.proof.signatures.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let name_bytes = oid_name(&sig.cosigner_id);
            let name = String::from_utf8_lossy(&name_bytes);
            out.push('{');
            push_kv_str(&mut out, "id", &sig.cosigner_id.to_oid_dotted(), false);
            push_kv_str(&mut out, "name", &name, true);
            push_kv_num(&mut out, "sigLen", sig.signature.len(), true);
            out.push('}');
        }
        out.push_str("]}");
    }

    if let Some((status_line, http_status, headers, body)) = http {
        push_kv_str(&mut out, "statusLine", &status_line, true);
        push_kv_num(&mut out, "httpStatus", http_status, true);
        push_kv_str(&mut out, "headers", &headers, true);
        push_kv_num(&mut out, "bodyBytes", body.len(), true);
        let truncated = body.len() > MAX_BODY_PREVIEW_BYTES;
        let preview = if truncated {
            &body[..MAX_BODY_PREVIEW_BYTES]
        } else {
            &body[..]
        };
        push_kv_str(&mut out, "body", &String::from_utf8_lossy(preview), true);
        push_kv_bool(&mut out, "bodyTruncated", truncated, true);
    }

    out.push('}');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_sample_verifies_and_emits_valid_fields() {
        let json = verify_bundled_sample_json();
        assert!(json.contains("\"ok\":true"), "expected ok=true, got: {json}");
        assert!(json.contains("\"mtcVerified\":true"), "got: {json}");
        assert!(json.contains("\"isMtcCert\":true"), "got: {json}");
        assert!(json.contains("\"logNumber\":1"), "got: {json}");
        assert!(json.contains("\"verifiedCosigners\":1"), "got: {json}");

        // The sample is the entry the CA issued last in log 1: its serial is
        // `(1 << 48) | index`, whatever the index.
        let sample = inspect_mtc(EMBEDDED_SAMPLE_MTC_DER).expect("the bundled sample parses");
        assert_eq!(sample.log_number, 1);
        assert_eq!(sample.parsed.serial, (1u64 << 48) | sample.index);
        assert!(
            json.contains(&format!("\"index\":{}", sample.index)),
            "got: {json}"
        );
        assert!(
            json.contains(&format!(
                "\"serialHex\":\"0x{:016x}\"",
                sample.parsed.serial
            )),
            "got: {json}"
        );
    }

    #[test]
    fn classify_certificate_distinguishes_mtc_from_standard_x509() {
        let (is_mtc, oid) = classify_certificate(EMBEDDED_SAMPLE_MTC_DER);
        assert!(is_mtc);
        assert_eq!(oid.as_deref(), Some(ID_ALG_MTC_PROOF_OID));

        // Minimal synthetic X.509 Certificate shell with ecdsa-with-SHA256 (1.2.840.10045.4.3.2)
        let tbs = der::tlv(der::TAG_SEQUENCE, &[]);
        let ecdsa_sha256_oid = der::tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
        let sig_alg = der::tlv(der::TAG_SEQUENCE, &ecdsa_sha256_oid);
        let sig_bits = der::tlv(0x03, &[0x00, 0x01]);
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&sig_bits);
        let fake_x509 = der::tlv(der::TAG_SEQUENCE, &cert_body);

        let (is_mtc_x509, oid_x509) = classify_certificate(&fake_x509);
        assert!(!is_mtc_x509);
        assert_eq!(oid_x509.as_deref(), Some("1.2.840.10045.4.3.2"));
    }

    #[test]
    fn bundled_anchors_builder_accepts_valid_anchors_and_spki_only() {
        let (anchors, log_id, raw_pk) =
            build_bundled_anchors(EMBEDDED_ANCHORS_TXT.as_bytes(), EMBEDDED_COSIGNER_PUB_DER)
                .expect("valid anchors.txt + SPKI");
        assert_eq!(log_id.to_oid_dotted(), "32473.100.0.1");
        assert_eq!(anchors.ca_id.to_oid_dotted(), "32473.100");
        assert_eq!(anchors.cosigners.len(), 1);
        // The CA cosigner's ID is the CA ID.
        assert_eq!(anchors.cosigners[0].id.to_oid_dotted(), "32473.100");
        assert_eq!(anchors.quorum, 1);
        assert_eq!(raw_pk.len(), 1952);

        verify_standalone_mtc(EMBEDDED_SAMPLE_MTC_DER, &anchors)
            .expect("the bundled anchors must verify the sample MTC");

        assert!(build_bundled_anchors(EMBEDDED_ANCHORS_TXT.as_bytes(), b"not-a-der-spki").is_err());
        assert!(build_bundled_anchors(EMBEDDED_ANCHORS_TXT.as_bytes(), &raw_pk).is_err());
    }

    #[test]
    fn an_anchors_txt_without_the_ca_cosigner_is_a_configuration_error() {
        let anchors_txt = "log_id = 32473.100.0.1\ncosigner_id = 32473.1\nquorum = 1\n";
        let err = build_bundled_anchors(anchors_txt.as_bytes(), EMBEDDED_COSIGNER_PUB_DER)
            .map(|_| ())
            .expect_err("no cosigner has the CA ID");
        assert_eq!(
            err,
            "Invalid trust anchors built from the bundled test-pki files: no cosigner has the CA ID 32473.100 of the log ID 32473.100.0.1; the CA cosigner, whose ID is the CA ID of the log ID, must be among the cosigners"
        );
    }

    #[test]
    fn chunked_decoder_handles_simple_chunks() {
        let raw = b"5\r\nHello\r\n7\r\n, world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw).as_deref(), Some(&b"Hello, world"[..]));
    }

    #[test]
    fn incomplete_responses_are_errors() {
        let no_header_end = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n";
        assert_eq!(
            check_http_response_complete(no_header_end, StreamEnd::Closed),
            Err(HEADER_BLOCK_WITHOUT_END.to_string())
        );

        let short_body = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort";
        assert_eq!(
            check_http_response_complete(short_body, StreamEnd::Closed),
            Err(
                "incomplete HTTP response: the body has 5 of the 10 bytes given by Content-Length"
                    .to_string()
            )
        );

        let invalid_length = b"HTTP/1.1 200 OK\r\nContent-Length: ten\r\n\r\nshort";
        assert_eq!(
            check_http_response_complete(invalid_length, StreamEnd::Closed),
            Err("invalid Content-Length 'ten'".to_string())
        );

        let no_last_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n";
        assert_eq!(
            check_http_response_complete(no_last_chunk, StreamEnd::Closed),
            Err("incomplete HTTP response: the chunked body has no terminating chunk (malformed chunked encoding: missing chunk size CRLF)".to_string())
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

    #[test]
    fn the_body_of_a_complete_response_is_taken_by_its_framing() {
        let with_length = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody and more";
        assert_eq!(
            split_http_response(with_length),
            Ok((
                "HTTP/1.1 200 OK".to_string(),
                200,
                "Content-Length: 4".to_string(),
                b"body".to_vec()
            ))
        );

        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n";
        assert_eq!(
            split_http_response(chunked).map(|(.., body)| body),
            Ok(b"body".to_vec())
        );

        let unframed = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody";
        assert_eq!(
            split_http_response(unframed).map(|(.., body)| body),
            Ok(b"body".to_vec())
        );

        let no_content = b"HTTP/1.1 204 No Content\r\n\r\nbody";
        assert_eq!(
            split_http_response(no_content).map(|(.., body)| body),
            Ok(Vec::new())
        );
    }

    #[test]
    fn the_result_is_taken_from_the_final_response_after_an_interim_one() {
        let hints_then_complete =
            b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody";
        assert_eq!(
            split_http_response(hints_then_complete),
            Ok((
                "HTTP/1.1 200 OK".to_string(),
                200,
                "Content-Length: 4".to_string(),
                b"body".to_vec()
            ))
        );
    }

    #[test]
    fn decode_hex_accepts_only_ascii_hex_digits() {
        // Four bytes of UTF-8: an even length whose second byte pair splits the `é`.
        assert_eq!(decode_hex("aé1"), None);
        assert_eq!(decode_hex("+a"), None);
        assert_eq!(decode_hex("0g"), None);
        assert_eq!(decode_hex("0a:FF"), Some(vec![0x0a, 0xff]));
        assert_eq!(decode_hex("0x0aff"), Some(vec![0x0a, 0xff]));
    }

    /// A report whose certificate verified against the bundled test-pki files.
    fn verified_report() -> CertReport {
        let (anchors, _log_id, _raw_pk) =
            build_bundled_anchors(EMBEDDED_ANCHORS_TXT.as_bytes(), EMBEDDED_COSIGNER_PUB_DER)
                .expect("bundled anchors");
        let verified = verify_standalone_mtc(EMBEDDED_SAMPLE_MTC_DER, &anchors)
            .expect("bundled sample verifies");
        CertReport {
            raw_cert_der: Some(EMBEDDED_SAMPLE_MTC_DER.to_vec()),
            cert_chain_len: 1,
            is_mtc_cert: Some(true),
            inspected: Some(verified.inspected.clone()),
            verified: Some(verified),
            ..CertReport::default()
        }
    }

    /// The result of a fetch over `rep`, failed or successful.
    fn fetch_result_json(ok: bool, rep: &CertReport) -> String {
        let error = (!ok).then_some("TLS handshake / request failed: example failure");
        build_result_json(
            ok,
            "example anchors",
            false,
            rep,
            None,
            None,
            None,
            error,
            None,
            0,
        )
    }

    #[test]
    fn result_says_mtc_verified_only_when_ok() {
        let rep = verified_report();
        let failed = fetch_result_json(false, &rep);
        assert!(failed.contains("\"ok\":false"), "{failed}");
        assert!(failed.contains("\"mtcVerified\":false"), "{failed}");
        let succeeded = fetch_result_json(true, &rep);
        assert!(succeeded.contains("\"ok\":true"), "{succeeded}");
        assert!(succeeded.contains("\"mtcVerified\":true"), "{succeeded}");
    }

    #[test]
    fn bootstrap_allowlist_only_permits_the_two_anchor_files() {
        assert!(is_allowed_bootstrap_path("/test-pki/anchors.txt"));
        assert!(is_allowed_bootstrap_path("/test-pki/cosigner-pub.der"));
        assert!(!is_allowed_bootstrap_path("/test-pki/mtc.der"));
        assert!(!is_allowed_bootstrap_path("/test-pki/demo-pki.bin"));
        assert!(!is_allowed_bootstrap_path("/test-pki/../demo-pki.bin"));
        assert!(!is_allowed_bootstrap_path("/test-pki/anchors.txt?foo=bar"));
        assert!(!is_allowed_bootstrap_path("/"));
    }

    #[test]
    fn result_carries_bootstrapped_anchors_when_present() {
        let (anchors, log_id, pk) =
            build_bundled_anchors(EMBEDDED_ANCHORS_TXT.as_bytes(), EMBEDDED_COSIGNER_PUB_DER)
                .expect("bundled anchors");
        let rep = verified_report();
        let b = BootstrappedAnchors {
            origin: "https://mtc.test:18443".to_string(),
            log_id,
            anchors,
            cosigner_key_hex: hex(&pk),
            cosigner_key_sha256: hex(&mtc::sha256(&pk)),
        };
        let json = build_result_json(
            true,
            "https://mtc.test:18443/test-pki/ (HTTPS bootstrap)",
            false,
            &rep,
            None,
            None,
            None,
            None,
            Some(&b),
            0,
        );
        assert!(json.contains("\"bootstrappedAnchors\":{"), "{json}");
        assert!(json.contains("\"origin\":\"https://mtc.test:18443\""), "{json}");
    }

    #[test]
    fn provided_cache_anchors_are_built_from_request() {
        let (bundled, bundled_log_id, bundled_key) =
            build_bundled_anchors(EMBEDDED_ANCHORS_TXT.as_bytes(), EMBEDDED_COSIGNER_PUB_DER)
                .expect("bundled anchors");
        let (other_key, _) = mldsa65_key_and_signature(HANDSHAKE_MESSAGE);
        assert_ne!(other_key, bundled_key);
        let request = format!(
            "url=https://example.test/\nlog_id={}\ncosigner_id={}\ncosigner_key_hex={}\nquorum=1\nanchors_source=https://example.test/test-pki/ (cached)",
            bundled_log_id.to_oid_dotted(),
            bundled.cosigners[0].id.to_oid_dotted(),
            hex(&other_key)
        );
        let (anchors, desc) =
            anchors_from_provided(&parse_request_kv(&request)).expect("provided anchors");
        assert_eq!(anchors.cosigners[0].public_key, other_key);
        assert!(desc.contains("https://example.test/test-pki/ (cached)"), "{desc}");
    }

    #[test]
    fn overrides_of_log_id_cosigner_id_and_quorum_are_applied_to_the_bundled_anchors() {
        let (_, _, bundled_key) =
            build_bundled_anchors(EMBEDDED_ANCHORS_TXT.as_bytes(), EMBEDDED_COSIGNER_PUB_DER)
                .expect("bundled anchors");
        // The cosigner ID is the CA ID of the log ID: the CA cosigner.
        let overrides = "url=https://example.test/\nlog_id=32473.200.0.2\ncosigner_id=32473.200";
        let (anchors, desc) =
            bundled_anchors_for_network(&parse_request_kv(&format!("{overrides}\nquorum=1")))
                .expect("anchors with overrides");
        assert_eq!(anchors.ca_id.to_oid_dotted(), "32473.200");
        assert_eq!(anchors.cosigners.len(), 1);
        assert_eq!(anchors.cosigners[0].id.to_oid_dotted(), "32473.200");
        assert_eq!(anchors.cosigners[0].public_key, bundled_key);
        assert_eq!(anchors.quorum, 1);
        assert_eq!(
            desc,
            describe_anchors(
                &TrustAnchorId::from_oid_dotted("32473.200.0.2").unwrap(),
                &anchors,
                &format!(
                    "{BUNDLED_ANCHORS_SOURCE} + custom log_id + custom cosigner_id + custom quorum"
                )
            )
        );

        // A quorum above the one bundled cosigner is applied, and refused.
        let refused =
            bundled_anchors_for_network(&parse_request_kv(&format!("{overrides}\nquorum=2")))
                .map(|_| ())
                .expect_err("quorum 2 with one cosigner");
        assert_eq!(
            refused,
            format!("Invalid trust anchors: {}", MtcError::QuorumNotMet)
        );
    }

    #[test]
    fn an_override_that_leaves_no_ca_cosigner_is_a_configuration_error() {
        // A cosigner ID other than the CA ID, and a log ID of another CA than the bundled
        // cosigner's.
        let cases = [
            ("cosigner_id=32473.1", "32473.100", "32473.100.0.1"),
            ("log_id=32473.200.0.1", "32473.200", "32473.200.0.1"),
        ];
        for (field, ca_id, log_id) in cases {
            let request = format!("url=https://example.test/\n{field}");
            let err = bundled_anchors_for_network(&parse_request_kv(&request))
                .map(|_| ())
                .expect_err("no cosigner has the CA ID");
            assert_eq!(
                err,
                format!(
                    "Invalid trust anchors: no cosigner has the CA ID {ca_id} of the log ID {log_id}; the CA cosigner, whose ID is the CA ID of the log ID, must be among the cosigners"
                )
            );
        }
    }

    #[test]
    fn bootstrap_request_rejects_empty_url() {
        let json = handle_bootstrap_request("url=");
        assert!(json.contains("\"ok\":false"), "{json}");
        assert!(json.contains("URL is empty"), "{json}");
    }

    /// A DER `Name` with one commonName attribute, as a UTF8String.
    fn name_with_cn(cn: &str) -> Vec<u8> {
        let oid = der::tlv(0x06, &[0x55, 0x04, 0x03]);
        let value = der::tlv(0x0c, cn.as_bytes());
        let attribute = der::tlv(der::TAG_SEQUENCE, &[oid, value].concat());
        let rdn = der::tlv(0x31, &attribute);
        der::tlv(der::TAG_SEQUENCE, &rdn)
    }

    /// 2026-01-01T00:00:00Z and 2027-01-01T00:00:00Z as unix seconds.
    const EXAMPLE_NOT_BEFORE: u64 = 1_767_225_600;
    const EXAMPLE_NOT_AFTER: u64 = 1_798_761_600;

    /// A DER `Validity` from [`EXAMPLE_NOT_BEFORE`] (UTCTime) to [`EXAMPLE_NOT_AFTER`]
    /// (GeneralizedTime).
    fn example_validity() -> Vec<u8> {
        let not_before = der::tlv(0x17, b"260101000000Z");
        let not_after = der::tlv(0x18, b"20270101000000Z");
        der::tlv(der::TAG_SEQUENCE, &[not_before, not_after].concat())
    }

    #[test]
    fn server_name_check_compares_the_subject_cn_without_ascii_case() {
        assert_eq!(
            check_server_name(&name_with_cn("Example.TEST"), "example.test"),
            Ok(())
        );
        assert_eq!(
            check_server_name(&name_with_cn("other.test"), "example.test"),
            Err("hostname mismatch: certificate CN is Some(\"other.test\"), expected 'example.test'"
                .to_string())
        );
    }

    #[test]
    fn validity_check_accepts_only_times_inside_the_window() {
        let validity = example_validity();
        assert_eq!(check_validity_window(&validity, EXAMPLE_NOT_BEFORE), Ok(()));
        assert_eq!(
            check_validity_window(&validity, EXAMPLE_NOT_BEFORE + 86_400),
            Ok(())
        );
        assert_eq!(check_validity_window(&validity, EXAMPLE_NOT_AFTER), Ok(()));
        assert_eq!(
            check_validity_window(&validity, EXAMPLE_NOT_BEFORE - 1),
            Err(format!(
                "certificate outside its validity window (unix {} not in [{EXAMPLE_NOT_BEFORE}, {EXAMPLE_NOT_AFTER}])",
                EXAMPLE_NOT_BEFORE - 1
            ))
        );
        assert_eq!(
            check_validity_window(&validity, EXAMPLE_NOT_AFTER + 1),
            Err(format!(
                "certificate outside its validity window (unix {} not in [{EXAMPLE_NOT_BEFORE}, {EXAMPLE_NOT_AFTER}])",
                EXAMPLE_NOT_AFTER + 1
            ))
        );
    }

    #[test]
    fn validity_check_fails_on_a_field_it_cannot_parse() {
        // A UTCTime one digit short.
        let not_before = der::tlv(0x17, b"26010100000Z");
        let not_after = der::tlv(0x18, b"20270101000000Z");
        let validity = der::tlv(der::TAG_SEQUENCE, &[not_before, not_after].concat());
        assert_eq!(
            check_validity_window(&validity, EXAMPLE_NOT_BEFORE),
            Err("cannot parse the validity field".to_string())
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
        let algorithm = der::tlv(der::TAG_SEQUENCE, &der::tlv(0x06, oid));
        let key = der::tlv(0x03, &[&[0x00][..], public_key].concat());
        der::tlv(der::TAG_SEQUENCE, &[algorithm, key].concat())
    }

    /// A Merkle Tree Certificate for `example.test` with the subject key `spki_der`, built in
    /// memory.
    fn mtc_with_spki(spki_der: &[u8]) -> CertificateDer<'static> {
        crate::mtc::cert::build_standalone_cert_for_test(
            1,
            0,
            &name_with_cn("Example MTC CA"),
            &example_validity(),
            &name_with_cn("example.test"),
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

    /// The verifier that checks a handshake signature: the one of the main fetch.
    fn handshake_verifiers() -> [Box<dyn ServerCertVerifier>; 1] {
        let algs = rustls_rustcrypto::provider().signature_verification_algorithms;
        [Box::new(MtcServerCertVerifier {
            anchors: None,
            expect_name: "example.test".into(),
            inspect_only: true,
            algs,
            report: Arc::new(Mutex::new(CertReport::default())),
        })]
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
        for verifier in handshake_verifiers() {
            assert!(
                verifier
                    .verify_tls13_signature(HANDSHAKE_MESSAGE, &cert, &dss)
                    .is_ok(),
                "{verifier:?}"
            );
            let err = verifier
                .verify_tls13_signature(b"other content", &cert, &dss)
                .expect_err("a signature over other content");
            assert_eq!(
                err,
                TlsError::General(format!(
                    "TLS handshake signature verification failed for scheme {SIG_SCHEME_MLDSA65:?}"
                )),
                "{verifier:?}"
            );
        }
    }

    #[test]
    fn mldsa65_handshake_signature_against_a_key_that_is_not_mldsa65_is_rejected() {
        // The ML-DSA-65 key and a valid signature by it, under the algorithm OID of Ed25519.
        let (public_key, signature) = mldsa65_key_and_signature(HANDSHAKE_MESSAGE);
        let cert = mtc_with_spki(&spki_with(&ED25519_OID_DER, &public_key));
        let dss = signed_struct(SIG_SCHEME_MLDSA65, &signature);
        for verifier in handshake_verifiers() {
            let err = verifier
                .verify_tls13_signature(HANDSHAKE_MESSAGE, &cert, &dss)
                .expect_err("an SPKI algorithm other than ML-DSA-65");
            assert_eq!(
                err,
                TlsError::General(
                    "ML-DSA-65 handshake signature rejected: the certificate's SubjectPublicKeyInfo algorithm is 1.3.101.112, not ML-DSA-65 (2.16.840.1.101.3.4.3.18)"
                        .into()
                ),
                "{verifier:?}"
            );
        }
    }

    #[test]
    fn mldsa65_handshake_signature_is_rejected_in_tls12() {
        let (public_key, signature) = mldsa65_key_and_signature(HANDSHAKE_MESSAGE);
        let cert = mtc_with_spki(&spki_with(&ML_DSA_65_OID_DER, &public_key));
        let dss = signed_struct(SIG_SCHEME_MLDSA65, &signature);
        for verifier in handshake_verifiers() {
            let err = verifier
                .verify_tls12_signature(HANDSHAKE_MESSAGE, &cert, &dss)
                .expect_err("ML-DSA-65 in TLS 1.2");
            assert_eq!(
                err,
                TlsError::General(
                    "ML-DSA-65 handshake signature rejected in TLS 1.2: the scheme is accepted in TLS 1.3 only"
                        .into()
                ),
                "{verifier:?}"
            );
        }
    }

    #[test]
    fn rsa_pkcs1_handshake_signature_is_rejected_in_tls13() {
        let cert = mtc_with_spki(&spki_with(&ED25519_OID_DER, &[0x01; 32]));
        let dss = signed_struct(SignatureScheme::RSA_PKCS1_SHA256, &[0x01; 256]);
        for verifier in handshake_verifiers() {
            let err = verifier
                .verify_tls13_signature(HANDSHAKE_MESSAGE, &cert, &dss)
                .expect_err("RSA PKCS#1 in TLS 1.3");
            assert_eq!(
                err,
                TlsError::PeerMisbehaved(
                    rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme
                ),
                "{verifier:?}"
            );
            // In TLS 1.2 the scheme is allowed, and the check of the signature is what fails.
            let err = verifier
                .verify_tls12_signature(HANDSHAKE_MESSAGE, &cert, &dss)
                .expect_err("an RSA PKCS#1 signature from an Ed25519 key");
            assert!(matches!(err, TlsError::InvalidCertificate(_)), "{err:?}");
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
    fn read_bounded_fails_on_a_response_over_the_maximum() {
        let deadline = RequestDeadline::start(Duration::from_secs(10)).expect("deadline");
        let mut oversized = std::io::repeat(b'a').take(MAX_HTTP_RESPONSE_BYTES as u64 + 1);
        assert_eq!(
            read_bounded(&mut oversized, MAX_HTTP_RESPONSE_BYTES, deadline),
            Err(format!(
                "HTTP response exceeded {MAX_HTTP_RESPONSE_BYTES} byte safety limit"
            ))
        );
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
    fn a_read_error_after_the_first_data_is_an_error() {
        let deadline = RequestDeadline::start(Duration::from_secs(10)).expect("deadline");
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

    /// The fetch request of the main fetch alone (inspect mode, no anchors) to a local port,
    /// with a time limit of 1 s.
    fn local_fetch_request(port: u16) -> String {
        format!("url=https://127.0.0.1:{port}/\ninspect_only=1\ntimeout_secs=1")
    }

    #[test]
    fn request_fails_when_its_time_limit_runs_out() {
        // A listener that accepts the TCP connection and never sends anything.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let port = listener.local_addr().expect("listener address").port();
        let silent_server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().expect("accept the client");
            let _ = peer.read_to_end(&mut Vec::new());
        });

        let started = Instant::now();
        let json = handle_fetch_request(&local_fetch_request(port));
        let elapsed = started.elapsed();

        assert!(json.contains("\"ok\":false"), "{json}");
        assert!(
            json.contains("\"error\":\"Request did not complete within the time limit of 1 s\""),
            "{json}"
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
        let port = listener.local_addr().expect("listener address").port();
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

        let started = Instant::now();
        let json = handle_fetch_request(&local_fetch_request(port));
        let elapsed = started.elapsed();

        assert!(json.contains("\"ok\":false"), "{json}");
        assert!(
            json.contains("\"error\":\"Request did not complete within the time limit of 1 s\""),
            "{json}"
        );
        assert!(
            elapsed >= Duration::from_millis(900),
            "failed after {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(5), "failed after {elapsed:?}");
        slow_server.join().expect("slow server thread");
    }
}
