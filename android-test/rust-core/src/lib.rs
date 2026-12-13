// SPDX-License-Identifier: MIT OR Apache-2.0
// Author: Roger Jørgensen <rogerj@gmail.com>
// Co-Authored-By: Antigravity (agy) <antigravity@google.com>
//! Pure-Rust JNI core for the Android MTC test app (`android-test/`).
//!
//! Uses `rustls`, `rustls-rustcrypto`, `sha2`, and `ml-dsa` to perform TLS 1.3/1.2
//! connections and full `draft-ietf-plants-merkle-tree-certs-09` standalone MTC
//! verification natively on Android (`arm64-v8a`).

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
    parse_spki, verify_standalone_mtc,
};
use crate::mtc::cosign::{oid_name, verify_mldsa65_raw};
use crate::mtc::der;
use crate::mtc::error::MtcError;

/// TLS 1.3 SignatureScheme code point for ML-DSA-65 (draft-ietf-tls-mldsa).
const SIG_SCHEME_MLDSA65: SignatureScheme = SignatureScheme::Unknown(0x0905);

/// Version of the Android Rust core crate.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded copy of the public `test-pki/` files (no private keys).
const EMBEDDED_ANCHORS_TXT: &str = include_str!("../../test-pki/anchors.txt");
const EMBEDDED_COSIGNER_PUB_DER: &[u8] = include_bytes!("../../test-pki/cosigner-pub.der");
const EMBEDDED_SAMPLE_MTC_DER: &[u8] = include_bytes!("../../test-pki/mtc.der");

const MAX_BODY_PREVIEW_BYTES: usize = 256 * 1024;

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

#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_io_github_rjorgensen123_merkleworks_mtc_MtcNative_getEngineInfo(
    env: JniEnv,
    _class: JObject,
) -> JByteArray {
    let json = engine_info_json();
    unsafe { write_jbyte_array(env, json.as_bytes()) }
}

// ---------------------------------------------------------------------------
// Request parsing & MTC verification engine
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FetchRequest {
    url: String,
    sni: Option<String>,
    log_id: Option<String>,
    cosigner_id: Option<String>,
    cosigner_key_hex: Option<String>,
    quorum: Option<usize>,
    inspect_only: bool,
    timeout_secs: u64,
}

fn parse_request_kv(raw: &str) -> FetchRequest {
    let mut req = FetchRequest {
        timeout_secs: 10,
        ..FetchRequest::default()
    };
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
            "inspect_only" => {
                req.inspect_only = matches!(val, "1" | "true" | "yes");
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
            .map_err(|e| TlsError::General(format!("Failed to extract SPKI: {e}")))?;
        let (_oid, pk_bytes) =
            parse_spki(&spki_der).map_err(|e| TlsError::General(format!("Invalid SPKI: {e}")))?;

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

        Err(TlsError::General(format!(
            "TLS handshake signature verification failed for scheme {:?}",
            dss.scheme
        )))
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

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let clean: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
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

fn extract_mldsa65_pub(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() == 1952 {
        return Ok(raw.to_vec());
    }
    if let Ok((_oid, pk)) = parse_spki(raw) {
        return Ok(pk);
    }
    Err(format!(
        "Unexpected cosigner key length ({} bytes; expected 1952-byte raw ML-DSA-65 key or DER SPKI)",
        raw.len()
    ))
}

fn load_embedded_anchors() -> Result<TrustAnchors, String> {
    let mut log_id = None;
    let mut cosigner_id = None;
    let mut quorum = 1usize;

    for line in EMBEDDED_ANCHORS_TXT.lines() {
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
                    .map_err(|_| "Invalid quorum in embedded anchors.txt".to_string())?;
            }
            _ => {}
        }
    }

    let public_key = extract_mldsa65_pub(EMBEDDED_COSIGNER_PUB_DER)?;
    TrustAnchors::new(
        log_id.ok_or("Missing log_id in embedded anchors.txt")?,
        vec![TrustedCosigner {
            id: cosigner_id.ok_or("Missing cosigner_id in embedded anchors.txt")?,
            public_key,
        }],
        quorum,
    )
    .map_err(|e| format!("Invalid embedded anchors: {e}"))
}

fn resolve_anchors(req: &FetchRequest) -> Result<(Option<TrustAnchors>, String), String> {
    let has_override = req.log_id.is_some()
        || req.cosigner_id.is_some()
        || req.cosigner_key_hex.is_some()
        || req.quorum.is_some();

    if req.inspect_only && !has_override {
        return Ok((None, "skipped (inspect mode)".to_string()));
    }

    let base = load_embedded_anchors()?;
    let mut log_id = base.log_id;
    let mut cosigners = base.cosigners;
    let mut quorum = base.quorum;
    let mut source = "embedded test-pki".to_string();

    if let Some(lid) = &req.log_id {
        log_id = parse_trust_anchor_id(lid)?;
        source = "custom override".to_string();
    }
    if let Some(cid_str) = &req.cosigner_id {
        let cid = parse_trust_anchor_id(cid_str)?;
        let pk = if let Some(key_hex) = &req.cosigner_key_hex {
            let bytes = decode_hex(key_hex)
                .ok_or_else(|| "Invalid hex string for cosigner public key".to_string())?;
            extract_mldsa65_pub(&bytes)?
        } else {
            cosigners
                .first()
                .map(|c| c.public_key.clone())
                .ok_or("No default cosigner key available")?
        };
        cosigners = vec![TrustedCosigner {
            id: cid,
            public_key: pk,
        }];
        source = "custom override".to_string();
    } else if let Some(key_hex) = &req.cosigner_key_hex {
        let bytes = decode_hex(key_hex)
            .ok_or_else(|| "Invalid hex string for cosigner public key".to_string())?;
        let pk = extract_mldsa65_pub(&bytes)?;
        if let Some(first) = cosigners.first_mut() {
            first.public_key = pk;
        }
        source = "custom override".to_string();
    }
    if let Some(q) = req.quorum {
        quorum = q;
        source = "custom override".to_string();
    }

    let anchors = TrustAnchors::new(log_id, cosigners, quorum)
        .map_err(|e| format!("Invalid trust anchors: {e}"))?;
    let cosigner_ids: Vec<String> = anchors
        .cosigners
        .iter()
        .map(|c| c.id.to_oid_dotted())
        .collect();
    let desc = format!(
        "{source} (log={}, cosigners=[{}], quorum={})",
        anchors.log_id.to_oid_dotted(),
        cosigner_ids.join(", "),
        anchors.quorum
    );
    Ok((Some(anchors), desc))
}

fn split_http_response(raw: &[u8]) -> (String, i32, String, Vec<u8>) {
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head_bytes, body_raw) = match sep {
        Some(idx) => (&raw[..idx], &raw[idx + 4..]),
        None => (raw, &[][..]),
    };
    let head_text = String::from_utf8_lossy(head_bytes).into_owned();
    let mut lines = head_text.lines();
    let status_line = lines.next().unwrap_or("").trim().to_string();
    let http_status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(0);

    let mut is_chunked = false;
    let mut headers_clean = String::new();
    for line in lines {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            if !headers_clean.is_empty() {
                headers_clean.push('\n');
            }
            headers_clean.push_str(trimmed);
            if trimmed.to_ascii_lowercase().starts_with("transfer-encoding:")
                && trimmed.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body = if is_chunked {
        decode_chunked(body_raw).unwrap_or_else(|| body_raw.to_vec())
    } else {
        body_raw.to_vec()
    };

    (status_line, http_status, headers_clean, body)
}

fn decode_chunked(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = input.windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&input[..crlf]).ok()?.trim();
        let size_hex = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size {
            out.extend_from_slice(input);
            break;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size..];
        if input.starts_with(b"\r\n") {
            input = &input[2..];
        }
    }
    Some(out)
}

pub fn handle_fetch_request(raw_kv: &str) -> String {
    let started = Instant::now();
    let req = parse_request_kv(raw_kv);
    let (host, port, path) = match parse_target(&req.url) {
        Ok(v) => v,
        Err(e) => return error_json(&e, started.elapsed().as_millis()),
    };
    let (anchors, anchors_desc) = match resolve_anchors(&req) {
        Ok(v) => v,
        Err(e) => return error_json(&e, started.elapsed().as_millis()),
    };
    let sni_str = req.sni.clone().unwrap_or_else(|| host.clone());
    let server_name = if let Ok(ip) = sni_str.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        match ServerName::try_from(sni_str.clone()) {
            Ok(sn) => sn,
            Err(_) => {
                return error_json(
                    &format!("Invalid SNI / server name '{sni_str}'"),
                    started.elapsed().as_millis(),
                );
            }
        }
    };

    let inspect_only = anchors.is_none();
    let provider = rustls_rustcrypto::provider();
    let report = Arc::new(Mutex::new(CertReport::default()));
    let verifier = Arc::new(MtcServerCertVerifier {
        anchors,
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

    let addr_str = format!("{host}:{port}");
    let timeout = Duration::from_secs(req.timeout_secs);
    let sock_addr = match addr_str.to_socket_addrs() {
        Ok(mut iter) => match iter.next() {
            Some(a) => a,
            None => {
                return error_json(
                    &format!("DNS lookup returned no addresses for '{addr_str}'"),
                    started.elapsed().as_millis(),
                );
            }
        },
        Err(e) => {
            return error_json(
                &format!("DNS resolution failed for '{addr_str}': {e}"),
                started.elapsed().as_millis(),
            );
        }
    };

    let tcp = match TcpStream::connect_timeout(&sock_addr, timeout) {
        Ok(s) => s,
        Err(e) => {
            return error_json(
                &format!("TCP connect to {addr_str} failed: {e}"),
                started.elapsed().as_millis(),
            );
        }
    };
    tcp.set_read_timeout(Some(timeout)).ok();
    tcp.set_write_timeout(Some(timeout)).ok();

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

    let host_header = if port == 443 {
        sni_str.clone()
    } else {
        format!("{sni_str}:{port}")
    };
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
            Some(&format!("TLS handshake / request failed: {e}")),
            started.elapsed().as_millis(),
        );
    }

    let proto = tls.conn.protocol_version().map(|p| format!("{p:?}"));
    let cipher = tls
        .conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()));

    let mut raw_resp = Vec::new();
    match tls.read_to_end(&mut raw_resp) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw_resp.is_empty() => {}
        Err(e) => {
            if raw_resp.is_empty() {
                let rep = report.lock().unwrap();
                return build_result_json(
                    false,
                    &anchors_desc,
                    inspect_only,
                    &rep,
                    proto.as_deref(),
                    cipher.as_deref(),
                    None,
                    Some(&format!("TLS read failed: {e}")),
                    started.elapsed().as_millis(),
                );
            }
        }
    }

    let http_parsed = split_http_response(&raw_resp);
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
        started.elapsed().as_millis(),
    )
}

pub fn verify_bundled_sample_json() -> String {
    let started = Instant::now();
    let anchors = match load_embedded_anchors() {
        Ok(a) => a,
        Err(e) => return error_json(&e, started.elapsed().as_millis()),
    };
    let cosigner_ids: Vec<String> = anchors
        .cosigners
        .iter()
        .map(|c| c.id.to_oid_dotted())
        .collect();
    let anchors_desc = format!(
        "embedded test-pki (log={}, cosigners=[{}], quorum={})",
        anchors.log_id.to_oid_dotted(),
        cosigner_ids.join(", "),
        anchors.quorum
    );

    let mut rep = CertReport {
        raw_cert_der: Some(EMBEDDED_SAMPLE_MTC_DER.to_vec()),
        cert_chain_len: 1,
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
                    format!("Source: embedded test-pki/mtc.der ({} bytes)", EMBEDDED_SAMPLE_MTC_DER.len()),
                    b"Offline cryptographic verification of bundled test-pki/mtc.der succeeded!\n\nMerkle inclusion proof (RFC 9162) and ML-DSA-65 cosignature (FIPS 204) verified natively on this Android device.".to_vec(),
                )),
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
    push_kv_str(&mut out, "defaultLogId", "32473.100.0.1", true);
    push_kv_str(&mut out, "defaultCosignerId", "32473.1", true);
    push_kv_num(&mut out, "defaultQuorum", 1, true);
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
    push_kv_bool(&mut out, "mtcVerified", rep.verified.is_some(), true);
    push_kv_num(&mut out, "certChainLen", rep.cert_chain_len, true);
    push_kv_bool(&mut out, "tlsSigVerified", rep.tls_sig_verified, true);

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

    if let Some(insp) = &rep.inspected {
        out.push_str(",\"mtc\":{");
        push_kv_str(&mut out, "sigAlgOid", ID_ALG_MTC_PROOF_OID, false);
        push_kv_str(&mut out, "serialHex", &format!("0x{:016x}", insp.parsed.serial), true);
        push_kv_num(&mut out, "logNumber", insp.log_number, true);
        push_kv_num(&mut out, "index", insp.index, true);
        push_kv_str(&mut out, "issuer", &der::format_dn(&insp.parsed.issuer_der), true);
        push_kv_str(&mut out, "subject", &der::format_dn(&insp.parsed.subject_der), true);
        push_kv_str(&mut out, "validity", &der::format_validity(&insp.parsed.validity_der), true);
        push_kv_str(&mut out, "spkiAlgOid", &insp.spki_alg_oid, true);
        push_kv_str(&mut out, "spkiHash", &hex(&insp.spki_hash), true);
        push_kv_str(&mut out, "leafHash", &hex(&insp.leaf_hash), true);
        push_kv_num(&mut out, "subtreeStart", insp.parsed.proof.start, true);
        push_kv_num(&mut out, "subtreeEnd", insp.parsed.proof.end, true);
        push_kv_num(&mut out, "inclusionProofHashes", insp.inclusion_proof_hashes, true);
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
        assert!(json.contains("\"logNumber\":1"), "got: {json}");
        assert!(json.contains("\"index\":0"), "got: {json}");
        assert!(json.contains("\"verifiedCosigners\":1"), "got: {json}");
    }

    #[test]
    fn chunked_decoder_handles_simple_chunks() {
        let raw = b"5\r\nHello\r\n7\r\n, world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw).as_deref(), Some(&b"Hello, world"[..]));
    }
}
