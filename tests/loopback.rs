// SPDX-License-Identifier: MIT OR Apache-2.0
//! Loopback demonstration, shipped with the crate: a real TLS server on 127.0.0.1 presenting
//! a standalone MTC built with this crate, and a real TLS client that verifies the MTC with
//! [`merkle_works::verify_standalone_mtc`] before it trusts the connection. Run with
//! `cargo test --test loopback`.
//!
//! TLS comes from `nettls` (dev-dependency, which re-exports `rustls` and installs the crypto
//! provider); the MTC comes entirely from this crate plus `krypto` for the keys.

#![allow(deprecated)] // krypto's P-256 helpers are deprecated in 0.10 but fine for a test leaf key

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use merkle_works::{
    Cosignature, CosignedSubtree, MerkleTree, MtcCertParams, MtcLogEntry, MtcLogEntryType,
    TbsCertificateLogEntry, TrustAnchorId, TrustAnchors, TrustedCosigner, build_standalone_cert,
    cosign::oid_name, sign_mldsa65, verify_standalone_mtc,
};
use nettls::rustls;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

// ── Minimal DER helpers (the crate itself takes raw TLVs) ────────────────────

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let mut len = content.len();
        let mut bytes = Vec::new();
        while len != 0 {
            bytes.push((len & 0xff) as u8);
            len >>= 8;
        }
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes.iter().rev());
    }
    out.extend_from_slice(content);
    out
}

fn oid_content(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|p| p.parse().unwrap()).collect();
    let mut out = Vec::new();
    let mut first = 40 * arcs[0] + arcs[1];
    let mut groups = vec![(first & 0x7f) as u8];
    first >>= 7;
    while first != 0 {
        groups.push((first & 0x7f) as u8);
        first >>= 7;
    }
    for (i, g) in groups.iter().rev().enumerate() {
        out.push(if i == groups.len() - 1 { *g } else { g | 0x80 });
    }
    for arc in &arcs[2..] {
        let mut v = *arc;
        let mut g = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v != 0 {
            g.push((v & 0x7f) as u8);
            v >>= 7;
        }
        for (i, b) in g.iter().rev().enumerate() {
            out.push(if i == g.len() - 1 { *b } else { b | 0x80 });
        }
    }
    out
}

fn dn(cn: &str) -> Vec<u8> {
    let mut attr = tlv(0x06, &oid_content("2.5.4.3"));
    attr.extend_from_slice(&tlv(0x0c, cn.as_bytes()));
    tlv(0x30, &tlv(0x31, &tlv(0x30, &attr)))
}

fn utc_time(unix: u64) -> Vec<u8> {
    let days = (unix / 86400) as i64;
    let secs = unix % 86400;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let text = format!(
        "{:02}{:02}{:02}{:02}{:02}{:02}Z",
        y % 100,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    );
    tlv(0x17, text.as_bytes())
}

fn validity(not_before: u64, not_after: u64) -> Vec<u8> {
    let mut c = utc_time(not_before);
    c.extend_from_slice(&utc_time(not_after));
    tlv(0x30, &c)
}

fn alg_p256() -> Vec<u8> {
    let mut c = tlv(0x06, &oid_content("1.2.840.10045.2.1"));
    c.extend_from_slice(&tlv(0x06, &oid_content("1.2.840.10045.3.1.7")));
    tlv(0x30, &c)
}

fn spki_p256(sec1_point: &[u8]) -> Vec<u8> {
    let mut key = vec![0x00];
    key.extend_from_slice(sec1_point);
    let mut c = alg_p256();
    c.extend_from_slice(&tlv(0x03, &key));
    tlv(0x30, &c)
}

/// Read one TLV from the front; returns (tag, content, rest).
fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = input[1];
    let (len, rest) = if first & 0x80 == 0 {
        (first as usize, &input[2..])
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | b as usize;
        }
        (len, &input[2 + n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// The first commonName (2.5.4.3) attribute value of a DER `Name`'s content octets.
fn extract_cn(name_content: &[u8]) -> Option<String> {
    let mut rest = name_content;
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

/// notBefore/notAfter of a DER `Validity`'s content octets, as unix seconds.
fn validity_times(validity_content: &[u8]) -> Option<(u64, u64)> {
    let (t1, c1, r) = read_tlv(validity_content)?;
    let (t2, c2, _) = read_tlv(r)?;
    Some((time_to_unix(t1, c1)?, time_to_unix(t2, c2)?))
}

fn time_to_unix(tag: u8, s: &[u8]) -> Option<u64> {
    let s = std::str::from_utf8(s).ok()?;
    let (y, rest) = match tag {
        0x17 if s.len() >= 13 && s.as_bytes()[12] == b'Z' => {
            let yy: u32 = s[..2].parse().ok()?;
            (
                (if yy < 50 { 2000 + yy } else { 1900 + yy }) as i64,
                &s[2..12],
            )
        }
        0x18 if s.len() >= 15 && s.as_bytes()[14] == b'Z' => {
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

/// (subject CN, notBefore, notAfter) of an X.509 certificate, parsed minimally.
fn cert_cn_and_validity(cert_der: &[u8]) -> Option<(String, u64, u64)> {
    let (tag, content, _) = read_tlv(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = read_tlv(content)?;
    if tag != 0x30 {
        return None;
    }
    let mut rest = tbs;
    if let Some((t, _, r)) = read_tlv(rest)
        && t == 0xa0
    {
        rest = r; // [0] version
    }
    let (_, _, r) = read_tlv(rest)?; // serial
    rest = r;
    let (_, _, r) = read_tlv(rest)?; // signature algorithm
    rest = r;
    let (_, _, r) = read_tlv(rest)?; // issuer
    rest = r;
    let (vtag, vcontent, r) = read_tlv(rest)?; // validity
    if vtag != 0x30 {
        return None;
    }
    let (nb, na) = validity_times(vcontent)?;
    let (stag, scontent, _) = read_tlv(r)?; // subject
    if stag != 0x30 {
        return None;
    }
    let cn = extract_cn(scontent)?;
    Some((cn, nb, na))
}

// ── The demo PKI, built entirely with merkle-works ────────────────────────────

struct DemoPki {
    mtc_cert: CertificateDer<'static>,
    leaf_key_pkcs8: Vec<u8>,
    anchors: TrustAnchors,
}

fn issue() -> DemoPki {
    let ca_id = TrustAnchorId::from_oid_dotted("32473.100").unwrap();
    let log_id = TrustAnchorId::from_oid_dotted(&format!("{}.0.1", ca_id.to_oid_dotted())).unwrap();
    // The CA cosigner's ID is the CA ID (draft §5.4); the issuer is the CA ID as a
    // distinguished name (draft §5.2.1, §6.2).
    let cosigner_id = ca_id.clone();
    let issuer = ca_id.to_name_der();

    let (leaf_key, leaf_pub) = krypto::sign::ecdsa_p256_keypair().unwrap();
    let (cosigner_key, cosigner_pub) = krypto::sign::mldsa65_keypair().unwrap();
    let leaf_key_pkcs8 = leaf_key.expose(|b| b.to_vec());
    let spki = spki_p256(&leaf_pub);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let entry_tbs = TbsCertificateLogEntry {
        version: Some(vec![0xa0, 0x03, 0x02, 0x01, 0x02]),
        issuer: issuer.clone(),
        validity: validity(now - 60, now + 86400),
        subject: dn("mtc.test"),
        subject_public_key_algorithm: alg_p256(),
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
        cosigner_name: oid_name(&cosigner_id),
        timestamp: 0, // zero inside an MTCProof (draft §6.2)
        log_origin: oid_name(&log_id),
        start: 0,
        end: n,
        subtree_hash,
    };
    let signature = sign_mldsa65(&cosigner_key, &subtree).unwrap();

    let params = MtcCertParams {
        log_number: 1,
        index,
        issuer_der: issuer,
        validity_der: validity(now - 60, now + 86400),
        subject_der: dn("mtc.test"),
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
        anchors,
    }
}

// ── The loopback test ────────────────────────────────────────────────────────

const PAGE: &[u8] = b"<html><body><h1>merkle-works</h1><p>Served over TLS with a standalone MTC.</p></body></html>\n";

/// A certificate verifier that accepts only a valid standalone MTC against the demo anchors.
#[derive(Debug)]
struct MtcVerifier {
    anchors: TrustAnchors,
}

impl rustls::client::danger::ServerCertVerifier for MtcVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let v = verify_standalone_mtc(end_entity.as_ref(), &self.anchors)
            .map_err(|e| rustls::Error::General(format!("MTC verification failed: {e}")))?;
        assert_eq!((v.log_number, v.index), (1, 0));
        // The MTC proves the log binding and cosigner quorum; the relying party still has
        // to bind the requested name and check the validity window (draft §7.2).
        let (cn, not_before, not_after) = cert_cn_and_validity(end_entity.as_ref())
            .ok_or_else(|| rustls::Error::General("MTC: cannot parse subject/validity".into()))?;
        let dns = match server_name {
            rustls::pki_types::ServerName::DnsName(d) => AsRef::<str>::as_ref(d),
            _ => {
                return Err(rustls::Error::General(
                    "MTC: only DNS names supported".into(),
                ));
            }
        };
        assert!(
            dns.eq_ignore_ascii_case(&cn),
            "name mismatch: requested {dns}, certificate CN is {cn}"
        );
        let now_secs = now.as_secs();
        assert!(
            (not_before..=not_after).contains(&now_secs),
            "certificate outside validity window [{not_before}, {not_after}], now {now_secs}"
        );
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 not offered".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

#[test]
fn mtc_over_tls_loopback() {
    nettls::install_crypto_provider();
    let pki = issue();

    // Server: one TLS connection on an ephemeral loopback port, presenting the MTC.
    let server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![pki.mtc_cert.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_key_pkcs8.clone())),
        )
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(Arc::new(server_config)).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let mut buf = [0u8; 1024];
        let _ = tls.read(&mut buf); // the request line
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            PAGE.len()
        );
        tls.write_all(response.as_bytes()).unwrap();
        tls.write_all(PAGE).unwrap();
        tls.conn.send_close_notify(); // so the client's read_to_end ends cleanly
        let _ = tls.flush();
    });

    // Client: verifies the server certificate as an MTC, then does one GET.
    let client_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(MtcVerifier {
            anchors: pki.anchors.clone(),
        }))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("mtc.test")
        .unwrap()
        .to_owned();
    let tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(client_config), name).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(b"GET / HTTP/1.1\r\nhost: mtc.test\r\nconnection: close\r\n\r\n")
        .unwrap();
    let mut response = Vec::new();
    tls.read_to_end(&mut response).unwrap();
    server.join().unwrap();

    let text = String::from_utf8_lossy(&response);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "response: {text}");
    assert!(
        text.ends_with(std::str::from_utf8(PAGE).unwrap()),
        "body: {text}"
    );
}

#[test]
fn tampered_mtc_is_rejected_by_the_verifier() {
    let pki = issue();
    let mut bad = pki.mtc_cert.as_ref().to_vec();
    let n = bad.len();
    bad[n - 1] ^= 0x01; // flip a bit inside the MTCProof cosignature
    assert!(verify_standalone_mtc(&bad, &pki.anchors).is_err());
}
