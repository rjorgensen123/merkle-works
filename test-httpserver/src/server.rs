//! The tiny HTTPS server: TLS (rustls, aws-lc-rs provider like nettls) presenting the
//! standalone MTC from `mtc.rs`, serving one simple page.

// ┌────────────────────────────────────────────────────────────────────────────┐
// │  SETTINGS — change BIND_ADDR if you want another port (443 needs root).    │
// └────────────────────────────────────────────────────────────────────────────┘
/// Where the server listens. "0.0.0.0:18443" = all interfaces, port 18443.
pub const BIND_ADDR: &str = "0.0.0.0:18443"; // ← e.g. "0.0.0.0:443" for HTTPS

use std::sync::Arc;

use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::mtc;

const PAGE: &str = "<html><body><h1>merkle-works demo</h1><p>Served over TLS with a Merkle Tree Certificate (standalone MTC).</p></body></html>\n";

/// Serve one file from the repository's public `test-pki/` directory (anchors + sample
/// MTC — public by design, no private keys). Only plain file names are allowed.
fn serve_test_pki(name: &str) -> Option<(&'static str, Vec<u8>)> {
    let (ctype, file) = match name {
        "anchors.txt" => ("text/plain", "anchors.txt"),
        "cosigner-pub.der" => ("application/octet-stream", "cosigner-pub.der"),
        "mtc.der" => ("application/octet-stream", "mtc.der"),
        _ => return None,
    };
    if name.contains('/') || name.contains("..") {
        return None;
    }
    let bytes = std::fs::read(format!("{}/{file}", crate::mtc::test_pki_dir())).ok()?;
    Some((ctype, bytes))
}

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Share one PKI with the client through the demo-pki.bin file: reuse it if a previous
    // server run wrote it, otherwise issue a fresh one and write it.
    let pki = match mtc::load(&mtc::pki_file()) {
        Ok(pki) => {
            println!("reusing {} (trust anchors unchanged)", mtc::pki_file());
            pki
        }
        Err(_) => {
            let pki = mtc::issue();
            mtc::save(&pki, &mtc::pki_file())?;
            println!("issued a fresh demo PKI into {}", mtc::pki_file());
            pki
        }
    };
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_key_pkcs8));
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![pki.mtc_cert.clone()], key)?;
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind(BIND_ADDR).await?;
    println!(
        "serving https://{BIND_ADDR}/ (all interfaces) with a standalone MTC (leaf key P-256, cosigner ML-DSA-65)"
    );
    loop {
        let (stream, addr) = listener.accept().await?;
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let mut tls = match acceptor.accept(stream).await {
                Ok(t) => t,
                Err(e) => {
                    // The client rejected the certificate (e.g. it does not know
                    // id-alg-mtcProof) or the handshake failed: no MTC was accepted.
                    println!("handshake FAILED from {addr}: {e}");
                    return;
                }
            };
            // Drain the request headers, capped: an oversized header block gets a 431
            // and the connection is closed instead of buffering without bound.
            const MAX_HEADER_BYTES: usize = 16 * 1024;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let mut headers_done = false;
            loop {
                match tls.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            headers_done = true;
                            break;
                        }
                        if buf.len() > MAX_HEADER_BYTES {
                            break;
                        }
                    }
                }
            }
            if !headers_done {
                if buf.len() > MAX_HEADER_BYTES {
                    let resp = "HTTP/1.1 431 Request Header Fields Too Large\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.shutdown().await;
                    println!("rejected oversized headers from {addr} (> {MAX_HEADER_BYTES} bytes)");
                }
                return; // client went away mid-headers
            }
            let ua = String::from_utf8_lossy(&buf)
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("user-agent:"))
                .unwrap_or("user-agent: (none)")
                .trim()
                .to_string();
            let path = String::from_utf8_lossy(&buf)
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("/")
                .to_string();
            // Public trust anchors for clients (Android/Windows/Linux) to fetch:
            // GET /test-pki/anchors.txt, /test-pki/cosigner-pub.der, /test-pki/mtc.der
            let (status, ctype, body): (&str, &str, Vec<u8>) =
                if let Some(name) = path.strip_prefix("/test-pki/") {
                    match serve_test_pki(name) {
                        Some((ctype, bytes)) => ("200 OK", ctype, bytes),
                        None => ("404 Not Found", "text/plain", b"no such file\n".to_vec()),
                    }
                } else {
                    ("200 OK", "text/html", PAGE.as_bytes().to_vec())
                };
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(response.as_bytes()).await;
            let _ = tls.write_all(&body).await;
            let _ = tls.shutdown().await;
            println!("served {path} to {addr} [{ua}]");
        });
    }
}

#[cfg(test)]
mod tests {
    use super::serve_test_pki;

    #[test]
    fn test_pki_routes_serve_public_files_only() {
        assert!(serve_test_pki("anchors.txt").is_some());
        assert!(serve_test_pki("cosigner-pub.der").is_some());
        assert!(serve_test_pki("mtc.der").is_some());
        assert!(serve_test_pki("../demo-pki.bin").is_none());
        assert!(serve_test_pki("../../Cargo.toml").is_none());
        assert!(serve_test_pki("missing").is_none());
    }
}
