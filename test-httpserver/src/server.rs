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

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Share one PKI with the client through the demo-pki.bin file: reuse it if a previous
    // server run wrote it, otherwise issue a fresh one and write it.
    let pki = match mtc::load(mtc::PKI_FILE) {
        Ok(pki) => {
            println!("reusing {} (trust anchors unchanged)", mtc::PKI_FILE);
            pki
        }
        Err(_) => {
            let pki = mtc::issue();
            mtc::save(&pki, mtc::PKI_FILE)?;
            println!("issued a fresh demo PKI into {}", mtc::PKI_FILE);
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
            // drain the request headers
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                match tls.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
            let ua = String::from_utf8_lossy(&buf)
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("user-agent:"))
                .unwrap_or("user-agent: (none)")
                .trim()
                .to_string();
            let body = PAGE.as_bytes();
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(response.as_bytes()).await;
            let _ = tls.write_all(body).await;
            let _ = tls.shutdown().await;
            println!("served one page to {addr} [{ua}]");
        });
    }
}
