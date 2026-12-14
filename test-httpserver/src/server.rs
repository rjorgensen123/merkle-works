//! The tiny HTTPS server: TLS (rustls, aws-lc-rs provider like nettls) presenting the
//! standalone MTC from `mtc.rs`, serving one simple page.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::{derx, mtc};

const PAGE: &str = "<html><body><h1>merkle-works demo</h1><p>Served over TLS with a Merkle Tree Certificate (standalone MTC).</p></body></html>\n";

/// The most connections the server handles at a time. Further peers are not accepted until a
/// place is free; until then they wait in the kernel's accept queue.
const MAX_CONNECTIONS: usize = 256;

/// The time limit for one whole connection: TLS handshake, reading the request and sending
/// the response. A connection that runs out of time is closed.
const CONNECTION_TIME_LIMIT: Duration = Duration::from_secs(10);

/// The pause after a failed `accept` before the next one, so that a lasting error (for
/// example too many open files) does not spin the accept loop.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// The longest peer-supplied text, in characters after escaping, that goes into a log line.
const MAX_LOGGED_PEER_TEXT: usize = 200;

/// Appended to peer-supplied text that was cut at [`MAX_LOGGED_PEER_TEXT`].
const LOG_CUT_MARKER: &str = "...[cut]";

/// The public files of the demo PKI that the server publishes under `/test-pki/` for the
/// clients to fetch: the two trust anchor files and the sample certificate. They are public
/// by design and hold no private key. The server reads them once, before it listens, and
/// answers every request for them from memory, so a running server always has them.
struct PublishedFiles {
    /// `anchors.txt`: the log ID, the cosigner ID and the quorum.
    anchors_txt: Vec<u8>,
    /// `cosigner-pub.der`: the CA cosigner's public key.
    cosigner_pub_der: Vec<u8>,
    /// `mtc.der`: the sample certificate, when the directory holds one.
    sample_mtc_der: Option<Vec<u8>>,
}

impl PublishedFiles {
    /// Read the files from `dir`. The two trust anchor files must exist and must not be
    /// empty: the error names the file. The sample certificate is published when it is there.
    fn load(dir: &str) -> Result<Self, String> {
        let required = |file: &str| -> Result<Vec<u8>, String> {
            let path = format!("{dir}/{file}");
            let bytes = std::fs::read(&path).map_err(|e| {
                format!("cannot read {path}, which the server publishes as /test-pki/{file}: {e}")
            })?;
            if bytes.is_empty() {
                return Err(format!(
                    "{path}, which the server publishes as /test-pki/{file}, is empty"
                ));
            }
            Ok(bytes)
        };
        Ok(Self {
            anchors_txt: required(mtc::ANCHORS_FILE)?,
            cosigner_pub_der: required(mtc::COSIGNER_PUBLIC_KEY_FILE)?,
            sample_mtc_der: std::fs::read(format!("{dir}/{}", mtc::SAMPLE_CERTIFICATE_FILE))
                .ok()
                .filter(|bytes| !bytes.is_empty()),
        })
    }

    /// The content type and the bytes published as `/test-pki/<name>`, or nothing when no
    /// file is published under that name. Only these three plain names exist.
    fn get(&self, name: &str) -> Option<(&'static str, &[u8])> {
        match name {
            mtc::ANCHORS_FILE => Some(("text/plain", &self.anchors_txt)),
            mtc::COSIGNER_PUBLIC_KEY_FILE => {
                Some(("application/octet-stream", &self.cosigner_pub_der))
            }
            mtc::SAMPLE_CERTIFICATE_FILE => self
                .sample_mtc_der
                .as_deref()
                .map(|bytes| ("application/octet-stream", bytes)),
            _ => None,
        }
    }
}

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = mtc::load_config(&mtc::config_file())?;
    // The certificate and leaf key the issue command wrote to demo-pki.bin, if the certificate
    // is for the configured host name and verifies against the demo CA's public trust anchors
    // in test-pki/. The server holds no CA key and issues nothing itself.
    let pki = load_pki(&mtc::pki_file(), &config, &mtc::test_pki_dir())?;
    let acceptor = tls_acceptor(pki)?;
    // The trust anchor files the clients fetch: read before the server listens, so the server
    // does not start without them and has them for every request.
    let published = Arc::new(PublishedFiles::load(&mtc::test_pki_dir())?);
    let listen_addr = SocketAddr::new(config.address, config.port);
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("cannot listen on {listen_addr}: {e}"))?;
    let scope = if config.address.is_unspecified() {
        " (all interfaces)"
    } else {
        ""
    };
    println!(
        "serving https://{listen_addr}/{scope} with a standalone MTC (leaf key P-256, cosigner ML-DSA-65)"
    );
    println!(
        "publishing the trust anchors for clients to fetch: /test-pki/{} and /test-pki/{}",
        mtc::ANCHORS_FILE,
        mtc::COSIGNER_PUBLIC_KEY_FILE
    );
    serve(
        listener,
        acceptor,
        published,
        MAX_CONNECTIONS,
        CONNECTION_TIME_LIMIT,
    )
    .await?;
    Ok(())
}

/// Load the demo PKI from `path` and check its certificate: that it is for the configured host
/// name, and that it verifies against the demo CA's public trust anchors in `anchors_dir`. The
/// server issues nothing: a file that does not exist is an error that says how to issue one.
/// Any other load failure, a certificate for another name, and a certificate that does not
/// verify, is an error, and the file is left untouched.
fn load_pki(
    path: &str,
    config: &mtc::ServerConfig,
    anchors_dir: &str,
) -> Result<mtc::DemoPki, Box<dyn std::error::Error>> {
    match mtc::load(path) {
        Ok(pki) => {
            check_certificate_name(pki.mtc_cert.as_ref(), &config.hostname, path)?;
            let anchors = mtc::load_public_anchors(anchors_dir)?;
            check_certificate_issuer(pki.mtc_cert.as_ref(), &anchors, path, anchors_dir)?;
            println!("reusing {path} (trust anchors unchanged)");
            Ok(pki)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(format!(
            "{path} does not exist; run ./demo-server.sh from the repository root, or run the \
             issue command, to issue a certificate"
        )
        .into()),
        Err(e) => Err(format!("cannot load the demo PKI from {path}: {e}").into()),
    }
}

/// Check the certificate in the PKI file `path` as the server does at start, for the `check`
/// command. `Ok(None)`: it is for the configured host name and verifies against the public
/// trust anchors in `anchors_dir`. `Ok(Some(reason))`: it loads, but is for another host name
/// or is not issued by the CA whose trust anchors are in `anchors_dir`; a new certificate from
/// the demo CA fixes that. Any other failure, a file that cannot be read included, is an
/// error.
pub fn check_pki(
    path: &str,
    config: &mtc::ServerConfig,
    anchors_dir: &str,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let pki = mtc::load(path).map_err(|e| format!("cannot load the demo PKI from {path}: {e}"))?;
    let cert = pki.mtc_cert.as_ref();
    let (cn, _, _) = derx::cert_cn_and_validity(cert)
        .ok_or_else(|| format!("cannot read the subject CN of the certificate in {path}"))?;
    if !cn.eq_ignore_ascii_case(&config.hostname) {
        return Ok(Some(format!(
            "it is issued for '{}', and the host name in {} is '{}'",
            cn.escape_debug(),
            mtc::CONFIG_FILE,
            config.hostname.escape_debug()
        )));
    }
    let anchors = mtc::load_public_anchors(anchors_dir)?;
    if let Err(e) = merkle_works::verify_standalone_mtc(cert, &anchors) {
        return Ok(Some(format!(
            "it is not issued by the demo CA whose trust anchors are in {anchors_dir} ({e})"
        )));
    }
    Ok(None)
}

/// Check that the subject CN of `cert_der`, the certificate in the PKI file `pki_path`, equals
/// the configured `hostname`, ASCII case-insensitive. The error gives both names and how to
/// issue a new certificate.
fn check_certificate_name(cert_der: &[u8], hostname: &str, pki_path: &str) -> Result<(), String> {
    let (cn, _, _) = derx::cert_cn_and_validity(cert_der)
        .ok_or_else(|| format!("cannot read the subject CN of the certificate in {pki_path}"))?;
    if cn.eq_ignore_ascii_case(hostname) {
        return Ok(());
    }
    Err(format!(
        "the certificate in {pki_path} is issued for '{}', but the host name in {} is '{}'; \
         to issue a new certificate from the same CA, delete {pki_path} and run \
         ./demo-server.sh again from the repository root, or run the issue command",
        cn.escape_debug(),
        mtc::CONFIG_FILE,
        hostname.escape_debug()
    ))
}

/// Check that `cert_der`, the certificate in the PKI file `pki_path`, verifies as a standalone
/// MTC against `anchors`, the demo CA's public trust anchors in `anchors_dir`. The error names
/// the file and says how to issue a new certificate.
fn check_certificate_issuer(
    cert_der: &[u8],
    anchors: &merkle_works::TrustAnchors,
    pki_path: &str,
    anchors_dir: &str,
) -> Result<(), String> {
    merkle_works::verify_standalone_mtc(cert_der, anchors)
        .map(drop)
        .map_err(|e| {
            format!(
                "the certificate in {pki_path} is not issued by the demo CA whose trust anchors \
                 are in {anchors_dir} ({e}); to issue a new certificate from that CA, delete \
                 {pki_path} and run ./demo-server.sh again from the repository root, or run \
                 the issue command"
            )
        })
}

/// Build the TLS 1.3 acceptor that presents the PKI's MTC with its leaf key.
fn tls_acceptor(pki: mtc::DemoPki) -> Result<TlsAcceptor, rustls::Error> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_key_pkcs8));
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![pki.mtc_cert], key)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Accept connections on `listener` and serve each one in its own task: at most
/// `max_connections` at a time, each within `connection_time_limit`. A failed `accept` is
/// logged and retried after [`ACCEPT_ERROR_PAUSE`]. Returns only on an error.
async fn serve(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    published: Arc<PublishedFiles>,
    max_connections: usize,
    connection_time_limit: Duration,
) -> std::io::Result<()> {
    if max_connections == 0 || max_connections > Semaphore::MAX_PERMITS {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "max_connections must be between 1 and {}, got {max_connections}",
                Semaphore::MAX_PERMITS
            ),
        ));
    }
    if connection_time_limit.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "connection_time_limit must be greater than zero",
        ));
    }
    let places = Arc::new(Semaphore::new(max_connections));
    loop {
        // Take a place before accepting, so peers beyond the limit wait in the kernel's queue.
        let place = Arc::clone(&places).acquire_owned().await.map_err(|e| {
            std::io::Error::other(format!("waiting for a free connection place failed: {e}"))
        })?;
        let (stream, addr) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                println!("accept failed: {e} (next attempt in {ACCEPT_ERROR_PAUSE:?})");
                tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let published = Arc::clone(&published);
        tokio::spawn(async move {
            let _place = place;
            let connection = handle_connection(acceptor, published, stream, addr);
            if tokio::time::timeout(connection_time_limit, connection)
                .await
                .is_err()
            {
                println!(
                    "closed connection from {addr}: time limit of {connection_time_limit:?} reached"
                );
            }
        });
    }
}

/// Serve one connection: TLS handshake, read the request headers, send the response.
async fn handle_connection(
    acceptor: TlsAcceptor,
    published: Arc<PublishedFiles>,
    stream: TcpStream,
    addr: SocketAddr,
) {
    let mut tls = match acceptor.accept(stream).await {
        Ok(t) => t,
        Err(e) => {
            // The client rejected the certificate (e.g. it does not know
            // id-alg-mtcProof) or the handshake failed: no MTC was accepted.
            println!(
                "handshake FAILED from {addr}: {}",
                escape_for_log(&e.to_string())
            );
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
    // The published trust anchor files, which the clients fetch: GET /test-pki/anchors.txt
    // and /test-pki/cosigner-pub.der; and the sample certificate, /test-pki/mtc.der.
    let (status, ctype, body): (&str, &str, Vec<u8>) =
        if let Some(name) = path.strip_prefix("/test-pki/") {
            match published.get(name) {
                Some((ctype, bytes)) => ("200 OK", ctype, bytes.to_vec()),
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
    println!(
        "served {} to {addr} [{}]",
        escape_for_log(&path),
        escape_for_log(&ua)
    );
}

/// Make peer-supplied text safe for one log line. Every character outside printable ASCII
/// (0x20-0x7E) becomes `\u{<hex>}` and the backslash becomes `\\`, so the text cannot carry
/// line breaks or terminal escapes. A result longer than [`MAX_LOGGED_PEER_TEXT`] characters
/// is cut there, never inside an escape, and ends with [`LOG_CUT_MARKER`].
fn escape_for_log(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        let piece = match c {
            '\\' => "\\\\".to_string(),
            ' '..='~' => c.to_string(),
            _ => format!("\\u{{{:x}}}", u32::from(c)),
        };
        // `out` holds only ASCII, so its length in bytes is its length in characters.
        if out.len() + piece.len() > MAX_LOGGED_PEER_TEXT {
            out.push_str(LOG_CUT_MARKER);
            break;
        }
        out.push_str(&piece);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::{
        LOG_CUT_MARKER, MAX_LOGGED_PEER_TEXT, PublishedFiles, check_certificate_issuer,
        check_certificate_name, check_pki, escape_for_log, load_pki, serve, tls_acceptor,
    };
    use crate::mtc;
    use std::sync::Arc;

    /// The trust anchor directory the tests name; nothing is read from it.
    const ANCHORS_DIR: &str = "example/test-pki";

    /// A configuration for the tests that need one; nothing listens on its address and port.
    fn test_config() -> mtc::ServerConfig {
        mtc::ServerConfig {
            hostname: "mtc.test".to_string(),
            address: "127.0.0.1".parse().unwrap(),
            port: 18443,
            validity_hours: 24,
        }
    }

    /// Published files for the tests, built in memory.
    fn test_published(sample: bool) -> PublishedFiles {
        PublishedFiles {
            anchors_txt: b"log_id = 81fd59640001\n".to_vec(),
            cosigner_pub_der: vec![0x30, 0x00],
            sample_mtc_der: sample.then(|| vec![0x30, 0x03, 0x02, 0x01, 0x00]),
        }
    }

    #[test]
    fn the_two_trust_anchor_files_are_published_and_nothing_else_is() {
        let published = test_published(true);
        assert_eq!(
            published.get("anchors.txt"),
            Some(("text/plain", &b"log_id = 81fd59640001\n"[..]))
        );
        assert_eq!(
            published.get("cosigner-pub.der"),
            Some(("application/octet-stream", &[0x30, 0x00][..]))
        );
        assert!(published.get("mtc.der").is_some());
        assert!(published.get("../demo-pki.bin").is_none());
        assert!(published.get("../../Cargo.toml").is_none());
        assert!(published.get("missing").is_none());
        // Without a sample certificate the two trust anchor files are still published.
        let published = test_published(false);
        assert!(published.get("anchors.txt").is_some());
        assert!(published.get("cosigner-pub.der").is_some());
        assert!(published.get("mtc.der").is_none());
    }

    #[test]
    fn the_server_does_not_start_without_a_trust_anchor_file_to_publish() {
        let dir = mtc::scratch_dir("published-files");
        let dir_text = dir.to_str().unwrap();
        let anchors = dir.join("anchors.txt");
        let key = dir.join("cosigner-pub.der");

        // Neither file: the error names the first one and the path it is published under.
        let Err(err) = PublishedFiles::load(dir_text) else {
            panic!("a directory without the files must be an error");
        };
        assert!(err.contains("anchors.txt"), "got: {err}");
        assert!(err.contains("/test-pki/anchors.txt"), "got: {err}");

        // The first file alone: the error names the second.
        std::fs::write(&anchors, b"log_id = 81fd59640001\n").unwrap();
        let Err(err) = PublishedFiles::load(dir_text) else {
            panic!("a directory without cosigner-pub.der must be an error");
        };
        assert!(err.contains("/test-pki/cosigner-pub.der"), "got: {err}");

        // An empty file is refused too.
        std::fs::write(&key, b"").unwrap();
        let Err(err) = PublishedFiles::load(dir_text) else {
            panic!("an empty cosigner-pub.der must be an error");
        };
        assert!(err.contains("is empty"), "got: {err}");

        // Both files with content: loaded, and published as they are, without a sample.
        std::fs::write(&key, [0x30, 0x00]).unwrap();
        let published = PublishedFiles::load(dir_text).expect("both files are there");
        assert_eq!(
            published.get("anchors.txt").map(|(_, bytes)| bytes),
            Some(&b"log_id = 81fd59640001\n"[..])
        );
        assert_eq!(
            published.get("cosigner-pub.der").map(|(_, bytes)| bytes),
            Some(&[0x30, 0x00][..])
        );
        assert!(published.get("mtc.der").is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn silent_connection_is_closed_when_the_time_limit_runs_out() {
        let limit = Duration::from_millis(300);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor =
            tls_acceptor(mtc::issue_with_new_ca("mtc.test", 24).expect("issue the demo PKI"))
                .unwrap();
        let server = tokio::spawn(serve(
            listener,
            acceptor,
            Arc::new(test_published(true)),
            4,
            limit,
        ));

        let started = Instant::now();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(30), client.read(&mut byte))
            .await
            .expect("the server must close a silent connection when its time limit runs out");
        assert!(
            matches!(&read, Ok(0))
                || matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "expected the connection to be closed, got {read:?}"
        );
        assert!(started.elapsed() >= limit);
        server.abort();
    }

    #[tokio::test]
    async fn second_connection_waits_until_the_first_has_ended() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor =
            tls_acceptor(mtc::issue_with_new_ca("mtc.test", 24).expect("issue the demo PKI"))
                .unwrap();
        let server = tokio::spawn(serve(
            listener,
            acceptor,
            Arc::new(test_published(true)),
            1,
            Duration::from_secs(60),
        ));

        // The first connection takes the only place and holds it by sending nothing.
        let first = TcpStream::connect(addr).await.unwrap();
        // The second sends bytes that are not TLS: once served, the server refuses the
        // handshake and closes the connection, which ends the read below.
        let mut second = TcpStream::connect(addr).await.unwrap();
        second.write_all(b"not a TLS record\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 64];
        let while_first_open =
            tokio::time::timeout(Duration::from_secs(1), second.read(&mut buf)).await;
        assert!(
            while_first_open.is_err(),
            "the second connection must not be served while the first is open"
        );

        drop(first);
        let after_first_closed =
            tokio::time::timeout(Duration::from_secs(30), second.read(&mut buf)).await;
        assert!(
            after_first_closed.is_ok(),
            "the second connection must be served once the first has ended"
        );
        server.abort();
    }

    #[test]
    fn damaged_pki_file_is_an_error_and_left_unchanged() {
        let dir = mtc::scratch_dir("damaged-pki");
        let path_buf = dir.join(mtc::PKI_FILE);
        let path = path_buf.to_str().expect("scratch path is UTF-8");
        // A length prefix of 16 followed by only 7 bytes: a truncated file.
        let damaged = b"\x10\x00\x00\x00damaged".to_vec();
        std::fs::write(path, &damaged).unwrap();

        let Err(err) = load_pki(path, &test_config(), ANCHORS_DIR) else {
            panic!("a damaged PKI file must be an error");
        };
        assert!(
            err.to_string().contains(path),
            "error must name the file: {err}"
        );
        assert_eq!(std::fs::read(path).unwrap(), damaged);

        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn missing_pki_file_is_an_error_and_nothing_is_issued() {
        let dir = mtc::scratch_dir("missing-pki");
        let path_buf = dir.join(mtc::PKI_FILE);
        let path = path_buf.to_str().expect("scratch path is UTF-8");

        let Err(err) = load_pki(path, &test_config(), ANCHORS_DIR) else {
            panic!("a missing PKI file must be an error");
        };
        let err = err.to_string();
        assert!(err.contains(path), "error must name the file: {err}");
        assert!(err.contains("./demo-server.sh"), "{err}");
        assert!(err.contains("the issue command"), "{err}");
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "the server must not write a PKI file"
        );

        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn certificate_for_the_configured_name_is_accepted() {
        let pki = mtc::issue_with_new_ca("mtc.test", 24).expect("issue the demo PKI");
        assert_eq!(
            check_certificate_name(pki.mtc_cert.as_ref(), "mtc.test", "example/demo-pki.bin"),
            Ok(())
        );
    }

    #[test]
    fn certificate_name_is_compared_without_letter_case() {
        let pki = mtc::issue_with_new_ca("mtc.test", 24).expect("issue the demo PKI");
        assert_eq!(
            check_certificate_name(pki.mtc_cert.as_ref(), "MTC.Test", "example/demo-pki.bin"),
            Ok(())
        );
    }

    #[test]
    fn certificate_for_another_name_is_an_error_that_gives_both_names() {
        let pki = mtc::issue_with_new_ca("mtc.test", 24).expect("issue the demo PKI");
        let err = check_certificate_name(
            pki.mtc_cert.as_ref(),
            "example.test",
            "example/demo-pki.bin",
        )
        .expect_err("a certificate for another name must be refused");
        assert!(err.contains("example/demo-pki.bin"), "{err}");
        assert!(err.contains("'mtc.test'"), "{err}");
        assert!(err.contains("'example.test'"), "{err}");
        assert!(err.contains("./demo-server.sh"), "{err}");
    }

    #[test]
    fn check_tells_a_fitting_certificate_from_one_a_new_certificate_fixes() {
        let dir = mtc::scratch_dir("check-pki");
        let anchors_dir = dir.join("test-pki");
        let anchors_dir = anchors_dir.to_str().unwrap();
        let path_buf = dir.join(mtc::PKI_FILE);
        let path = path_buf.to_str().unwrap();
        let mut ca = mtc::DemoCa::create().expect("create a CA");
        let issued = ca.issue("mtc.test", 24).expect("issue a certificate");
        mtc::save(&issued.pki, path).unwrap();
        mtc::write_public(&issued.pki, anchors_dir).unwrap();

        // The certificate and the public trust anchors come from the same CA.
        assert!(
            check_pki(path, &test_config(), anchors_dir)
                .unwrap()
                .is_none()
        );

        // Another host name in the configuration.
        let mut other_name = test_config();
        other_name.hostname = "other.test".to_string();
        let reason = check_pki(path, &other_name, anchors_dir)
            .unwrap()
            .expect("a certificate for another name does not fit");
        assert!(
            reason.contains("'mtc.test'") && reason.contains("'other.test'"),
            "{reason}"
        );

        // The public trust anchors are another CA's.
        let mut other_ca = mtc::DemoCa::create().expect("create a CA");
        let other = other_ca.issue("mtc.test", 24).expect("issue a certificate");
        mtc::write_public(&other.pki, anchors_dir).unwrap();
        let reason = check_pki(path, &test_config(), anchors_dir)
            .unwrap()
            .expect("a certificate from another CA does not fit");
        assert!(reason.contains("is not issued by the demo CA"), "{reason}");

        // A file that cannot be read is an error, not a reason to issue.
        std::fs::write(path, b"not a demo PKI").unwrap();
        assert!(check_pki(path, &test_config(), anchors_dir).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn certificate_from_the_demo_ca_is_accepted() {
        let mut ca = mtc::DemoCa::create().expect("create a CA");
        let issued = ca.issue("mtc.test", 24).expect("issue a certificate");
        let anchors = ca.anchors().expect("the CA's trust anchors");
        assert_eq!(
            check_certificate_issuer(
                issued.pki.mtc_cert.as_ref(),
                &anchors,
                "example/demo-pki.bin",
                ANCHORS_DIR
            ),
            Ok(())
        );
    }

    #[test]
    fn certificate_from_another_ca_is_an_error_that_says_how_to_issue_a_new_one() {
        let mut earlier_ca = mtc::DemoCa::create().expect("create a CA");
        let issued = earlier_ca
            .issue("mtc.test", 24)
            .expect("issue a certificate");
        let demo_ca = mtc::DemoCa::create().expect("create a CA");
        let anchors = demo_ca.anchors().expect("the CA's trust anchors");
        let err = check_certificate_issuer(
            issued.pki.mtc_cert.as_ref(),
            &anchors,
            "example/demo-pki.bin",
            ANCHORS_DIR,
        )
        .expect_err("a certificate from another CA must be refused");
        assert!(err.contains("example/demo-pki.bin"), "{err}");
        assert!(
            err.contains(&format!(
                "is not issued by the demo CA whose trust anchors are in {ANCHORS_DIR}"
            )),
            "{err}"
        );
        assert!(err.contains("./demo-server.sh"), "{err}");
        assert!(err.contains("the issue command"), "{err}");
    }

    #[test]
    fn peer_text_is_escaped_for_the_log() {
        assert_eq!(escape_for_log("\u{1b}[31mred"), "\\u{1b}[31mred");
        assert_eq!(escape_for_log("a\rb"), "a\\u{d}b");
        assert_eq!(escape_for_log("a\u{2028}b"), "a\\u{2028}b");
        assert_eq!(escape_for_log("a\\b"), "a\\\\b");
    }

    #[test]
    fn long_peer_text_is_cut_with_a_marker() {
        let at_limit = "a".repeat(MAX_LOGGED_PEER_TEXT);
        assert_eq!(escape_for_log(&at_limit), at_limit);
        let over_limit = "a".repeat(MAX_LOGGED_PEER_TEXT + 1);
        assert_eq!(
            escape_for_log(&over_limit),
            format!("{at_limit}{LOG_CUT_MARKER}")
        );
        // An escape that does not fit is left out whole.
        let escape_at_limit = format!("{}\u{1b}", "a".repeat(MAX_LOGGED_PEER_TEXT - 1));
        assert_eq!(
            escape_for_log(&escape_at_limit),
            format!("{}{LOG_CUT_MARKER}", "a".repeat(MAX_LOGGED_PEER_TEXT - 1))
        );
    }
}
