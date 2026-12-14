// SPDX-License-Identifier: MIT OR Apache-2.0
//! mtc-linux-client — Linux test client for Merkle Tree Certificates, built on the
//! mtc-works crate itself (same logic as the windows-client, but links the real crate).
//!
//! The client is run with the host alone, `mtc-linux-client <host[:port][/path]>` (default
//! port 443), and follows the flow of `spec/SPEC.md` section 6.1:
//! 1. Without `--anchors-dir`, it fetches the two files the server publishes,
//!    `/test-pki/anchors.txt` and `/test-pki/cosigner-pub.der` (allowlisted), and verifies
//!    the server's certificate as an MTC with them. When the server cannot be reached (DNS
//!    resolution, the time limit or the TCP connect), the run stops with that error.
//! 2. If it cannot fetch them, or they are not valid trust anchors, it verifies the
//!    certificate as an ordinary MTC, with the trust anchors the client has itself: those in
//!    `--anchors-dir`, otherwise those built into the binary from the repository's
//!    `test-pki/` at build time.
//! 3. If the certificate is not an MTC (id-alg-mtcProof), it takes it to be an X.509
//!    certificate and verifies it as one against the system root store, as `x509` does
//!    (chain, server name, validity time), and shows the X.509 view.
//!
//! An MTC is verified with the crate (revoked serial ranges, issuer is the CA ID, inclusion
//! proof, the CA cosigner's signature and the cosigner quorum), with the subject CN against
//! the SNI name and the validity window.
//!
//! A mode word as the first argument restricts the same client to one behaviour:
//! - `demo`  — steps 1 and 2 only: a certificate that is not an MTC is rejected. The host
//!   defaults to the demo server, `127.0.0.1:18443`.
//! - `mtc`   — the same as the host alone.
//! - `x509`  — step 3 only: HTTPS GET verified against the system root store, printing the
//!   certificate chain.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use merkle_works::{
    MAX_SUBTREE_INDEX, MtcError, ParsedMtc, TrustAnchorId, TrustAnchors, TrustedCosigner,
    VerifiedMtc,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    StreamOwned,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const EMBEDDED_ANCHORS_TXT: &str = include_str!("../../test-pki/anchors.txt");
const EMBEDDED_COSIGNER_PUB_DER: &[u8] = include_bytes!("../../test-pki/cosigner-pub.der");
#[cfg(test)]
const EMBEDDED_MTC_DER: &[u8] = include_bytes!("../../test-pki/mtc.der");
const BOOTSTRAP_ANCHORS_PATH: &str = "/test-pki/anchors.txt";
const BOOTSTRAP_COSIGNER_PUB_PATH: &str = "/test-pki/cosigner-pub.der";
const MAX_BODY_BYTES: usize = 64 * 1024;
const MLDSA65_PUBKEY_LEN: usize = 1952;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Demo,
    Mtc,
    X509,
}

struct Args {
    mode: Mode,
    target: Option<String>,
    sni: Option<String>,
    path: Option<String>,
    anchors_dir: Option<PathBuf>,
    timeout_secs: u64,
    no_name_check: bool,
    no_time_check: bool,
}

fn print_usage() {
    eprintln!(
        "mtc-linux-client {VERSION} — MTC test client (built on mtc-works)\n\
         \n\
         USAGE:\n\
         \x20 mtc-linux-client <host[:port][/path]>           [options]\n\
         \x20 mtc-linux-client demo  [host[:port][/path]] [options]\n\
         \x20 mtc-linux-client mtc   <host[:port][/path]>     [options]\n\
         \x20 mtc-linux-client x509  <host[:port][/path]>     [options]\n\
         \n\
         The host may also be given as a URL: https://host[:port][/path].\n\
         With the host alone (default port 443), the client follows the flow of\n\
         spec/SPEC.md section 6.1:\n\
         \x20 1. It fetches the two files the server publishes (see TRUST ANCHORS) and\n\
         \x20    verifies the server's certificate as an MTC with them. When the server\n\
         \x20    cannot be reached, the run stops with that error.\n\
         \x20 2. If it cannot fetch them, or they are not valid trust anchors, it verifies\n\
         \x20    the certificate as an ordinary MTC, with the trust anchors the client has\n\
         \x20    itself.\n\
         \x20 3. If the certificate is not an MTC, it takes it to be an X.509 certificate\n\
         \x20    and verifies it as one, against the system roots, and shows the x509 view.\n\
         An MTC is verified with its proof and cosignatures, the subject CN vs SNI, and\n\
         the validity window.\n\
         \n\
         MODES (a mode word as the first argument restricts the client to one behaviour):\n\
         \x20 demo   steps 1 and 2 only: a certificate that is not an MTC is rejected.\n\
         \x20        Default target: 127.0.0.1:18443 (the demo server); the demo\n\
         \x20        certificate is issued for the host name in the server's server.conf\n\
         \x20        ('mtc.test' in its example file); pass it with --sni.\n\
         \x20 mtc    the same as the host alone.\n\
         \x20 x509   step 3 only: plain certificate, HTTPS GET verified against the system\n\
         \x20        roots, prints the certificate chain.\n\
         \n\
         TRUST ANCHORS (host alone, demo, mtc):\n\
         \x20 a copy of the server's test-pki/ given with --anchors-dir DIR; otherwise\n\
         \x20 /test-pki/anchors.txt and /test-pki/cosigner-pub.der fetched from the\n\
         \x20 server, over TLS whose peer certificate is not verified for this fetch; a\n\
         \x20 server that cannot be reached (DNS, time limit, TCP connect) stops the run.\n\
         \x20 When a fetch fails, or the fetched files do not make valid trust anchors\n\
         \x20 (a line says so): the anchors built into this binary from the test-pki/ of\n\
         \x20 the checkout it was built in, so a client built from the same checkout as\n\
         \x20 the demo server, after the server's first issue, verifies that server.\n\
         \n\
         OPTIONS:\n\
         \x20 --sni NAME                SNI / Host header override\n\
         \x20 --path PATH               HTTP path (default /)\n\
         \x20 --anchors-dir DIR         load anchors.txt + cosigner-pub.der from DIR\n\
         \x20 --timeout N               time limit per request in seconds (default 15)\n\
         \x20 --insecure-no-name-check  skip the CN vs SNI check (MTC modes)\n\
         \x20 --insecure-no-time-check  skip the validity-window check (MTC modes)\n\
         \x20 -h, --help                this text"
    );
}

/// The arguments after the program name. Without a mode word the client runs as `mtc` does.
fn parse_args(argv: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut target = None;
    let mut args = Args {
        mode: Mode::Demo,
        target: None,
        sni: None,
        path: None,
        anchors_dir: None,
        timeout_secs: 15,
        no_name_check: false,
        no_time_check: false,
    };
    let mut it = argv.into_iter().peekable();
    // A mode word is taken only as the first argument.
    let mode = match it.peek().map(String::as_str) {
        Some("demo") => Some(Mode::Demo),
        Some("mtc") => Some(Mode::Mtc),
        Some("x509") => Some(Mode::X509),
        _ => None,
    };
    if mode.is_some() {
        it.next();
    }
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return Err("help".to_string()),
            "--sni" => args.sni = Some(it.next().ok_or("--sni needs a value")?),
            "--path" => args.path = Some(it.next().ok_or("--path needs a value")?),
            "--anchors-dir" => {
                args.anchors_dir = Some(PathBuf::from(
                    it.next().ok_or("--anchors-dir needs a value")?,
                ))
            }
            "--timeout" => {
                args.timeout_secs = it
                    .next()
                    .ok_or("--timeout needs a value")?
                    .parse()
                    .map_err(|_| "--timeout needs a number".to_string())?
            }
            "--insecure-no-name-check" => args.no_name_check = true,
            "--insecure-no-time-check" => args.no_time_check = true,
            _ if a.starts_with("--") => return Err(format!("unknown option '{a}'")),
            _ if target.is_none() => target = Some(a),
            _ => return Err(format!("unexpected argument '{a}'")),
        }
    }
    args.mode = mode.unwrap_or(Mode::Mtc);
    args.target = Some(match target {
        Some(t) => t,
        None if args.mode == Mode::Demo => "127.0.0.1:18443".to_string(),
        None => {
            return Err(
                "missing target host[:port] (demo defaults to 127.0.0.1:18443)".to_string(),
            );
        }
    });
    Ok(args)
}

/// The host, port and path of a target given as `host[:port][/path]` or as a URL with
/// `https://` or `http://` before it, as windows-client takes it.
fn parse_target(raw: &str, default_port: u16) -> Result<(String, u16, String), String> {
    let stripped = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    let (hp, path) = match stripped.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")),
        None => (stripped, "/".to_string()),
    };
    let (host, port) = match hp.split_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| format!("bad port in '{raw}'"))?,
        ),
        None => (hp.to_string(), default_port),
    };
    if host.is_empty() {
        return Err("empty host".to_string());
    }
    Ok((host, port, path))
}

fn server_name_of(sni: &str) -> Result<ServerName<'static>, String> {
    if let Ok(ip) = sni.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(sni.to_string()).map_err(|_| format!("invalid server name '{sni}'"))
}

// ── Minimal DER reader (read-only, for the small extractions below) ──────────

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

// ── Trust anchors ────────────────────────────────────────────────────────────

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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

fn parse_anchor_id(s: &str) -> Result<TrustAnchorId, String> {
    if let Some(bytes) = decode_hex(s) {
        return TrustAnchorId::from_binary(&bytes).map_err(|e| format!("bad hex anchor id: {e}"));
    }
    TrustAnchorId::from_oid_dotted(s).map_err(|e| format!("bad dotted anchor id: {e}"))
}

/// Parse an anchors.txt (log_id, cosigner_id, quorum; comments with #).
fn parse_anchors_txt(text: &str) -> Result<(TrustAnchorId, TrustAnchorId, usize), String> {
    let mut log_id = None;
    let mut cosigner_id = None;
    let mut quorum = None;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| format!("bad line: '{}'", escape_remote_text(line, false)))?;
        match k.trim() {
            "log_id" => log_id = Some(parse_anchor_id(v.trim())?),
            "cosigner_id" => cosigner_id = Some(parse_anchor_id(v.trim())?),
            "quorum" => quorum = Some(v.trim().parse::<usize>().map_err(|_| "bad quorum")?),
            _ => {} // cosigner_public_key, sample_certificate: file names, read separately
        }
    }
    Ok((
        log_id.ok_or("no log_id")?,
        cosigner_id.ok_or("no cosigner_id")?,
        quorum.ok_or("no quorum")?,
    ))
}

/// The raw ML-DSA-65 public key out of its SPKI (SEQUENCE { AlgorithmIdentifier, BIT STRING }).
fn extract_mldsa65_pub_from_spki(spki_der: &[u8]) -> Result<Vec<u8>, String> {
    let (tag, content, rest) = read_tlv(spki_der).ok_or("short spki")?;
    if tag != 0x30 || !rest.is_empty() {
        return Err("spki is not one SEQUENCE".to_string());
    }
    let (atag, _alg, r) = read_tlv(content).ok_or("short spki")?;
    if atag != 0x30 {
        return Err("spki first field is not an AlgorithmIdentifier".to_string());
    }
    let (btag, bit, r2) = read_tlv(r).ok_or("short spki")?;
    if btag != 0x03 || !r2.is_empty() {
        return Err("spki second field is not a BIT STRING".to_string());
    }
    if bit.first() != Some(&0) {
        return Err("BIT STRING has unused bits".to_string());
    }
    let key = &bit[1..];
    if key.len() != MLDSA65_PUBKEY_LEN {
        return Err(format!(
            "ML-DSA-65 public key is {} bytes, expected {MLDSA65_PUBKEY_LEN}",
            key.len()
        ));
    }
    Ok(key.to_vec())
}

/// The trust anchors in `anchors_txt` and `cosigner_pub_der`. The one cosigner must be the CA
/// cosigner of the log ID, whose ID is the CA ID (draft §5.4); the error says so when it is
/// not.
fn build_anchors(anchors_txt: &str, cosigner_pub_der: &[u8]) -> Result<TrustAnchors, String> {
    let (log_id, cosigner_id, quorum) = parse_anchors_txt(anchors_txt)?;
    let public_key = extract_mldsa65_pub_from_spki(cosigner_pub_der)?;
    let (log, cosigner) = (log_id.to_oid_dotted(), cosigner_id.to_oid_dotted());
    TrustAnchors::new(
        log_id,
        vec![TrustedCosigner {
            id: cosigner_id,
            public_key,
        }],
        quorum,
    )
    .map_err(|e| {
        // With one cosigner and quorum 1, the configuration rule that fails is the CA
        // cosigner's.
        if e == MtcError::InvalidConfig && quorum == 1 {
            format!(
                "anchors: {e}: the cosigner {cosigner} is not the CA cosigner of the log ID \
                 {log}; the CA cosigner, whose ID is the CA ID (the log ID without its last \
                 two arcs), must be among the cosigners"
            )
        } else {
            format!("anchors: {e}")
        }
    })
}

fn load_anchors_from_dir(dir: &Path) -> Result<TrustAnchors, String> {
    let txt = std::fs::read_to_string(dir.join("anchors.txt"))
        .map_err(|e| format!("{}: {e}", dir.join("anchors.txt").display()))?;
    let der = std::fs::read(dir.join("cosigner-pub.der"))
        .map_err(|e| format!("{}: {e}", dir.join("cosigner-pub.der").display()))?;
    build_anchors(&txt, &der)
}

fn load_embedded_anchors() -> Result<TrustAnchors, String> {
    build_anchors(EMBEDDED_ANCHORS_TXT, EMBEDDED_COSIGNER_PUB_DER)
}

fn is_allowed_bootstrap_path(path: &str) -> bool {
    path == BOOTSTRAP_ANCHORS_PATH || path == BOOTSTRAP_COSIGNER_PUB_PATH
}

// ── HTTP over TLS ────────────────────────────────────────────────────────────

/// Time left from `now` until `deadline`; `None` once the deadline has been reached.
fn time_remaining(deadline: Instant, now: Instant) -> Option<Duration> {
    deadline
        .checked_duration_since(now)
        .filter(|left| !left.is_zero())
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

    /// The error of a failed I/O call of this request: the time-limit error when the call
    /// ran into the socket timeout set from the deadline (`WouldBlock` on Unix) or timed
    /// out (`TimedOut`) after the deadline; otherwise `{what}: {e}`, with the text of `e`
    /// escaped, since the error of a failed TLS handshake can quote the peer's certificate.
    fn io_error(&self, what: &str, e: std::io::Error) -> String {
        let limit_reached = match e.kind() {
            std::io::ErrorKind::WouldBlock => true,
            std::io::ErrorKind::TimedOut => self.remaining().is_none(),
            _ => false,
        };
        if limit_reached {
            self.exceeded()
        } else {
            format!("{what}: {}", escape_remote_text(&e.to_string(), false))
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

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.time_left()?;
        self.tcp.set_read_timeout(Some(left)).map_err(|e| {
            std::io::Error::other(format!("setting the socket read timeout failed: {e}"))
        })?;
        self.tcp.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let left = self.time_left()?;
        self.tcp.set_write_timeout(Some(left)).map_err(|e| {
            std::io::Error::other(format!("setting the socket write timeout failed: {e}"))
        })?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.tcp.flush()
    }
}

/// Resolves `addr` and opens a TCP connection to it for one request. The returned stream
/// carries the request's time limit, which runs from the TCP connect until the response has
/// been read.
fn tcp_connect(addr: &str, timeout: Duration) -> Result<DeadlineStream, String> {
    let sock = addr
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolve '{addr}': {e}"))?
        .next()
        .ok_or_else(|| format!("no address for '{addr}'"))?;
    let deadline = RequestDeadline::start(timeout)?;
    // With no time left (`--timeout 0`) the zero duration goes to `connect_timeout`,
    // which refuses it.
    let connect_time = deadline.remaining().unwrap_or(Duration::ZERO);
    let tcp = TcpStream::connect_timeout(&sock, connect_time)
        .map_err(|e| deadline.io_error(&format!("TCP connect {addr}"), e))?;
    Ok(DeadlineStream { tcp, deadline })
}

/// Connects for one request. The returned stream carries the request's time limit, which
/// runs from the TCP connect until the response has been read.
fn tls_connect(
    addr: &str,
    server_name: ServerName<'static>,
    timeout: Duration,
    config: Arc<ClientConfig>,
) -> Result<StreamOwned<ClientConnection, DeadlineStream>, String> {
    let sock = tcp_connect(addr, timeout)?;
    let conn = ClientConnection::new(config, server_name).map_err(|e| format!("TLS init: {e}"))?;
    Ok(StreamOwned::new(conn, sock))
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn decode_chunked_body(mut input: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let eol = find_subslice(input, b"\r\n").ok_or("chunked: no size line")?;
        let line = std::str::from_utf8(&input[..eol]).map_err(|_| "chunked: bad size line")?;
        let size_str = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| "chunked: bad size")?;
        input = &input[eol + 2..];
        if size == 0 {
            break;
        }
        // The chunk and its CRLF must fit in what remains; a size near `usize::MAX` does not.
        let chunk_end = size
            .checked_add(2)
            .filter(|&end| end <= input.len())
            .ok_or("chunked: truncated chunk")?;
        out.extend_from_slice(&input[..size]);
        if out.len() > max_bytes {
            return Err("chunked: body too large".to_string());
        }
        input = &input[chunk_end..];
    }
    Ok(out)
}

/// How the response stream ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamEnd {
    /// The stream ended with a proper close (for TLS, the peer's `close_notify`).
    Closed,
    /// The connection ended without a TLS `close_notify` (`UnexpectedEof`).
    UnexpectedEof,
}

/// The error of a response with neither `Content-Length` nor chunked transfer coding whose
/// connection ended without a proper TLS close: its end cannot be told from a cut.
const UNFRAMED_RESPONSE_WITHOUT_CLOSE: &str = "incomplete HTTP response: it has neither Content-Length nor chunked transfer coding, and the connection ended without a TLS close_notify";

fn parse_http_response(
    raw: &[u8],
    max_bytes: usize,
    end: StreamEnd,
) -> Result<(u16, Vec<u8>), String> {
    let pos = find_subslice(raw, b"\r\n\r\n").ok_or("no header terminator")?;
    let head = std::str::from_utf8(&raw[..pos]).map_err(|_| "non-UTF-8 headers")?;
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("empty response")?;
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or("no status code")?
        .parse()
        .map_err(|_| "bad status code")?;
    let mut content_length = None;
    let mut chunked = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            if k == "content-length" {
                content_length = v.trim().parse::<usize>().ok();
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let body_raw = &raw[pos + 4..];
    let body = if chunked {
        decode_chunked_body(body_raw, max_bytes)?
    } else if let Some(cl) = content_length {
        if body_raw.len() < cl {
            return Err("short body".to_string());
        }
        body_raw[..cl].to_vec()
    } else {
        if end == StreamEnd::UnexpectedEof {
            return Err(UNFRAMED_RESPONSE_WITHOUT_CLOSE.to_string());
        }
        body_raw.to_vec()
    };
    if body.len() > max_bytes {
        return Err("body too large".to_string());
    }
    Ok((code, body))
}

fn http_get(
    tls: &mut StreamOwned<ClientConnection, DeadlineStream>,
    host_header: &str,
    path: &str,
    max_bytes: usize,
) -> Result<(u16, Vec<u8>), String> {
    let deadline = tls.sock.deadline;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: mtc-linux-client/{VERSION}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())
        .and_then(|_| tls.flush())
        .map_err(|e| deadline.io_error("TLS write", e))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let end = loop {
        match tls.read(&mut buf) {
            Ok(0) => break StreamEnd::Closed,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if raw.len() > max_bytes + 16384 {
                    return Err("response too large".to_string());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                break StreamEnd::UnexpectedEof;
            }
            Err(e) => return Err(deadline.io_error("TLS read", e)),
        }
    };
    parse_http_response(&raw, max_bytes, end)
}

// ── Certificate verifiers ────────────────────────────────────────────────────

/// Accepts any certificate; used only to bootstrap-fetch the public anchor files.
#[derive(Debug)]
struct NoVerify {
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

#[derive(Debug, Default)]
struct Report {
    leaf: Option<Vec<u8>>,
    mtc: Option<ParsedMtc>,
    mtc_parse_err: Option<String>,
    verified: Option<VerifiedMtc>,
    verify_err: Option<String>,
    name_ok: Option<bool>,
    time_ok: Option<bool>,
    /// A certificate that is not an MTC was verified as X.509 against the system roots.
    x509_verified: bool,
}

/// What [`MtcVerifier`] does with a presented certificate that does not parse as an MTC.
#[derive(Debug)]
enum NonMtcPolicy {
    /// Reject it (the `demo` mode).
    Reject,
    /// Verify it as X.509 with this WebPKI verifier over the system roots, as the `x509`
    /// mode does: chain, server name, validity time and the handshake signature (the `mtc`
    /// mode).
    VerifyX509(Arc<WebPkiServerVerifier>),
    /// Reject it, because the system roots cannot be used for this reason (the `mtc` mode
    /// without a usable system root store).
    NoSystemRoots(String),
}

impl NonMtcPolicy {
    /// The `mtc` mode's policy over `roots`; `NoSystemRoots` when no WebPKI verifier can be
    /// built from them (for example when there are none).
    fn verify_x509_against(roots: RootCertStore) -> Self {
        match WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(provider()))
            .build()
        {
            Ok(webpki) => Self::VerifyX509(webpki),
            Err(e) => Self::NoSystemRoots(format!("{e}")),
        }
    }
}

/// Verifies a presented certificate as a standalone MTC via mtc-works, plus the
/// relying-party duties the draft leaves to the caller: name binding (subject CN vs
/// SNI) and the validity window. A certificate that is not an MTC is handled as
/// `non_mtc` says.
#[derive(Debug)]
struct MtcVerifier {
    anchors: TrustAnchors,
    expect_name: Option<String>,
    check_time: bool,
    non_mtc: NonMtcPolicy,
    algs: WebPkiSupportedAlgorithms,
    report: Arc<Mutex<Report>>,
}

impl MtcVerifier {
    /// The WebPKI verifier for `cert` when it is not an MTC and `non_mtc` verifies such a
    /// certificate as X.509; `None` otherwise.
    fn x509_verifier_for(&self, cert: &CertificateDer<'_>) -> Option<&WebPkiServerVerifier> {
        match &self.non_mtc {
            NonMtcPolicy::VerifyX509(webpki) if merkle_works::parse_mtc(cert.as_ref()).is_err() => {
                Some(webpki)
            }
            _ => None,
        }
    }
}

impl ServerCertVerifier for MtcVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let der = end_entity.as_ref();
        let mut rep = self.report.lock().unwrap();
        rep.leaf = Some(der.to_vec());
        let parsed = match merkle_works::parse_mtc(der) {
            Ok(p) => p,
            Err(e) => {
                rep.mtc_parse_err = Some(format!("{e}"));
                return match &self.non_mtc {
                    NonMtcPolicy::Reject => Err(Error::General(format!(
                        "not a Merkle Tree certificate: {e}"
                    ))),
                    NonMtcPolicy::NoSystemRoots(reason) => Err(Error::General(format!(
                        "not a Merkle Tree certificate ({e}), and it cannot be verified as \
                         X.509 against the system root store: {reason}"
                    ))),
                    NonMtcPolicy::VerifyX509(webpki) => {
                        let verified = webpki.verify_server_cert(
                            end_entity,
                            intermediates,
                            server_name,
                            ocsp_response,
                            now,
                        )?;
                        rep.x509_verified = true;
                        Ok(verified)
                    }
                };
            }
        };
        // Name binding: subject CN must match the SNI name. The error quotes the CN
        // unescaped; it reaches the user as a handshake error, which
        // `RequestDeadline::io_error` escapes.
        if let Some(want) = &self.expect_name {
            let cn = extract_cn(&parsed.subject_der);
            let ok = cn
                .as_deref()
                .map(|c| c.eq_ignore_ascii_case(want))
                .unwrap_or(false);
            rep.name_ok = Some(ok);
            if !ok {
                return Err(Error::General(match cn {
                    Some(cn) => {
                        format!("hostname mismatch: certificate CN is '{cn}', expected '{want}'")
                    }
                    None => format!(
                        "hostname mismatch: no CN could be read from the certificate, expected '{want}'"
                    ),
                }));
            }
        }
        // Validity window (relying-party duty, draft §7.2 last paragraph).
        if self.check_time {
            let now_secs = now.as_secs();
            match parse_validity(&parsed.validity_der) {
                Some((nb, na)) => {
                    let ok = nb <= now_secs && now_secs <= na;
                    rep.time_ok = Some(ok);
                    if !ok {
                        return Err(Error::General(format!(
                            "certificate outside its validity window (unix {now_secs} not in [{nb}, {na}])"
                        )));
                    }
                }
                None => {
                    rep.time_ok = Some(false);
                    return Err(Error::General(
                        "cannot parse the validity field".to_string(),
                    ));
                }
            }
        }
        // Cosignatures against the configured trust anchors.
        match merkle_works::verify_standalone_mtc(der, &self.anchors) {
            Ok(v) => rep.verified = Some(v),
            Err(e) => {
                rep.verify_err = Some(format!("{e}"));
                return Err(Error::General(format!("MTC verification failed: {e}")));
            }
        }
        rep.mtc = Some(parsed);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        match self.x509_verifier_for(cert) {
            Some(webpki) => webpki.verify_tls12_signature(message, cert, dss),
            None => rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs),
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        match self.x509_verifier_for(cert) {
            Some(webpki) => webpki.verify_tls13_signature(message, cert, dss),
            None => rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs),
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

// ── Modes ────────────────────────────────────────────────────────────────────

fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

fn mtc_client_config(verifier: Arc<MtcVerifier>) -> Result<ClientConfig, String> {
    Ok(ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth())
}

/// Fetches `path`, one of the two published trust anchor files, from the server at `addr`.
/// The outer error is a connection error: the server cannot be reached (DNS resolution, the
/// time limit or the TCP connect). The inner error is a fetch that failed once the server
/// was reached.
fn bootstrap_get(
    addr: &str,
    server_name: ServerName<'static>,
    host_header: &str,
    path: &str,
    timeout: Duration,
) -> Result<Result<Vec<u8>, String>, String> {
    if !is_allowed_bootstrap_path(path) {
        return Ok(Err(format!("path not in the bootstrap allowlist: {path}")));
    }
    let tcp = tcp_connect(addr, timeout)?;
    Ok(bootstrap_get_over(tcp, server_name, host_header, path))
}

/// The fetch of [`bootstrap_get`] over the TCP connection `tcp`.
fn bootstrap_get_over(
    tcp: DeadlineStream,
    server_name: ServerName<'static>,
    host_header: &str,
    path: &str,
) -> Result<Vec<u8>, String> {
    let algs = provider().signature_verification_algorithms;
    let config = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify { algs }))
        .with_no_client_auth();
    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("TLS init: {e}"))?;
    let mut tls = StreamOwned::new(conn, tcp);
    eprintln!("bootstrap: fetching {path} (TLS peer certificate NOT verified — public file)");
    let (code, body) = http_get(&mut tls, host_header, path, MAX_BODY_BYTES)?;
    if code != 200 {
        return Err(format!("bootstrap GET {path}: HTTP {code}"));
    }
    Ok(body)
}

/// The trust anchors in the two files fetched from the server.
fn build_fetched_anchors(
    anchors_txt: &[u8],
    cosigner_pub_der: &[u8],
) -> Result<TrustAnchors, String> {
    let text = std::str::from_utf8(anchors_txt).map_err(|_| "anchors.txt not UTF-8")?;
    build_anchors(text, cosigner_pub_der)
}

/// Resolve anchors for demo/mtc: --anchors-dir, else bootstrap from the origin, else
/// the embedded test-pki copy. Returns (anchors, human-readable source). A connection
/// error during the fetch is returned; a fetch that fails, or fetched files that are not
/// valid trust anchors, fall through to the embedded copy.
fn resolve_anchors(
    args: &Args,
    addr: &str,
    server_name: ServerName<'static>,
    host_header: &str,
    timeout: Duration,
    allow_bootstrap: bool,
) -> Result<(TrustAnchors, String), String> {
    if let Some(dir) = &args.anchors_dir {
        let a = load_anchors_from_dir(dir)?;
        return Ok((a, format!("--anchors-dir {}", dir.display())));
    }
    if allow_bootstrap {
        let txt = bootstrap_get(
            addr,
            server_name.clone(),
            host_header,
            BOOTSTRAP_ANCHORS_PATH,
            timeout,
        )?;
        let der = bootstrap_get(
            addr,
            server_name.clone(),
            host_header,
            BOOTSTRAP_COSIGNER_PUB_PATH,
            timeout,
        )?;
        if let (Ok(txt), Ok(der)) = (txt, der) {
            match build_fetched_anchors(&txt, &der) {
                Ok(a) => {
                    return Ok((
                        a,
                        format!("bootstrapped from https://{host_header}/test-pki/"),
                    ));
                }
                Err(reason) => println!(
                    "/test-pki/ anchors  : not valid ({reason}); using the client's own trust anchors"
                ),
            }
        }
    }
    let a = load_embedded_anchors()?;
    Ok((a, "embedded test-pki/ copy".to_string()))
}

/// The system root store, for the `mtc` mode's X.509 verification of a certificate that is
/// not an MTC; an error when it holds no usable root certificate.
fn load_system_roots() -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    let res = rustls_native_certs::load_native_certs();
    for c in res.certs {
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        return Err(format!(
            "no system root certificates ({} load errors)",
            res.errors.len()
        ));
    }
    Ok(roots)
}

fn drive_handshake(tls: &mut StreamOwned<ClientConnection, DeadlineStream>) -> Result<(), String> {
    let deadline = tls.sock.deadline;
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| deadline.io_error("TLS handshake", e))?;
    }
    Ok(())
}

fn print_tls_info(tls: &StreamOwned<ClientConnection, DeadlineStream>) {
    println!(
        "TLS                 : {:?} / {:?}",
        tls.conn.protocol_version(),
        tls.conn.negotiated_cipher_suite().map(|c| c.suite())
    );
}

fn print_chain(tls: &StreamOwned<ClientConnection, DeadlineStream>) {
    if let Some(certs) = tls.conn.peer_certificates() {
        println!("Chain               : {} certificate(s)", certs.len());
        for (i, c) in certs.iter().enumerate() {
            let h = krypto::sha256(c.as_ref());
            println!("  [{i}] {} bytes, sha256={}", c.len(), hex(&h));
        }
    }
}

fn print_report(rep: &Report) {
    if let Some(p) = &rep.mtc {
        println!("Certificate         : standalone MTC (id-alg-mtcProof)");
        println!(
            "  serial            : {} (log_number={}, index={})",
            p.serial,
            p.serial >> 48,
            p.serial & MAX_SUBTREE_INDEX
        );
        println!("  subtree           : [{}, {})", p.proof.start, p.proof.end);
        println!(
            "  inclusion proof   : {} hash(es), {} bytes",
            p.proof.inclusion_proof.len() / 32,
            p.proof.inclusion_proof.len()
        );
        println!("  extensions        : {} bytes", p.proof.extensions.len());
        for s in &p.proof.signatures {
            println!(
                "  cosigner {} : signature {} bytes",
                s.cosigner_id.to_oid_dotted(),
                s.signature.len()
            );
        }
    } else if let Some(e) = &rep.mtc_parse_err {
        println!("Certificate         : NOT an MTC (parse_mtc: {e})");
    }
    if let Some(ok) = rep.name_ok {
        println!(
            "Name binding (CN=SNI): {}",
            if ok { "OK" } else { "FAILED" }
        );
    }
    if let Some(ok) = rep.time_ok {
        println!("Validity window     : {}", if ok { "OK" } else { "FAILED" });
    }
    if let Some(v) = &rep.verified {
        println!(
            "MTC VERIFICATION    : OK (log_number={}, index={}, quorum met)",
            v.log_number, v.index
        );
    } else if let Some(e) = &rep.verify_err {
        println!("MTC VERIFICATION    : FAILED ({e})");
    }
}

fn print_body_preview(code: u16, body: &[u8]) {
    println!("HTTP                : {code} ({} bytes)", body.len());
    let preview = &body[..body.len().min(300)];
    println!(
        "--- body (first {} bytes) ---\n{}",
        preview.len(),
        escape_remote_text(&String::from_utf8_lossy(preview), true)
    );
}

fn run_mtc_like(args: &Args, require_mtc: bool, allow_bootstrap: bool) -> Result<(), String> {
    let default_port = if args.mode == Mode::Demo { 18443 } else { 443 };
    let (host, port, default_path) = parse_target(args.target.as_deref().unwrap(), default_port)?;
    let path = args.path.clone().unwrap_or(default_path);
    let sni = args.sni.clone().unwrap_or_else(|| host.clone());
    let server_name = server_name_of(&sni)?;
    let addr = format!("{host}:{port}");
    let host_header = if port == 443 {
        sni.clone()
    } else {
        format!("{sni}:{port}")
    };
    let timeout = Duration::from_secs(args.timeout_secs);

    println!("Connecting to {addr} (SNI={sni}, path={path}) ...");
    let (anchors, anchors_desc) = resolve_anchors(
        args,
        &addr,
        server_name.clone(),
        &host_header,
        timeout,
        allow_bootstrap,
    )?;
    println!("Trust anchors       : {anchors_desc}");

    let algs = provider().signature_verification_algorithms;
    // Missing system roots fail only a certificate that is not an MTC.
    let non_mtc = if require_mtc {
        NonMtcPolicy::Reject
    } else {
        match load_system_roots() {
            Ok(roots) => NonMtcPolicy::verify_x509_against(roots),
            Err(e) => NonMtcPolicy::NoSystemRoots(e),
        }
    };
    // One report shared between the verifier (written during the handshake) and the
    // printer (read after it).
    let report = Arc::new(Mutex::new(Report::default()));
    let verifier = Arc::new(MtcVerifier {
        anchors,
        expect_name: if args.no_name_check {
            None
        } else {
            Some(sni.clone())
        },
        check_time: !args.no_time_check,
        non_mtc,
        algs,
        report: Arc::clone(&report),
    });
    let config = mtc_client_config(verifier)?;
    let mut tls = tls_connect(&addr, server_name, timeout, Arc::new(config))?;
    // Drive the handshake now, so a verification failure is reported with the
    // verifier's report populated.
    drive_handshake(&mut tls)?;
    print_tls_info(&tls);
    let (is_mtc, x509_verified) = {
        let rep = report.lock().unwrap();
        print_report(&rep);
        (rep.mtc.is_some(), rep.x509_verified)
    };
    if !is_mtc {
        if !x509_verified {
            return Err("the certificate is not an MTC and was not verified as X.509".to_string());
        }
        println!("-> not an MTC: certificate chain VERIFIED against the system root store");
        print_chain(&tls);
    }
    let (code, body) = http_get(&mut tls, &host_header, &path, 1024 * 1024)?;
    print_body_preview(code, &body);
    Ok(())
}

fn run_x509(args: &Args) -> Result<(), String> {
    let (host, port, default_path) = parse_target(args.target.as_deref().unwrap(), 443)?;
    let path = args.path.clone().unwrap_or(default_path);
    let sni = args.sni.clone().unwrap_or_else(|| host.clone());
    let server_name = server_name_of(&sni)?;
    let addr = format!("{host}:{port}");
    let host_header = if port == 443 {
        sni.clone()
    } else {
        format!("{sni}:{port}")
    };
    let timeout = Duration::from_secs(args.timeout_secs);

    let mut roots = RootCertStore::empty();
    let res = rustls_native_certs::load_native_certs();
    for c in res.certs {
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        return Err(format!(
            "no system root certificates ({} load errors)",
            res.errors.len()
        ));
    }
    println!(
        "Connecting to {addr} (SNI={sni}) with system roots ({} anchors) ...",
        roots.len()
    );
    let config = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut tls = tls_connect(&addr, server_name, timeout, Arc::new(config))?;
    drive_handshake(&mut tls)?;
    print_tls_info(&tls);
    print_chain(&tls);
    println!("Certificate chain   : VERIFIED against the system root store");
    let (code, body) = http_get(&mut tls, &host_header, &path, 1024 * 1024)?;
    print_body_preview(code, &body);
    Ok(())
}

fn main() {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            if e == "help" {
                print_usage();
                return;
            }
            eprintln!("Error: {e}\n");
            print_usage();
            std::process::exit(2);
        }
    };
    let result = match args.mode {
        Mode::Demo => run_mtc_like(&args, true, true),
        Mode::Mtc => run_mtc_like(&args, false, true),
        Mode::X509 => run_x509(&args),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changelog_has_entry_for_current_version() {
        let changelog =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/CHANGELOG.md"))
                .expect("CHANGELOG.md must exist");
        let heading = format!("## [{}]", env!("CARGO_PKG_VERSION"));
        assert!(
            changelog.contains(&heading),
            "CHANGELOG.md has no «{heading}» entry"
        );
    }

    fn parse(argv: &[&str]) -> Result<Args, String> {
        parse_args(argv.iter().map(|a| a.to_string()))
    }

    #[test]
    fn target_may_be_a_url() {
        let host_port_path = ("www.example.test".to_string(), 18443, "/".to_string());
        assert_eq!(
            parse_target("https://www.example.test:18443", 443).unwrap(),
            host_port_path
        );
        assert_eq!(
            parse_target("www.example.test:18443", 443).unwrap(),
            host_port_path
        );
        assert_eq!(
            parse_target("https://www.example.test/a/b", 443).unwrap(),
            ("www.example.test".to_string(), 443, "/a/b".to_string())
        );
        assert_eq!(
            parse_target("http://www.example.test", 443).unwrap(),
            ("www.example.test".to_string(), 443, "/".to_string())
        );
    }

    #[test]
    fn host_alone_runs_the_automatic_order() {
        // `Mode::Mtc` runs `run_mtc_like` with the fetch allowed and MTC not required.
        let args = parse(&["192.0.2.10:18443", "--sni", "mtc.test"]).unwrap();
        assert!(args.mode == Mode::Mtc);
        assert_eq!(args.target.as_deref(), Some("192.0.2.10:18443"));
        assert_eq!(args.sni.as_deref(), Some("mtc.test"));
    }

    #[test]
    fn each_mode_word_selects_its_mode() {
        for (word, mode) in [
            ("demo", Mode::Demo),
            ("mtc", Mode::Mtc),
            ("x509", Mode::X509),
        ] {
            let args = parse(&[word, "example.test"]).unwrap();
            assert!(args.mode == mode, "{word}");
            assert_eq!(args.target.as_deref(), Some("example.test"), "{word}");
        }
        let demo = parse(&["demo"]).unwrap();
        assert!(demo.mode == Mode::Demo);
        assert_eq!(demo.target.as_deref(), Some("127.0.0.1:18443"));
    }

    #[test]
    fn host_that_starts_with_a_mode_word_is_a_host() {
        for host in ["demo.example.com", "mtc.example.com", "x509.example.com"] {
            let args = parse(&[host]).unwrap();
            assert!(args.mode == Mode::Mtc, "{host}");
            assert_eq!(args.target.as_deref(), Some(host));
        }
    }

    #[test]
    fn mode_word_is_taken_only_as_the_first_argument() {
        // After the host, a mode word is a second positional argument.
        assert_eq!(
            parse(&["example.test", "demo"]).err().as_deref(),
            Some("unexpected argument 'demo'")
        );
        // After an option, with no host before it, it is the host.
        let args = parse(&["--sni", "mtc.test", "x509"]).unwrap();
        assert!(args.mode == Mode::Mtc);
        assert_eq!(args.target.as_deref(), Some("x509"));
    }

    #[test]
    fn embedded_anchors_parse() {
        let (log_id, cosigner_id, quorum) = parse_anchors_txt(EMBEDDED_ANCHORS_TXT).unwrap();
        assert_eq!(log_id.to_oid_dotted(), "32473.100.0.1");
        assert_eq!(cosigner_id.to_oid_dotted(), "32473.100");
        assert_eq!(quorum, 1);
    }

    #[test]
    fn embedded_cosigner_spki_yields_1952_byte_key() {
        let key = extract_mldsa65_pub_from_spki(EMBEDDED_COSIGNER_PUB_DER).unwrap();
        assert_eq!(key.len(), MLDSA65_PUBKEY_LEN);
    }

    #[test]
    fn shipped_sample_mtc_verifies_with_embedded_anchors() {
        let anchors = load_embedded_anchors().unwrap();
        let v = merkle_works::verify_standalone_mtc(EMBEDDED_MTC_DER, &anchors).unwrap();
        assert_eq!(v.log_number, 1);
        // Wrong key must fail.
        let (log_id, cosigner_id, quorum) = parse_anchors_txt(EMBEDDED_ANCHORS_TXT).unwrap();
        let bad = TrustAnchors::new(
            log_id,
            vec![TrustedCosigner {
                id: cosigner_id,
                public_key: vec![0u8; MLDSA65_PUBKEY_LEN],
            }],
            quorum,
        )
        .unwrap();
        assert!(merkle_works::verify_standalone_mtc(EMBEDDED_MTC_DER, &bad).is_err());
    }

    #[test]
    fn anchors_whose_cosigner_is_not_the_ca_cosigner_are_an_error_that_says_so() {
        // Log ID 32473.100.0.1, cosigner ID 32473.1.
        let text = "log_id = 32473.100.0.1\ncosigner_id = 32473.1\nquorum = 1\n";
        let Err(err) = build_anchors(text, EMBEDDED_COSIGNER_PUB_DER) else {
            panic!("a cosigner other than the CA cosigner must be refused");
        };
        assert!(
            err.contains("the cosigner 32473.1 is not the CA cosigner of the log ID 32473.100.0.1"),
            "{err}"
        );
        assert!(
            err.contains("the CA cosigner, whose ID is the CA ID"),
            "{err}"
        );
    }

    /// The arguments of `demo` with the default target and `anchors_dir` as `--anchors-dir`.
    fn demo_args(anchors_dir: Option<PathBuf>) -> Args {
        Args {
            mode: Mode::Demo,
            target: Some("127.0.0.1:18443".to_string()),
            sni: None,
            path: None,
            anchors_dir,
            timeout_secs: 15,
            no_name_check: false,
            no_time_check: false,
        }
    }

    /// `resolve_anchors` as `demo` and `mtc` call it, with the fetch from the server allowed,
    /// for a server at `addr` named `127.0.0.1`.
    fn resolve_anchors_at(args: &Args, addr: &str) -> Result<(TrustAnchors, String), String> {
        resolve_anchors(
            args,
            addr,
            server_name_of("127.0.0.1").unwrap(),
            addr,
            Duration::from_secs(15),
            true,
        )
    }

    /// A loopback address where nothing listens, so a connection to it is refused.
    fn refused_addr() -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().to_string()
    }

    #[test]
    fn anchors_are_the_built_in_ones_without_anchors_dir() {
        // The server accepts the TCP connection of each of the two fetches and closes it,
        // so both fetches fail after the server was reached, and the built-in anchors are
        // used.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let closing_server = std::thread::spawn(move || {
            for _ in 0..2 {
                drop(listener.accept().unwrap());
            }
        });
        let (anchors, source) = resolve_anchors_at(&demo_args(None), &addr).unwrap();
        closing_server.join().unwrap();
        assert_eq!(source, "embedded test-pki/ copy");
        let (log_id, cosigner_id, quorum) = parse_anchors_txt(EMBEDDED_ANCHORS_TXT).unwrap();
        // The CA ID is the log ID without its last two arcs, `0` and the log number 1.
        assert_eq!(
            format!("{}.0.1", anchors.ca_id.to_oid_dotted()),
            log_id.to_oid_dotted()
        );
        assert_eq!(anchors.cosigners.len(), 1);
        assert_eq!(anchors.cosigners[0].id, cosigner_id);
        assert_eq!(
            anchors.cosigners[0].public_key,
            extract_mldsa65_pub_from_spki(EMBEDDED_COSIGNER_PUB_DER).unwrap()
        );
        assert_eq!(anchors.quorum, quorum);
    }

    #[test]
    fn anchors_dir_is_used_instead_of_the_built_in_anchors() {
        // A directory without anchors.txt: the error names the file in that directory, so
        // the anchors are read from it, and the built-in ones are not used in its place.
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let err = resolve_anchors_at(&demo_args(Some(dir.clone())), &refused_addr()).unwrap_err();
        let expected = format!("{}: ", dir.join("anchors.txt").display());
        assert!(err.starts_with(&expected), "{err}");
    }

    #[test]
    fn connection_error_during_the_fetch_stops_the_run() {
        let addr = refused_addr();
        let err = resolve_anchors_at(&demo_args(None), &addr).unwrap_err();
        assert!(err.starts_with(&format!("TCP connect {addr}: ")), "{err}");
    }

    #[test]
    fn fetched_files_that_are_not_valid_trust_anchors_are_refused() {
        assert_eq!(
            build_fetched_anchors(b"\xff\xfe", EMBEDDED_COSIGNER_PUB_DER).unwrap_err(),
            "anchors.txt not UTF-8"
        );
        assert_eq!(
            build_fetched_anchors(EMBEDDED_ANCHORS_TXT.as_bytes(), b"not a key").unwrap_err(),
            "short spki"
        );
        assert!(
            build_fetched_anchors(EMBEDDED_ANCHORS_TXT.as_bytes(), EMBEDDED_COSIGNER_PUB_DER)
                .is_ok()
        );
    }

    #[test]
    fn bootstrap_allowlist_permits_only_the_two_files() {
        assert!(is_allowed_bootstrap_path("/test-pki/anchors.txt"));
        assert!(is_allowed_bootstrap_path("/test-pki/cosigner-pub.der"));
        assert!(!is_allowed_bootstrap_path("/test-pki/mtc.der"));
        assert!(!is_allowed_bootstrap_path("/"));
        assert!(!is_allowed_bootstrap_path("/test-pki/../../demo-pki.bin"));
    }

    #[test]
    fn chunked_body_decodes() {
        let raw = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let (code, body) = parse_http_response(raw, 1024, StreamEnd::Closed).unwrap();
        assert_eq!(code, 200);
        assert_eq!(body, b"hello world");
    }

    #[test]
    fn chunk_size_beyond_the_input_is_a_truncated_chunk() {
        for body in [
            &b"ffffffffffffffff\r\nX"[..],
            b"ffffffffffffffff\r\n",
            b"fffffffffffffffe\r\nX",
            b"fffffffffffffffe\r\n",
        ] {
            assert_eq!(
                decode_chunked_body(body, 1024),
                Err("chunked: truncated chunk".to_string())
            );
        }
    }

    #[test]
    fn http_response_with_content_length() {
        let raw = b"HTTP/1.1 404 Not Found\r\ncontent-length: 9\r\n\r\nnot found";
        let (code, body) = parse_http_response(raw, 1024, StreamEnd::Closed).unwrap();
        assert_eq!(code, 404);
        assert_eq!(body, b"not found");
    }

    #[test]
    fn unframed_response_is_complete_only_after_a_proper_close() {
        let unframed = b"HTTP/1.1 200 OK\r\n\r\nhello";
        assert_eq!(
            parse_http_response(unframed, 1024, StreamEnd::UnexpectedEof),
            Err(UNFRAMED_RESPONSE_WITHOUT_CLOSE.to_string())
        );
        assert_eq!(
            parse_http_response(unframed, 1024, StreamEnd::Closed),
            Ok((200, b"hello".to_vec()))
        );
        let with_length = b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello";
        assert_eq!(
            parse_http_response(with_length, 1024, StreamEnd::UnexpectedEof),
            Ok((200, b"hello".to_vec()))
        );
    }

    #[test]
    fn cn_extraction_finds_common_name() {
        // Name ::= SEQUENCE { SET { SEQUENCE { OID 2.5.4.3, UTF8String "example.test" } } }
        let cn = [
            0x0c, 0x0c, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b't', b'e', b's', b't',
        ];
        let oid = [0x06, 0x03, 0x55, 0x04, 0x03];
        let mut atv = oid.to_vec();
        atv.extend_from_slice(&cn);
        let atv = {
            let mut v = vec![0x30, atv.len() as u8];
            v.extend_from_slice(&atv);
            v
        };
        let set = {
            let mut v = vec![0x31, atv.len() as u8];
            v.extend_from_slice(&atv);
            v
        };
        let name = {
            let mut v = vec![0x30, set.len() as u8];
            v.extend_from_slice(&set);
            v
        };
        assert_eq!(extract_cn(&name).as_deref(), Some("example.test"));
    }

    #[test]
    fn validity_parsing_utc_and_generalized() {
        // Validity ::= SEQUENCE { UTCTime, UTCTime } — 2026-01-01 .. 2027-01-01
        let t = |tag: u8, s: &[u8]| {
            let mut v = vec![tag, s.len() as u8];
            v.extend_from_slice(s);
            v
        };
        let mut inner = t(0x17, b"260101000000Z");
        inner.extend_from_slice(&t(0x17, b"270101000000Z"));
        let mut val = vec![0x30, inner.len() as u8];
        val.extend_from_slice(&inner);
        let (nb, na) = parse_validity(&val).unwrap();
        // 2026-01-01T00:00:00Z = 1767225600
        assert_eq!(nb, 1767225600);
        assert!(na > nb);
        // GeneralizedTime
        let mut inner = t(0x18, b"20300101000000Z");
        inner.extend_from_slice(&t(0x18, b"20310101000000Z"));
        let mut val = vec![0x30, inner.len() as u8];
        val.extend_from_slice(&inner);
        let (nb, _) = parse_validity(&val).unwrap();
        assert_eq!(nb, 1893456000); // 2030-01-01
    }

    #[test]
    fn time_field_with_a_non_digit_is_rejected() {
        // 13 bytes: the `é` takes two bytes, so position 2 is inside a character.
        assert_eq!(time_to_unix(0x17, "2é010100000Z".as_bytes()), None);
        assert_eq!(time_to_unix(0x17, b"26010100000aZ"), None);
        assert_eq!(time_to_unix(0x18, "20é0101000000Z".as_bytes()), None);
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
    fn io_error_is_the_time_limit_error_only_for_a_timeout_after_the_deadline() {
        let passed = RequestDeadline {
            at: Instant::now(),
            limit: Duration::from_secs(1),
        };
        let pending = RequestDeadline::start(Duration::from_secs(60)).unwrap();
        let timed_out =
            || std::io::Error::new(std::io::ErrorKind::TimedOut, "connection timed out");
        assert_eq!(
            passed.io_error("TCP connect 127.0.0.1:9", timed_out()),
            "request did not complete within the time limit of 1 s set by --timeout"
        );
        assert_eq!(
            pending.io_error("TCP connect 127.0.0.1:9", timed_out()),
            "TCP connect 127.0.0.1:9: connection timed out"
        );
        // The zero connect timeout of `--timeout 0`.
        let zero_timeout = std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cannot set a 0 duration timeout",
        );
        assert_eq!(
            passed.io_error("TCP connect 127.0.0.1:9", zero_timeout),
            "TCP connect 127.0.0.1:9: cannot set a 0 duration timeout"
        );
    }

    /// The TLS configuration of the `demo` mode, with the built-in trust anchors.
    fn demo_mode_config() -> ClientConfig {
        mtc_client_config(Arc::new(MtcVerifier {
            anchors: load_embedded_anchors().unwrap(),
            expect_name: Some("127.0.0.1".to_string()),
            check_time: true,
            non_mtc: NonMtcPolicy::Reject,
            algs: provider().signature_verification_algorithms,
            report: Arc::new(Mutex::new(Report::default())),
        }))
        .unwrap()
    }

    #[test]
    fn request_fails_when_its_time_limit_runs_out() {
        // A listener that accepts the TCP connection and never sends anything.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let silent_server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            let _ = peer.read_to_end(&mut Vec::new());
        });
        let config = demo_mode_config();
        let server_name = server_name_of("127.0.0.1").unwrap();

        let started = Instant::now();
        let result = tls_connect(&addr, server_name, Duration::from_secs(1), Arc::new(config))
            .and_then(|mut tls| {
                drive_handshake(&mut tls)?;
                http_get(&mut tls, "127.0.0.1", "/", 1024 * 1024)
            });
        let elapsed = started.elapsed();

        assert_eq!(
            result.unwrap_err(),
            "request did not complete within the time limit of 1 s set by --timeout"
        );
        assert!(
            elapsed >= Duration::from_millis(900),
            "failed after {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(5), "failed after {elapsed:?}");
        silent_server.join().unwrap();
    }

    #[test]
    fn request_fails_when_a_slow_server_outlasts_its_time_limit() {
        // A listener that discards what the client sends, then announces a 16384-byte
        // handshake record and sends one zero byte of it every 200 ms, for at most 6 s.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let slow_server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let mut discard = [0u8; 4096];
            while matches!(peer.read(&mut discard), Ok(n) if n > 0) {}
            let started = Instant::now();
            let mut sent = peer.write_all(&[0x16, 0x03, 0x03, 0x40, 0x00]);
            while sent.is_ok() && started.elapsed() < Duration::from_secs(6) {
                std::thread::sleep(Duration::from_millis(200));
                sent = peer.write_all(&[0]);
            }
        });
        let config = demo_mode_config();
        let server_name = server_name_of("127.0.0.1").unwrap();

        let started = Instant::now();
        let result = tls_connect(&addr, server_name, Duration::from_secs(1), Arc::new(config))
            .and_then(|mut tls| {
                drive_handshake(&mut tls)?;
                http_get(&mut tls, "127.0.0.1", "/", 1024 * 1024)
            });
        let elapsed = started.elapsed();

        assert_eq!(
            result.unwrap_err(),
            "request did not complete within the time limit of 1 s set by --timeout"
        );
        assert!(
            elapsed >= Duration::from_millis(900),
            "failed after {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(5), "failed after {elapsed:?}");
        slow_server.join().unwrap();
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
        assert_eq!(
            parse_anchors_txt("\u{1b}[2J\n"),
            Err("bad line: '\\u{1b}[2J'".to_string())
        );
    }

    #[test]
    fn certificate_that_is_not_an_mtc_is_not_accepted_unverified() {
        let not_an_mtc = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x00]);
        let parse_err = merkle_works::parse_mtc(not_an_mtc.as_ref()).unwrap_err();
        let server_name = server_name_of("example.test").unwrap();
        let verifier = |non_mtc| MtcVerifier {
            anchors: load_embedded_anchors().unwrap(),
            expect_name: Some("example.test".to_string()),
            check_time: true,
            non_mtc,
            algs: provider().signature_verification_algorithms,
            report: Arc::new(Mutex::new(Report::default())),
        };

        // `mtc` mode with a root store that has no roots.
        let mtc_mode = verifier(NonMtcPolicy::verify_x509_against(RootCertStore::empty()));
        let err = mtc_mode
            .verify_server_cert(&not_an_mtc, &[], &server_name, &[], UnixTime::now())
            .unwrap_err();
        let expected = format!(
            "not a Merkle Tree certificate ({parse_err}), and it cannot be verified as X.509 \
             against the system root store: "
        );
        assert!(
            matches!(&err, Error::General(m) if m.starts_with(&expected)),
            "{err:?}"
        );
        assert!(!mtc_mode.report.lock().unwrap().x509_verified);

        // `demo` mode: the error it gives for a certificate that is not an MTC.
        let demo_mode = verifier(NonMtcPolicy::Reject);
        let err = demo_mode
            .verify_server_cert(&not_an_mtc, &[], &server_name, &[], UnixTime::now())
            .unwrap_err();
        assert_eq!(
            err,
            Error::General(format!("not a Merkle Tree certificate: {parse_err}"))
        );
    }
}
