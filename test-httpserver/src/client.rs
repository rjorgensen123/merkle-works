//! The minimal client: TLS (rustls) with a custom verifier that checks the server's
//! certificate as a standalone MTC via merkle-works, then does one HTTPS GET.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::{derx, mtc};

/// Verifies the end-entity certificate as a standalone MTC against the demo trust anchors.
#[derive(Debug)]
struct MtcVerifier {
    anchors: merkle_works::TrustAnchors,
}

impl ServerCertVerifier for MtcVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let v = merkle_works::verify_standalone_mtc(end_entity.as_ref(), &self.anchors)
            .map_err(|e| Error::General(format!("MTC verification failed: {e}")))?;
        // The verification checks the revoked ranges, the issuer against the CA ID, the
        // inclusion proof into the log, the CA cosigner's signature and the cosigner quorum;
        // the relying party still has to bind the requested name and check the validity
        // window (draft §7.2).
        let (cn, not_before, not_after) = derx::cert_cn_and_validity(end_entity.as_ref())
            .ok_or_else(|| Error::General("MTC: cannot parse subject/validity".into()))?;
        let dns = match server_name {
            ServerName::DnsName(d) => AsRef::<str>::as_ref(d),
            _ => return Err(Error::General("MTC: only DNS names supported".into())),
        };
        if !dns.eq_ignore_ascii_case(&cn) {
            return Err(Error::General(format!(
                "MTC: name mismatch: requested {dns}, certificate CN is {cn}"
            )));
        }
        let now_secs = now.as_secs();
        if now_secs < not_before || now_secs > not_after {
            return Err(Error::General(format!(
                "MTC: certificate outside validity window [{not_before}, {not_after}], now {now_secs}"
            )));
        }
        println!(
            "MTC verified: serial={} log_number={} index={} name={dns} (cosigner quorum met, in validity window)",
            v.serial, v.log_number, v.index
        );
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let algs = aws_lc_rs::default_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, &algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_handshake_sig(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

/// Verify the handshake signature (CertificateVerify) with the certificate's own public key,
/// via rustls' webpki-backed helper.
fn verify_handshake_sig(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    let algs = aws_lc_rs::default_provider().signature_verification_algorithms;
    rustls::crypto::verify_tls13_signature(message, cert, dss, &algs)
}

/// The address the client connects to for the server's configured `address`: the loopback
/// address of the same family when `address` is the unspecified one, else `address` itself.
fn connect_address(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        other => other,
    }
}

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // The name the client asks for (TLS server name and `host` header), and the address and
    // port it connects to, come from the configuration.
    let settings = mtc::load_config(&mtc::config_file())?;
    let hostname = settings.hostname;
    // The client is configured with the CA's public trust anchors in the repository's
    // test-pki/ (draft §7.1): the log ID, and the CA cosigner's ID and public key, whose
    // signature it requires.
    let anchors = mtc::load_public_anchors(&mtc::test_pki_dir())?;
    let verifier = Arc::new(MtcVerifier { anchors });
    let provider = aws_lc_rs::default_provider();
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let server_addr = SocketAddr::new(connect_address(settings.address), settings.port);
    let stream = TcpStream::connect(server_addr)
        .await
        .map_err(|e| format!("cannot connect to {server_addr}: {e}"))?;
    let name = ServerName::try_from(hostname.as_str())?.to_owned();
    let mut tls = connector.connect(name, stream).await?;
    println!("TLS handshake done; server certificate is a verified MTC");

    let request = format!("GET / HTTP/1.1\r\nhost: {hostname}\r\nconnection: close\r\n\r\n");
    tls.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await?;
    let text = String::from_utf8_lossy(&response);
    println!("--- response ---\n{text}");
    Ok(())
}

// Keep the derx helper referenced for the SPKI point extraction used in diagnostics.
#[allow(dead_code)]
fn spki_point_of(cert: &CertificateDer<'_>) -> Option<Vec<u8>> {
    let parsed = merkle_works::parse_mtc(cert.as_ref()).ok()?;
    derx::spki_point(&parsed.spki_der)
}

#[cfg(test)]
mod tests {
    use super::connect_address;

    #[test]
    fn unspecified_address_is_reached_on_loopback() {
        let parse = |text: &str| text.parse::<std::net::IpAddr>().unwrap();
        assert_eq!(connect_address(parse("0.0.0.0")), parse("127.0.0.1"));
        assert_eq!(connect_address(parse("::")), parse("::1"));
        assert_eq!(connect_address(parse("192.0.2.1")), parse("192.0.2.1"));
        assert_eq!(connect_address(parse("2001:db8::1")), parse("2001:db8::1"));
    }
}
