//! test-httpserver — tiny demo tools for merkle-works.
//!
//! `server` runs a HTTPS server on the configured address and port presenting a standalone
//! Merkle Tree Certificate; `client` connects with a minimal TLS client that verifies that MTC
//! via merkle-works and fetches one page; `issue` issues a new certificate from the demo CA,
//! and creates the CA on its first run; `check` checks the certificate in demo-pki.bin as the
//! server does at start, for `demo-server.sh`. All four read their settings from the configuration
//! file [`mtc::CONFIG_FILE`] in this crate's directory: the host name the demo certificate is
//! issued for, the address and port the server listens on, and how many hours a newly issued
//! certificate is valid. `demo-server.sh` in the repository root makes that file from
//! [`mtc::CONFIG_EXAMPLE_FILE`], issues a certificate when needed and starts the server.

mod client;
mod derx;
mod mtc;
mod server;

/// The exit code of `check` when the certificate in demo-pki.bin loads but is for another
/// host name or is not issued by the CA whose trust anchors are in test-pki/.
const CHECK_NEW_CERTIFICATE_NEEDED: i32 = 3;

/// Check the certificate in demo-pki.bin against the configuration and the public trust
/// anchors in test-pki/. Exit code 0 when it fits, [`CHECK_NEW_CERTIFICATE_NEEDED`] with the
/// reason on standard output when a new certificate fixes it, 1 on any other failure.
fn check_cmd() -> Result<(), Box<dyn std::error::Error>> {
    let config = mtc::load_config(&mtc::config_file())?;
    let path = mtc::pki_file();
    if let Some(reason) = server::check_pki(&path, &config, &mtc::test_pki_dir())? {
        println!("the certificate in {path} does not fit: {reason}");
        std::process::exit(CHECK_NEW_CERTIFICATE_NEEDED);
    }
    Ok(())
}

/// Issue a certificate for the configured host name and validity hours from the demo CA in
/// [`mtc::CA_DIR`], creating the CA when that directory does not exist: append its entry to
/// the CA's log and flush it to disk, then write the certificate, the leaf key and the public
/// trust anchors into demo-pki.bin, and the public half into the repository's test-pki/. The
/// log file stays locked from before it is read until those files are written, so one issue
/// runs at a time.
fn issue_cmd() -> Result<(), Box<dyn std::error::Error>> {
    let config = mtc::load_config(&mtc::config_file())?;
    let ca_dir = mtc::ca_dir();
    let mut opened = mtc::open_or_create_ca(&ca_dir)?;
    if opened.created {
        println!(
            "created the demo CA in {ca_dir}: CA ID {}, log ID {}",
            mtc::CA_ID,
            mtc::log_id().to_oid_dotted()
        );
    }
    let issued = opened
        .ca
        .issue(&config.hostname, config.validity_hours)
        .map_err(|e| {
            format!(
                "cannot issue a demo PKI with the settings in {}: {e}",
                mtc::config_file()
            )
        })?;
    // The entry is in the log, on disk, before the certificate is written anywhere.
    opened.append_log_entry(&issued.log_entry)?;
    mtc::save(&issued.pki, &mtc::pki_file())?;
    mtc::write_public(&issued.pki, &mtc::test_pki_dir())?;
    // Closing the log file releases its lock, now that the files are written.
    drop(opened);
    println!(
        "issued entry {} of log {} of the demo CA: {} (certificate and leaf key) + {}/ (public)",
        issued.index,
        mtc::LOG_NUMBER,
        mtc::pki_file(),
        mtc::test_pki_dir()
    );
    Ok(())
}

#[tokio::main]
async fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    let result = match arg.as_str() {
        "server" => server::run().await,
        "client" => client::run().await,
        "issue" => issue_cmd(),
        "check" => check_cmd(),
        _ => {
            eprintln!(
                "usage: test-httpserver <server|client|issue|check>\n\
                 the settings are read from {}",
                mtc::config_file()
            );
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
