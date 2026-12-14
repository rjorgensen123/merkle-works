//! test-httpserver — tiny demo tools for merkle-works.
//!
//! `server` runs a HTTPS server on the configured address and port presenting a standalone
//! Merkle Tree Certificate; `client` connects with a minimal TLS client that verifies that MTC
//! via merkle-works and fetches one page; `issue` issues a new demo PKI. All three read their
//! settings from the configuration file [`mtc::CONFIG_FILE`] in this crate's directory: the
//! host name the demo certificate is issued for, the address and port the server listens on,
//! and how many hours a newly issued certificate is valid. `demo-server.sh` in the repository
//! root makes that file from [`mtc::CONFIG_EXAMPLE_FILE`], issues the PKI and starts the
//! server.

mod client;
mod derx;
mod mtc;
mod server;

/// Re-issue the demo PKI for the configured host name and validity hours: full (incl. private
/// keys) into demo-pki.bin, public half into the repository's test-pki/.
fn issue_cmd() -> Result<(), Box<dyn std::error::Error>> {
    let config = mtc::load_config(&mtc::config_file())?;
    let pki = mtc::issue(&config.hostname, config.validity_hours).map_err(|e| {
        format!(
            "cannot issue a demo PKI with the settings in {}: {e}",
            mtc::config_file()
        )
    })?;
    mtc::save(&pki, &mtc::pki_file())?;
    mtc::write_public(&pki, &mtc::test_pki_dir())?;
    println!(
        "issued demo PKI: {} (full) + {}/ (public)",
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
        _ => {
            eprintln!(
                "usage: test-httpserver <server|client|issue>\n\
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
