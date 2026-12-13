//! test-httpserver — tiny demo tools for merkle-works.
//!
//! `server` runs a HTTPS server on [`server::BIND_ADDR`] (0.0.0.0:18443) presenting a
//! standalone Merkle Tree Certificate; `client` connects with a minimal TLS client that
//! verifies that MTC via merkle-works and fetches one page.

mod client;
mod derx;
mod mtc;
mod server;

/// Re-issue the demo PKI: full (incl. private keys) into demo-pki.bin, public half into the
/// sibling merkle-works repo's test-pki/.
fn issue_cmd() -> Result<(), Box<dyn std::error::Error>> {
    let pki = mtc::issue();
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
            eprintln!("usage: test-httpserver <server|client|issue>");
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
