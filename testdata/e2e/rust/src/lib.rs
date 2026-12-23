use std::error::Error;
use std::io::{self, Write};
use std::time::Duration;

fn verify_http() -> Result<(), Box<dyn Error>> {
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .max_redirects(0)
        .http_status_as_error(false)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent.get("https://example.com/").call()?;
    if response.status() != 200 {
        return Err(format!("expected HTTP 200, got {}", response.status()).into());
    }
    io::copy(&mut response.body_mut().as_reader(), &mut io::sink())?;
    Ok(())
}

#[no_mangle]
pub extern "C" fn StartW() {
    if let Err(error) = verify_http() {
        eprintln!("Rust fixture: {error}");
        std::process::exit(1);
    }

    // The entry stub exits directly, so flush before returning to it.
    let mut stdout = io::stdout().lock();
    if writeln!(stdout, "MALASADA_E2E_RUST_HTTP_200")
        .and_then(|()| stdout.flush())
        .is_err()
    {
        std::process::exit(1);
    }
}
