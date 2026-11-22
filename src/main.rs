use glossa::{app, AppState};
use std::net::SocketAddr;

/// Loopback only: Caddy terminates TLS and proxies to this address.
const ADDR: ([u8; 4], u16) = ([127, 0, 0, 1], 8082);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state = AppState::try_new()?;
    let addr = SocketAddr::from(ADDR);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    eprintln!("glossa listening on http://{addr}");
    axum::serve(listener, app(state)).await?;
    Ok(())
}
