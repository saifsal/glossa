use glossa::mailer::{self, Mailer, ResendConfig, RESEND_ENDPOINT};
use glossa::{app, AppState};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process;
use std::time::Duration;

/// Loopback only: Caddy terminates TLS and proxies to this address.
const ADDR: ([u8; 4], u16) = ([127, 0, 0, 1], 8082);
/// systemd `LoadCredential=` name holding the Resend API key.
const KEY_CREDENTIAL: &str = "resend-api-key";

fn usage() -> ! {
    eprintln!(
        "Usage: glossa [--data-dir DIR] [--secure-cookies] [--public-url URL]\n\
         \x20             [--mail-from ADDR] [--mail-reply-to ADDR] [--mail-key-file PATH]\n\n\
         --data-dir DIR        SQLite directory (default ./data)\n\
         --secure-cookies      Set Secure on session cookies (use behind HTTPS)\n\
         --public-url URL      Origin used in email links (default http://localhost:8082)\n\
         --mail-from ADDR      Sender, e.g. \"Glossa <noreply@accumu.cc>\"; enables Resend\n\
         --mail-reply-to ADDR  Reply-To on outgoing mail\n\
         --mail-key-file PATH  Resend API key file (default: $CREDENTIALS_DIRECTORY/{KEY_CREDENTIAL})\n\
         --mail-endpoint URL   Override the Resend endpoint (testing)\n\n\
         Without --mail-from, emails are printed to stderr instead of sent."
    );
    process::exit(2);
}

struct Args {
    data_dir: PathBuf,
    secure_cookies: bool,
    public_url: Option<String>,
    mail_from: Option<String>,
    mail_reply_to: Option<String>,
    mail_key_file: Option<PathBuf>,
    mail_endpoint: String,
}

fn parse_args() -> Args {
    let mut parsed = Args {
        data_dir: PathBuf::from("./data"),
        secure_cookies: false,
        public_url: None,
        mail_from: None,
        mail_reply_to: None,
        mail_key_file: None,
        mail_endpoint: RESEND_ENDPOINT.to_string(),
    };
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| usage());
        match arg.as_str() {
            "--data-dir" => parsed.data_dir = PathBuf::from(value()),
            "--secure-cookies" => parsed.secure_cookies = true,
            "--public-url" => parsed.public_url = Some(value()),
            "--mail-from" => parsed.mail_from = Some(value()),
            "--mail-reply-to" => parsed.mail_reply_to = Some(value()),
            "--mail-key-file" => parsed.mail_key_file = Some(PathBuf::from(value())),
            "--mail-endpoint" => parsed.mail_endpoint = value(),
            _ => usage(),
        }
    }
    parsed
}

/// Resend when a sender is configured (the key is then required), otherwise
/// log mode for local development.
fn mailer_from(args: &Args) -> Result<Mailer, Box<dyn std::error::Error>> {
    let Some(from) = args.mail_from.clone() else {
        eprintln!("mail: no --mail-from; printing emails to stderr");
        return Ok(Mailer::Log);
    };
    let key_file = match &args.mail_key_file {
        Some(path) => path.clone(),
        None => PathBuf::from(
            env::var_os("CREDENTIALS_DIRECTORY")
                .ok_or("--mail-from needs --mail-key-file or systemd LoadCredential")?,
        )
        .join(KEY_CREDENTIAL),
    };
    let api_key = std::fs::read_to_string(&key_file)
        .map_err(|e| format!("reading {}: {e}", key_file.display()))?
        .trim()
        .to_string();
    if api_key.is_empty() {
        return Err(format!("{} is empty", key_file.display()).into());
    }
    Ok(Mailer::Resend(ResendConfig {
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()?,
        endpoint: args.mail_endpoint.clone(),
        api_key,
        from,
        reply_to: args.mail_reply_to.clone(),
    }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args();
    let mailer = mailer_from(&args)?;
    let mut state = AppState::try_new(&args.data_dir, args.secure_cookies)?;
    if let Some(url) = &args.public_url {
        state.auth = state.auth.with_public_url(url);
    }
    tokio::spawn(mailer::run(state.auth.outbox(), mailer));
    let addr = SocketAddr::from(ADDR);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    eprintln!(
        "glossa listening on http://{addr} (data-dir {})",
        args.data_dir.display()
    );
    axum::serve(listener, app(state)).await?;
    Ok(())
}
