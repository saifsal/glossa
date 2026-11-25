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
/// systemd `LoadCredential=` name holding the authcraft client key.
const AUTHCRAFT_KEY_CREDENTIAL: &str = "authcraft-key";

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
         --mail-endpoint URL   Override the Resend endpoint (testing)\n\
         --authcraft-issuer URL     Enable \"Sign in with authcraft\" (e.g. https://authcraft.accumu.cc)\n\
         --authcraft-client-id ID   Client ID registered with authcraft (default glossa)\n\
         --authcraft-key-file PATH  Ed25519 client key (default: $CREDENTIALS_DIRECTORY/{AUTHCRAFT_KEY_CREDENTIAL})\n\
         --authcraft-keygen PATH    Write a new client key to PATH, print its public JWK, and exit\n\n\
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
    authcraft_issuer: Option<String>,
    authcraft_client_id: String,
    authcraft_key_file: Option<PathBuf>,
    authcraft_keygen: Option<PathBuf>,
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
        authcraft_issuer: None,
        authcraft_client_id: "glossa".to_string(),
        authcraft_key_file: None,
        authcraft_keygen: None,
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
            "--authcraft-issuer" => parsed.authcraft_issuer = Some(value()),
            "--authcraft-client-id" => parsed.authcraft_client_id = value(),
            "--authcraft-key-file" => parsed.authcraft_key_file = Some(PathBuf::from(value())),
            "--authcraft-keygen" => parsed.authcraft_keygen = Some(PathBuf::from(value())),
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

/// "Sign in with authcraft" settings, when `--authcraft-issuer` is given.
fn authcraft_config(
    args: &Args,
) -> Result<Option<glossa::oidc::AuthcraftConfig>, Box<dyn std::error::Error>> {
    let Some(issuer) = args.authcraft_issuer.clone() else {
        return Ok(None);
    };
    let public_url = args
        .public_url
        .as_deref()
        .ok_or("--authcraft-issuer needs --public-url (for the redirect URI)")?
        .trim_end_matches('/');
    let key_file = match &args.authcraft_key_file {
        Some(path) => path.clone(),
        None => PathBuf::from(
            env::var_os("CREDENTIALS_DIRECTORY")
                .ok_or("--authcraft-issuer needs --authcraft-key-file or systemd LoadCredential")?,
        )
        .join(AUTHCRAFT_KEY_CREDENTIAL),
    };
    let signing_key_pkcs8 =
        std::fs::read(&key_file).map_err(|e| format!("reading {}: {e}", key_file.display()))?;
    Ok(Some(glossa::oidc::AuthcraftConfig {
        issuer,
        client_id: args.authcraft_client_id.clone(),
        redirect_uri: format!("{public_url}/auth/authcraft/callback"),
        signing_key_pkcs8,
        secure_cookies: args.secure_cookies,
    }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = parse_args();
    if let Some(path) = &args.authcraft_keygen {
        let jwk = glossa::oidc::keygen(path)?;
        eprintln!(
            "wrote {} (mode 0400); register this public key with authcraft:",
            path.display()
        );
        println!("{jwk}");
        return Ok(());
    }
    let mailer = mailer_from(&args)?;
    let mut state = AppState::try_new(&args.data_dir, args.secure_cookies)?;
    if let Some(url) = &args.public_url {
        state.auth = state.auth.with_public_url(url);
    }
    if let Some(cfg) = authcraft_config(&args)? {
        eprintln!(
            "sign in with authcraft: {} as {}",
            cfg.issuer, cfg.client_id
        );
        state = state.with_authcraft(&args.data_dir, cfg)?;
        if let Some(rp) = &state.authcraft {
            // The public half, to register in authcraft's clients.json.
            eprintln!("authcraft client JWK: {}", rp.public_jwk());
        }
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
