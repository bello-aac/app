// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `bello-server`: runs the sync server. See the crate README.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use bello_server::clock::SystemClock;
use bello_server::config::{Config, is_valid_origin};
use bello_server::net;
use bello_server::service::Service;
use bello_server::store::SqliteStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

const USAGE: &str = "\
Usage: bello-server [options]

  --listen ADDR          Address to listen on (default 127.0.0.1:8443)
  --origin ORIGIN        This server's canonical origin, e.g. https://sync.example.org
  --db PATH              SQLite database file (default bello-server.sqlite)
  --cert PATH            PEM certificate chain
  --key PATH             PEM private key
  --self-signed HOST     Generate a throwaway self-signed certificate for HOST
                         instead of --cert and --key (local development only)
  --creation-token TOKEN Require this token to create a space (repeatable;
                         visible in the process list, so prefer the two below)
  --creation-token-file PATH
                         Read creation tokens from a file, one per line
  --help                 Show this help

Environment:
  BELLO_CREATION_TOKENS  Creation tokens, separated by commas
";

struct Args {
    listen: SocketAddr,
    origin: Option<String>,
    db: PathBuf,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    self_signed: Option<String>,
    tokens: Vec<Vec<u8>>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        listen: "127.0.0.1:8443".parse().map_err(|_| "bad default")?,
        origin: None,
        db: PathBuf::from("bello-server.sqlite"),
        cert: None,
        key: None,
        self_signed: None,
        tokens: Vec::new(),
    };
    if let Ok(list) = std::env::var("BELLO_CREATION_TOKENS") {
        args.tokens.extend(
            list.split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(|t| t.as_bytes().to_vec()),
        );
    }
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        if flag == "--help" || flag == "-h" {
            return Err(String::new());
        }
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--listen" => {
                args.listen = value
                    .parse()
                    .map_err(|_| format!("bad listen address: {value}"))?;
            }
            "--origin" => args.origin = Some(value),
            "--db" => args.db = PathBuf::from(value),
            "--cert" => args.cert = Some(PathBuf::from(value)),
            "--key" => args.key = Some(PathBuf::from(value)),
            "--self-signed" => args.self_signed = Some(value),
            "--creation-token" => args.tokens.push(value.into_bytes()),
            "--creation-token-file" => {
                let text =
                    std::fs::read_to_string(&value).map_err(|e| format!("reading {value}: {e}"))?;
                args.tokens.extend(
                    text.lines()
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .map(|t| t.as_bytes().to_vec()),
                );
            }
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    Ok(args)
}

type Identity = (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>);

fn load_identity(args: &Args) -> Result<Identity, String> {
    if let Some(host) = &args.self_signed {
        let (cert, key) =
            net::self_signed(&[host.as_str()]).map_err(|e| format!("certificate: {e}"))?;
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
            base64(cert.as_ref())
        );
        eprintln!("Self-signed certificate for {host} (clients must be told to trust it):\n{pem}");
        return Ok((vec![cert], key));
    }
    let (Some(cert), Some(key)) = (&args.cert, &args.key) else {
        return Err("give --cert and --key, or --self-signed HOST".into());
    };
    let certs = CertificateDer::pem_file_iter(cert)
        .and_then(|i| i.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("reading {}: {e}", cert.display()))?;
    let key =
        PrivateKeyDer::from_pem_file(key).map_err(|e| format!("reading {}: {e}", key.display()))?;
    Ok((certs, key))
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for (i, chunk) in bytes.chunks(3).enumerate() {
        if i > 0 && i % 16 == 0 {
            out.push('\n');
        }
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for j in 0..4 {
            if j <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * j)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn main() -> ExitCode {
    tracing_subscriber::fmt().with_target(false).init();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) if e.is_empty() => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("{e}\n\n{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bello-server: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<(), String> {
    let origin = match (&args.origin, &args.self_signed) {
        (Some(o), _) => o.clone(),
        (None, Some(host)) if args.listen.port() == 443 => format!("https://{host}"),
        (None, Some(host)) => format!("https://{host}:{}", args.listen.port()),
        (None, None) => return Err("--origin is required".into()),
    };
    if !is_valid_origin(&origin) {
        return Err(format!(
            "{origin} is not a canonical origin (https://host[:port], lowercase, no path)"
        ));
    }
    let (certs, key) = load_identity(&args)?;
    let tls = net::tls_config(certs, key).map_err(|e| format!("TLS configuration: {e}"))?;
    let store = SqliteStore::open(&args.db).map_err(|e| e.to_string())?;
    let mut config = Config::new(origin.clone());
    config.creation_tokens = args.tokens;
    let service = Arc::new(Service::new(Arc::new(store), config, Arc::new(SystemClock)));
    let runtime = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
    runtime.block_on(async {
        let listener = tokio::net::TcpListener::bind(args.listen)
            .await
            .map_err(|e| format!("binding {}: {e}", args.listen))?;
        tracing::info!(%origin, "bello-server starting");
        net::serve_until(listener, tls, service, async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| e.to_string())
    })
}
