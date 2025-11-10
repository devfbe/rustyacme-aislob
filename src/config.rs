use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct Settings {
    pub server: ServerConfig,
    pub acme: AcmeConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct ServerConfig {
    pub url: String,
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct AcmeConfig {
    pub directory_path: String,
    pub new_nonce_path: String,
    pub new_account_path: String,
    pub new_order_path: String,
    pub revoke_cert_path: String,
    pub tos_path: String,
    pub cert_path: String,
    pub authz_path: String,
    pub chall_path: String,
    pub finalize_path: String,
    pub acme_challenge_path: String,
    pub challenge_port: Option<u16>, // Non-standard override for HTTP-01 port (default 80). Test environment uses 8000.
}

use clap::{Arg, Command};

#[derive(Debug)]
#[allow(dead_code)]
pub struct Cli {
    pub config: String,
    pub port: Option<u16>,
    pub host: Option<String>,
    pub url: Option<String>,
}

impl Cli {
    pub fn parse() -> Self {
        let matches = Command::new("rustyacme")
            .version("0.1.0")
            .author("Autor")
            .about("ACME v2 Server")
            .arg(Arg::new("config")
                .long("config")
                .env("RUSTYACME_CONFIG")
                .default_value("config.yaml")
                .help("Pfad zur Konfigurationsdatei"))
            .arg(Arg::new("port")
                .long("port")
                .env("RUSTYACME_PORT")
                .value_parser(clap::value_parser!(u16))
                .help("Server-Port"))
            .arg(Arg::new("host")
                .long("host")
                .env("RUSTYACME_HOST")
                .help("Server-Host"))
            .arg(Arg::new("url")
                .long("url")
                .env("RUSTYACME_URL")
                .help("Server-URL"))
            .get_matches();

        Cli {
            config: matches.get_one::<String>("config").cloned().unwrap_or_else(|| "config.yaml".to_string()),
            port: matches.get_one::<u16>("port").cloned(),
            host: matches.get_one::<String>("host").cloned(),
            url: matches.get_one::<String>("url").cloned(),
        }
    }
    
    pub fn apply_to_settings(&self, settings: &mut Settings) {
        if let Some(port) = self.port {
            settings.server.port = port;
        }
        if let Some(ref host) = self.host {
            settings.server.host = host.clone();
        }
        if let Some(ref url) = self.url {
            settings.server.url = url.clone();
        }
    }
}
