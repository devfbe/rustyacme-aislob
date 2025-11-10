#[macro_use]
extern crate rocket;

mod config;
mod error;
mod models;
mod routes;
mod state;
mod utils;
mod repository;
mod services;
mod fairing;
mod response;
mod jws;
mod nonce;
mod pretty_log;
mod audit;

use rocket_cors::{AllowedOrigins, CorsOptions};
use ::config::{Config, File, Environment};
use state::{ChallengeStore, AccountStore, OrderStore};
use services::{Services};
use repository::{InMemoryAccountRepository, InMemoryOrderRepository, InMemoryChallengeRepository};
use std::collections::HashMap;
use tracing::info;

#[launch]
fn rocket() -> _ {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"))
        )
        .init();

    info!("Starting RustyACME server");

    let cli = config::Cli::parse();
    info!("Loading config from: {}", cli.config);

    let s = Config::builder()
        .add_source(File::with_name(&cli.config).required(false))
        .add_source(Environment::with_prefix("RUSTYACME").separator("_"));

    let mut settings: config::Settings = s
        .build()
        .expect("Failed to build config")
        .try_deserialize()
        .expect("Failed to deserialize config");

    // Apply CLI overrides
    cli.apply_to_settings(&mut settings);
    
    info!("Server URL: {}", settings.server.url);
    info!("Server Host: {}", settings.server.host);
    info!("Server Port: {}", settings.server.port);

    // Initialize stores
    let challenges: ChallengeStore = std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new()));
    let accounts: AccountStore = std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new()));
    let orders: OrderStore = std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new()));

    let services = Services::new(
        InMemoryAccountRepository(accounts.clone()),
        InMemoryOrderRepository(orders.clone()),
        InMemoryChallengeRepository(challenges.clone()),
    );

    // CORS configuration
    let cors = CorsOptions::default()
        .allowed_origins(AllowedOrigins::all())
        .to_cors()
        .expect("Failed to create CORS");

    rocket::build()
    .attach(fairing::RequestIdFairing)
    .attach(pretty_log::PrettyLogFairing)
    .manage(challenges)
    .manage(accounts)
    .manage(orders)
    .manage(services)
        .manage(settings)
        .attach(cors)
        .mount(
            "/",
            routes![
                routes::index::index,
                routes::index::terms_of_service,
                routes::acme::directory,
                routes::acme::new_nonce_head,
                routes::acme::new_nonce_get,
                routes::acme::new_account,
                routes::acme::new_order,
                routes::acme::get_order,
                routes::challenge::get_authorization,
                routes::challenge::post_as_get_authorization,
                routes::challenge::respond_to_challenge,
                routes::challenge::acme_challenge_validation,
                routes::acme::finalize_order,
                routes::acme::get_certificate,
                routes::acme::get_certificate_post,
            ],
        )
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rocket::local::blocking::Client;
    use rocket::http::{Status, ContentType};
    use crate::repository::{InMemoryAccountRepository, InMemoryOrderRepository, InMemoryChallengeRepository};
    use crate::services::Services;

    fn create_test_client() -> Client {
        let challenges: ChallengeStore = std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let accounts: AccountStore = std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let orders: OrderStore = std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new()));

        let settings = config::Settings {
            server: config::ServerConfig {
                url: "http://localhost:8000".to_string(),
                host: "127.0.0.1".to_string(),
                port: 8000,
            },
            acme: config::AcmeConfig {
                directory_path: "/acme/directory".to_string(),
                new_nonce_path: "/acme/new-nonce".to_string(),
                new_account_path: "/acme/new-acct".to_string(),
                new_order_path: "/acme/new-order".to_string(),
                revoke_cert_path: "/acme/revoke-cert".to_string(),
                tos_path: "/tos".to_string(),
                cert_path: "/acme/cert".to_string(),
                authz_path: "/acme/authz/".to_string(),
                chall_path: "/acme/chall".to_string(),
                finalize_path: "/acme/order/{order_id}/finalize".to_string(),
                acme_challenge_path: "/.well-known/acme-challenge".to_string(),
                challenge_port: Some(8000),
            },
        };

        let cors = CorsOptions::default()
            .allowed_origins(AllowedOrigins::all())
            .to_cors()
            .expect("Failed to create CORS");

        let services = Services::new(
            InMemoryAccountRepository(accounts.clone()),
            InMemoryOrderRepository(orders.clone()),
            InMemoryChallengeRepository(challenges.clone()),
        );

        let rocket = rocket::build()
            .manage(challenges)
            .manage(accounts)
            .manage(orders)
            .manage(services)
            .manage(settings)
            .attach(cors)
            .mount(
                "/",
                routes![
                    routes::index::index,
                    routes::index::terms_of_service,
                    routes::acme::directory,
                    routes::acme::new_nonce_head,
                    routes::acme::new_nonce_get,
                    routes::acme::new_account,
                    routes::acme::new_order,
                    routes::acme::get_order,
                    routes::challenge::get_authorization,
                    routes::challenge::respond_to_challenge,
                    routes::challenge::acme_challenge_validation,
                    routes::acme::finalize_order,
                    routes::acme::get_certificate,
                    routes::acme::get_certificate_post,
                ],
            );

        Client::tracked(rocket).expect("valid rocket instance")
    }

    #[test]
    fn test_index() {
        let client = create_test_client();
        let response = client.get("/").dispatch();
        assert_eq!(response.status(), Status::Ok);
        assert!(response.into_string().unwrap().contains("RustyACME"));
    }

    #[test]
    fn test_directory() {
        let client = create_test_client();
        let response = client.get("/acme/directory").dispatch();
        assert_eq!(response.status(), Status::Ok);

        let body = response.into_string().unwrap();
        assert!(body.contains("newNonce"));
        assert!(body.contains("newAccount"));
        assert!(body.contains("newOrder"));
    }

    #[test]
    fn test_new_nonce() {
        let client = create_test_client();
        let response = client.head("/acme/new-nonce").dispatch();
        assert_eq!(response.status(), Status::NoContent);

        let response = client.get("/acme/new-nonce").dispatch();
        assert_eq!(response.status(), Status::NoContent);
    }

    #[test]
    #[ignore]
    fn test_new_account() {
        let client = create_test_client();
        let account_request = r#"{
            "contact": ["mailto:test@example.com"],
            "termsOfServiceAgreed": true
        }"#;

        let response = client
            .post("/acme/new-acct")
            .header(ContentType::JSON)
            .body(account_request)
            .dispatch();

        assert_eq!(response.status(), Status::Created);
        assert!(response.headers().get_one("Location").is_some());
        assert!(response.headers().get_one("Replay-Nonce").is_some());
        let body = response.into_string().unwrap();
        assert!(body.contains("valid"));
        assert!(body.contains("test@example.com"));
    }

    #[test]
    #[ignore]
    fn test_new_order() {
        let client = create_test_client();
        let order_request = r#"{
            "identifiers": [
                {"type": "dns", "value": "example.com"}
            ]
        }"#;

        let response = client
            .post("/acme/new-order")
            .header(ContentType::JSON)
            .body(order_request)
            .dispatch();

        assert_eq!(response.status(), Status::Created);
        assert!(response.headers().get_one("Location").is_some());
        assert!(response.headers().get_one("Replay-Nonce").is_some());
        let body = response.into_string().unwrap();
        assert!(body.contains("pending"));
        assert!(body.contains("authorizations"));
        assert!(body.contains("example.com"));
    }

    #[test]
    fn test_terms_of_service() {
        let client = create_test_client();
        let response = client.get("/tos").dispatch();
        assert_eq!(response.status(), Status::Ok);
        assert!(response.into_string().unwrap().contains("Terms of Service"));
    }
    
    #[test]
    fn test_invalid_account_request() {
        let client = create_test_client();
        let account_request = r#"{
            "contact": [],
            "termsOfServiceAgreed": true
        }"#;

        let response = client
            .post("/acme/new-acct")
            .header(ContentType::JSON)
            .body(account_request)
            .dispatch();

        assert_eq!(response.status(), Status::BadRequest);
    }
    
    #[test]
    fn test_invalid_order_request() {
        let client = create_test_client();
        let order_request = r#"{
            "identifiers": []
        }"#;

        let response = client
            .post("/acme/new-order")
            .header(ContentType::JSON)
            .body(order_request)
            .dispatch();

        assert_eq!(response.status(), Status::BadRequest);
    }
}
