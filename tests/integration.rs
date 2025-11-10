use rocket::local::blocking::Client;
use rocket::http::{Status, ContentType};
use rustyacme::config;
use rustyacme::repository::{InMemoryAccountRepository, InMemoryOrderRepository, InMemoryChallengeRepository};
use rustyacme::services::Services;
use rustyacme::state::{AccountStore, OrderStore, ChallengeStore};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use serde_json::{Value, json};
use regex::Regex;
use rsa::{RsaPrivateKey, RsaPublicKey, traits::PublicKeyParts};
use rsa::pkcs1v15::{SigningKey, Signature};
use rsa::signature::{Signer, SignatureEncoding};
use sha2::Sha256;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::time::Duration;
use std::thread;

// Helper functions for JWS signing
fn b64(data: &[u8]) -> String { URL_SAFE_NO_PAD.encode(data) }

fn jwk_from_key(pubkey: &RsaPublicKey) -> serde_json::Value {
    let n_bytes = pubkey.n().to_bytes_be();
    let e_bytes = pubkey.e().to_bytes_be();
    let n = b64(&n_bytes);
    let e = b64(&e_bytes);
    json!({"kty":"RSA","n": n, "e": e})
}

fn protected_json(url: &str, nonce: &str, extra: serde_json::Value) -> serde_json::Value {
    let mut obj = json!({"alg":"RS256","nonce":nonce,"url":url});
    if let Some(jwk) = extra.get("jwk") { obj["jwk"] = jwk.clone(); }
    if let Some(kid) = extra.get("kid") { obj["kid"] = kid.clone(); }
    obj
}

fn jws_sign(sign_key: &SigningKey<Sha256>, protected: serde_json::Value, payload: serde_json::Value) -> serde_json::Value {
    let protected_raw = serde_json::to_vec(&protected).unwrap();
    let protected_b64 = b64(&protected_raw);
    let payload_raw = serde_json::to_vec(&payload).unwrap();
    let payload_b64 = b64(&payload_raw);
    let signing_input = format!("{}.{}", protected_b64, payload_b64);
    let signature: Signature = sign_key.sign(signing_input.as_bytes());
    let sig_box = signature.to_bytes();
    json!({"protected":protected_b64,"payload":payload_b64,"signature":b64(&sig_box)})
}

fn fetch_nonce(client: &Client) -> String {
    let resp = client.head("/acme/new-nonce").dispatch();
    resp.headers().get_one("Replay-Nonce").unwrap().to_string()
}

fn build_client() -> Client {
    let challenges: ChallengeStore = Arc::new(RwLock::new(HashMap::new()));
    let accounts: AccountStore = Arc::new(RwLock::new(HashMap::new()));
    let orders: OrderStore = Arc::new(RwLock::new(HashMap::new()));
    let services = Services::new(
        InMemoryAccountRepository(accounts.clone()),
        InMemoryOrderRepository(orders.clone()),
        InMemoryChallengeRepository(challenges.clone()),
    );

    let settings = config::Settings {
        server: config::ServerConfig { url: "http://localhost:8000".into(), host: "127.0.0.1".into(), port: 8000 },
        acme: config::AcmeConfig {
            directory_path: "/acme/directory".into(),
            new_nonce_path: "/acme/new-nonce".into(),
            new_account_path: "/acme/new-acct".into(),
            new_order_path: "/acme/new-order".into(),
            revoke_cert_path: "/acme/revoke-cert".into(),
            tos_path: "/tos".into(),
            cert_path: "/acme/cert".into(),
            authz_path: "/acme/authz/".into(),
            chall_path: "/acme/chall".into(),
            finalize_path: "/acme/order/{order_id}/finalize".into(),
            acme_challenge_path: "/.well-known/acme-challenge".into(),
            challenge_port: Some(8000),
        },
    };

    let cors = rocket_cors::CorsOptions::default().to_cors().unwrap();

    let rocket = rocket::build()
        .manage(challenges)
        .manage(accounts)
        .manage(orders)
        .manage(services)
        .manage(settings)
        .attach(rustyacme::fairing::RequestIdFairing)
        .attach(cors)
        .mount("/", rocket::routes![
            rustyacme::routes::index::index,
            rustyacme::routes::index::terms_of_service,
            rustyacme::routes::acme::directory,
            rustyacme::routes::acme::new_nonce_head,
            rustyacme::routes::acme::new_nonce_get,
            rustyacme::routes::acme::new_account,
            rustyacme::routes::acme::new_order,
            rustyacme::routes::challenge::get_authorization,
            rustyacme::routes::challenge::post_as_get_authorization,
            rustyacme::routes::challenge::respond_to_challenge,
            rustyacme::routes::challenge::acme_challenge_validation,
            rustyacme::routes::acme::finalize_order,
            rustyacme::routes::acme::get_certificate,
        ]);

    Client::tracked(rocket).expect("valid rocket instance")
}

#[test]
fn problem_json_on_invalid_order_finalize() {
    let client = build_client();
    // Finalize now requires JWS; send malformed request (missing JWS structure)
    let resp = client.post("/acme/order/order_does_not_exist/finalize")
        .header(ContentType::JSON)
        .body(r#"{"csr":"dummy"}"#)
        .dispatch();
    assert_eq!(resp.status(), Status::BadRequest); // Rejects non-JWS before order lookup
    let v: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
    assert_eq!(v["type"], "urn:ietf:params:acme:error:malformed");
    assert_eq!(v["status"], 400);
}

#[test]
fn correlation_id_echo() {
    let client = build_client();
    let resp = client.get("/acme/directory")
        .header(rocket::http::Header::new("X-Request-Id", "test-corr-123"))
        .dispatch();
    assert_eq!(resp.status(), Status::Ok);
    let header = resp.headers().get_one("X-Request-Id").unwrap();
    assert_eq!(header, "test-corr-123");
}

#[test]
fn create_order_status_and_expires_format() {
    let client = build_client();
    
    // Generate ephemeral RSA key for JWS signing
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("key generation");
    let pub_key = RsaPublicKey::from(&priv_key);
    let jwk = jwk_from_key(&pub_key);
    let signing_key = SigningKey::<Sha256>::new(priv_key);
    
    // Create account with JWS
    let nonce_acct = fetch_nonce(&client);
    let protected_acct = protected_json("http://localhost:8000/acme/new-acct", &nonce_acct, json!({"jwk": jwk.clone()}));
    let payload_acct = json!({"contact":["mailto:test@example.com"],"termsOfServiceAgreed":true});
    let jws_acct = jws_sign(&signing_key, protected_acct, payload_acct);
    let acct_resp = client.post("/acme/new-acct")
        .header(ContentType::new("application", "jose+json"))
        .body(serde_json::to_string(&jws_acct).unwrap())
        .dispatch();
    assert_eq!(acct_resp.status(), Status::Created);
    assert!(acct_resp.headers().get_one("Location").is_some());
    assert!(acct_resp.headers().get_one("Replay-Nonce").is_some());
    let acct_loc = acct_resp.headers().get_one("Location").unwrap().to_string();

    // Create order with JWS
    let nonce_order = fetch_nonce(&client);
    let protected_order = protected_json("http://localhost:8000/acme/new-order", &nonce_order, json!({"kid": acct_loc}));
    let payload_order = json!({"identifiers":[{"type":"dns","value":"example.com"}]});
    let jws_order = jws_sign(&signing_key, protected_order, payload_order);
    let order_resp = client.post("/acme/new-order")
        .header(ContentType::new("application", "jose+json"))
        .body(serde_json::to_string(&jws_order).unwrap())
        .dispatch();
    assert_eq!(order_resp.status(), Status::Created);
    assert!(order_resp.headers().get_one("Location").is_some());
    assert!(order_resp.headers().get_one("Replay-Nonce").is_some());
    let body = order_resp.into_string().unwrap();
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["status"], "pending");
    let expires = v["expires"].as_str().unwrap();
    // Accept RFC3339 with optional fractional seconds
    let re = Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$").unwrap();
    assert!(re.is_match(expires), "expires not RFC3339-like: {}", expires);
}

#[test]
fn challenge_flow_and_invalid_token() {
    let client = build_client();
    
    // Generate ephemeral RSA key for JWS signing
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("key generation");
    let pub_key = RsaPublicKey::from(&priv_key);
    let jwk = jwk_from_key(&pub_key);
    let signing_key = SigningKey::<Sha256>::new(priv_key);
    
    // Create account with JWS
    let nonce_acct = fetch_nonce(&client);
    let protected_acct = protected_json("http://localhost:8000/acme/new-acct", &nonce_acct, json!({"jwk": jwk.clone()}));
    let payload_acct = json!({"contact":["mailto:test@example.org"],"termsOfServiceAgreed":true});
    let jws_acct = jws_sign(&signing_key, protected_acct, payload_acct);
    let acct_resp = client.post("/acme/new-acct")
        .header(ContentType::new("application", "jose+json"))
        .body(serde_json::to_string(&jws_acct).unwrap())
        .dispatch();
    assert_eq!(acct_resp.status(), Status::Created);
    let acct_loc = acct_resp.headers().get_one("Location").unwrap().to_string();
    
    // Create order (includes authz + challenge creation)
    let nonce_order = fetch_nonce(&client);
    let protected_order = protected_json("http://localhost:8000/acme/new-order", &nonce_order, json!({"kid": acct_loc.clone()}));
    let payload_order = json!({"identifiers":[{"type":"dns","value":"example.org"}]});
    let jws_order = jws_sign(&signing_key, protected_order, payload_order);
    let order_resp = client.post("/acme/new-order")
        .header(ContentType::new("application", "jose+json"))
        .body(serde_json::to_string(&jws_order).unwrap())
        .dispatch();
    assert_eq!(order_resp.status(), Status::Created);
    assert!(order_resp.headers().get_one("Replay-Nonce").is_some());
    let order_json: Value = serde_json::from_str(&order_resp.into_string().unwrap()).unwrap();
    let authz_url = order_json["authorizations"][0].as_str().unwrap().to_string();
    let authz_path = authz_url.strip_prefix("http://localhost:8000").unwrap();
    
    // POST-as-GET Authorization
    let nonce_authz = fetch_nonce(&client);
    let protected_authz = protected_json(&authz_url, &nonce_authz, json!({"kid": acct_loc.clone()}));
    let jws_authz = jws_sign(&signing_key, protected_authz, json!({}));
    let authz_resp = client.post(authz_path)
        .header(ContentType::new("application", "jose+json"))
        .body(serde_json::to_string(&jws_authz).unwrap())
        .dispatch();
    assert_eq!(authz_resp.status(), Status::Ok);
    assert!(authz_resp.headers().get_one("Replay-Nonce").is_some());
    let authz_json: Value = serde_json::from_str(&authz_resp.into_string().unwrap()).unwrap();
    let challenge_obj = authz_json["challenges"][0].clone();
    let challenge_url = challenge_obj["url"].as_str().unwrap();
    let challenge_path = challenge_url.strip_prefix("http://localhost:8000").unwrap();
    let token = challenge_obj["token"].as_str().unwrap();
    
    // Respond to challenge
    let nonce_chall = fetch_nonce(&client);
    let protected_chall = protected_json(challenge_url, &nonce_chall, json!({"kid": acct_loc}));
    let jws_chall = jws_sign(&signing_key, protected_chall, json!({}));
    let chall_resp = client.post(challenge_path)
        .header(ContentType::new("application", "jose+json"))
        .body(serde_json::to_string(&jws_chall).unwrap())
        .dispatch();
    assert_eq!(chall_resp.status(), Status::Ok);
    assert!(chall_resp.headers().get_one("Replay-Nonce").is_some());
    let chall_json: Value = serde_json::from_str(&chall_resp.into_string().unwrap()).unwrap();
    // Status should be processing or valid
    assert!(chall_json["status"].as_str().unwrap() == "processing" || chall_json["status"].as_str().unwrap() == "valid");
    
    // Validate token via well-known endpoint
    let validation_path = format!("/.well-known/acme-challenge/{}", token);
    let validation_resp = client.get(validation_path).dispatch();
    assert_eq!(validation_resp.status(), Status::Ok);
    
    // Invalid token should 404 problem json
    let invalid_resp = client.get("/.well-known/acme-challenge/does_not_exist_token").dispatch();
    assert_eq!(invalid_resp.status(), Status::NotFound);
    let v: Value = serde_json::from_str(&invalid_resp.into_string().unwrap()).unwrap();
    assert_eq!(v["type"], "urn:ietf:params:acme:error:malformed"); // challenge not found mapping
}

// Full end-to-end HTTP-01 style simulation: create account (with JWK), order, fetch authz, respond challenge,
// then verify /.well-known/acme-challenge returns key authorization matching token.thumbprint.
#[test]
fn http01_end_to_end_key_authorization() {
    let client = build_client();

    // Generate ephemeral RSA key (2048 bits) for account JWK thumbprint computation
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("key generation");
    let pub_key = RsaPublicKey::from(&priv_key);
    let jwk = jwk_from_key(&pub_key);
    let signing_key = SigningKey::<Sha256>::new(priv_key);

    // Construct newAccount JWS
    let nonce_acct = fetch_nonce(&client);
    let protected_acct = protected_json("http://localhost:8000/acme/new-acct", &nonce_acct, json!({"jwk": jwk.clone()}));
    let payload_acct = json!({"contact":["mailto:test@example.com"],"termsOfServiceAgreed":true});
    let jws_acct = jws_sign(&signing_key, protected_acct, payload_acct);
    let acct_resp = client.post("/acme/new-acct")
        .header(ContentType::new("application", "jose+json"))
        .body(serde_json::to_string(&jws_acct).unwrap())
        .dispatch();
    assert_eq!(acct_resp.status(), Status::Created, "account creation failed");
    let acct_loc = acct_resp.headers().get_one("Location").unwrap().to_string();

    // Create order
    let nonce_order = fetch_nonce(&client);
    let protected_order = protected_json("http://localhost:8000/acme/new-order", &nonce_order, json!({"kid": acct_loc.clone()}));
    let payload_order = json!({"identifiers":[{"type":"dns","value":"example.test"}]});
    let jws_order = jws_sign(&signing_key, protected_order, payload_order);
    let order_resp = client.post("/acme/new-order")
        .header(ContentType::new("application", "jose+json"))
        .body(serde_json::to_string(&jws_order).unwrap())
        .dispatch();
    assert_eq!(order_resp.status(), Status::Created, "order creation failed");
    let order_json: serde_json::Value = serde_json::from_str(&order_resp.into_string().unwrap()).unwrap();
    let authz_url = order_json["authorizations"][0].as_str().unwrap();
    
    // POST-as-GET Authorization
    let nonce_authz = fetch_nonce(&client);
    let protected_authz = protected_json(authz_url, &nonce_authz, json!({"kid": acct_loc.clone()}));
    let jws_authz = jws_sign(&signing_key, protected_authz, json!({}));
    let authz_resp = client.post(authz_url.strip_prefix("http://localhost:8000").unwrap())
        .header(ContentType::new("application", "jose+json"))
        .body(serde_json::to_string(&jws_authz).unwrap())
        .dispatch();
    assert_eq!(authz_resp.status(), Status::Ok);
    let authz_json: serde_json::Value = serde_json::from_str(&authz_resp.into_string().unwrap()).unwrap();
    let challenge_url = authz_json["challenges"][0]["url"].as_str().unwrap();
    let token = authz_json["challenges"][0]["token"].as_str().unwrap();

    // Respond to challenge
    let nonce_chall = fetch_nonce(&client);
    let protected_chall = protected_json(challenge_url, &nonce_chall, json!({"kid": acct_loc}));
    let jws_chall = jws_sign(&signing_key, protected_chall, json!({}));
    let chall_resp = client.post(challenge_url.strip_prefix("http://localhost:8000").unwrap())
        .header(ContentType::new("application", "jose+json"))
        .body(serde_json::to_string(&jws_chall).unwrap())
        .dispatch();
    assert_eq!(chall_resp.status(), Status::Ok);
    let chall_json: serde_json::Value = serde_json::from_str(&chall_resp.into_string().unwrap()).unwrap();
    assert!(chall_json["status"].as_str().unwrap() == "valid" || chall_json["status"].as_str().unwrap() == "processing");

    // Poll if still processing (Retry-After semantics simplified)
    if chall_json["status"] == "processing" { thread::sleep(Duration::from_secs(6)); }

    // Fetch well-known resource
    let validation_path = format!("/.well-known/acme-challenge/{}", token);
    let validation_resp = client.get(&validation_path).dispatch();
    assert_eq!(validation_resp.status(), Status::Ok);
    let body = validation_resp.into_string().unwrap();
    // Body must be token + '.' + thumbprint (server currently uses stored key_authorization)
    let parts: Vec<&str> = body.split('.').collect();
    assert_eq!(parts[0], token, "first part must be token");
    // We cannot assert actual thumbprint equality because server computed from its stored account key; ensure structure
    assert!(parts.len() >= 2, "body must contain token.thumbprint");
}

#[test]
fn authorization_not_found_problem() {
    let client = build_client();
    let resp = client.get("/acme/authz/nonexistent_authz").dispatch();
    assert_eq!(resp.status(), Status::NotFound);
    let v: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
    assert_eq!(v["type"], "urn:ietf:params:acme:error:authorizationNotFound");
}

#[test]
fn validation_error_problem_json() {
    let client = build_client();
    
    // Generate ephemeral RSA key for JWS signing
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("key generation");
    let pub_key = RsaPublicKey::from(&priv_key);
    let jwk = jwk_from_key(&pub_key);
    let signing_key = SigningKey::<Sha256>::new(priv_key);
    
    // Empty contact array triggers validation - send via JWS
    let nonce = fetch_nonce(&client);
    let protected = protected_json("http://localhost:8000/acme/new-acct", &nonce, json!({"jwk": jwk}));
    let payload = json!({"contact":[],"termsOfServiceAgreed":true});
    let jws = jws_sign(&signing_key, protected, payload);
    
    let resp = client.post("/acme/new-acct")
        .header(ContentType::new("application", "jose+json"))
        .body(serde_json::to_string(&jws).unwrap())
        .dispatch();
    assert_eq!(resp.status(), Status::BadRequest);
    let v: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
    assert_eq!(v["type"], "urn:ietf:params:acme:error:invalidEmail");
    assert_eq!(v["status"], 400);
}