use std::time::Duration;
use tokio::time::sleep;
use serde_json::json;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rsa::{RsaPrivateKey, RsaPublicKey};
use rsa::traits::PublicKeyParts;
use rsa::pkcs1v15::{SigningKey, Signature};
use rsa::signature::{Signer, SignatureEncoding};
use rand::rngs::OsRng;

fn b64(data: &[u8]) -> String { URL_SAFE_NO_PAD.encode(data) }

fn make_nonce() -> String { // In real flow we'd HEAD new-nonce; here reuse server value by calling endpoint
    // We'll request nonce each time from server instead of generating.
    String::new()
}

async fn fetch_nonce(client: &reqwest::Client) -> String {
    let resp = client.head("http://localhost:8000/acme/new-nonce").send().await.unwrap();
    resp.headers().get("Replay-Nonce").unwrap().to_str().unwrap().to_string()
}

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

use sha2::Sha256;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http01_flow_strict_jws_port_8000() {
    // Start server with challenge_port = 8000
    tokio::spawn(async move {
        use rustyacme::{config, services::Services, repository::{InMemoryAccountRepository, InMemoryOrderRepository, InMemoryChallengeRepository}, state::{ChallengeStore, AccountStore, OrderStore}};
        use std::collections::HashMap;
        let challenges: ChallengeStore = std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let accounts: AccountStore = std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let orders: OrderStore = std::sync::Arc::new(tokio::sync::RwLock::new(HashMap::new()));
        let services = Services::new(InMemoryAccountRepository(accounts.clone()), InMemoryOrderRepository(orders.clone()), InMemoryChallengeRepository(challenges.clone()));
        let settings = config::Settings { server: config::ServerConfig { url: "http://localhost:8000".into(), host: "127.0.0.1".into(), port: 8000 }, acme: config::AcmeConfig { directory_path: "/acme/directory".into(), new_nonce_path: "/acme/new-nonce".into(), new_account_path: "/acme/new-acct".into(), new_order_path: "/acme/new-order".into(), revoke_cert_path: "/acme/revoke-cert".into(), tos_path: "/tos".into(), cert_path: "/acme/cert".into(), authz_path: "/acme/authz/".into(), chall_path: "/acme/chall/".into(), finalize_path: "/acme/order/{order_id}/finalize".into(), acme_challenge_path: "/.well-known/acme-challenge".into(), challenge_port: Some(8000) } };
        let cors = rocket_cors::CorsOptions::default().to_cors().unwrap();
        let _ = rocket::build()
            .manage(challenges)
            .manage(accounts)
            .manage(orders)
            .manage(services)
            .manage(settings)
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
            ])
            .launch()
            .await;
    });

    // Wait for directory availability
    for _ in 0..30 { if reqwest::get("http://localhost:8000/acme/directory").await.is_ok() { break; } sleep(Duration::from_millis(200)).await; }
    let client = reqwest::Client::new();

    // Generate ephemeral RSA key pair (2048 bits)
    let mut rng = OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("generate rsa");
    let pub_key = RsaPublicKey::from(&priv_key);
    let jwk = jwk_from_key(&pub_key);
    let signing_key = SigningKey::<Sha256>::new(priv_key.clone());

    // newAccount JWS
    let nonce_acct = fetch_nonce(&client).await;
    let protected_acct = protected_json("http://localhost:8000/acme/new-acct", &nonce_acct, json!({"jwk": jwk.clone()}));
    let payload_acct = json!({"contact":["mailto:dev@example.test"],"termsOfServiceAgreed":true});
    let jws_acct = jws_sign(&signing_key, protected_acct, payload_acct);
    let acct_resp = client.post("http://localhost:8000/acme/new-acct").header(reqwest::header::CONTENT_TYPE, "application/jose+json").body(serde_json::to_string(&jws_acct).unwrap()).send().await.unwrap();
    assert!(acct_resp.status().is_success(), "account creation failed: {}", acct_resp.status());
    let acct_loc = acct_resp.headers().get("Location").unwrap().to_str().unwrap().to_string();

    // newOrder JWS
    let nonce_order = fetch_nonce(&client).await;
    let protected_order = protected_json("http://localhost:8000/acme/new-order", &nonce_order, json!({"kid": acct_loc}));
    let payload_order = json!({"identifiers":[{"type":"dns","value":"localhost"}]});
    let jws_order = jws_sign(&signing_key, protected_order, payload_order);
    let order_resp = client.post("http://localhost:8000/acme/new-order").header(reqwest::header::CONTENT_TYPE, "application/jose+json").body(serde_json::to_string(&jws_order).unwrap()).send().await.unwrap();
    assert_eq!(order_resp.status(), 201, "order creation failed: {}", order_resp.status());
    let order_body: serde_json::Value = serde_json::from_str(&order_resp.text().await.unwrap()).unwrap();
    let authz_url = order_body["authorizations"][0].as_str().unwrap();

    // POST-as-GET Authorization
    let nonce_authz = fetch_nonce(&client).await;
    let protected_authz = protected_json(authz_url, &nonce_authz, json!({"kid": acct_loc}));
    let jws_authz = jws_sign(&signing_key, protected_authz, json!({}));
    let authz_resp = client.post(authz_url).header(reqwest::header::CONTENT_TYPE, "application/jose+json").body(serde_json::to_string(&jws_authz).unwrap()).send().await.unwrap();
    assert!(authz_resp.status().is_success());
    let authz_body: serde_json::Value = serde_json::from_str(&authz_resp.text().await.unwrap()).unwrap();
    let challenge_url = authz_body["challenges"][0]["url"].as_str().unwrap();
    let token = authz_body["challenges"][0]["token"].as_str().unwrap();

    // Respond to challenge
    let nonce_chall = fetch_nonce(&client).await;
    let protected_chall = protected_json(challenge_url, &nonce_chall, json!({"kid": acct_loc}));
    let jws_chall = jws_sign(&signing_key, protected_chall, json!({}));
    let chall_resp = client.post(challenge_url).header(reqwest::header::CONTENT_TYPE, "application/jose+json").body(serde_json::to_string(&jws_chall).unwrap()).send().await.unwrap();
    assert!(chall_resp.status().is_success());
    let mut chall_body: serde_json::Value = serde_json::from_str(&chall_resp.text().await.unwrap()).unwrap();
    assert!(chall_body["status"].as_str().unwrap() == "processing" || chall_body["status"].as_str().unwrap() == "valid");

    // Poll until valid (Retry-After semantics simulated by delay)
    let mut attempts = 0;
    while chall_body["status"] == "processing" && attempts < 15 {
        sleep(Duration::from_secs(2)).await; // align with server's 2s processing delay
        let nonce_poll = fetch_nonce(&client).await;
        let protected_poll = protected_json(challenge_url, &nonce_poll, json!({"kid": acct_loc}));
    let jws_poll = jws_sign(&signing_key, protected_poll, json!({}));
        let poll_resp = client.post(challenge_url).header(reqwest::header::CONTENT_TYPE, "application/jose+json").body(serde_json::to_string(&jws_poll).unwrap()).send().await.unwrap();
        chall_body = serde_json::from_str(&poll_resp.text().await.unwrap()).unwrap();
        attempts += 1;
    }
    assert_eq!(chall_body["status"].as_str().unwrap(), "valid", "challenge did not validate in time");

    // Retrieve key authorization
    let wk = client.get(&format!("http://localhost:8000/.well-known/acme-challenge/{}", token)).send().await.unwrap();
    assert!(wk.status().is_success());
    let ka = wk.text().await.unwrap();
    assert_eq!(ka.split('.').next().unwrap(), token);
    assert!(ka.contains('.'));
}
