use rocket::State;
use tracing::{info, debug};

use crate::config::Settings;
use crate::models::*;
use crate::services::Services;
use crate::utils::OrderId; // needed for finalize_order path param
use crate::error::Result;
use crate::response::{Created, OkWithLocation, NoContentWithNonce, AcmeJson, PemCertificateChain, AccountCreatedOrOk};
use crate::jws::JwsOrJson;
use crate::error::AcmeError;
use crate::repository::{AccountRepository, OrderRepository};
use crate::audit::{self, AuditContext};

#[get("/acme/directory")]
pub async fn directory(settings: &State<Settings>) -> AcmeJson<Directory> {
    debug!("Directory endpoint called");
    let s = &settings.server;
    let a = &settings.acme;
    AcmeJson(Directory {
        new_nonce: format!("{}{}", s.url, a.new_nonce_path),
        new_account: format!("{}{}", s.url, a.new_account_path),
        new_order: format!("{}{}", s.url, a.new_order_path),
        revoke_cert: format!("{}{}", s.url, a.revoke_cert_path),
        meta: Meta {
            terms_of_service: format!("{}{}", s.url, a.tos_path),
            website: s.url.clone(),
        },
    })
}

#[head("/acme/new-nonce")]
pub async fn new_nonce_head(ctx: AuditContext) -> NoContentWithNonce {
    debug!("New nonce HEAD endpoint called");
    audit::audit_nonce_generated("HEAD", &ctx);
    NoContentWithNonce
}

#[get("/acme/new-nonce")]
pub async fn new_nonce_get(ctx: AuditContext) -> NoContentWithNonce {
    debug!("New nonce GET endpoint called");
    audit::audit_nonce_generated("GET", &ctx);
    NoContentWithNonce
}

#[post("/acme/new-acct", data = "<request>")]
pub async fn new_account(request: JwsOrJson<NewAccountRequest>, services: &State<Services>, settings: &State<Settings>, ctx: AuditContext) -> Result<AccountCreatedOrOk<Account>> {
    // RFC 8555: newAccount MUST be a JWS with a jwk in protected header (no kid) and signed by account key.
    let jws = request.jws.as_ref().ok_or_else(|| AcmeError::BadRequest("expected JWS (application/jose+json)".into()))?;
    let protected = jws.protected_header()?;
    if protected.kid.is_some() { return Err(AcmeError::BadRequest("newAccount must not use kid".into())); }
    let jwk = protected.jwk.clone().ok_or_else(|| AcmeError::BadRequest("newAccount missing jwk".into()))?;
    // URL check
    let expected_url = format!("{}{}", settings.server.url, settings.acme.new_account_path);
    if protected.url != expected_url { return Err(AcmeError::BadRequest(format!("header.url mismatch: expected {} got {}", expected_url, protected.url))); }
    // Signature verify over provided jwk
    jws.verify_rs256(Some(&jwk))?;
    let (acct_id, acct, is_new) = services.accounts.create_account(settings, &request.payload, Some(jwk)).await?;
    
    // Audit log
    audit::audit_new_account(&acct_id, &request.payload.contact, acct.thumbprint.as_deref(), is_new, &ctx);
    
    let location = format!("{}{}/{}", settings.server.url, settings.acme.new_account_path, acct_id);
    if is_new { Ok(AccountCreatedOrOk::Created(Created { location, body: acct })) } else { Ok(AccountCreatedOrOk::Ok(OkWithLocation { location, body: acct })) }
}

#[post("/acme/new-order", data = "<request>")]
pub async fn new_order(request: JwsOrJson<NewOrderRequest>, services: &State<Services>, settings: &State<Settings>, ctx: AuditContext) -> Result<Created<Order>> {
    // RFC 8555: newOrder MUST be a JWS with kid referencing existing account and empty or order payload.
    let jws = request.jws.as_ref().ok_or_else(|| AcmeError::BadRequest("expected JWS".into()))?;
    let protected = jws.protected_header()?;
    let kid = protected.kid.clone().ok_or_else(|| AcmeError::BadRequest("newOrder missing kid".into()))?;
    if protected.jwk.is_some() { return Err(AcmeError::BadRequest("newOrder must not carry jwk".into())); }
    let expected_url = format!("{}{}", settings.server.url, settings.acme.new_order_path);
    if protected.url != expected_url { return Err(AcmeError::BadRequest(format!("header.url mismatch: expected {} got {}", expected_url, protected.url))); }
    // Resolve account
    let prefix = format!("{}{}", settings.server.url, settings.acme.new_account_path.trim_end_matches('/'));
    if !kid.starts_with(&prefix) { return Err(AcmeError::Unauthorized("kid prefix mismatch".into())); }
    let id_part = kid.trim_start_matches(&prefix).trim_start_matches('/');
    if id_part.is_empty() { return Err(AcmeError::Unauthorized("empty kid id".into())); }
    let acct_id = crate::utils::AccountId::from(id_part.to_string());
    let account = services.accounts.repo.get(&acct_id).await.ok_or_else(|| AcmeError::Unauthorized("account for kid not found".into()))?;
    let acct_jwk = account.jwk.as_ref().ok_or_else(|| AcmeError::Unauthorized("account missing jwk".into()))?;
    jws.verify_rs256(Some(acct_jwk))?;
    let (order_id, order) = services.orders.create_order(settings, &request.payload, &acct_id, &account).await?;
    
    // Audit log
    let identifiers: Vec<String> = request.payload.identifiers.iter().map(|i| i.value.clone()).collect();
    audit::audit_new_order(&order_id.to_string(), &acct_id, &identifiers, order.authorizations.len(), &ctx);
    
    let location = format!("{}{}/{}", settings.server.url, settings.acme.new_order_path, order_id);
    Ok(Created { location, body: order })
}

#[post("/acme/new-order/<order_id>", data = "<request>")]
pub async fn get_order(order_id: OrderId, request: JwsOrJson<serde_json::Value>, services: &State<Services>, settings: &State<Settings>, _ctx: AuditContext) -> Result<AcmeJson<Order>> {
    // RFC 8555: POST-as-GET to retrieve order status
    let jws = request.jws.as_ref().ok_or_else(|| AcmeError::BadRequest("expected JWS".into()))?;
    let protected = jws.protected_header()?;
    let kid = protected.kid.clone().ok_or_else(|| AcmeError::BadRequest("POST-as-GET must use kid".into()))?;
    if protected.jwk.is_some() { return Err(AcmeError::BadRequest("POST-as-GET must not include jwk".into())); }
    
    // Verify account
    let prefix = format!("{}{}", settings.server.url, settings.acme.new_account_path.trim_end_matches('/'));
    if !kid.starts_with(&prefix) { return Err(AcmeError::Unauthorized("kid prefix mismatch".into())); }
    let id_part = kid.trim_start_matches(&prefix).trim_start_matches('/');
    let acct_id = crate::utils::AccountId::from(id_part.to_string());
    use crate::repository::AccountRepository;
    let account = services.accounts.repo.get(&acct_id).await.ok_or_else(|| AcmeError::Unauthorized("account for kid not found".into()))?;
    let acct_jwk = account.jwk.as_ref().ok_or_else(|| AcmeError::Unauthorized("account missing jwk".into()))?;
    jws.verify_rs256(Some(acct_jwk))?;
    
    // Get order using get_mut (there's no read-only get method)
    let order = services.orders.orders.get_mut(&order_id).await
        .ok_or_else(|| AcmeError::OrderNotFound(order_id.to_string()))?;
    
    Ok(AcmeJson(order))
}

#[post("/acme/order/<order_id>/finalize", data = "<request>")]
pub async fn finalize_order(order_id: OrderId, request: JwsOrJson<FinalizeRequest>, services: &State<Services>, settings: &State<Settings>, ctx: AuditContext) -> Result<OkWithLocation<Order>> {
    if let Some(jws) = &request.jws {
        let protected = jws.protected_header()?;
        let expected_url = format!("{}{}", settings.server.url, settings.acme.finalize_path.replace("{order_id}", order_id.to_string().as_str()));
        if protected.url != expected_url { return Err(AcmeError::BadRequest(format!("header.url mismatch: expected {} got {}", expected_url, protected.url))); }
        if let Some(kid) = protected.kid {
            let prefix = format!("{}{}", settings.server.url, settings.acme.new_account_path.trim_end_matches('/'));
            if !kid.starts_with(&prefix) { return Err(AcmeError::Unauthorized("kid prefix mismatch".into())); }
            let id_part = kid.trim_start_matches(&prefix).trim_start_matches('/');
            if id_part.is_empty() { return Err(AcmeError::Unauthorized("empty kid id".into())); }
            let acct_id = crate::utils::AccountId::from(id_part.to_string());
            let acct = services.accounts.repo.get(&acct_id).await
                .ok_or_else(|| AcmeError::Unauthorized("account for kid not found".into()))?;
            let acct_jwk = acct.jwk.as_ref().ok_or_else(|| AcmeError::Unauthorized("account has no stored jwk".into()))?;
            jws.verify_rs256(Some(acct_jwk))?;
            
            // Get current order status before finalize
            use crate::repository::OrderRepository;
            let current_order = services.orders.orders.get_mut(&order_id).await
                .ok_or_else(|| AcmeError::OrderNotFound(order_id.to_string()))?;
            let previous_status = format!("{:?}", current_order.status);
            
            let order = services.orders.finalize(settings, &order_id.to_string(), &request.payload).await?;
            let new_status = format!("{:?}", order.status);
            
            // Audit log
            audit::audit_finalize_order(&order_id, &acct_id, &previous_status, &new_status, &ctx);
            
            let location = format!("{}{}/{}", settings.server.url, settings.acme.new_order_path, order_id.to_string());
            Ok(OkWithLocation { location, body: order })
        } else if protected.jwk.is_some() { jws.verify_rs256(protected.jwk.as_ref())?; Err(AcmeError::Unauthorized("finalize requires kid".into())) } else { return Err(AcmeError::Unauthorized("missing kid".into())); }
    } else { return Err(AcmeError::BadRequest("expected JWS".into())); }
}

#[get("/acme/cert/<order_id>")]
pub async fn get_certificate(order_id: String, ctx: AuditContext) -> Result<PemCertificateChain> {
// Account resource routes moved to separate module for Rocket macro stability (TODO)
    info!("Retrieving certificate for order: {}", order_id);
    
    // Audit log
    audit::audit_get_certificate(&order_id, None, &ctx);
    
    let dummy_cert = format!(
        "-----BEGIN CERTIFICATE-----\n\
        MIIC5TCCAc2gAwIBAgIRAMakeThisYourOwnCert0wDQYJKoZIhvcNAQELBQAw\n\
        DummyCertificateForOrder{}\n\
        -----END CERTIFICATE-----\n\
        -----BEGIN CERTIFICATE-----\n\
        IntermediateCertificateGoesHere\n\
        -----END CERTIFICATE-----",
        order_id
    );
    
    Ok(PemCertificateChain(dummy_cert))
}

#[post("/acme/cert/<order_id>", data = "<request>")]
pub async fn get_certificate_post(order_id: String, request: JwsOrJson<serde_json::Value>, services: &State<Services>, settings: &State<Settings>, ctx: AuditContext) -> Result<PemCertificateChain> {
    // RFC 8555: POST-as-GET to retrieve certificate
    let jws = request.jws.as_ref().ok_or_else(|| AcmeError::BadRequest("expected JWS".into()))?;
    let protected = jws.protected_header()?;
    let kid = protected.kid.clone().ok_or_else(|| AcmeError::BadRequest("POST-as-GET must use kid".into()))?;
    if protected.jwk.is_some() { return Err(AcmeError::BadRequest("POST-as-GET must not include jwk".into())); }
    
    // Verify account
    let prefix = format!("{}{}", settings.server.url, settings.acme.new_account_path.trim_end_matches('/'));
    if !kid.starts_with(&prefix) { return Err(AcmeError::Unauthorized("kid prefix mismatch".into())); }
    let id_part = kid.trim_start_matches(&prefix).trim_start_matches('/');
    let acct_id = crate::utils::AccountId::from(id_part.to_string());
    use crate::repository::AccountRepository;
    let _account = services.accounts.repo.get(&acct_id).await.ok_or_else(|| AcmeError::Unauthorized("account for kid not found".into()))?;
    let acct_jwk = _account.jwk.as_ref().ok_or_else(|| AcmeError::Unauthorized("account missing jwk".into()))?;
    jws.verify_rs256(Some(acct_jwk))?;
    
    info!("Retrieving certificate for order: {}", order_id);
    
    // Audit log
    audit::audit_get_certificate(&order_id, Some(&acct_id), &ctx);
    
    let dummy_cert = format!(
        "-----BEGIN CERTIFICATE-----\n\
        MIIC5TCCAc2gAwIBAgIRAMakeThisYourOwnCert0wDQYJKoZIhvcNAQELBQAw\n\
        DummyCertificateForOrder{}\n\
        -----END CERTIFICATE-----\n\
        -----BEGIN CERTIFICATE-----\n\
        IntermediateCertificateGoesHere\n\
        -----END CERTIFICATE-----",
        order_id
    );
    
    Ok(PemCertificateChain(dummy_cert))
}
