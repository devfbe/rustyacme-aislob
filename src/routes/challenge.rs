use rocket::State;
use tracing::{info, debug};

use crate::config::Settings;
use crate::models::*;
use crate::services::Services;
use crate::utils::{AuthzId, ChallengeId};
use crate::error::{AcmeError, Result};
use crate::response::{AcmeJson, AcmeJsonWithRetry};
use crate::jws::JwsOrJson;
use crate::repository::{AccountRepository, ChallengeRepository};
use crate::audit::{self, AuditContext};

#[get("/acme/authz/<authz_id>")]
pub async fn get_authorization(authz_id: AuthzId, services: &State<Services>, settings: &State<Settings>) -> Result<AcmeJson<Authorization>> {
    // RFC allows POST-as-GET; GET is acceptable but some servers may prefer POST-as-GET. Return resource directly.
    debug!("Getting authorization: {}", authz_id);
    let authz = services.challenges.get_authorization(settings, &authz_id).await?;
    Ok(AcmeJson(authz))
}

// POST-as-GET for authorization (RFC 8555 Section 7.4) MUST be empty payload JWS
#[post("/acme/authz/<authz_id>", data = "<request>")]
pub async fn post_as_get_authorization(authz_id: AuthzId, request: JwsOrJson<serde_json::Value>, ctx: AuditContext, services: &State<Services>, settings: &State<Settings>) -> Result<AcmeJson<Authorization>> {
    debug!("POST-as-GET authorization: {}", authz_id);
    let jws = request.jws.as_ref().ok_or_else(|| AcmeError::BadRequest("expected JWS".into()))?;
    let protected = jws.protected_header()?;
    if !request.payload.is_null() && !(request.payload.is_object() && request.payload.as_object().unwrap().is_empty()) {
        return Err(AcmeError::BadRequest("POST-as-GET must have empty JSON object or omitted payload".into()));
    }
    // Verify URL matches requested resource URL
    let expected_url = format!("{}{}/{}", settings.server.url, settings.acme.authz_path.trim_end_matches('/'), authz_id);
    if protected.url != expected_url { return Err(AcmeError::BadRequest(format!("header.url mismatch: expected {} got {}", expected_url, protected.url))); }
    // kid must be present, no jwk
    let kid = protected.kid.clone().ok_or_else(|| AcmeError::BadRequest("POST-as-GET must use kid".into()))?;
    if protected.jwk.is_some() { return Err(AcmeError::BadRequest("POST-as-GET must not include jwk".into())); }
    // Resolve account and verify signature
    let prefix = format!("{}{}", settings.server.url, settings.acme.new_account_path.trim_end_matches('/'));
    if !kid.starts_with(&prefix) { return Err(AcmeError::Unauthorized("kid prefix mismatch".into())); }
    let id_part = kid.trim_start_matches(&prefix).trim_start_matches('/');
    let acct_id = crate::utils::AccountId::from(id_part.to_string());
    use crate::repository::AccountRepository;
    let account = services.accounts.repo.get(&acct_id).await.ok_or_else(|| AcmeError::Unauthorized("account for kid not found".into()))?;
    let acct_jwk = account.jwk.as_ref().ok_or_else(|| AcmeError::Unauthorized("account missing jwk".into()))?;
    jws.verify_rs256(Some(acct_jwk))?;
    
    // Audit log
    audit::audit_get_authorization(&authz_id, &acct_id, "POST-as-GET", &ctx);
    
    let authz = services.challenges.get_authorization(settings, &authz_id).await?;
    Ok(AcmeJson(authz))
}

#[post("/acme/chall/<challenge_id>", data = "<request>")]
pub async fn respond_to_challenge(challenge_id: ChallengeId, request: JwsOrJson<serde_json::Value>, services: &State<Services>, settings: &State<Settings>, ctx: AuditContext) -> Result<AcmeJsonWithRetry<ChallengeResponse>> {
    // RFC 8555 Section 7.5.1: Client responds with empty JSON object JWS (payload {}) signed with kid.
    info!("Responding to challenge: {}", challenge_id);
    let jws = request.jws.as_ref().ok_or_else(|| AcmeError::BadRequest("expected JWS".into()))?;
    let protected = jws.protected_header()?;
    if protected.jwk.is_some() { return Err(AcmeError::BadRequest("challenge response must not include jwk".into())); }
    let kid = protected.kid.clone().ok_or_else(|| AcmeError::BadRequest("challenge response missing kid".into()))?;
    let expected_url = format!("{}{}/{}", settings.server.url, settings.acme.chall_path.trim_end_matches('/'), challenge_id);
    if protected.url != expected_url { return Err(AcmeError::BadRequest(format!("header.url mismatch: expected {} got {}", expected_url, protected.url))); }
    // Payload must be empty object or null
    if !request.payload.is_object() || !request.payload.as_object().unwrap().is_empty() { return Err(AcmeError::BadRequest("challenge response payload must be empty object".into())); }
    let prefix = format!("{}{}", settings.server.url, settings.acme.new_account_path.trim_end_matches('/'));
    if !kid.starts_with(&prefix) { return Err(AcmeError::Unauthorized("kid prefix mismatch".into())); }
    let id_part = kid.trim_start_matches(&prefix).trim_start_matches('/');
    let acct_id = crate::utils::AccountId::from(id_part.to_string());
    use crate::repository::AccountRepository;
    let account = services.accounts.repo.get(&acct_id).await.ok_or_else(|| AcmeError::Unauthorized("account for kid not found".into()))?;
    let acct_jwk = account.jwk.as_ref().ok_or_else(|| AcmeError::Unauthorized("account missing jwk".into()))?;
    jws.verify_rs256(Some(acct_jwk))?;
    
    // Get previous status for audit
    use crate::repository::ChallengeRepository;
    let prev_chall = services.challenges.challenges.get(&challenge_id).await
        .ok_or_else(|| AcmeError::ChallengeNotFound(challenge_id.to_string()))?;
    let previous_status = format!("{:?}", prev_chall.status);
    let authz_id = prev_chall.authz_id.clone(); // Get authz ID for Link header
    
    let resp = services.challenges.respond(settings, &challenge_id).await?;
    let new_status = format!("{:?}", resp.status);
    
    // Audit log
    audit::audit_respond_challenge(&challenge_id, &acct_id, &resp.r#type, &previous_status, &new_status, &ctx);
    
    let retry_after = if matches!(resp.status, ChallengeStatus::Processing) { Some(5) } else { None };
    
    // Add Link "up" header pointing to parent Authorization (RFC 8555 Section 7.5.1)
    let link_up = authz_id.map(|id| format!("{}{}/{}", settings.server.url, settings.acme.authz_path.trim_end_matches('/'), id));
    
    Ok(AcmeJsonWithRetry { body: resp, retry_after, link_up })
}

#[get("/.well-known/acme-challenge/<token>")]
pub async fn acme_challenge_validation(token: String, services: &State<Services>) -> Result<(rocket::http::ContentType, String)> {
    debug!("Validating challenge token: {}", token);
    if let Some(chall_data) = services.challenges.find_token(&token).await {
        // RFC 8555 Section 8.3: Return key authorization with Content-Type: application/octet-stream
        let content_type = rocket::http::ContentType::new("application", "octet-stream");
        return Ok((content_type, chall_data.key_authorization.clone()));
    }
    Err(AcmeError::ChallengeNotFound(token))
}
