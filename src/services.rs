use crate::repository::{AccountRepository, OrderRepository, ChallengeRepository, InMemoryAccountRepository, InMemoryOrderRepository, InMemoryChallengeRepository};
use crate::utils::{AccountId, OrderId, AuthzId, ChallengeId};
use crate::models::{Account, Order, NewAccountRequest, NewOrderRequest, FinalizeRequest, ChallengeData, OrderStatus, AccountStatus, ChallengeStatus, Authorization, Challenge};
use serde_json::json;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use crate::config::Settings;
use crate::error::{AcmeError, Result};
use crate::audit;
use tracing::{instrument, info, warn};
use validator::Validate;
use rand::Rng;

/// Generate RFC 8555 compliant token: at least 128 bits of entropy, base64url encoded, no padding
fn generate_token() -> String {
    let mut rng = rand::thread_rng();
    let random_bytes: [u8; 32] = rng.gen(); // 256 bits
    URL_SAFE_NO_PAD.encode(random_bytes)
}

/// Compute Key Authorization: token || '.' || base64url(JWK thumbprint)
fn compute_key_authorization(token: &str, account: &Account) -> Result<String> {
    // RFC 8555 Section 8.3: key authorization MUST be token + '.' + base64url(JWK thumbprint).
    let thumbprint = account.thumbprint.as_ref()
        .ok_or_else(|| AcmeError::Unauthorized("account missing JWK thumbprint".into()))?;
    Ok(format!("{}.{}", token, thumbprint))
}

pub struct AccountService<R: AccountRepository> { pub repo: R }
pub struct OrderService<R: OrderRepository, C: ChallengeRepository> { pub orders: R, pub challenges: C }
pub struct ChallengeService<C: ChallengeRepository> { pub challenges: C }

pub struct Services {
    pub accounts: AccountService<InMemoryAccountRepository>,
    pub orders: OrderService<InMemoryOrderRepository, InMemoryChallengeRepository>,
    pub challenges: ChallengeService<InMemoryChallengeRepository>,
}

impl Services {
    pub fn new(accounts: InMemoryAccountRepository, orders: InMemoryOrderRepository, challenges: InMemoryChallengeRepository) -> Self {
        Self { accounts: AccountService{ repo: accounts }, orders: OrderService{ orders, challenges: challenges.clone() }, challenges: ChallengeService{ challenges } }
    }
}

// Clone already derived in repository; explicit impl removed.

impl<R: AccountRepository> AccountService<R> {
    #[instrument(skip(self, settings, req))]
    pub async fn create_account(&self, settings: &Settings, req: &NewAccountRequest, jwk: Option<serde_json::Value>) -> Result<(AccountId, Account, bool)> {
        req.validate().map_err(|e| AcmeError::ValidationError(e.to_string()))?;
        // Idempotent: if jwk thumbprint matches existing account, return that without creating new
        let existing: Option<(AccountId, Account)> = if let Some(j) = jwk.as_ref() {
            let kty = j.get("kty").and_then(|v| v.as_str());
            let n = j.get("n").and_then(|v| v.as_str());
            let e = j.get("e").and_then(|v| v.as_str());
            if let (Some(kty), Some(n), Some(e)) = (kty, n, e) {
                let canonical = json!({"e": e, "kty": kty, "n": n});
                if let Ok(serialized) = serde_jcs::to_string(&canonical) {
                    let digest = ring::digest::digest(&ring::digest::SHA256, serialized.as_bytes());
                    let tp = URL_SAFE_NO_PAD.encode(digest.as_ref());
                    // search existing accounts
                    for (id, acct) in self.repo.iter().await.into_iter() {
                        if acct.thumbprint.as_ref().map(|t| t == &tp).unwrap_or(false) {
                            return Ok((id, acct, false));
                        }
                    }
                }
            }
            None
        } else { None };
        if let Some((_id,_acct)) = existing { /* unreachable: early return already executed */ }
        let id = AccountId::new();
        let s = &settings.server; let a = &settings.acme;
        // Compute RFC 7638 JWK thumbprint if jwk present (sorted members kty,e,n for RSA)
        let thumbprint = jwk.as_ref().and_then(|j| {
            let kty = j.get("kty")?.as_str()?;
            let n = j.get("n")?.as_str()?;
            let e = j.get("e")?.as_str()?;
            let canonical = json!({"e": e, "kty": kty, "n": n});
            let serialized = serde_jcs::to_string(&canonical).ok()?; // JCS canonical JSON
            let digest = ring::digest::digest(&ring::digest::SHA256, serialized.as_bytes());
            Some(URL_SAFE_NO_PAD.encode(digest.as_ref()))
        });
        let acct = Account { status: AccountStatus::Valid, contact: req.contact.clone(), orders: format!("{}{}{}/orders", s.url, a.new_account_path, id), jwk, thumbprint };
        self.repo.insert(id.clone(), acct.clone()).await;
        Ok((id, acct, true))
    }
}

impl<R: OrderRepository, C: ChallengeRepository> OrderService<R, C> {
    #[instrument(skip(self, settings, req, account))]
    pub async fn create_order(&self, settings: &Settings, req: &NewOrderRequest, account_id: &AccountId, account: &Account) -> Result<(OrderId, Order)> {
        req.validate().map_err(|e| AcmeError::ValidationError(e.to_string()))?;
        let order_id = OrderId::new();
        let mut authorizations = Vec::new();
        let s = &settings.server; 
        let a = &settings.acme;
        
        for ident in &req.identifiers {
            let authz_id = AuthzId::new();
            let authz_url = format!("{}{}/{}", s.url, a.authz_path.trim_end_matches('/'), authz_id);
            tracing::info!("Creating authorization URL: server_url={}, authz_path={}, authz_id={}, final_url={}", 
                          s.url, a.authz_path, authz_id, authz_url);
            authorizations.push(authz_url);
            
            let challenge_id = ChallengeId::new();
            let token = generate_token();
            let key_authorization = compute_key_authorization(&token, account)?;
            
            self.challenges.insert(
                challenge_id.clone(), 
                ChallengeData { 
                    token: token.clone(), 
                    status: ChallengeStatus::Pending, 
                    domain: ident.value.clone(),
                    account_id: account_id.clone(),
                    key_authorization: key_authorization.clone(),
                    error: None,
                    validated: None,
                    authz_id: Some(authz_id.to_string()),
                }
            ).await;
            
            // Store an authorization mapping by reusing ChallengeData with token pointing to challenge_id
            self.challenges.insert(
                ChallengeId::from(authz_id.to_string()), 
                ChallengeData { 
                    token: challenge_id.to_string(), 
                    status: ChallengeStatus::Pending, 
                    domain: ident.value.clone(),
                    account_id: account_id.clone(),
                    key_authorization: String::new(), // Not used for authz mapping
                    error: None,
                    validated: None,
                    authz_id: Some(authz_id.to_string()),
                }
            ).await;
        }
        
        let finalize = format!("{}{}", s.url, a.finalize_path.replace("{order_id}", order_id.as_str()));
        let order = Order::new_pending(req.identifiers.clone(), authorizations, finalize);
        self.orders.insert(order_id.clone(), order.clone()).await;
        Ok((order_id, order))
    }

    #[instrument(skip(self, settings, _req))]
    pub async fn finalize(&self, settings: &Settings, order_id: &str, _req: &FinalizeRequest) -> Result<Order> {
        let id = OrderId::from(order_id.to_string());
        let mut current = self.orders.get_mut(&id).await.ok_or_else(|| AcmeError::OrderNotFound(order_id.to_string()))?;
        current.status = OrderStatus::Valid;
        let s = &settings.server; let a = &settings.acme;
        current.certificate = Some(format!("{}{}/{}", s.url, a.cert_path, order_id));
        
        // Persist the updated order
        self.orders.insert(id, current.clone()).await;
        
        Ok(current)
    }
}

impl<C: ChallengeRepository + Clone + Send + Sync + 'static> ChallengeService<C> {
    #[instrument(skip(self, settings))]
    pub async fn respond(&self, settings: &Settings, challenge_id: &ChallengeId) -> Result<crate::models::ChallengeResponse> {
        let mut chall = self.challenges.get_mut(challenge_id).await
            .ok_or_else(|| AcmeError::ChallengeNotFound(challenge_id.to_string()))?;

        // If first response (Pending), transition to Processing and schedule async validation.
        if matches!(chall.status, ChallengeStatus::Pending) {
            chall.status = ChallengeStatus::Processing;
            let repo_clone = self.challenges.clone();
            let id_clone = challenge_id.clone();
            let port = settings.acme.challenge_port.unwrap_or(80);
            // Spawn background task performing validation after delay. Capture only owned data.
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                let svc = ChallengeService { challenges: repo_clone.clone() };
                let result = svc.validate_http01(&id_clone, port).await;
                if let Some(mut data) = repo_clone.get(&id_clone).await {
                    match result {
                        Ok(_) => {
                            data.status = ChallengeStatus::Valid;
                            data.validated = Some(chrono::Utc::now());
                            data.error = None;
                            info!("Challenge {} validated successfully", id_clone);
                            
                            // Audit log success
                            audit::audit_challenge_validation(&id_clone, &data.domain, "valid", None);
                        }
                        Err(e) => {
                            data.status = ChallengeStatus::Invalid;
                            let error_msg = e.to_string();
                            data.error = Some(crate::models::challenge::AcmeError {
                                r#type: "urn:ietf:params:acme:error:incorrectResponse".to_string(),
                                detail: error_msg.clone(),
                                status: Some(400),
                            });
                            warn!("Challenge {} validation failed: {}", id_clone, error_msg);
                            
                            // Audit log failure
                            audit::audit_challenge_validation(&id_clone, &data.domain, "invalid", Some(&error_msg));
                        }
                    }
                    // Persist updated challenge
                    repo_clone.insert(id_clone.clone(), data).await;
                } else {
                    warn!("Challenge {} not found during async validation update", id_clone);
                }
            });
        }

        // If status is still processing, advise Retry-After semantics via log (header set at responder layer)
        if matches!(chall.status, ChallengeStatus::Processing) {
            info!("Challenge {} still processing; client should poll after delay", challenge_id);
        }

        // For subsequent POST-as-GET polls, just return current status without re-triggering validation.
        let s = &settings.server;
        let a = &settings.acme;
        Ok(crate::models::ChallengeResponse {
            r#type: "http-01".into(),
            url: format!("{}{}/{}", s.url, a.chall_path.trim_end_matches('/'), challenge_id),
            status: chall.status.clone(),
            token: chall.token.clone(),
            validated: chall.validated,
            error: chall.error.clone(),
        })
    }
    
    /// RFC 8555 Section 8.3: HTTP-01 Challenge Validation
    async fn validate_http01(&self, challenge_id: &ChallengeId, port: u16) -> Result<()> {
        let chall = self.challenges.get(challenge_id).await
            .ok_or_else(|| AcmeError::ChallengeNotFound(challenge_id.to_string()))?;
        
        // RFC 8555 Section 8.3, Step 1: Construct URL
    let url = format!("http://{}:{}/.well-known/acme-challenge/{}", chall.domain, port, chall.token);
        
        info!("Validating HTTP-01 challenge at: {}", url);
        
        // RFC 8555 Section 8.3, Step 3: HTTP GET request to port 80
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| AcmeError::ValidationFailed(format!("HTTP client error: {}", e)))?;
        
        let response = client.get(&url)
            .send()
            .await
            .map_err(|e| AcmeError::ValidationFailed(format!("HTTP request failed: {}", e)))?;
        
        if !response.status().is_success() {
            return Err(AcmeError::ValidationFailed(format!("HTTP status: {}", response.status())));
        }
        
        // RFC 8555 Section 8.3, Step 4: Verify body is well-formed key authorization
        let body = response.text().await
            .map_err(|e| AcmeError::ValidationFailed(format!("Failed to read response body: {}", e)))?;
        
        // RFC 8555 Section 8.3, Step 4: Ignore whitespace at the end
        let body_trimmed = body.trim_end();
        
        // RFC 8555 Section 8.3, Step 5: Verify key authorization matches
        if body_trimmed != chall.key_authorization {
            return Err(AcmeError::ValidationFailed(
                format!("Key authorization mismatch. Expected: {}, Got: {}", 
                    chall.key_authorization, body_trimmed)
            ));
        }
        
        info!("HTTP-01 validation successful for domain: {}", chall.domain);
        Ok(())
    }

    pub async fn get_authorization(&self, settings: &Settings, authz_id: &AuthzId) -> Result<Authorization> {
        // Authorization stored as ChallengeData entry keyed by ChallengeId constructed from authz id string.
        let key = ChallengeId::from(authz_id.to_string());
        let authz_entry = self.challenges.get(&key).await.ok_or_else(|| AcmeError::AuthorizationNotFound(authz_id.to_string()))?;
        let challenge_id = ChallengeId::from(authz_entry.token.clone());
        let chall = self.challenges.get(&challenge_id).await.ok_or_else(|| AcmeError::ChallengeNotFound(challenge_id.to_string()))?;
        let s = &settings.server; let a = &settings.acme;
        
        Ok(Authorization::new_pending(
            chall.domain.clone(), 
            Challenge { 
                r#type: "http-01".into(), 
                url: format!("{}{}/{}", s.url, a.chall_path.trim_end_matches('/'), challenge_id), 
                status: chall.status.clone(), 
                token: chall.token.clone(),
                validated: chall.validated,
                error: chall.error.clone(),
            }
        ))
    }

    pub async fn find_token(&self, token: &str) -> Option<ChallengeData> {
        for (_id, data) in self.challenges.iter().await.into_iter() { if data.token == token { return Some(data); } }
        None
    }
}