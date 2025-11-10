use serde::{Serialize, Deserialize};
use chrono::{DateTime, Utc};
use tracing::{info, warn};
use rocket::{Request, request::{self, FromRequest}};
use crate::utils::{AccountId, OrderId, ChallengeId, AuthzId};

/// Request guard to capture metadata for audit logging
pub struct AuditContext {
    pub client_ip: Option<String>,
    pub request_id: Option<String>,
    pub user_agent: Option<String>,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AuditContext {
    type Error = ();

    async fn from_request(req: &'r Request<'_>) -> request::Outcome<Self, Self::Error> {
        let headers = req.headers();
        
        let client_ip = headers
            .get_one("X-Real-IP")
            .or_else(|| headers.get_one("X-Forwarded-For"))
            .map(|s| s.to_string())
            .or_else(|| req.client_ip().map(|ip| ip.to_string()));
        
        let request_id = headers
            .get_one("X-Request-Id")
            .map(|s| s.to_string());
        
        let user_agent = headers
            .get_one("User-Agent")
            .map(|s| s.to_string());
        
        request::Outcome::Success(AuditContext {
            client_ip,
            request_id,
            user_agent,
        })
    }
}

/// Audit event types for ACME operations
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event_type", rename_all = "snake_case")]
pub enum AuditEvent {
    /// New account creation
    NewAccount {
        account_id: String,
        contact: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        thumbprint: Option<String>,
        created: bool,  // true if new, false if existing (idempotent)
    },
    /// New order submission
    NewOrder {
        order_id: String,
        account_id: String,
        identifiers: Vec<String>,
        authorization_count: usize,
    },
    /// Authorization resource access (GET or POST-as-GET)
    GetAuthorization {
        authz_id: String,
        account_id: String,
        method: String, // "GET" or "POST-as-GET"
    },
    /// Challenge response submission
    RespondChallenge {
        challenge_id: String,
        account_id: String,
        challenge_type: String,
        previous_status: String,
        new_status: String,
    },
    /// Challenge validation result
    ChallengeValidation {
        challenge_id: String,
        domain: String,
        result: String, // "valid" or "invalid"
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Order finalization
    FinalizeOrder {
        order_id: String,
        account_id: String,
        previous_status: String,
        new_status: String,
    },
    /// Certificate retrieval
    GetCertificate {
        order_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        account_id: Option<String>,
    },
    /// Failed authentication/authorization
    AuthFailure {
        endpoint: String,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        attempted_kid: Option<String>,
    },
    /// Nonce generation
    NonceGenerated {
        method: String, // "HEAD" or "GET"
    },
    /// JWS signature verification
    SignatureVerification {
        success: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        account_id: Option<String>,
        algorithm: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

/// Complete audit log entry with metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub timestamp: DateTime<Utc>,
    pub event: AuditEvent,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
}

impl AuditLogEntry {
    pub fn new(event: AuditEvent) -> Self {
        Self {
            timestamp: Utc::now(),
            event,
            client_ip: None,
            request_id: None,
            user_agent: None,
        }
    }

    pub fn with_client_ip(mut self, ip: String) -> Self {
        self.client_ip = Some(ip);
        self
    }

    pub fn with_request_id(mut self, id: String) -> Self {
        self.request_id = Some(id);
        self
    }

    pub fn with_user_agent(mut self, ua: String) -> Self {
        self.user_agent = Some(ua);
        self
    }

    /// Log the audit entry using structured logging
    pub fn log(&self) {
        let json = serde_json::to_string(self).unwrap_or_else(|_| format!("{:?}", self));
        
        match &self.event {
            AuditEvent::AuthFailure { .. } => {
                warn!(audit = %json, "AUDIT");
            }
            AuditEvent::ChallengeValidation { result, .. } if result == "invalid" => {
                warn!(audit = %json, "AUDIT");
            }
            _ => {
                info!(audit = %json, "AUDIT");
            }
        }
    }
}

/// Helper to extract request metadata from Rocket request
pub fn extract_request_metadata(
    context: &AuditContext,
) -> (Option<String>, Option<String>, Option<String>) {
    (context.client_ip.clone(), context.request_id.clone(), context.user_agent.clone())
}

// Convenient audit logging functions

pub fn audit_new_account(
    account_id: &AccountId,
    contact: &[String],
    thumbprint: Option<&str>,
    created: bool,
    context: &AuditContext,
) {
    let (client_ip, request_id, user_agent) = extract_request_metadata(context);
    
    let mut entry = AuditLogEntry::new(AuditEvent::NewAccount {
        account_id: account_id.to_string(),
        contact: contact.to_vec(),
        thumbprint: thumbprint.map(|s| s.to_string()),
        created,
    });
    
    if let Some(ip) = client_ip { entry = entry.with_client_ip(ip); }
    if let Some(id) = request_id { entry = entry.with_request_id(id); }
    if let Some(ua) = user_agent { entry = entry.with_user_agent(ua); }
    
    entry.log();
}

pub fn audit_new_order(
    order_id: &str,
    account_id: &AccountId,
    identifiers: &[String],
    authz_count: usize,
    context: &AuditContext,
) {
    let (client_ip, request_id, user_agent) = extract_request_metadata(context);
    
    let mut entry = AuditLogEntry::new(AuditEvent::NewOrder {
        order_id: order_id.to_string(),
        account_id: account_id.to_string(),
        identifiers: identifiers.to_vec(),
        authorization_count: authz_count,
    });
    
    if let Some(ip) = client_ip { entry = entry.with_client_ip(ip); }
    if let Some(id) = request_id { entry = entry.with_request_id(id); }
    if let Some(ua) = user_agent { entry = entry.with_user_agent(ua); }
    
    entry.log();
}

pub fn audit_get_authorization(
    authz_id: &AuthzId,
    account_id: &AccountId,
    method: &str,
    context: &AuditContext,
) {
    let (client_ip, request_id, user_agent) = extract_request_metadata(context);
    
    let mut entry = AuditLogEntry::new(AuditEvent::GetAuthorization {
        authz_id: authz_id.to_string(),
        account_id: account_id.to_string(),
        method: method.to_string(),
    });
    
    if let Some(ip) = client_ip { entry = entry.with_client_ip(ip); }
    if let Some(id) = request_id { entry = entry.with_request_id(id); }
    if let Some(ua) = user_agent { entry = entry.with_user_agent(ua); }
    
    entry.log();
}

pub fn audit_respond_challenge(
    challenge_id: &ChallengeId,
    account_id: &AccountId,
    challenge_type: &str,
    previous_status: &str,
    new_status: &str,
    context: &AuditContext,
) {
    let (client_ip, request_id, user_agent) = extract_request_metadata(context);
    
    let mut entry = AuditLogEntry::new(AuditEvent::RespondChallenge {
        challenge_id: challenge_id.to_string(),
        account_id: account_id.to_string(),
        challenge_type: challenge_type.to_string(),
        previous_status: previous_status.to_string(),
        new_status: new_status.to_string(),
    });
    
    if let Some(ip) = client_ip { entry = entry.with_client_ip(ip); }
    if let Some(id) = request_id { entry = entry.with_request_id(id); }
    if let Some(ua) = user_agent { entry = entry.with_user_agent(ua); }
    
    entry.log();
}

pub fn audit_challenge_validation(
    challenge_id: &ChallengeId,
    domain: &str,
    result: &str,
    error: Option<&str>,
) {
    let entry = AuditLogEntry::new(AuditEvent::ChallengeValidation {
        challenge_id: challenge_id.to_string(),
        domain: domain.to_string(),
        result: result.to_string(),
        error: error.map(|s| s.to_string()),
    });
    
    entry.log();
}

pub fn audit_finalize_order(
    order_id: &OrderId,
    account_id: &AccountId,
    previous_status: &str,
    new_status: &str,
    context: &AuditContext,
) {
    let (client_ip, request_id, user_agent) = extract_request_metadata(context);
    
    let mut entry = AuditLogEntry::new(AuditEvent::FinalizeOrder {
        order_id: order_id.to_string(),
        account_id: account_id.to_string(),
        previous_status: previous_status.to_string(),
        new_status: new_status.to_string(),
    });
    
    if let Some(ip) = client_ip { entry = entry.with_client_ip(ip); }
    if let Some(id) = request_id { entry = entry.with_request_id(id); }
    if let Some(ua) = user_agent { entry = entry.with_user_agent(ua); }
    
    entry.log();
}

pub fn audit_get_certificate(
    order_id: &str,
    account_id: Option<&AccountId>,
    context: &AuditContext,
) {
    let (client_ip, request_id, user_agent) = extract_request_metadata(context);
    
    let mut entry = AuditLogEntry::new(AuditEvent::GetCertificate {
        order_id: order_id.to_string(),
        account_id: account_id.map(|id| id.to_string()),
    });
    
    if let Some(ip) = client_ip { entry = entry.with_client_ip(ip); }
    if let Some(id) = request_id { entry = entry.with_request_id(id); }
    if let Some(ua) = user_agent { entry = entry.with_user_agent(ua); }
    
    entry.log();
}

pub fn audit_auth_failure(
    endpoint: &str,
    reason: &str,
    attempted_kid: Option<&str>,
    context: &AuditContext,
) {
    let (client_ip, request_id, user_agent) = extract_request_metadata(context);
    
    let mut entry = AuditLogEntry::new(AuditEvent::AuthFailure {
        endpoint: endpoint.to_string(),
        reason: reason.to_string(),
        attempted_kid: attempted_kid.map(|s| s.to_string()),
    });
    
    if let Some(ip) = client_ip { entry = entry.with_client_ip(ip); }
    if let Some(id) = request_id { entry = entry.with_request_id(id); }
    if let Some(ua) = user_agent { entry = entry.with_user_agent(ua); }
    
    entry.log();
}

pub fn audit_nonce_generated(method: &str, context: &AuditContext) {
    let (client_ip, request_id, user_agent) = extract_request_metadata(context);
    
    let mut entry = AuditLogEntry::new(AuditEvent::NonceGenerated {
        method: method.to_string(),
    });
    
    if let Some(ip) = client_ip { entry = entry.with_client_ip(ip); }
    if let Some(id) = request_id { entry = entry.with_request_id(id); }
    if let Some(ua) = user_agent { entry = entry.with_user_agent(ua); }
    
    entry.log();
}

pub fn audit_signature_verification(
    success: bool,
    account_id: Option<&AccountId>,
    algorithm: &str,
    error: Option<&str>,
    context: &AuditContext,
) {
    let (client_ip, request_id, user_agent) = extract_request_metadata(context);
    
    let mut entry = AuditLogEntry::new(AuditEvent::SignatureVerification {
        success,
        account_id: account_id.map(|id| id.to_string()),
        algorithm: algorithm.to_string(),
        error: error.map(|s| s.to_string()),
    });
    
    if let Some(ip) = client_ip { entry = entry.with_client_ip(ip); }
    if let Some(id) = request_id { entry = entry.with_request_id(id); }
    if let Some(ua) = user_agent { entry = entry.with_user_agent(ua); }
    
    entry.log();
}
