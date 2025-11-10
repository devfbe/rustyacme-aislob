use rocket::serde::{Serialize, Deserialize};
use chrono::{DateTime, Utc, Duration};
use crate::models::acme::Identifier;
use crate::models::status::ChallengeStatus;
use crate::utils::AccountId;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct Challenge {
    pub r#type: String,
    pub url: String,
    pub status: ChallengeStatus,
    pub token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validated: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<AcmeError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct AcmeError {
    pub r#type: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct Authorization {
    pub status: ChallengeStatus,
    pub expires: DateTime<Utc>,
    pub identifier: Identifier,
    pub challenges: Vec<Challenge>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct ChallengeResponse {
    pub r#type: String,
    pub url: String,
    pub status: ChallengeStatus,
    pub token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validated: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<AcmeError>,
}

#[derive(Debug, Clone)]
pub struct ChallengeData {
    pub token: String,
    pub status: ChallengeStatus,
    pub domain: String,
    pub account_id: AccountId,
    pub key_authorization: String,
    pub error: Option<AcmeError>,
    pub validated: Option<DateTime<Utc>>,
    pub authz_id: Option<String>,  // Parent authorization ID for Link header
}

impl Authorization {
    pub fn new_pending(domain: String, challenge: Challenge) -> Self {
        // RFC 8555 Section 7.1.6: Authorization status derives from challenge status
        // If any challenge is valid, authorization is valid
        let status = challenge.status.clone();
        Self {
            status,
            expires: Utc::now() + Duration::days(7),
            identifier: Identifier { r#type: "dns".into(), value: domain },
            challenges: vec![challenge],
        }
    }
}
