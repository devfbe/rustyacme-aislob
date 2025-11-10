use rocket::serde::{Serialize, Deserialize};
use chrono::{DateTime, Utc, Duration};
use crate::models::status::{AccountStatus, OrderStatus};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct Meta {
    pub terms_of_service: String,
    pub website: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct Directory {
    #[serde(rename = "newNonce")]
    pub new_nonce: String,
    #[serde(rename = "newAccount")]
    pub new_account: String,
    #[serde(rename = "newOrder")]
    pub new_order: String,
    #[serde(rename = "revokeCert")]
    pub revoke_cert: String,
    pub meta: Meta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct Account {
    pub status: AccountStatus,
    pub contact: Vec<String>,
    pub orders: String,
    #[serde(skip_serializing)]
    pub jwk: Option<serde_json::Value>,
    #[serde(skip_serializing)]
    pub thumbprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct Identifier {
    pub r#type: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct Order {
    pub status: OrderStatus,
    pub expires: DateTime<Utc>,
    pub identifiers: Vec<Identifier>,
    pub authorizations: Vec<String>,
    pub finalize: String,
    pub certificate: Option<String>,
}

impl Order {
    pub fn new_pending(identifiers: Vec<Identifier>, authorizations: Vec<String>, finalize: String) -> Self {
        Self {
            status: OrderStatus::Pending,
            expires: Utc::now() + Duration::days(30),
            identifiers,
            authorizations,
            finalize,
            certificate: None,
        }
    }
}
