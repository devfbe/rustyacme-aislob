use rocket::http::Status;
use rocket::response::{self, Responder};
use rocket::Request;
use rocket::serde::json::Json;
use rocket::serde::{Serialize, Deserialize};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum AcmeError {
    #[error("Account not found: {0}")]
    AccountNotFound(String),
    
    #[error("Order not found: {0}")]
    OrderNotFound(String),
    
    #[error("Challenge not found: {0}")]
    ChallengeNotFound(String),
    
    #[error("Authorization not found: {0}")]
    AuthorizationNotFound(String),
    
    #[error("Invalid request: {0}")]
    BadRequest(String),
    
    #[error("Configuration error: {0}")]
    ConfigError(String),
    
    #[error("Validation error: {0}")]
    ValidationError(String),

    #[error("Unauthorized: {0}")]
    Unauthorized(String),

    #[error("Bad nonce: {0}")]
    BadNonce(String),

    #[error("Server internal error: {0}")]
    ServerInternal(String),

    #[error("HTTP validation failed: {0}")]
    ValidationFailed(String),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct ProblemJson {
    #[serde(rename = "type")]
    pub kind: String,
    pub title: String,
    pub status: u16,
    pub detail: String,
}

impl AcmeError {
    fn to_problem(&self) -> (Status, ProblemJson) {
        use AcmeError::*;
        match self {
            AccountNotFound(id) => (Status::NotFound, ProblemJson { kind: "urn:ietf:params:acme:error:accountDoesNotExist".into(), title: "Account not found".into(), status: Status::NotFound.code, detail: format!("Account {id} not found") }),
            OrderNotFound(id) => (Status::NotFound, ProblemJson { kind: "urn:ietf:params:acme:error:orderNotFound".into(), title: "Order not found".into(), status: Status::NotFound.code, detail: format!("Order {id} not found") }),
            ChallengeNotFound(id) => (Status::NotFound, ProblemJson { kind: "urn:ietf:params:acme:error:malformed".into(), title: "Challenge not found".into(), status: Status::NotFound.code, detail: format!("Challenge {id} not found") }),
            AuthorizationNotFound(id) => (Status::NotFound, ProblemJson { kind: "urn:ietf:params:acme:error:authorizationNotFound".into(), title: "Authorization not found".into(), status: Status::NotFound.code, detail: format!("Authorization {id} not found") }),
            BadRequest(msg) => (Status::BadRequest, ProblemJson { kind: "urn:ietf:params:acme:error:malformed".into(), title: "Bad request".into(), status: Status::BadRequest.code, detail: msg.clone() }),
            ValidationError(msg) => (Status::BadRequest, ProblemJson { kind: "urn:ietf:params:acme:error:invalidEmail".into(), title: "Validation error".into(), status: Status::BadRequest.code, detail: msg.clone() }),
            ConfigError(msg) => (Status::InternalServerError, ProblemJson { kind: "urn:ietf:params:acme:error:serverInternal".into(), title: "Configuration error".into(), status: Status::InternalServerError.code, detail: msg.clone() }),
            Unauthorized(msg) => (Status::Unauthorized, ProblemJson { kind: "urn:ietf:params:acme:error:unauthorized".into(), title: "Unauthorized".into(), status: Status::Unauthorized.code, detail: msg.clone() }),
            BadNonce(msg) => (Status::BadRequest, ProblemJson { kind: "urn:ietf:params:acme:error:badNonce".into(), title: "Bad Nonce".into(), status: Status::BadRequest.code, detail: msg.clone() }),
            ServerInternal(msg) => (Status::InternalServerError, ProblemJson { kind: "urn:ietf:params:acme:error:serverInternal".into(), title: "Server Internal Error".into(), status: Status::InternalServerError.code, detail: msg.clone() }),
            ValidationFailed(msg) => (Status::BadRequest, ProblemJson { kind: "urn:ietf:params:acme:error:incorrectResponse".into(), title: "Validation Failed".into(), status: Status::BadRequest.code, detail: msg.clone() }),
        }
    }
}

impl<'r> Responder<'r, 'static> for AcmeError {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        let (status, problem) = self.to_problem();
        let json = Json(problem);
        let mut resp = json.respond_to(req)?;
        resp.set_status(status);
        Ok(resp)
    }
}

pub type Result<T> = std::result::Result<T, AcmeError>;
