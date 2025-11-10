use rocket::response::{self, Responder, Response};
use rocket::http::{Status, ContentType, Header};
use rocket::serde::json::Json;
use rocket::Request;
use crate::nonce;
use std::io::Cursor;

/// Custom responder for ACME 201 Created responses with Location header and Replay-Nonce
pub struct Created<T> {
    pub location: String,
    pub body: T,
}

impl<'r, T: serde::Serialize> Responder<'r, 'static> for Created<T> {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        let json = serde_json::to_string_pretty(&self.body)
            .map_err(|_| Status::InternalServerError)?;
        
        let nonce = generate_nonce();
        
        Response::build_from(Json(&self.body).respond_to(req)?)
            .status(Status::Created)
            .header(Header::new("Location", self.location))
            .header(Header::new("Replay-Nonce", nonce))
            .header(ContentType::JSON)
            .sized_body(json.len(), Cursor::new(json))
            .ok()
    }
}

/// Custom responder for ACME 200 OK responses with Location header and Replay-Nonce
pub struct OkWithLocation<T> {
    pub location: String,
    pub body: T,
}

impl<'r, T: serde::Serialize> Responder<'r, 'static> for OkWithLocation<T> {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        let json = serde_json::to_string_pretty(&self.body)
            .map_err(|_| Status::InternalServerError)?;
        
        let nonce = generate_nonce();
        
        Response::build_from(Json(&self.body).respond_to(req)?)
            .status(Status::Ok)
            .header(Header::new("Location", self.location))
            .header(Header::new("Replay-Nonce", nonce))
            .header(ContentType::JSON)
            .sized_body(json.len(), Cursor::new(json))
            .ok()
    }
}

/// Responder enum for account create idempotency (201 if new, 200 if existing)
pub enum AccountCreatedOrOk<T> {
    Created(Created<T>),
    Ok(OkWithLocation<T>),
}

impl<'r, T: serde::Serialize> Responder<'r, 'static> for AccountCreatedOrOk<T> {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        match self {
            AccountCreatedOrOk::Created(c) => c.respond_to(req),
            AccountCreatedOrOk::Ok(o) => o.respond_to(req),
        }
    }
}

/// Custom responder for application/pem-certificate-chain (RFC 8555 Section 7.4.2)
pub struct PemCertificateChain(pub String);

impl<'r> Responder<'r, 'static> for PemCertificateChain {
    fn respond_to(self, _req: &'r Request<'_>) -> response::Result<'static> {
        let nonce = generate_nonce();
        
        Response::build()
            .status(Status::Ok)
            .header(ContentType::new("application", "pem-certificate-chain"))
            .header(Header::new("Replay-Nonce", nonce))
            .sized_body(self.0.len(), Cursor::new(self.0))
            .ok()
    }
}

/// Custom responder for JSON responses with Replay-Nonce header
pub struct AcmeJson<T>(pub T);

impl<'r, T: serde::Serialize> Responder<'r, 'static> for AcmeJson<T> {
    fn respond_to(self, req: &'r Request<'_>) -> response::Result<'static> {
        let nonce = generate_nonce();
        
        let json = serde_json::to_string_pretty(&self.0)
            .map_err(|_| Status::InternalServerError)?;
        Response::build_from(Json(&self.0).respond_to(req)?)
            .header(Header::new("Replay-Nonce", nonce))
            .header(ContentType::JSON)
            .sized_body(json.len(), Cursor::new(json))
            .ok()
    }
}

/// Custom responder for JSON responses with Replay-Nonce and optional Retry-After header
pub struct AcmeJsonWithRetry<T> {
    pub body: T,
    pub retry_after: Option<u64>,
    pub link_up: Option<String>,  // "up" Link header pointing to parent Authorization
}

impl<'r, T: serde::Serialize> Responder<'r, 'static> for AcmeJsonWithRetry<T> {
    fn respond_to(self, _req: &'r Request<'_>) -> response::Result<'static> {
        let nonce = generate_nonce();
        
        let json = serde_json::to_string_pretty(&self.body)
            .map_err(|_| Status::InternalServerError)?;
        
        let mut builder = Response::build();
        builder.status(Status::Ok);
        builder.header(Header::new("Replay-Nonce", nonce));
        builder.header(ContentType::JSON);
        builder.sized_body(json.len(), Cursor::new(json));
        
        if let Some(seconds) = self.retry_after {
            builder.header(Header::new("Retry-After", seconds.to_string()));
        }
        
        if let Some(link) = self.link_up {
            builder.header(Header::new("Link", format!("<{}>; rel=\"up\"", link)));
        }
        
        builder.ok()
    }
}

/// Custom responder for 204 No Content with Replay-Nonce (used for nonce endpoints)
pub struct NoContentWithNonce;

impl<'r> Responder<'r, 'static> for NoContentWithNonce {
    fn respond_to(self, _req: &'r Request<'_>) -> response::Result<'static> {
        let nonce = generate_nonce();
        
        Response::build()
            .status(Status::NoContent)
            .header(Header::new("Replay-Nonce", nonce))
            .ok()
    }
}

/// Generate a base64url-encoded nonce (simplified for now; production should use crypto random)
fn generate_nonce() -> String { nonce::issue() }
