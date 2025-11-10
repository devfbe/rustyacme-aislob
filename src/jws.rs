use rocket::data::{self, Data, FromData, ToByteUnit};
use rocket::http::Status;
use rocket::request::Request;
use serde::{Deserialize, Serialize};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::signature;
use crate::error::AcmeError;
use crate::nonce;

/// JWS Flattened JSON Serialization (RFC 7515 Section 7.2.2)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jws {
    pub protected: String,
    pub payload: String,
    pub signature: String,
}

/// JWS Protected Header
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwsProtected {
    pub alg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwk: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    pub nonce: String,
    pub url: String,
}

impl Jws {
    /// Decode the payload without verifying signature (for testing only!)
    pub fn decode_payload_unchecked(&self) -> Result<Vec<u8>, String> {
        URL_SAFE_NO_PAD
            .decode(&self.payload)
            .map_err(|e| format!("Failed to decode payload: {}", e))
    }

    /// Decode the protected header
    pub fn decode_protected(&self) -> Result<JwsProtected, String> {
        let bytes = URL_SAFE_NO_PAD
            .decode(&self.protected)
            .map_err(|e| format!("Failed to decode protected header: {}", e))?;
        
        serde_json::from_slice(&bytes)
            .map_err(|e| format!("Failed to parse protected header: {}", e))
    }

    /// Extract and parse payload as JSON (without signature verification!)
    pub fn extract_payload<T: for<'de> Deserialize<'de>>(&self) -> Result<T, String> {
        let payload_bytes = self.decode_payload_unchecked()?;
        
        // POST-as-GET: Handle empty payload (RFC 8555 Section 6.2)
        // Empty payload "" should be treated as JSON null (for serde_json::Value)
        if payload_bytes.is_empty() {
            // Parse as "null" - this works for serde_json::Value and other nullable types
            return serde_json::from_str("null")
                .map_err(|e| format!("Failed to parse empty payload: {}", e));
        }
        
        serde_json::from_slice(&payload_bytes)
            .map_err(|e| format!("Failed to parse payload JSON: {}", e))
    }
}

/// Custom FromData implementation to handle both JWS and plain JSON
pub struct JwsOrJson<T> {
    pub payload: T,
    pub jws: Option<Jws>,
}

#[rocket::async_trait]
impl<'r, T: for<'de> Deserialize<'de>> FromData<'r> for JwsOrJson<T> {
    type Error = String;

    async fn from_data(req: &'r Request<'_>, data: Data<'r>) -> data::Outcome<'r, Self> {
        let content_type = req.content_type();
        
        // Read the body
        let limit = req.limits().get("json").unwrap_or(1.mebibytes());
        let body = match data.open(limit).into_string().await {
            Ok(s) if s.is_complete() => s.into_inner(),
            Ok(_) => {
                let body = "Body too large".to_string();
                return data::Outcome::Error((Status::PayloadTooLarge, body));
            }
            Err(e) => {
                let body = format!("IO error: {}", e);
                return data::Outcome::Error((Status::BadRequest, body));
            }
        };

        // Check if it's JWS (application/jose+json)
        if content_type.map(|ct| ct.is_jose()).unwrap_or(false) || body.trim().starts_with('{') && body.contains("\"protected\"") {
            // Try to parse as JWS
            match serde_json::from_str::<Jws>(&body) {
                Ok(jws) => {
                    // Extract payload from JWS
                    match jws.extract_payload::<T>() {
                        Ok(payload) => data::Outcome::Success(JwsOrJson { payload, jws: Some(jws) }),
                        Err(e) => {
                            let msg = format!("JWS payload parse error: {}", e);
                            data::Outcome::Error((Status::BadRequest, msg))
                        }
                    }
                }
                Err(_) => {
                    // Fall back to plain JSON
                    match serde_json::from_str::<T>(&body) {
                        Ok(payload) => data::Outcome::Success(JwsOrJson { payload, jws: None }),
                        Err(e) => {
                            let msg = format!("JSON parse error: {}", e);
                            data::Outcome::Error((Status::UnprocessableEntity, msg))
                        }
                    }
                }
            }
        } else {
            // Plain JSON
            match serde_json::from_str::<T>(&body) {
                Ok(payload) => data::Outcome::Success(JwsOrJson { payload, jws: None }),
                Err(e) => {
                    let msg = format!("JSON parse error: {}", e);
                    data::Outcome::Error((Status::UnprocessableEntity, msg))
                }
            }
        }
    }
}

/// Extension trait for ContentType
trait ContentTypeExt {
    fn is_jose(&self) -> bool;
}

impl ContentTypeExt for rocket::http::ContentType {
    fn is_jose(&self) -> bool {
        self.top() == "application" && self.sub() == "jose+json"
    }
}

impl Jws {
    /// Verify RS256 signature. Accepts optional account_jwk (for kid case). If protected header includes jwk, that one is used.
    pub fn verify_rs256(&self, account_jwk: Option<&serde_json::Value>) -> Result<(), AcmeError> {
        let protected = self.decode_protected().map_err(|e| AcmeError::Unauthorized(format!("protected header decode: {}", e)))?;
        
        // Nonce validation (consume once)
        match nonce::consume(&protected.nonce) {
            nonce::NonceStatus::Valid => {},
            nonce::NonceStatus::Invalid => {
                return Err(AcmeError::BadNonce("nonce unknown or already used".into()));
            }
            nonce::NonceStatus::Expired => {
                return Err(AcmeError::BadNonce("nonce has expired".into()));
            }
        }
        
        if protected.alg != "RS256" { 
            return Err(AcmeError::Unauthorized(format!("unsupported alg {}", protected.alg))); 
        }
        
        let jwk_val = if let Some(h) = protected.jwk.as_ref() { 
            h.clone() 
        } else if let Some(a) = account_jwk { 
            a.clone() 
        } else { 
            return Err(AcmeError::Unauthorized("no jwk for signature verification".into())); 
        };
        
        let n_b64 = jwk_val.get("n").and_then(|v| v.as_str()).ok_or_else(|| AcmeError::Unauthorized("jwk missing modulus n".into()))?;
        let e_b64 = jwk_val.get("e").and_then(|v| v.as_str()).ok_or_else(|| AcmeError::Unauthorized("jwk missing exponent e".into()))?;
        let n = URL_SAFE_NO_PAD.decode(n_b64).map_err(|e| AcmeError::Unauthorized(format!("bad n decode: {}", e)))?;
        let e = URL_SAFE_NO_PAD.decode(e_b64).map_err(|e| AcmeError::Unauthorized(format!("bad e decode: {}", e)))?;
        
        let signing_input = format!("{}.{}", self.protected, self.payload);
        let sig = URL_SAFE_NO_PAD.decode(&self.signature).map_err(|e| AcmeError::Unauthorized(format!("bad signature decode: {}", e)))?;
        let key = signature::RsaPublicKeyComponents { n: &n, e: &e };
        key.verify(&signature::RSA_PKCS1_2048_8192_SHA256, signing_input.as_bytes(), &sig)
            .map_err(|_| AcmeError::Unauthorized("signature verification failed".into()))
    }

    pub fn protected_header(&self) -> Result<JwsProtected, AcmeError> {
        self.decode_protected().map_err(|e| AcmeError::Unauthorized(format!("protected header decode: {}", e)))
    }
}
