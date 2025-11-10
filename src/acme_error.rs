//! ACME-specific error types with RFC 8555 Problem Document URNs

use rocket::serde::{Deserialize, Serialize};

/// RFC 8555 Section 6.7 Problem Document types
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct AcmeProblem {
    #[serde(rename = "type")]
    pub problem_type: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

impl AcmeProblem {
    const BASE_URN: &'static str = "urn:ietf:params:acme:error";

    pub fn bad_nonce(detail: impl Into<String>) -> Self {
        Self {
            problem_type: format!("{}:badNonce", Self::BASE_URN),
            detail: detail.into(),
            status: Some(400),
            instance: None,
        }
    }

    pub fn malformed(detail: impl Into<String>) -> Self {
        Self {
            problem_type: format!("{}:malformed", Self::BASE_URN),
            detail: detail.into(),
            status: Some(400),
            instance: None,
        }
    }

    pub fn unauthorized(detail: impl Into<String>) -> Self {
        Self {
            problem_type: format!("{}:unauthorized", Self::BASE_URN),
            detail: detail.into(),
            status: Some(401),
            instance: None,
        }
    }

    pub fn account_does_not_exist(detail: impl Into<String>) -> Self {
        Self {
            problem_type: format!("{}:accountDoesNotExist", Self::BASE_URN),
            detail: detail.into(),
            status: Some(400),
            instance: None,
        }
    }

    pub fn invalid_contact(detail: impl Into<String>) -> Self {
        Self {
            problem_type: format!("{}:invalidContact", Self::BASE_URN),
            detail: detail.into(),
            status: Some(400),
            instance: None,
        }
    }

    pub fn rate_limited(detail: impl Into<String>) -> Self {
        Self {
            problem_type: format!("{}:rateLimited", Self::BASE_URN),
            detail: detail.into(),
            status: Some(429),
            instance: None,
        }
    }

    pub fn order_not_ready(detail: impl Into<String>) -> Self {
        Self {
            problem_type: format!("{}:orderNotReady", Self::BASE_URN),
            detail: detail.into(),
            status: Some(403),
            instance: None,
        }
    }

    pub fn server_internal(detail: impl Into<String>) -> Self {
        Self {
            problem_type: format!("{}:serverInternal", Self::BASE_URN),
            detail: detail.into(),
            status: Some(500),
            instance: None,
        }
    }

    pub fn bad_csr(detail: impl Into<String>) -> Self {
        Self {
            problem_type: format!("{}:badCSR", Self::BASE_URN),
            detail: detail.into(),
            status: Some(400),
            instance: None,
        }
    }

    pub fn bad_signature_algorithm(detail: impl Into<String>) -> Self {
        Self {
            problem_type: format!("{}:badSignatureAlgorithm", Self::BASE_URN),
            detail: detail.into(),
            status: Some(400),
            instance: None,
        }
    }

    pub fn incorrect_response(detail: impl Into<String>) -> Self {
        Self {
            problem_type: format!("{}:incorrectResponse", Self::BASE_URN),
            detail: detail.into(),
            status: Some(400),
            instance: None,
        }
    }

    pub fn with_instance(mut self, instance: String) -> Self {
        self.instance = Some(instance);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_problem_types() {
        let problem = AcmeProblem::bad_nonce("Nonce was already used");
        assert_eq!(problem.problem_type, "urn:ietf:params:acme:error:badNonce");
        assert_eq!(problem.status, Some(400));

        let problem = AcmeProblem::unauthorized("Invalid signature");
        assert_eq!(problem.problem_type, "urn:ietf:params:acme:error:unauthorized");
        assert_eq!(problem.status, Some(401));

        let problem = AcmeProblem::rate_limited("Too many requests").with_instance("/acme/new-order".to_string());
        assert_eq!(problem.problem_type, "urn:ietf:params:acme:error:rateLimited");
        assert_eq!(problem.instance, Some("/acme/new-order".to_string()));
    }
}
