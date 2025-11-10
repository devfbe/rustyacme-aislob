use std::fmt;
use serde::{Serialize, Deserialize};
use uuid::Uuid;
use rocket::request::FromParam;

// ============================================================================
// NewType IDs for type safety
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OrderId(String);

impl OrderId {
    pub fn new() -> Self {
        Self(format!("order_{}", Uuid::new_v4().simple()))
    }
    
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OrderId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<String> for OrderId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl<'r> FromParam<'r> for OrderId {
    type Error = &'r str;
    fn from_param(param: &'r str) -> Result<Self, Self::Error> { Ok(OrderId(param.to_string())) }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AuthzId(String);

impl AuthzId {
    pub fn new() -> Self {
        Self(format!("authz_{}", Uuid::new_v4().simple()))
    }
    
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AuthzId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<String> for AuthzId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl<'r> FromParam<'r> for AuthzId {
    type Error = &'r str;
    fn from_param(param: &'r str) -> Result<Self, Self::Error> { Ok(AuthzId(param.to_string())) }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChallengeId(String);

impl ChallengeId {
    pub fn new() -> Self {
        Self(format!("chall_{}", Uuid::new_v4().simple()))
    }
    
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ChallengeId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<String> for ChallengeId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl<'r> FromParam<'r> for ChallengeId {
    type Error = &'r str;
    fn from_param(param: &'r str) -> Result<Self, Self::Error> { Ok(ChallengeId(param.to_string())) }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AccountId(String);

impl AccountId {
    pub fn new() -> Self {
        Self(format!("acct_{}", Uuid::new_v4().simple()))
    }
    
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<String> for AccountId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl<'r> FromParam<'r> for AccountId {
    type Error = &'r str;
    fn from_param(param: &'r str) -> Result<Self, Self::Error> { Ok(AccountId(param.to_string())) }
}
