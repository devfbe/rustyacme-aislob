use rocket::serde::{Serialize, Deserialize};
use validator::Validate;
use crate::models::acme::Identifier;

#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
#[serde(crate = "rocket::serde")]
pub struct NewAccountRequest {
    #[validate(length(min = 1))]
    pub contact: Vec<String>,
    #[serde(rename = "termsOfServiceAgreed")]
    pub terms_of_service_agreed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
#[serde(crate = "rocket::serde")]
pub struct NewOrderRequest {
    #[validate(length(min = 1))]
    pub identifiers: Vec<Identifier>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(crate = "rocket::serde")]
pub struct FinalizeRequest {
    pub csr: String,
}
