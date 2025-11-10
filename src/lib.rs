#[macro_use]
extern crate rocket;

pub mod audit;
pub mod config;
pub mod error;
pub mod models;
pub mod routes;
pub mod state;
pub mod utils;
pub mod repository;
pub mod services;
pub mod fairing;
pub mod response;
pub mod jws;
pub mod nonce;
pub mod url_builder;
pub mod acme_error;
pub mod pretty_log;

// Selective re-exports to avoid ambiguous glob warnings
// Expose application configuration root only (adjust if struct names differ)
pub use config::*;
pub use error::{AcmeError, ProblemJson};
pub use models::{acme::*, challenge::*, status::*};
pub use routes::{acme, challenge};
pub use state::*;
pub use utils::*;
pub use repository::{InMemoryAccountRepository, InMemoryOrderRepository, InMemoryChallengeRepository};
pub use services::{AccountService, OrderService, ChallengeService, Services};