pub mod index;
pub mod acme;
pub mod challenge;

// Re-export all route functions for easy mounting
pub use index::*;
pub use acme::*;
pub use challenge::{get_authorization, post_as_get_authorization, respond_to_challenge, acme_challenge_validation};
