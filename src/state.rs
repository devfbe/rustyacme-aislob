use std::collections::HashMap;
use tokio::sync::RwLock;
use std::sync::Arc;
use crate::models::{Account, Order, ChallengeData};
use crate::utils::{AccountId, OrderId, ChallengeId, AuthzId};

pub type ChallengeStore = Arc<RwLock<HashMap<ChallengeId, ChallengeData>>>;
pub type AuthorizationStore = Arc<RwLock<HashMap<AuthzId, ChallengeId>>>;
pub type AccountStore = Arc<RwLock<HashMap<AccountId, Account>>>;
pub type OrderStore = Arc<RwLock<HashMap<OrderId, Order>>>;
