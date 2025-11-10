use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use crate::models::{Account, Order, ChallengeData};
use crate::utils::{AccountId, OrderId, ChallengeId};

pub type SharedAccounts = Arc<RwLock<HashMap<AccountId, Account>>>;
pub type SharedOrders = Arc<RwLock<HashMap<OrderId, Order>>>;
pub type SharedChallenges = Arc<RwLock<HashMap<ChallengeId, ChallengeData>>>; // unified ChallengeId keys

#[async_trait::async_trait]
pub trait AccountRepository: Send + Sync {
    async fn insert(&self, id: AccountId, account: Account);
    async fn get(&self, id: &AccountId) -> Option<Account>;
    async fn iter(&self) -> Vec<(AccountId, Account)>; // for idempotent lookup
}

#[async_trait::async_trait]
pub trait OrderRepository: Send + Sync {
    async fn insert(&self, id: OrderId, order: Order);
    async fn get_mut(&self, id: &OrderId) -> Option<Order>;
}

#[async_trait::async_trait]
pub trait ChallengeRepository: Send + Sync {
    async fn insert(&self, key: ChallengeId, data: ChallengeData);
    async fn get(&self, key: &ChallengeId) -> Option<ChallengeData>;
    async fn get_mut(&self, key: &ChallengeId) -> Option<ChallengeData>;
    async fn iter(&self) -> Vec<(ChallengeId, ChallengeData)>; // include keys
}

pub struct InMemoryAccountRepository(pub SharedAccounts);
pub struct InMemoryOrderRepository(pub SharedOrders);
#[derive(Clone)]
pub struct InMemoryChallengeRepository(pub SharedChallenges);

#[async_trait::async_trait]
impl AccountRepository for InMemoryAccountRepository {
    async fn insert(&self, id: AccountId, account: Account) {
        self.0.write().await.insert(id, account);
    }
    async fn get(&self, id: &AccountId) -> Option<Account> {
        self.0.read().await.get(id).cloned()
    }
    async fn iter(&self) -> Vec<(AccountId, Account)> {
        self.0.read().await.iter().map(|(k,v)| (k.clone(), v.clone())).collect()
    }
}

#[async_trait::async_trait]
impl OrderRepository for InMemoryOrderRepository {
    async fn insert(&self, id: OrderId, order: Order) {
        self.0.write().await.insert(id, order);
    }
    async fn get_mut(&self, id: &OrderId) -> Option<Order> {
        self.0.write().await.get_mut(id).cloned()
    }
}

#[async_trait::async_trait]
impl ChallengeRepository for InMemoryChallengeRepository {
    async fn insert(&self, key: ChallengeId, data: ChallengeData) {
        self.0.write().await.insert(key, data);
    }
    async fn get(&self, key: &ChallengeId) -> Option<ChallengeData> {
        self.0.read().await.get(key).cloned()
    }
    async fn get_mut(&self, key: &ChallengeId) -> Option<ChallengeData> {
        self.0.write().await.get_mut(key).cloned()
    }
    async fn iter(&self) -> Vec<(ChallengeId, ChallengeData)> {
        self.0.read().await.iter().map(|(k,v)| (k.clone(), v.clone())).collect()
    }
}