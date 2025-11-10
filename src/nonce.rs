use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use rand::RngCore;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

const NONCE_SIZE: usize = 32; // 256 bits entropy (RFC recommendation)
const NONCE_EXPIRY_SECS: u64 = 300; // 5 minutes
const MAX_NONCES: usize = 10_000; // Prevent unbounded growth

#[derive(Debug, Clone)]
struct NonceEntry {
    timestamp: u64,
}

// Global in-memory nonce store with expiry tracking
static NONCES: Lazy<Mutex<HashMap<String, NonceEntry>>> = Lazy::new(|| Mutex::new(HashMap::new()));

fn current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Issue a new nonce and store it for one-time use with expiry.
pub fn issue() -> String {
    let mut bytes = [0u8; NONCE_SIZE];
    rand::thread_rng().fill_bytes(&mut bytes);
    let nonce = URL_SAFE_NO_PAD.encode(&bytes);
    
    let mut guard = NONCES.lock().unwrap();
    
    // Cleanup expired nonces before adding new one if we're nearing capacity
    if guard.len() >= MAX_NONCES * 9 / 10 { // At 90% capacity, trigger cleanup
        cleanup_expired(&mut guard);
        
        // If still at capacity after cleanup, remove oldest entries
        if guard.len() >= MAX_NONCES {
            let now = current_timestamp();
            let mut entries: Vec<(String, u64)> = guard
                .iter()
                .map(|(k, v)| (k.clone(), v.timestamp))
                .collect();
            entries.sort_by_key(|(_, ts)| *ts);
            
            // Remove oldest 10% to make room
            let to_remove = entries.len() / 10;
            for (key, _) in entries.iter().take(to_remove) {
                guard.remove(key);
            }
        }
    }
    
    guard.insert(nonce.clone(), NonceEntry {
        timestamp: current_timestamp(),
    });
    
    nonce
}

/// Consume a nonce. Returns true if it existed and was valid (now removed), false otherwise.
/// This differentiates between: never-existed, expired, and valid cases.
pub fn consume(nonce: &str) -> NonceStatus {
    let mut guard = NONCES.lock().unwrap();
    
    if let Some(entry) = guard.remove(nonce) {
        let now = current_timestamp();
        if now - entry.timestamp > NONCE_EXPIRY_SECS {
            return NonceStatus::Expired;
        }
        return NonceStatus::Valid;
    }
    
    NonceStatus::Invalid
}

#[derive(Debug, PartialEq, Eq)]
pub enum NonceStatus {
    Valid,
    Invalid, // Never existed or already consumed
    Expired,
}

/// Cleanup expired nonces (internal maintenance)
fn cleanup_expired(nonces: &mut HashMap<String, NonceEntry>) {
    let now = current_timestamp();
    nonces.retain(|_, entry| now - entry.timestamp <= NONCE_EXPIRY_SECS);
}

/// Count active nonces (for debug/testing).
pub fn count() -> usize { 
    let mut guard = NONCES.lock().unwrap();
    cleanup_expired(&mut guard);
    guard.len()
}

/// Clear all nonces (for testing)
#[cfg(test)]
pub fn clear() {
    NONCES.lock().unwrap().clear();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nonce_issue_and_consume() {
        clear();
        let nonce = issue();
        assert_eq!(nonce.len(), 43); // Base64 of 32 bytes ≈ 43 chars
        assert_eq!(consume(&nonce), NonceStatus::Valid);
        assert_eq!(consume(&nonce), NonceStatus::Invalid); // Already consumed
    }

    #[test]
    fn test_nonce_invalid() {
        clear();
        assert_eq!(consume("nonexistent_nonce"), NonceStatus::Invalid);
    }

    #[test]
    fn test_nonce_count() {
        clear();
        let initial_count = count();
        issue();
        issue();
        let final_count = count();
        assert_eq!(final_count - initial_count, 2);
    }

    #[test]
    fn test_max_nonces_cleanup() {
        clear();
        // Issue many nonces beyond the max
        for _ in 0..(MAX_NONCES + 100) {
            issue();
        }
        // After cleanup, count should be at or below MAX_NONCES
        let final_count = count();
        assert!(final_count <= MAX_NONCES, "Count {} exceeds MAX_NONCES {}", final_count, MAX_NONCES);
    }
}
