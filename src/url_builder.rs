use crate::config::Settings;

/// Centralized URL builder to eliminate URL construction duplication across the codebase.
/// All ACME endpoint URLs should be built through this struct.
pub struct UrlBuilder<'a> {
    settings: &'a Settings,
}

impl<'a> UrlBuilder<'a> {
    pub fn new(settings: &'a Settings) -> Self {
        Self { settings }
    }

    /// ACME directory endpoint
    pub fn directory(&self) -> String {
        format!("{}{}", self.settings.server.url, self.settings.acme.directory_path)
    }

    /// New nonce endpoint
    pub fn new_nonce(&self) -> String {
        format!("{}{}", self.settings.server.url, self.settings.acme.new_nonce_path)
    }

    /// New account endpoint (base)
    pub fn new_account(&self) -> String {
        format!("{}{}", self.settings.server.url, self.settings.acme.new_account_path)
    }

    /// Account URL (with account ID)
    pub fn account(&self, account_id: &str) -> String {
        format!("{}/{}", self.new_account(), account_id)
    }

    /// New order endpoint (base)
    pub fn new_order(&self) -> String {
        format!("{}{}", self.settings.server.url, self.settings.acme.new_order_path)
    }

    /// Order URL (with order ID)
    pub fn order(&self, order_id: &str) -> String {
        format!("{}/{}", self.new_order(), order_id)
    }

    /// Authorization URL (with authorization ID)
    pub fn authorization(&self, authz_id: &str) -> String {
        format!("{}{}/{}", self.settings.server.url, self.settings.acme.authz_path, authz_id)
    }

    /// Challenge URL (with challenge ID)
    pub fn challenge(&self, challenge_id: &str) -> String {
        format!("{}{}/{}", self.settings.server.url, self.settings.acme.chall_path, challenge_id)
    }

    /// Finalize URL (with order ID)
    pub fn finalize(&self, order_id: &str) -> String {
        format!("{}{}/{}/finalize", self.settings.server.url, self.settings.acme.new_order_path, order_id)
    }

    /// Certificate URL (with order ID)
    pub fn certificate(&self, order_id: &str) -> String {
        format!("{}{}/{}", self.settings.server.url, self.settings.acme.cert_path, order_id)
    }

    /// Validate if a kid (key ID) matches expected account URL pattern and extract account ID.
    /// Returns Some(account_id) if valid, None otherwise.
    pub fn is_valid_account_kid(&self, kid: &str) -> Option<String> {
        let base = self.new_account();
        if kid.starts_with(&base) && kid.len() > base.len() + 1 {
            let account_id = &kid[base.len() + 1..];
            if !account_id.is_empty() {
                return Some(account_id.to_string());
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Settings, ServerConfig, AcmeConfig};

    fn test_settings() -> Settings {
        Settings {
            server: ServerConfig {
                url: "http://localhost:8000".to_string(),
                host: "127.0.0.1".to_string(),
                port: 8000,
            },
            acme: AcmeConfig {
                directory_path: "/acme/directory".to_string(),
                new_nonce_path: "/acme/new-nonce".to_string(),
                new_account_path: "/acme/new-acct".to_string(),
                new_order_path: "/acme/new-order".to_string(),
                revoke_cert_path: "/acme/revoke-cert".to_string(),
                tos_path: "/terms".to_string(),
                cert_path: "/acme/cert".to_string(),
                authz_path: "/acme/authz".to_string(),
                chall_path: "/acme/chall".to_string(),
                finalize_path: "/acme/order/{order_id}/finalize".to_string(),
                acme_challenge_path: "/.well-known/acme-challenge".to_string(),
                challenge_port: Some(80),
            },
        }
    }

    #[test]
    fn test_url_building() {
        let settings = test_settings();
        let builder = UrlBuilder::new(&settings);

        assert_eq!(builder.directory(), "http://localhost:8000/acme/directory");
        assert_eq!(builder.new_nonce(), "http://localhost:8000/acme/new-nonce");
        assert_eq!(builder.new_account(), "http://localhost:8000/acme/new-acct");
        assert_eq!(builder.account("acct_123"), "http://localhost:8000/acme/new-acct/acct_123");
        assert_eq!(builder.new_order(), "http://localhost:8000/acme/new-order");
        assert_eq!(builder.order("order_456"), "http://localhost:8000/acme/new-order/order_456");
        assert_eq!(builder.authorization("authz_789"), "http://localhost:8000/acme/authz/authz_789");
        assert_eq!(builder.challenge("chall_abc"), "http://localhost:8000/acme/chall/chall_abc");
        assert_eq!(builder.finalize("order_xyz"), "http://localhost:8000/acme/new-order/order_xyz/finalize");
        assert_eq!(builder.certificate("order_123"), "http://localhost:8000/acme/cert/order_123");
    }

    #[test]
    fn test_kid_validation() {
        let settings = test_settings();
        let builder = UrlBuilder::new(&settings);

        assert_eq!(
            builder.is_valid_account_kid("http://localhost:8000/acme/new-acct/acct_123"),
            Some("acct_123".to_string())
        );
        assert_eq!(builder.is_valid_account_kid("http://localhost:8000/acme/new-acct/"), None);
        assert_eq!(builder.is_valid_account_kid("http://example.com/acme/new-acct/acct_123"), None);
    }
}
