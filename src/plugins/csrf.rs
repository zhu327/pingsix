use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::{engine::general_purpose, Engine as _};
use hmac::{Hmac, Mac};
use http::{header, Method, StatusCode};
use pingora_error::Result;
use pingora_http::ResponseHeader;
use pingora_proxy::Session;
use pingsix_macros::EncryptFields;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use sha2::Sha256;
use validator::Validate;

use crate::utils::{request, response::content_type};
use crate::{
    core::{
        constant_time_eq, FilterVerdict, ProxyContext, ProxyError, ProxyPlugin, ProxyResult,
        Rejection,
    },
    plugins::config::parse_and_validate_plugin_config,
};

pub const PLUGIN_NAME: &str = "csrf";
const PRIORITY: i32 = 2980;

/// Safe HTTP methods that do not require CSRF validation
const SAFE_METHODS: &[Method] = &[Method::GET, Method::HEAD, Method::OPTIONS];

pub fn create_csrf_plugin(
    cfg: JsonValue,
    _defaults: &crate::config::EffectiveDefaults,
) -> ProxyResult<Arc<dyn ProxyPlugin>> {
    let config = PluginConfig::try_from(cfg)?;
    Ok(Arc::new(PluginCsrf { config }))
}

/// `PLUGIN_META::validate` capability: parse the typed config and run its
/// validators WITHOUT constructing the plugin.
pub fn validate_csrf_config(cfg: &JsonValue) -> ProxyResult<()> {
    PluginConfig::try_from(cfg.clone())?;
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, Validate, EncryptFields)]
#[encrypt_fields(export)]
struct PluginConfig {
    #[encrypt]
    #[validate(length(min = 1))]
    key: String,
    // APISIX permits `expires: 0` (no expiry); pingsix rejects it so a
    // misconfigured plugin cannot issue permanently valid tokens (and the
    // issued cookie's Max-Age never collapses to 0, which would delete it).
    #[serde(default = "PluginConfig::default_expires")]
    #[validate(range(min = 1))]
    expires: u64,
    #[serde(default = "PluginConfig::default_name")]
    name: String,
    /// Whether to emit the cookie `Secure` attribute. `None` derives it
    /// from the request scheme (Secure on TLS termination at this gateway).
    /// Hardcoding Secure broke every POST behind a TLS-terminating load
    /// balancer, where the browser never stores the cookie over the
    /// gateway's plain-HTTP hop; operators in that topology set `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    secure: Option<bool>,
}

impl PluginConfig {
    fn default_expires() -> u64 {
        7200
    }
    fn default_name() -> String {
        "pingsix-csrf-token".to_string()
    }
}

impl TryFrom<JsonValue> for PluginConfig {
    type Error = ProxyError;
    fn try_from(value: JsonValue) -> Result<Self, Self::Error> {
        let config: PluginConfig =
            parse_and_validate_plugin_config(value, "Invalid csrf plugin config")?;
        Ok(config)
    }
}

#[derive(Serialize, Deserialize)]
struct CsrfToken {
    /// Random bytes (hex encoded) for uniqueness
    random: String,
    /// Token creation timestamp in seconds since UNIX_EPOCH
    expires: u64,
    /// HMAC signature of the token
    sign: String,
}

/// Build the CSRF cookie value string with security attributes.
///
/// `Secure` reflects the effective `secure` decision (config override or
/// request scheme): a browser will not store a `Secure` cookie received
/// over plain HTTP, so unconditional Secure silently breaks the
/// double-submit flow behind TLS-terminating proxies.
/// `HttpOnly` is intentionally omitted because the double-submit pattern requires
/// JavaScript to read the token and resend it in a header.
fn build_cookie_value(name: &str, token: &str, expires: u64, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{name}={token}; Path=/; SameSite=Lax; Max-Age={expires}{secure_attr}")
}

pub struct PluginCsrf {
    config: PluginConfig,
}

impl PluginCsrf {
    /// Generates HMAC-SHA256 signature for the token
    ///
    /// Uses HMAC-SHA256(key, random || ":" || expires) with an explicit
    /// delimiter so digits cannot be shifted between `random` and `expires`.
    fn gen_sign(&self, random: &str, expires: u64) -> Option<String> {
        type HmacSha256 = Hmac<Sha256>;
        // HMAC accepts any key size, so new_from_slice always succeeds.
        // Return Option so callers can fail closed instead of producing a
        // sentinel value that could be compared equal.
        let mut mac = HmacSha256::new_from_slice(self.config.key.as_bytes()).ok()?;
        mac.update(random.as_bytes());
        mac.update(b":");
        mac.update(expires.to_string().as_bytes());
        Some(hex::encode(mac.finalize().into_bytes()))
    }

    /// Generates a new CSRF token string (base64 encoded JSON)
    ///
    /// Returns None if system time is unavailable (should never happen in practice)
    fn gen_token_string(&self) -> Option<String> {
        let mut rng = rand::thread_rng();
        // Generate 16 random bytes for better entropy than f64
        let random_bytes: [u8; 16] = rng.gen();
        let random = hex::encode(random_bytes);

        // Get current timestamp, handle potential system time errors gracefully
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();

        let sign = self.gen_sign(&random, now)?;

        let token = CsrfToken {
            random,
            expires: now,
            sign,
        };

        // Serialize to JSON, return None on error instead of panicking
        let json = serde_json::to_string(&token).ok()?;
        Some(general_purpose::STANDARD.encode(json))
    }

    /// Attach the CSRF cookie to the upstream response.
    ///
    /// Uses `append_header` so that any `Set-Cookie` headers already produced by the
    /// upstream are preserved rather than overwritten.
    fn set_csrf_cookie(&self, upstream_response: &mut ResponseHeader, secure: bool) -> Result<()> {
        // Generate token, handle potential errors gracefully
        let Some(csrf_token) = self.gen_token_string() else {
            log::error!("Failed to generate CSRF token");
            return Ok(());
        };

        // Set the CSRF cookie with security attributes
        // Note: HttpOnly is intentionally NOT set because JavaScript needs to read this
        // for the double-submit pattern (sending it in both cookie and header)
        let cookie_val =
            build_cookie_value(&self.config.name, &csrf_token, self.config.expires, secure);

        upstream_response.append_header(header::SET_COOKIE, cookie_val)?;
        Ok(())
    }

    /// Validates a CSRF token
    ///
    /// Returns false if the token is invalid, expired, or has an incorrect signature
    fn check_token(&self, token_b64: &str) -> bool {
        // Decode base64
        let Ok(decoded) = general_purpose::STANDARD.decode(token_b64) else {
            log::debug!("CSRF token base64 decode error");
            return false;
        };

        // Parse JSON
        let Ok(token_table) = serde_json::from_slice::<CsrfToken>(&decoded) else {
            log::debug!("CSRF token json decode error");
            return false;
        };

        // Enforce the exact 16-byte hex format emitted by gen_token_string.
        if token_table.random.len() != 32
            || !token_table.random.bytes().all(|b| b.is_ascii_hexdigit())
        {
            log::debug!("CSRF token random field has invalid format");
            return false;
        }

        // Get current timestamp, handle system time errors gracefully
        let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(duration) => duration.as_secs(),
            Err(e) => {
                log::error!("System time error during CSRF validation: {e}");
                return false;
            }
        };

        // Check expiration using safe arithmetic (avoid underflow).
        // `expires` is validated >= 1 at config time; checking unconditionally
        // (instead of skipping when 0) keeps directly constructed zero-TTL
        // configs fail-closed rather than permanently valid.
        let expiry_time = token_table.expires.saturating_add(self.config.expires);
        if now > expiry_time {
            log::debug!("CSRF token expired (now: {now}, expiry: {expiry_time})");
            return false;
        }

        // Validate signature using constant-time comparison
        let Some(expected_sign) = self.gen_sign(&token_table.random, token_table.expires) else {
            log::debug!("CSRF token signature could not be computed");
            return false;
        };
        if !constant_time_eq(&token_table.sign, &expected_sign) {
            log::debug!("CSRF token invalid signature");
            return false;
        }

        true
    }
}

#[async_trait]
impl ProxyPlugin for PluginCsrf {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }
    fn priority(&self) -> i32 {
        PRIORITY
    }
    async fn request_filter(
        &self,
        session: &mut Session,
        _ctx: &mut ProxyContext,
    ) -> Result<FilterVerdict> {
        let method = &session.req_header().method;

        // 1. Allow safe methods to bypass CSRF validation
        if SAFE_METHODS.contains(method) {
            return Ok(FilterVerdict::Continue);
        }

        let reject = |message: &'static str| {
            FilterVerdict::Reject(
                Rejection::new(StatusCode::UNAUTHORIZED)
                    .with_body(message)
                    .with_content_type(content_type::TEXT_PLAIN),
            )
        };

        // 2. Read token from headers
        let header_token = request::get_req_header_value(session.req_header(), &self.config.name);
        let Some(h_token) = header_token.filter(|t| !t.is_empty()) else {
            return Ok(reject("no csrf token in headers"));
        };

        // 3. Read token from cookies
        let cookie_token = request::get_cookie_value(session.req_header(), &self.config.name);
        let Some(c_token) = cookie_token else {
            return Ok(reject("no csrf cookie"));
        };

        // 4. Double-submit consistency check
        if h_token != c_token {
            return Ok(reject("csrf token mismatch"));
        }

        // 5. Verify token signature and expiration
        if !self.check_token(c_token) {
            return Ok(reject("Failed to verify the csrf token signature"));
        }

        Ok(FilterVerdict::Continue)
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        _ctx: &mut ProxyContext,
    ) -> Result<()> {
        let secure = self
            .config
            .secure
            .unwrap_or_else(|| request::session_is_tls(session));
        self.set_csrf_cookie(upstream_response, secure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::encryption::KeyringService;
    use crate::utils::encryption::{EncryptFields, SecretOp};

    fn build_plugin(expires: u64) -> PluginCsrf {
        PluginCsrf {
            config: PluginConfig {
                key: "unit-test-key".to_string(),
                expires,
                name: "csrf-token".to_string(),
                secure: None,
            },
        }
    }

    #[test]
    fn transform_secrets_touches_key_not_name() {
        let mut cfg = serde_json::json!({
            "key": "unit-test-key",
            "name": "csrf-token",
            "expires": 7200,
        });
        PluginConfig::transform_secrets(&mut cfg, SecretOp::Decrypt, &KeyringService::disabled())
            .unwrap();
        assert_eq!(cfg["key"], "unit-test-key");
        assert_eq!(cfg["name"], "csrf-token");
    }

    #[test]
    fn token_roundtrip_passes_validation() {
        let plugin = build_plugin(7200);
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("System time should be available in tests")
            .as_secs();
        let random = "0123456789abcdef0123456789abcdef".to_string();
        let sign = plugin.gen_sign(&random, expires).expect("valid key");
        let token = CsrfToken {
            random,
            expires,
            sign,
        };
        let json = serde_json::to_string(&token).expect("Serialization should succeed");
        let encoded = general_purpose::STANDARD.encode(json);
        assert!(plugin.check_token(&encoded));
    }

    #[test]
    fn tampered_token_is_rejected() {
        let plugin = build_plugin(7200);
        let token = plugin
            .gen_token_string()
            .expect("Token generation should succeed");
        let mut decoded = general_purpose::STANDARD
            .decode(token.as_bytes())
            .expect("Decode should succeed");
        decoded[0] ^= 0x01;
        let tampered = general_purpose::STANDARD.encode(decoded);
        assert!(!plugin.check_token(&tampered));
    }

    #[test]
    fn expired_token_is_rejected() {
        let plugin = build_plugin(1); // 1 second expiry
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("System time should be available")
            .as_secs()
            .saturating_sub(10); // Token created 10 seconds ago
        let random = "0123456789abcdef0123456789abcdef".to_string();
        let sign = plugin.gen_sign(&random, expires).expect("valid key");
        let token = CsrfToken {
            random,
            expires,
            sign,
        };
        let json = serde_json::to_string(&token).expect("Serialization should succeed");
        let encoded = general_purpose::STANDARD.encode(json);
        assert!(!plugin.check_token(&encoded));
    }

    #[test]
    fn zero_expires_is_rejected_at_validation() {
        assert!(
            PluginConfig::try_from(serde_json::json!({
                "key": "unit-test-key",
                "expires": 0,
            }))
            .is_err(),
            "expires=0 must be rejected so tokens cannot become permanently valid"
        );
        assert!(validate_csrf_config(&serde_json::json!({
            "key": "unit-test-key",
            "expires": 0,
        }))
        .is_err());
        assert!(PluginConfig::try_from(serde_json::json!({
            "key": "unit-test-key",
            "expires": 1,
        }))
        .is_ok());
    }

    #[test]
    fn zero_ttl_plugin_rejects_aged_token() {
        // Defense in depth for configs built bypassing validation: a
        // zero-TTL plugin must not honor aged tokens forever.
        let plugin = build_plugin(0);
        let expires = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("System time should be available")
            .as_secs()
            .saturating_sub(10);
        let random = "0123456789abcdef0123456789abcdef".to_string();
        let sign = plugin.gen_sign(&random, expires).expect("valid key");
        let token = CsrfToken {
            random,
            expires,
            sign,
        };
        let encoded = general_purpose::STANDARD.encode(serde_json::to_string(&token).unwrap());
        assert!(!plugin.check_token(&encoded));
    }

    #[test]
    fn token_generation_never_panics() {
        let plugin = build_plugin(7200);
        // Should not panic even if called multiple times
        for _ in 0..100 {
            assert!(plugin.gen_token_string().is_some());
        }
    }

    #[test]
    fn csrf_cookie_contains_secure_attribute() {
        let cookie = build_cookie_value("csrf-token", "dummy-token", 7200, true);
        assert!(
            cookie.contains("Secure"),
            "CSRF cookie should contain the Secure attribute, got: {cookie}"
        );
        // Plain-HTTP effective decision (TLS terminated upstream of the
        // gateway) must omit Secure or browsers drop the cookie entirely.
        let plain = build_cookie_value("csrf-token", "dummy-token", 7200, false);
        assert!(!plain.contains("Secure"), "got: {plain}");
    }

    #[test]
    fn csrf_uses_append_not_insert() {
        let plugin = build_plugin(7200);
        let mut resp = ResponseHeader::build(StatusCode::OK, None).expect("build resp");
        // Simulate an upstream Set-Cookie that must survive the CSRF plugin.
        resp.append_header(header::SET_COOKIE, "session=abc")
            .expect("append session cookie");

        plugin
            .set_csrf_cookie(&mut resp, true)
            .expect("set csrf cookie");

        let set_cookies: Vec<String> = resp
            .as_owned_parts()
            .headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().expect("cookie value is ascii").to_string())
            .collect();

        assert_eq!(
            set_cookies.len(),
            2,
            "expected both session and csrf Set-Cookie headers, got: {set_cookies:?}"
        );
        assert!(
            set_cookies.iter().any(|c| c.starts_with("session=")),
            "upstream session cookie must be preserved, got: {set_cookies:?}"
        );
        assert!(
            set_cookies.iter().any(|c| c.starts_with("csrf-token=")),
            "csrf cookie must be appended, got: {set_cookies:?}"
        );
    }

    #[test]
    fn cookie_name_defaults_to_pingsix_value() {
        let config = PluginConfig::try_from(serde_json::json!({ "key": "unit-test-key" }))
            .expect("minimal csrf config");
        assert_eq!(config.name, "pingsix-csrf-token");
    }

    #[test]
    fn explicit_cookie_name_is_accepted() {
        let config = PluginConfig::try_from(serde_json::json!({
            "key": "unit-test-key",
            "name": "apisix-csrf-token"
        }))
        .expect("explicit cookie name");
        assert_eq!(config.name, "apisix-csrf-token");
    }

    #[test]
    fn digit_shift_between_random_and_expires_is_rejected() {
        let plugin = build_plugin(1);
        let expired_ts = 1_000_000_000_u64;
        // Trailing decimal digit '9' in random could previously be moved onto
        // expires to keep `random || expires` identical while extending TTL.
        let random = "0123456789abcdef0123456789abcde9".to_string();
        let sign = plugin.gen_sign(&random, expired_ts).expect("valid key");

        let forged = CsrfToken {
            random: random[..31].to_string(),
            expires: 90_000_000_000_u64 + expired_ts,
            sign,
        };
        let encoded = general_purpose::STANDARD.encode(serde_json::to_string(&forged).unwrap());
        assert!(
            !plugin.check_token(&encoded),
            "digit-shifted CSRF token must be rejected"
        );
    }
}
