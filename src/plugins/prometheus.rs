use std::{borrow::Cow, sync::Arc};

use async_trait::async_trait;
use dashmap::DashMap;
use once_cell::sync::Lazy;
use pingora_core::Error;
use pingora_proxy::Session;
use prometheus::{
    register_histogram_vec, register_int_counter, register_int_counter_vec, HistogramOpts,
    HistogramVec, IntCounter, IntCounterVec,
};
use regex::Regex;
use serde_json::Value as JsonValue;

use crate::core::{ProxyContext, ProxyError, ProxyPlugin, ProxyResult};

const DEFAULT_BUCKETS: &[f64] = &[
    1.0, 2.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0, 2000.0, 5000.0, 10000.0, 30000.0,
    60000.0,
];

// Compiled regex patterns for path normalization
static NUMERIC_ID_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"/\d+").expect("Invalid regex pattern for numeric ID replacement"));

static UUID_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        .expect("Invalid regex pattern for UUID replacement")
});

static HASH_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"/[0-9a-fA-F]{32,}").expect("Invalid regex pattern for hash replacement")
});

// Total number of requests
static REQUESTS: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "http_requests_total",
        "The total number of client requests since pingsix started"
    )
    .expect("Failed to register prometheus metric: http_requests_total")
});

// Counter for HTTP status codes with normalized URI paths
static STATUS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "http_status",
        "HTTP status codes per service in pingsix",
        &[
            "code",          // HTTP status code
            "route",         // Route ID (or name when prefer_name)
            "path_template", // Normalized path template to avoid high cardinality
            "matched_host",  // Matched Host
            "service",       // Service ID (or name when prefer_name)
            "node",          // Node ID
        ]
    )
    .expect("Failed to register prometheus metric: http_status")
});

// Histogram for request latency
static LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    let opts = HistogramOpts::new(
        "http_latency",
        "HTTP request latency in milliseconds per service in pingsix",
    )
    .buckets(DEFAULT_BUCKETS.to_vec());
    register_histogram_vec!(opts, &["type", "route", "service", "node"])
        .expect("Failed to register prometheus metric: http_latency")
});

// Bandwidth counter
static BANDWIDTH: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "bandwidth",
        "Total bandwidth in bytes consumed per service in pingsix",
        &[
            "type",    // ingress/egress
            "route",   // Route ID (or name when prefer_name)
            "service", // Service ID (or name when prefer_name)
            "node",    // Node ID
        ]
    )
    .expect("Failed to register prometheus metric: bandwidth")
});

// Request size histogram
static REQUEST_SIZE: Lazy<HistogramVec> = Lazy::new(|| {
    let opts =
        HistogramOpts::new("http_request_size_bytes", "HTTP request size in bytes").buckets(vec![
            100.0, 1000.0, 10000.0, 100000.0, 1000000.0, 10000000.0,
        ]);
    register_histogram_vec!(opts, &["route", "service"])
        .expect("Failed to register prometheus metric: http_request_size_bytes")
});

// Response size histogram
static RESPONSE_SIZE: Lazy<HistogramVec> = Lazy::new(|| {
    let opts = HistogramOpts::new("http_response_size_bytes", "HTTP response size in bytes")
        .buckets(vec![
            100.0, 1000.0, 10000.0, 100000.0, 1000000.0, 10000000.0,
        ]);
    register_histogram_vec!(opts, &["route", "service"])
        .expect("Failed to register prometheus metric: http_response_size_bytes")
});

pub const PLUGIN_NAME: &str = "prometheus";
const PRIORITY: i32 = 500;

/// Configuration for the Prometheus plugin
#[derive(Debug, Clone, serde::Deserialize)]
pub struct PrometheusConfig {
    /// Maximum length for path template labels to prevent cardinality explosion
    /// Default: 100 characters
    #[serde(default = "PrometheusConfig::default_max_label_length")]
    pub max_label_length: usize,

    /// Maximum number of unique path segments to track
    /// If exceeded, paths will be collapsed to "/..." pattern
    /// Default: 1000
    #[serde(default = "PrometheusConfig::default_max_unique_paths")]
    pub max_unique_paths: usize,

    /// Maximum number of unique `matched_host` label values to track.
    /// If exceeded, additional hosts are collapsed to "*" to bound cardinality.
    /// Default: 100
    #[serde(default = "PrometheusConfig::default_max_unique_hosts")]
    pub max_unique_hosts: usize,

    /// When true, export route/service `name` in metric labels instead of `id`.
    /// Falls back to `id` when name is missing or empty.
    /// Default: false
    #[serde(default)]
    pub prefer_name: bool,
}

impl PrometheusConfig {
    fn default_max_label_length() -> usize {
        100
    }

    fn default_max_unique_paths() -> usize {
        1000
    }

    fn default_max_unique_hosts() -> usize {
        100
    }
}

impl Default for PrometheusConfig {
    fn default() -> Self {
        Self {
            max_label_length: Self::default_max_label_length(),
            max_unique_paths: Self::default_max_unique_paths(),
            max_unique_hosts: Self::default_max_unique_hosts(),
            prefer_name: false,
        }
    }
}

pub fn create_prometheus_plugin(
    cfg: JsonValue,
    _defaults: &crate::config::EffectiveDefaults,
) -> ProxyResult<Arc<dyn ProxyPlugin>> {
    let config = if cfg.is_null() {
        PrometheusConfig::default()
    } else {
        serde_json::from_value(cfg).map_err(|e| {
            ProxyError::serialization_error("Failed to parse prometheus plugin config", e)
        })?
    };

    Ok(Arc::new(PluginPrometheus {
        config,
        seen_paths: Arc::new(DashMap::new()),
        seen_hosts: Arc::new(DashMap::new()),
    }))
}

/// `PLUGIN_META::validate` capability: parse the config WITHOUT constructing
/// the plugin (no metric-label state allocated).
pub fn validate_prometheus_config(cfg: &JsonValue) -> ProxyResult<()> {
    if !cfg.is_null() {
        serde_json::from_value::<PrometheusConfig>(cfg.clone()).map_err(|e| {
            ProxyError::serialization_error("Failed to parse prometheus plugin config", e)
        })?;
    }
    Ok(())
}

pub struct PluginPrometheus {
    config: PrometheusConfig,
    /// Set of unique normalized paths seen so far
    /// Used to implement max_unique_paths limit correctly
    seen_paths: Arc<DashMap<String, ()>>,
    /// Set of unique `matched_host` label values seen so far
    /// Used to implement max_unique_hosts limit correctly
    seen_hosts: Arc<DashMap<String, ()>>,
}

#[async_trait]
impl ProxyPlugin for PluginPrometheus {
    fn name(&self) -> &str {
        PLUGIN_NAME
    }

    fn priority(&self) -> i32 {
        PRIORITY
    }
    async fn logging(&self, session: &mut Session, _e: Option<&Error>, ctx: &mut ProxyContext) {
        REQUESTS.inc();

        // Borrow the route; every use below is a shared read, and the one
        // call that takes `&ProxyContext` (`normalize_path_template`) can
        // coexist with this shared borrow.
        let route = ctx.route.as_ref();

        // Extract response code
        let code = session
            .response_written()
            .map_or("", |resp| resp.status.as_str());

        // Route/service labels: use name when prefer_name is set, else id.
        // Empty/missing names fall back to id (APISIX-compatible prefer_name).
        // Descriptive metadata lives behind the optional RouteLabels side
        // trait; routes without label data fall back to id-only labels.
        let route_label = route.map_or_else(
            || "",
            |r| {
                prefer_label(
                    self.config.prefer_name,
                    r.labels().and_then(|l| l.name()),
                    r.id(),
                )
            },
        );

        // Use path template to avoid high cardinality issues
        let path_template = self.normalize_path_template(session, ctx);

        // Derive the matched_host label from the route's effective host
        // configuration rather than the raw request Host, which is attacker
        // controllable. Collapse multi-host / wildcard routes to "*" and bound
        // the total number of distinct host labels via max_unique_hosts.
        let host: Cow<'_, str> = route.map_or(Cow::Borrowed(""), |r| {
            let hosts = r.labels().map_or(&[][..], |l| l.effective_hosts());
            self.limit_host_label(select_host_label(hosts))
        });

        // Extract service, falling back to "unknown" if service_id is None
        let service = route.map_or_else(
            || "unknown",
            |r| {
                let labels = r.labels();
                match labels.and_then(|l| l.service_id()) {
                    Some(id) => prefer_label(
                        self.config.prefer_name,
                        labels.and_then(|l| l.service_name()),
                        id,
                    ),
                    None => "unknown",
                }
            },
        );

        // Node label is captured when the peer is handed to Pingora. The
        // address is stored as a `SocketAddr`; format it only here, where
        // the label value is actually consumed.
        let node_owned = ctx.selected.as_ref().map(|s| s.node.to_string());
        let node = node_owned.as_deref().unwrap_or("");

        // Update Prometheus metrics with normalized path template
        STATUS
            .with_label_values(&[
                code,
                route_label,
                path_template.as_ref(),
                host.as_ref(),
                service,
                node,
            ])
            .inc();

        // Record request latency
        let elapsed_ms = ctx.elapsed_ms_f64();
        LATENCY
            .with_label_values(&["request", route_label, service, node])
            .observe(elapsed_ms);

        // Record bandwidth metrics
        BANDWIDTH
            .with_label_values(&["ingress", route_label, service, node])
            .inc_by(session.body_bytes_read() as _);

        BANDWIDTH
            .with_label_values(&["egress", route_label, service, node])
            .inc_by(session.body_bytes_sent() as _);

        // Record request and response sizes
        REQUEST_SIZE
            .with_label_values(&[route_label, service])
            .observe(session.body_bytes_read() as f64);

        RESPONSE_SIZE
            .with_label_values(&[route_label, service])
            .observe(session.body_bytes_sent() as f64);
    }
}

/// Select a metric label value, preferring `name` when requested.
///
/// Empty or missing names fall back to `id` so metrics remain labeled.
fn prefer_label<'a>(prefer_name: bool, name: Option<&'a str>, id: &'a str) -> &'a str {
    if prefer_name {
        if let Some(name) = name {
            if !name.is_empty() {
                return name;
            }
        }
    }
    id
}

/// Select the `matched_host` label from a route's effective hosts.
///
/// - empty -> `""` (no host label)
/// - single concrete host -> that host
/// - multiple hosts, or a wildcard pattern (starts with `*`) -> `"*"`
///
/// This derives the label from route configuration rather than the raw
/// request Host header, which is attacker-controllable.
fn select_host_label(hosts: &[String]) -> &str {
    match hosts {
        [] => "",
        [h] if h.starts_with('*') => "*",
        [h] => h.as_str(),
        _ => "*",
    }
}

/// Whether `s` contains a run of 32+ consecutive hex digits (the feature
/// the hash-segment regex requires after a `/`).
fn has_long_hex_run(s: &str) -> bool {
    let mut run = 0usize;
    for byte in s.bytes() {
        if byte.is_ascii_hexdigit() {
            run += 1;
            if run >= 32 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

impl PluginPrometheus {
    /// Normalize URI path to avoid high cardinality issues.
    /// Prefer the matched route template, which avoids request-time regex work and
    /// naturally groups dynamic path parameters into one metric series.
    ///
    /// Returns a borrowed view whenever the label already exists (the hot
    /// case: route templates and previously seen paths), allocating only
    /// for first-seen paths and length truncations.
    fn normalize_path_template<'a>(
        &self,
        session: &'a Session,
        ctx: &'a ProxyContext,
    ) -> Cow<'a, str> {
        if let Some(template) = ctx
            .route
            .as_ref()
            .and_then(|route| route.labels())
            .and_then(|labels| labels.uri_template())
        {
            return self.limit_path_label(Cow::Borrowed(template));
        }

        self.limit_path_label(self.normalize_path(session.req_header().uri.path()))
    }

    /// Apply basic path normalization to reduce metric cardinality.
    ///
    /// Borrows `path` whenever no regex rewrites it and the segment cap is not
    /// exceeded, so plain fallback paths stay allocation-free when already seen.
    fn normalize_path<'a>(&self, path: &'a str) -> Cow<'a, str> {
        // Cheap feature guards let the common plain path skip all three
        // regex passes: numeric IDs need a digit, UUIDs need a `-`, and
        // hash segments need a 32+ hex run. Paths matching none of these
        // cannot match any pattern, so results are unchanged.
        let mut owned: Option<String> = None;
        if path.bytes().any(|b| b.is_ascii_digit()) {
            if let Cow::Owned(replaced) = NUMERIC_ID_REGEX.replace_all(path, "/{id}") {
                owned = Some(replaced);
            }
        }
        {
            let view = owned.as_deref().unwrap_or(path);
            if view.contains('-') {
                if let Cow::Owned(replaced) = UUID_REGEX.replace_all(view, "/{uuid}") {
                    owned = Some(replaced);
                }
            }
        }
        {
            let view = owned.as_deref().unwrap_or(path);
            if has_long_hex_run(view) {
                if let Cow::Owned(replaced) = HASH_REGEX.replace_all(view, "/{hash}") {
                    owned = Some(replaced);
                }
            }
        }
        let current: Cow<'a, str> = match owned {
            Some(s) => Cow::Owned(s),
            None => Cow::Borrowed(path),
        };

        // Limit path segment count without collecting all path segments.
        // Matches the original `split('/').collect()` semantics: once the path
        // exceeds 8 segments, keep only the first 7 and append "/...".
        let mut segment_count = 0;
        let mut truncate_at = None;
        for (index, byte) in current.bytes().enumerate() {
            if byte == b'/' {
                segment_count += 1;
                if segment_count == 7 {
                    truncate_at = Some(index);
                } else if segment_count == 8 {
                    break;
                }
            }
        }
        match (segment_count >= 8, truncate_at) {
            (true, Some(idx)) => Cow::Owned(format!("{}/...", &current[..idx])),
            _ => current,
        }
    }

    /// Enforce label length and unique-path limits for both request paths and
    /// route templates. Seen labels borrow; only truncations, first-seen
    /// registrations, and the cardinality collapse allocate.
    fn limit_path_label<'a>(&self, path: Cow<'a, str>) -> Cow<'a, str> {
        let normalized = if path.len() > self.config.max_label_length {
            let truncate_at = path
                .char_indices()
                .map(|(index, _)| index)
                .take_while(|&index| index <= self.config.max_label_length.saturating_sub(3))
                .last()
                .unwrap_or(0);
            Cow::Owned(format!("{}...", &path[..truncate_at]))
        } else {
            path
        };

        if self.seen_paths.contains_key(normalized.as_ref()) {
            return normalized;
        }

        if self.seen_paths.len() >= self.config.max_unique_paths {
            return Cow::Owned("/...".to_string());
        }

        self.seen_paths.insert(normalized.to_string(), ());
        normalized
    }

    /// Enforce the `max_unique_hosts` limit for the `matched_host` label.
    ///
    /// Empty and `"*"` labels pass through unchanged. A new concrete host is
    /// recorded up to `max_unique_hosts`; once that bound is reached, further
    /// hosts collapse to `"*"` to bound cardinality.
    fn limit_host_label<'a>(&self, host: &'a str) -> Cow<'a, str> {
        if host.is_empty() || host == "*" || self.seen_hosts.contains_key(host) {
            return Cow::Borrowed(host);
        }
        if self.seen_hosts.len() >= self.config.max_unique_hosts {
            return Cow::Owned("*".to_string());
        }
        self.seen_hosts.insert(host.to_string(), ());
        Cow::Borrowed(host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plugin(
        max_label_length: usize,
        max_unique_paths: usize,
        max_unique_hosts: usize,
    ) -> PluginPrometheus {
        PluginPrometheus {
            config: PrometheusConfig {
                max_label_length,
                max_unique_paths,
                max_unique_hosts,
                prefer_name: false,
            },
            seen_paths: Arc::new(DashMap::new()),
            seen_hosts: Arc::new(DashMap::new()),
        }
    }

    #[test]
    fn prefer_label_uses_name_when_enabled() {
        assert_eq!(prefer_label(true, Some("my-route"), "route-1"), "my-route");
    }

    #[test]
    fn prefer_label_falls_back_to_id_when_name_missing() {
        assert_eq!(prefer_label(true, None, "route-1"), "route-1");
        assert_eq!(prefer_label(true, Some(""), "route-1"), "route-1");
    }

    #[test]
    fn prefer_label_uses_id_when_disabled() {
        assert_eq!(prefer_label(false, Some("my-route"), "route-1"), "route-1");
    }

    #[test]
    fn route_templates_obey_label_length_limit() {
        let plugin = plugin(8, 10, 100);
        assert_eq!(
            plugin.limit_path_label(Cow::Borrowed("/abcdefghij")),
            "/abcd..."
        );
    }

    #[test]
    fn route_templates_obey_unique_path_limit() {
        let plugin = plugin(100, 1, 100);
        assert_eq!(plugin.limit_path_label(Cow::Borrowed("/first")), "/first");
        assert_eq!(plugin.limit_path_label(Cow::Borrowed("/second")), "/...");
    }

    #[test]
    fn normalize_path_collapses_beyond_eight_segments() {
        let plugin = plugin(100, 100, 100);
        // 9 segments: keep the first 7 and append "/...".
        assert_eq!(
            plugin.normalize_path("/a/b/c/d/e/f/g/h"),
            "/a/b/c/d/e/f/..."
        );
        // 8 segments: under the limit, unchanged.
        assert_eq!(plugin.normalize_path("/a/b/c/d/e/f/g"), "/a/b/c/d/e/f/g");
    }

    #[test]
    fn normalize_path_borrows_plain_and_hyphenated_paths_without_allocating() {
        let plugin = plugin(100, 100, 100);
        assert!(matches!(
            plugin.normalize_path("/api/v1/users"),
            Cow::Borrowed("/api/v1/users")
        ));
        assert!(matches!(
            plugin.normalize_path("/api/user-profile/settings"),
            Cow::Borrowed("/api/user-profile/settings")
        ));
    }

    #[test]
    fn host_label_uses_route_single_host() {
        // A route configured with a single concrete host reports that host,
        // regardless of the request's original Host header.
        let hosts = vec!["api.example.com".to_string()];
        assert_eq!(select_host_label(&hosts), "api.example.com");
    }

    #[test]
    fn host_label_star_for_multiple_hosts() {
        let hosts = vec!["a.example.com".to_string(), "b.example.com".to_string()];
        assert_eq!(select_host_label(&hosts), "*");
    }

    #[test]
    fn host_label_star_for_wildcard() {
        let hosts = vec!["*.example.com".to_string()];
        assert_eq!(select_host_label(&hosts), "*");
    }

    #[test]
    fn host_label_collapsed_when_exceeds_max() {
        let plugin = plugin(100, 100, 1);
        assert_eq!(
            plugin.limit_host_label("api.example.com"),
            "api.example.com"
        );
        assert_eq!(plugin.limit_host_label("evil.com"), "*");
    }
}
