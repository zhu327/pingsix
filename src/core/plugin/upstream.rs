//! Upstream selection and health-check types shared by plugins and the runtime.

use std::sync::Arc;

use pingora_core::upstreams::peer::HttpPeer;
use pingora_http::RequestHeader;
use pingora_load_balancing::Backend;
use pingora_proxy::Session;

use crate::config;

/// Outcome of a completed real-traffic interaction, used by passive health
/// checking (APISIX `checks.passive`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassiveOutcome {
    /// TCP connect/read/write failure (not a timeout).
    TcpFailure,
    /// Connect or read timeout.
    Timeout,
    /// Upstream responded with the given HTTP status code.
    Http(u16),
}

/// Abstract trait for upstream backend selection.
///
/// Decouples route logic from specific upstream implementations, enabling
/// different load balancing strategies and upstream configurations.
pub trait UpstreamSelector: Send + Sync {
    /// Select a backend for the given session.
    fn select_backend(&self, session: &mut Session) -> Option<Backend>;

    /// Select a backend avoiding `excluded` (backends that already failed
    /// this request). Default ignores the exclusion; selectors whose choice
    /// is key-derived (hash balancing) must override it, otherwise a retry
    /// deterministically re-picks the failed node. Implementations should
    /// fall back to an unfiltered pick when exclusion leaves nothing (e.g.
    /// a single-backend upstream).
    fn select_backend_excluding(
        &self,
        session: &mut Session,
        _excluded: &[std::net::SocketAddr],
    ) -> Option<Backend> {
        self.select_backend(session)
    }

    /// Observe a completed real-traffic outcome for passive health checking.
    /// Default is a no-op; upstreams without a `checks.passive` config ignore
    /// observations.
    fn observe_passive(&self, _backend: &Backend, _outcome: PassiveOutcome) {}

    /// Get the number of retries configured for this upstream.
    fn get_retries(&self) -> Option<usize>;

    /// Get the retry timeout configured for this upstream.
    fn get_retry_timeout(&self) -> Option<u64>;

    /// Get the pass host configuration for this upstream.
    fn get_pass_host(&self) -> &config::UpstreamPassHost;

    /// Rewrite the upstream host in the request header if needed.
    fn upstream_host_rewrite(&self, upstream_request: &mut RequestHeader);

    /// Stable cache-namespace fragment that changes when upstream identity or
    /// origin-selection configuration changes, so process-local cache cannot
    /// reuse stale entries after a dynamic config switch.
    fn cache_isolation_key(&self) -> u64;
}

/// One request's compiled upstream selection: the selected peer plus the
/// selector that owns retry, host-rewrite, and cache-isolation policy.
///
/// Downstream callbacks (host rewrite, retry accounting, cache key) delegate
/// to this single artifact instead of re-deriving policy from raw selectors,
/// and the route path and the traffic-split override path both produce one.
pub struct UpstreamSelection {
    pub peer: Box<HttpPeer>,
    pub upstream: Arc<dyn UpstreamSelector>,
    /// The concrete backend chosen for this request. Used for passive health
    /// checking and observability.
    pub backend: Backend,
}

/// Request-scoped remainder of an [`UpstreamSelection`] after the peer is
/// handed to Pingora. Stores only what later callbacks need (selector,
/// backend, SNI, node label) so `HttpService::upstream_peer` can move the
/// `Box<HttpPeer>` instead of cloning it.
pub struct SelectedUpstream {
    pub upstream: Arc<dyn UpstreamSelector>,
    pub backend: Backend,
    /// SNI copied from the selected peer; only populated for
    /// `pass_host = node` (the sole reader). Empty for other modes so the
    /// common path pays no `String` allocation.
    pub sni: String,
    /// Selected backend address (`Copy`); formatted into a label on demand
    /// by observability plugins instead of allocating a `String` upfront.
    pub node: std::net::SocketAddr,
}

impl UpstreamSelection {
    /// Extract sni/node, then move the peer to the caller.
    pub fn into_peer(self) -> (Box<HttpPeer>, SelectedUpstream) {
        let sni = match self.upstream.get_pass_host() {
            config::UpstreamPassHost::NODE => self.peer.sni.clone(),
            _ => String::new(),
        };
        let node = *self
            .backend
            .addr
            .as_inet()
            .expect("pingsix upstream backends must use internet socket addresses");
        (
            self.peer,
            SelectedUpstream {
                upstream: self.upstream,
                backend: self.backend,
                sni,
                node,
            },
        )
    }
}

/// Stable fingerprint of health-check-relevant configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HealthCheckFingerprint(pub u64);

/// Spec used to reconcile background health checks without restarting unchanged ones.
pub struct HealthCheckSpec {
    pub key: String,
    pub fingerprint: HealthCheckFingerprint,
    pub service: Arc<dyn pingora_core::services::background::BackgroundService + Send + Sync>,
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StubSelector {
        pass_host: config::UpstreamPassHost,
    }

    impl UpstreamSelector for StubSelector {
        fn select_backend(&self, _session: &mut Session) -> Option<Backend> {
            None
        }

        fn get_retries(&self) -> Option<usize> {
            None
        }

        fn get_retry_timeout(&self) -> Option<u64> {
            None
        }

        fn get_pass_host(&self) -> &config::UpstreamPassHost {
            &self.pass_host
        }

        fn upstream_host_rewrite(&self, _upstream_request: &mut RequestHeader) {}

        fn cache_isolation_key(&self) -> u64 {
            0
        }
    }

    #[test]
    fn into_peer_moves_peer_and_keeps_sni_and_node() {
        let peer = HttpPeer::new("127.0.0.1:8080", false, "example.com".into());
        let backend = Backend::new("127.0.0.1:8080").expect("test backend");
        let selection = UpstreamSelection {
            peer: Box::new(peer),
            upstream: Arc::new(StubSelector {
                pass_host: config::UpstreamPassHost::NODE,
            }),
            backend,
        };
        let (peer, selected) = selection.into_peer();
        assert_eq!(peer.sni, "example.com");
        assert_eq!(selected.sni, "example.com");
        assert!(
            selected.node.to_string().contains("127.0.0.1"),
            "node label should keep the selected address, got {}",
            selected.node
        );
    }

    #[test]
    fn into_peer_skips_sni_copy_when_pass_host_is_not_node() {
        let peer = HttpPeer::new("127.0.0.1:8080", false, "example.com".into());
        let backend = Backend::new("127.0.0.1:8080").expect("test backend");
        let selection = UpstreamSelection {
            peer: Box::new(peer),
            upstream: Arc::new(StubSelector {
                pass_host: config::UpstreamPassHost::PASS,
            }),
            backend,
        };
        let (peer, selected) = selection.into_peer();
        assert_eq!(peer.sni, "example.com");
        assert!(selected.sni.is_empty());
    }
}
