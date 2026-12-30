use super::*;

/// Upstream darkirc Tor onion seeds (`bin/darkirc/darkirc_config.toml` at tip
/// 57397a9e0, `host:port`), dialled through a local SOCKS5 proxy.
pub(super) const DARKIRC_ONION_SEEDS: [&str; 2] = [
    "wgxxaifz5gv4iggcflyl67lgmsihffs6bbwobqah4np52t3y3olrnpid.onion:9601",
    "inx5s3pdzddvgb5ii3oydutmbvw6fvor3oqu65wtxl3pyevtvrdn4had.onion:9601",
];

/// Builds the darkirc seed URLs that dial the onion seeds through a local
/// SOCKS5 proxy on `127.0.0.1:tor_socks_port` (in-process Arti), embedding the
/// process-local RFC 1929 credentials when authenticating to the local proxy.
///
/// The resulting `socks5://user:pass@127.0.0.1:<port>/<onion>:9601` form is
/// accepted by darkfi's `net::transport::socks5` dialer (proxy + optional auth
/// in the authority, destination in the path).
pub(super) fn tor_socks5_seeds(tor_socks_port: u16) -> Vec<url::Url> {
    let auth = crate::transport_manager::current_socks_auth();
    DARKIRC_ONION_SEEDS
        .iter()
        .filter_map(|dest| {
            url::Url::parse(&format!(
                "socks5://{}:{}@127.0.0.1:{tor_socks_port}/{dest}",
                auth.username, auth.password
            ))
            .ok()
        })
        .collect()
}

/// Clearnet darkirc seeds (upstream `bin/darkirc/darkirc_config.toml`).
pub(super) const DARKIRC_CLEARNET_SEEDS: [&str; 2] =
    ["lilith0.dark.fi:9600", "lilith1.dark.fi:9600"];

/// Seeds, active profile, and transport mixing for one [`crate::DarkircTransport`].
pub(super) struct TransportPlan {
    pub(super) profile_name: &'static str,
    pub(super) seeds: Vec<url::Url>,
    pub(super) mixed_profiles: Vec<String>,
    pub(super) tor_socks5_proxy: Option<url::Url>,
    pub(super) nym_socks5_proxy: Option<url::Url>,
    /// Proxied links (Tor circuits, mixnet hops) need the longer timeouts.
    pub(super) slow_links: bool,
}

pub(super) fn transport_plan(transport: crate::DarkircTransport, socks_port: u16) -> TransportPlan {
    let auth = crate::transport_manager::current_socks_auth();
    let resolved_port = crate::transport_manager::loopback_proxy_port(socks_port);
    let proxy = || {
        let port = resolved_port?;
        url::Url::parse(&format!(
            "socks5://{}:{}@127.0.0.1:{port}",
            auth.username, auth.password
        ))
        .ok()
    };
    match transport {
        crate::DarkircTransport::Direct => TransportPlan {
            profile_name: "tcp+tls",
            seeds: DARKIRC_CLEARNET_SEEDS
                .iter()
                .filter_map(|seed| url::Url::parse(&format!("tcp+tls://{seed}")).ok())
                .collect(),
            mixed_profiles: vec![],
            tor_socks5_proxy: None,
            nym_socks5_proxy: None,
            slow_links: false,
        },
        // Peers advertise `tor://…onion` addresses. Without mixing those hosts
        // are darklisted (socks5 != tor), `is_connected()` never becomes true,
        // and DAG sync never starts.
        crate::DarkircTransport::Tor => TransportPlan {
            profile_name: "socks5",
            seeds: resolved_port.map(tor_socks5_seeds).unwrap_or_default(),
            mixed_profiles: vec!["tor".to_string()],
            tor_socks5_proxy: proxy(),
            nym_socks5_proxy: None,
            slow_links: true,
        },
        // Nym exits reach clearnet only, so dial the clearnet seeds through the
        // Nym SOCKS proxy and mix discovered `tcp+tls` peers through it as well.
        crate::DarkircTransport::Nym => TransportPlan {
            profile_name: "socks5+tls",
            seeds: resolved_port
                .map(|port| {
                    DARKIRC_CLEARNET_SEEDS
                        .iter()
                        .filter_map(|seed| {
                            url::Url::parse(&format!(
                                "socks5+tls://{}:{}@127.0.0.1:{port}/{seed}",
                                auth.username, auth.password
                            ))
                            .ok()
                        })
                        .collect()
                })
                .unwrap_or_default(),
            mixed_profiles: vec!["tcp+tls".to_string()],
            tor_socks5_proxy: None,
            nym_socks5_proxy: proxy(),
            slow_links: true,
        },
    }
}

pub(super) async fn wait_for_stop(stop_rx: &smol::channel::Receiver<()>) {
    if DAEMON_STATUS.load(Ordering::SeqCst) == STATUS_STOPPING {
        return;
    }
    let _ = stop_rx.recv().await;
}

pub(super) async fn sleep_or_stop(stop_rx: &smol::channel::Receiver<()>, dur: std::time::Duration) {
    smol::future::race(wait_for_stop(stop_rx), async {
        smol::Timer::after(dur).await;
    })
    .await;
}
