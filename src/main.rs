//! uping — a tiny TOML-configured reverse proxy.
//!
//! v0.4 reads a config, obtains or loads one certificate per domain, serves
//! HTTPS (SNI) on the global and per-domain listeners, redirects plain HTTP to
//! HTTPS, and keeps a lid on abusive clients. A `[[server]]` or route may also
//! serve a directory directly (`root`), forward to a TLS backend, and is probed
//! for liveness so a dead backend is a fast `503`. `[[stream]]` raw TCP
//! forwarding is stable.

mod acme;
mod config;
mod health;
mod internal_ca;
mod limits;
mod proxy;
mod sighup;
mod static_files;
mod stream;
mod tls;

use std::collections::HashSet;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use log::{info, warn};
use pingora::apps::HttpServerOptions;
use pingora::listeners::tls::TlsSettings;
use pingora::listeners::ConnectionFilter;
use pingora::proxy::ProxyServiceBuilder;
use pingora::server::Server;
use pingora::services::listening::Service;

use crate::acme::{CertManager, ChallengeStore};
use crate::config::{Config, GroupKey};
use crate::health::HealthTracker;
use crate::limits::{ConnLimiter, RequestLimiter};
use crate::proxy::{HttpsProxy, RedirectProxy, RouteTable};
use crate::sighup::{Allowed, Reloader};
use crate::stream::StreamForwarder;
use crate::tls::SniResolver;

/// uping — a tiny TOML-configured reverse proxy.
#[derive(Debug, Parser)]
#[command(
    name = "uping",
    version,
    about = "A tiny TOML-configured reverse proxy",
    long_about = None
)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(value_name = "CONFIG", default_value = "config.toml")]
    path: String,

    /// Validate the configuration strictly and exit.
    #[arg(
        long,
        visible_alias = "dry-run",
        conflicts_with_all = ["dns_zone", "dump_config"]
    )]
    check: bool,

    /// Print hosts(5) records for the configured domains and exit.
    #[arg(long, conflicts_with_all = ["check", "dump_config"])]
    dns_zone: bool,

    /// Print the effective configuration, defaults included, and exit.
    #[arg(long, conflicts_with_all = ["check", "dns_zone"])]
    dump_config: bool,
}

/// Run [`check_config`] and exit: `0` with one line on stdout, `1` with the
/// whole cause chain on stderr.
fn run_check(path: &str) -> ! {
    match check_config(path) {
        Ok(line) => {
            println!("{line}");
            std::process::exit(0)
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1)
        }
    }
}

/// Print the resolver records for this config and exit.
///
/// The format is `hosts(5)` — `IP name`, one line per family — because that is
/// what dnsmasq (`addn-hosts=`), CoreDNS (`hosts`) and `/etc/hosts` all read.
/// uping does not serve DNS: the rupa-side resolver owns that, and this command
/// keeps the names in sync with the proxy config.
fn run_dns_zone(path: &str) -> ! {
    match dns_zone(path) {
        Ok(text) => {
            print!("{text}");
            std::process::exit(0)
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1)
        }
    }
}

/// Print the effective configuration and exit.
///
/// The point is the defaults: every field the start would use, including the
/// ones the file leaves out or clamps, so a "valid but wrong" configuration is
/// visible instead of guessed.
fn run_dump_config(path: &str) -> ! {
    match dump_config(path) {
        Ok((text, warnings)) => {
            for warning in warnings {
                eprintln!("warning: {warning}");
            }
            print!("{text}");
            std::process::exit(0)
        }
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::exit(1)
        }
    }
}

/// The December 2026 advisories (NSA inventory and Chrome's P-256 CA distrust)
/// treat 256-bit curves, EdDSA and RSA-2048 as legacy. A config that still asks
/// for one keeps working, but says so once at startup and in `--check`.
fn legacy_warnings(cfg: &Config) -> Vec<String> {
    let mut out = Vec::new();
    if cfg.internal.key_type.is_legacy() {
        out.push(format!(
            "internal CA: [internal] key_type = `{}` is on the legacy list \
             (NSA, December 2026: P-384/P-521 only; `p384` is the default). \
             Existing keys are never replaced: rotate `ca_dir` to move to a new CA.",
            cfg.internal.key_type.as_str()
        ));
    }
    out
}

fn dump_config(path: &str) -> Result<(String, Vec<String>)> {
    let loaded = Config::load_lenient(path)
        .with_context(|| format!("loading configuration from `{path}`"))?;
    let text = loaded.config.to_toml()?;
    Ok((text, loaded.warnings))
}

fn dns_zone(path: &str) -> Result<String> {
    let cfg = Config::load(path).with_context(|| format!("loading configuration from `{path}`"))?;
    let mut records: Vec<(String, std::net::IpAddr)> = Vec::new();
    for server in &cfg.servers {
        let (v4, v6) = server.binds(cfg.listen.https)?;
        let addrs: Vec<std::net::IpAddr> = if v4.is_none() && v6.is_none() {
            let mut all = vec![std::net::IpAddr::V4(cfg.listen.ipv4_addr()?)];
            if let Some(v6) = cfg.listen.ipv6_addr()? {
                all.push(std::net::IpAddr::V6(v6));
            }
            all
        } else {
            [v4, v6]
                .into_iter()
                .flatten()
                .map(|addr| addr.ip())
                .collect()
        };
        for ip in addrs {
            if ip.is_unspecified() {
                anyhow::bail!(
                    "`{}` listens on the wildcard {ip}; set `[listen] ipv4`/`ipv6` \
                     or a per-server `listen`/`listen6` to a concrete address, \
                     otherwise a DNS record would point nowhere",
                    server.domain
                );
            }
            records.push((server.domain.clone(), ip));
        }
    }
    records.sort();
    let mut out = String::from(
        "# uping --dns-zone: one record per configured domain and family.\n\
         # Load with dnsmasq `addn-hosts=`, CoreDNS `hosts`, or /etc/hosts.\n",
    );
    for (domain, ip) in records {
        out.push_str(&format!("{ip} {domain}\n"));
    }
    Ok(out)
}

/// Validate the config without touching the network, binding nothing and
/// needing no privilege.
///
/// It runs the load path the server would — [`Config::load`], then
/// [`SniResolver::from_config`] — because the failures that take production
/// down happen *before* a socket exists: a malformed address, a cert that
/// cannot be read or parsed. A check that skipped the certs would pass the
/// config that killed the service on 2026-10-25.
fn check_config(path: &str) -> Result<String> {
    let cfg = Config::load(path).with_context(|| format!("loading configuration from `{path}`"))?;

    // Same condition as `main`: an empty `[[server]]` list loads no TLS.
    // `from_config` parses every certificate that is already on disk and counts
    // the `auto` ones that do not exist yet. It never touches the network and
    // writes nothing, so `--check` stays a pure read.
    let pending = if cfg.servers.is_empty() {
        0
    } else {
        SniResolver::from_config(&cfg)
            .context("loading TLS certificates")?
            .1
            .len()
    };

    for warning in legacy_warnings(&cfg) {
        eprintln!("warning: {warning}");
    }

    let routes = RouteTable::from_config(&cfg)?.route_count();
    Ok(format!(
        "ok: {} [[server]], {} [[stream]], {routes} route(s), {pending} certificate(s) to obtain · {path}",
        cfg.servers.len(),
        cfg.streams.len()
    ))
}

fn main() -> Result<()> {
    let args = Cli::parse();
    if args.check {
        run_check(&args.path);
    }
    if args.dns_zone {
        run_dns_zone(&args.path);
    }
    if args.dump_config {
        run_dump_config(&args.path);
    }

    env_logger::init();

    let config_path = args.path;
    let loaded = Config::load_lenient(&config_path)
        .with_context(|| format!("loading configuration from `{config_path}`"))?;
    for warning in &loaded.warnings {
        warn!("config: {warning}");
    }
    let cfg = loaded.config;
    for warning in legacy_warnings(&cfg) {
        warn!("{warning}");
    }

    // domain -> targets; the outer lock lets a reload swap the whole table.
    let live_routes = Arc::new(RwLock::new(Arc::new(RouteTable::from_config(&cfg)?)));
    info!(
        "{} path route(s) across {} domain(s)",
        live_routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .route_count(),
        cfg.servers.len()
    );

    // Resolve and probe every backend before the first request can reach it.
    let health = HealthTracker::new();
    {
        let table = live_routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        health.prime(&table);
    }

    let mut server = Server::new(None).context("creating Pingora server")?;
    server.bootstrap();

    // Load manual pairs and count the `auto` ones that do not exist yet. Both
    // are empty when there is no `[[server]]`, but the SIGHUP handler below
    // still has to exist: the default action for an unhandled SIGHUP is exit.
    // Lossy on purpose: a domain whose certificate cannot be read is logged and
    // skipped, the rest of the config still starts. `--check` stays strict.
    let (resolver, pending) = SniResolver::from_config_lossy(&cfg);
    let challenges = ChallengeStore::new();
    let certs = Arc::new(CertManager::new(&cfg, resolver.clone(), challenges.clone()));
    if let Some(on_disk) = certs.internal_handle().root_key_kind() {
        if on_disk != cfg.internal.key_type {
            let (ca_cert, _) = cfg.ca_paths();
            warn!(
                "internal CA: `{}` on disk is a {} CA, but [internal] key_type is \
                 `{}`; the existing CA is kept as is (move `ca_dir` aside to rotate, \
                 clients will then have to trust the new root)",
                ca_cert.display(),
                on_disk.as_str(),
                cfg.internal.key_type.as_str()
            );
        }
    }
    // The renewal thread and the reload thread share this list: a domain added
    // by a SIGHUP must still get its hourly renewal check.
    let renewal_servers = Arc::new(RwLock::new(cfg.servers.clone()));

    // A first start has no HTTP listener yet, so the challenge binds the
    // configured HTTP address briefly and releases it before Pingora starts.
    let http_disabled: Arc<RwLock<Arc<HashSet<String>>>> = Arc::new(RwLock::new(Arc::new(
        cfg.servers
            .iter()
            .filter(|s| !s.serve_http)
            .map(|s| s.domain.to_ascii_lowercase())
            .collect(),
    )));

    let http_addrs: Vec<String> = cfg
        .http_addrs()
        .context("reading the HTTP listeners")?
        .iter()
        .map(|addr| addr.to_string())
        .collect();
    // A failure here is a warning, not a startup error: the VPN address may not
    // exist yet, a CA may be down, and the process must still serve what it can.
    let acme_complete = match certs.obtain_missing(&pending, &http_addrs) {
        Ok(done) => done,
        Err(e) => {
            warn!(
                "certificates: startup issuance could not run ({e:#}); starting with \
                 what is on disk and retrying in one hour"
            );
            false
        }
    };
    if !acme_complete {
        warn!(
            "certificates: some are still missing; starting without them and retrying \
             in one hour (those domains fail the TLS handshake until then)"
        );
    }

    // Publish the local CA root on its plain-HTTP address, when one is set.
    // Same rule: an address that does not exist yet is a warning.
    if let Err(e) = certs.internal_handle().spawn_root_server() {
        warn!("internal CA: root certificate not published: {e:#}");
    }

    // Shared between the :80 and :443 listeners, so one client cannot use two
    // ports to get two connection budgets.
    let request_limiter = Arc::new(RequestLimiter::new(cfg.limits.per_ip_rps));
    let conn_limiter = Arc::new(ConnLimiter::new(cfg.limits.per_ip_conns_per_sec));
    let max_body = Arc::new(AtomicUsize::new(cfg.limits.max_body_bytes));
    let conn_filter: Arc<dyn ConnectionFilter> = conn_limiter.clone();

    // One HTTPS service per distinct listener, so a server that overrides
    // `listen`/`listen6` really answers only there. All services share one
    // route table and one certificate resolver; each one carries the set of
    // domains it is allowed to serve.
    let mut https_groups = cfg.https_groups().context("grouping the HTTPS listeners")?;
    // Pingora panics on a failed bind, and one address takes its whole service
    // down with it. Probe first and skip only the socket that is not there, so
    // `https_listen = "10.8.0.1"` on a host whose tunnel is not up yet leaves
    // the other domains served.
    for group in &mut https_groups {
        let wanted = group.addrs.len();
        group.addrs = keep_bindable(std::mem::take(&mut group.addrs), "HTTPS");
        if group.addrs.is_empty() && wanted > 0 {
            warn!(
                "HTTPS: no listener for {} (every address was unavailable); those \
                 domains will not serve TLS until a restart",
                group.domains.join(", ")
            );
        }
    }
    https_groups.retain(|g| !g.addrs.is_empty());
    let mut allow_lists: Vec<(GroupKey, Allowed)> = Vec::new();

    if cfg.servers.is_empty() {
        info!("no [[server]] entries: HTTP and HTTPS listeners are not started");
    } else {
        // Bound per-connection memory: rotate H1 keepalives, and close idle H2
        // connections. The H1 idle timeout itself is set per request below.
        let mut server_options = HttpServerOptions::default();
        server_options.keepalive_request_limit = Some(1_000);
        server_options.h2_idle_timeout = Some(Duration::from_secs(300));

        // --- HTTPS (TLS termination + reverse proxy), one service per group ---
        for group in &https_groups {
            let allowed: HashSet<String> = group.domains.iter().cloned().collect();
            let allowed = Arc::new(RwLock::new(Arc::new(allowed)));
            let mut https_service = ProxyServiceBuilder::new(
                &server.configuration,
                HttpsProxy::new(
                    live_routes.clone(),
                    request_limiter.clone(),
                    max_body.clone(),
                    allowed.clone(),
                    health.clone(),
                ),
            )
            .server_options(server_options.clone())
            .build();
            https_service.set_connection_filter(conn_filter.clone());
            for addr in &group.addrs {
                let tls_settings = TlsSettings::with_callbacks(Box::new(resolver.clone()))
                    .context("building TLS settings")?;
                https_service.add_tls_with_settings(&addr.to_string(), None, tls_settings);
                info!("HTTPS listening on {addr} for {}", group.domains.join(", "));
            }
            server.add_service(https_service);
            allow_lists.push((group.key.clone(), allowed));
        }

        // --- HTTP (redirect to HTTPS, plus the ACME challenge path) ---
        // One service for every domain: port 80 is where http-01 has to answer,
        // and a redirect does not need to know which vhost it came from.
        let mut http_service = ProxyServiceBuilder::new(
            &server.configuration,
            RedirectProxy::new(challenges.clone(), http_disabled.clone()),
        )
        .server_options(server_options)
        .build();
        http_service.set_connection_filter(conn_filter);
        let http_bound = keep_bindable(
            http_addrs
                .iter()
                .filter_map(|addr| addr.parse().ok())
                .collect(),
            "HTTP",
        );
        for addr in &http_bound {
            http_service.add_tcp(&addr.to_string());
            info!("HTTP listening on {addr} (redirecting to HTTPS)");
        }
        if !http_bound.is_empty() {
            server.add_service(http_service);
        }
    }

    // A clean start renews a due pair 30s after pingora owns `:80`; a failed
    // startup order waits an hour, both to let the CA's window pass and to
    // avoid turning a rejection into a retry storm.
    let first_renewal_check = if acme_complete {
        Duration::from_secs(30)
    } else {
        Duration::from_secs(60 * 60)
    };
    certs
        .clone()
        .spawn_renewal(renewal_servers.clone(), first_renewal_check)
        .context("starting certificate renewal")?;

    let reloader = Arc::new(Reloader::new(
        std::path::PathBuf::from(&config_path),
        live_routes.clone(),
        resolver,
        certs,
        request_limiter,
        conn_limiter,
        max_body,
        allow_lists,
        http_disabled,
        renewal_servers,
        health.clone(),
        &cfg,
    )?);
    reloader.spawn().context("starting the reload thread")?;
    health.clone().spawn(live_routes.clone());
    info!("SIGHUP applies a new config");

    // --- Raw TCP streams ---
    // One listener per [[stream]]. The upstream is whatever holds the port on
    // loopback; uping neither starts nor watches it.
    for s in cfg.streams.iter().filter(|s| {
        match s.listen.parse::<std::net::SocketAddr>() {
            Ok(addr) => match bindable(addr) {
                Ok(()) => true,
                Err(e) => {
                    warn!(
                        "stream {}: `{}` is not available ({e}); skipping that forwarder",
                        s.label(),
                        s.listen
                    );
                    false
                }
            },
            Err(_) => true, // validated already; let the service report it
        }
    }) {
        let forwarder = StreamForwarder::new(s);
        info!(
            "stream {} listening on {} -> {}",
            forwarder.label(),
            s.listen,
            forwarder.upstream()
        );
        let mut service = Service::new(format!("stream:{}", forwarder.label()), forwarder);
        service.add_tcp(&s.listen);
        server.add_service(service);
    }

    for s in &cfg.servers {
        let destination = if !s.upstream.trim().is_empty() {
            s.upstream.trim().to_string()
        } else {
            format!("static:{}", s.root.trim())
        };
        info!("  {} -> {destination}", s.domain);
        for r in &s.routes {
            let destination = if !r.upstream.trim().is_empty() {
                r.upstream.trim().to_string()
            } else {
                format!("static:{}", r.root.trim())
            };
            info!(
                "  {}{} -> {destination}{}",
                s.domain,
                r.prefix(),
                if r.strip_prefix {
                    " (prefix stripped)"
                } else {
                    ""
                }
            );
        }
    }

    if cfg.limits.per_ip_conns_per_sec == 0 {
        warn!("per-IP connection limiting is disabled (per_ip_conns_per_sec = 0)");
    } else {
        info!(
            "limits: {} conn/s and {} req/s per IP",
            cfg.limits.per_ip_conns_per_sec, cfg.limits.per_ip_rps
        );
    }
    if cfg.limits.per_ip_rps == 0 {
        warn!("per-IP request limiting is disabled (per_ip_rps = 0)");
    }
    match cfg.limits.max_body_bytes {
        0 => warn!("request body size limiting is disabled (max_body_bytes = 0)"),
        n => info!("limits: request bodies capped at {n} bytes"),
    }
    info!("TLS: an unknown or missing SNI fails the handshake");

    let privileged_http = !cfg.servers.is_empty()
        && cfg
            .http_addrs()
            .unwrap_or_default()
            .into_iter()
            .chain(cfg.listen.https_addrs().unwrap_or_default())
            .chain(https_groups.iter().flat_map(|g| g.addrs.iter().copied()))
            .any(|addr| is_privileged(&addr));
    let privileged_stream = cfg
        .streams
        .iter()
        .filter_map(|s| s.listen.parse::<std::net::SocketAddr>().ok())
        .any(|addr| is_privileged(&addr));
    if privileged_http || privileged_stream {
        warn!(
            "a port below 1024 needs root or CAP_NET_BIND_SERVICE; the root install \
             runs as root, a non-root process needs `setcap 'cap_net_bind_service=+ep'`"
        );
    }

    server.run_forever();
}

/// Does this bind address name a port below 1024?
fn is_privileged(addr: &std::net::SocketAddr) -> bool {
    addr.port() < 1024
}

/// Can this address be bound right now?
///
/// Mirrors the socket pingora creates (a TCP socket with `SO_REUSEADDR`) so the
/// answer is the one the real listener would get. Binding and dropping is safe:
/// no connection is accepted.
fn bindable(addr: std::net::SocketAddr) -> std::io::Result<()> {
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    Ok(())
}

/// Drop the addresses that cannot be bound, saying which and why. A missing
/// address (the VPN interface is not up) must not take the other listeners of
/// the same service down with it.
fn keep_bindable(addrs: Vec<std::net::SocketAddr>, what: &str) -> Vec<std::net::SocketAddr> {
    let mut kept = Vec::with_capacity(addrs.len());
    for addr in addrs {
        match bindable(addr) {
            Ok(()) => kept.push(addr),
            Err(e) => warn!(
                "{what}: {addr} is not available ({e}); skipping that listener, the \
                 others keep running"
            ),
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HealthOverride, Server as ConfigServer};
    use crate::proxy::Target;

    fn server(domain: &str, upstream: &str) -> ConfigServer {
        ConfigServer {
            domain: domain.to_string(),
            https_listen: String::new(),
            https_listen6: String::new(),
            serve_http: true,
            health: HealthOverride::default(),
            limits: None,
            keys: None,
            pub_key: "certs/test.local.crt".to_string(),
            priv_key: "certs/test.local.key".to_string(),
            alt_names: Vec::new(),
            upstream: upstream.to_string(),
            upstream_tls: false,
            upstream_sni: String::new(),
            upstream_verify: true,
            upstream_ca: String::new(),
            root: String::new(),
            index: "index.html".to_string(),
            routes: Vec::new(),
        }
    }

    /// A config holding only the parts `build_routes` reads.
    fn config(servers: Vec<ConfigServer>) -> Config {
        Config {
            root_dir: std::env::temp_dir(),
            listen: Default::default(),
            limits: Default::default(),
            tls: Default::default(),
            health: Default::default(),
            acme: Default::default(),
            internal: Default::default(),
            servers,
            streams: Vec::new(),
        }
    }

    fn upstream(routes: &RouteTable, host: &str, path: &str) -> String {
        match routes.get(host).unwrap().resolve(path).target {
            Target::Proxy(upstream) => upstream.address.to_string(),
            Target::Static(_) => panic!("expected a proxy target for {host}{path}"),
        }
    }

    fn args(raw: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("uping").chain(raw.iter().copied()))
    }

    #[test]
    fn the_check_flag_is_accepted_before_or_after_the_path() {
        for raw in [&["--check", "a.toml"][..], &["a.toml", "--check"][..]] {
            let parsed = args(raw).expect("check flag should parse");
            assert!(parsed.check);
            assert_eq!(parsed.path, "a.toml");
        }
    }

    #[test]
    fn the_dry_run_alias_selects_the_same_mode() {
        let parsed = args(&["--dry-run", "a.toml"]).unwrap();
        assert!(parsed.check);
        assert_eq!(parsed.path, "a.toml");
    }

    #[test]
    fn the_check_flag_alone_reads_config_toml() {
        let parsed = args(&["--check"]).unwrap();
        assert!(parsed.check);
        assert_eq!(parsed.path, "config.toml");
    }

    #[test]
    fn no_flag_means_serve() {
        let parsed = args(&["a.toml"]).unwrap();
        assert!(!parsed.check);
        assert_eq!(parsed.path, "a.toml");
    }

    #[test]
    fn the_dns_zone_flag_is_accepted_before_or_after_the_path() {
        for raw in [&["--dns-zone", "a.toml"][..], &["a.toml", "--dns-zone"][..]] {
            let parsed = args(raw).expect("dns-zone flag should parse");
            assert!(parsed.dns_zone);
            assert!(!parsed.check);
            assert_eq!(parsed.path, "a.toml");
        }
    }

    #[test]
    fn check_and_dns_zone_are_mutually_exclusive() {
        assert!(args(&["--check", "--dns-zone", "a.toml"]).is_err());
        assert!(args(&["--check", "--dump-config", "a.toml"]).is_err());
        assert!(args(&["--dump-config", "--dns-zone", "a.toml"]).is_err());
    }

    #[test]
    fn the_dump_config_flag_is_parsed() {
        let parsed = args(&["--dump-config", "a.toml"]).unwrap();
        assert!(parsed.dump_config);
        assert!(!parsed.check);
        assert_eq!(parsed.path, "a.toml");
    }

    #[test]
    fn an_unknown_option_and_a_second_path_are_rejected() {
        assert!(args(&["--nope"]).is_err());
        assert!(args(&["a.toml", "b.toml"]).is_err());
    }

    #[test]
    fn routes_are_keyed_by_lowercased_domain() {
        let servers = vec![
            server("Test.Local", "127.0.0.1:8080"),
            server("API.Example.COM", "127.0.0.1:9000"),
        ];
        let routes = RouteTable::from_config(&config(servers)).unwrap();

        assert_eq!(upstream(&routes, "test.local", "/"), "127.0.0.1:8080");
        assert_eq!(upstream(&routes, "api.example.com", "/"), "127.0.0.1:9000");
        assert!(routes.get("Test.Local").is_none());
    }

    #[test]
    fn routes_from_the_config_reach_the_table() {
        let mut s = server("aaa.local", "127.0.0.1:8080");
        s.routes = vec![crate::config::Route {
            path: "/assets/".to_string(),
            upstream: "127.0.0.1:8085".to_string(),
            health: HealthOverride::default(),
            upstream_tls: false,
            upstream_sni: String::new(),
            upstream_verify: true,
            upstream_ca: String::new(),
            root: String::new(),
            index: "index.html".to_string(),
            strip_prefix: true,
        }];
        let routes = RouteTable::from_config(&config(vec![s])).unwrap();

        assert_eq!(routes.route_count(), 1);
        let hit = routes.get("aaa.local").unwrap().resolve("/assets/app.css");
        assert_eq!(hit.strip, Some("/assets"));
        assert_eq!(
            upstream(&routes, "aaa.local", "/assets/app.css"),
            "127.0.0.1:8085"
        );
    }
}
