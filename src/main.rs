mod blocklist;
mod clients;
mod config;
mod dns;
mod journald;
mod reload;
mod upstream;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use crate::upstream::UdpForwarder;
use rust_dns::stats;
use std::path::{Path, PathBuf};
use tokio::signal::unix::{signal, SignalKind};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 1 && args[1] == "stats" {
        return run_stats_cmd(&args[2..]);
    }
    env_logger::init();
    let config_path = args
        .iter()
        .skip_while(|a| a.as_str() != "--config")
        .nth(1)
        .cloned()
        .or_else(|| std::env::var("DNS_LIGASE_CONFIG").ok())
        .unwrap_or_else(|| "config.toml".into());
    let config = reload::read_config(config_path.clone()).await?;
    let server = config.server.clone();
    let transport = config.upstream.transport;
    let manager = reload::ReloadManager::new(config).await?;
    // Register signals and bind both transports before any remote work begins.
    let hup = signal(SignalKind::hangup())?;
    let term = signal(SignalKind::terminate())?;
    let forwarder = UdpForwarder::from_config(&server, manager.state.clone()).await?;
    let listen_addrs = forwarder
        .required_addresses()
        .map(|addr| addr.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let upstream_addr = manager.state.read().await.upstream.addr();
    log::info!("Listening on {listen_addrs} and forwarding to {upstream_addr} ({transport:?}); manual and cached rules active, remote refresh pending.");
    tokio::select! {
        result = forwarder.run() => result?,
        result = manager.run(config_path, hup, term) => result?,
    }
    Ok(())
}

/// Parse `stats` subcommand flags and run the stats query.
fn run_stats_cmd(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut filter = stats::StatsFilter::default();
    let mut config_path = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--blocked" => filter.blocked = true,
            "--allowed" => filter.allowed = true,
            "--forwarded" => filter.forwarded = true,
            "--bypassed" => filter.bypassed = true,
            "--summary" => filter.summary = true,
            "--config" => {
                i += 1;
                config_path = Some(PathBuf::from(stats_value(args, i, "--config")?));
            }
            "--domain" | "-d" => {
                i += 1;
                filter.domain = Some(stats_value(args, i, "--domain")?);
            }
            "--src" | "-s" => {
                i += 1;
                filter.src = Some(stats_value(args, i, "--src")?);
            }
            "--since" => {
                i += 1;
                filter.since = Some(stats_value(args, i, "--since")?);
            }
            "--help" | "-h" => {
                println!("Usage: dns-ligase stats [OPTIONS]");
                println!();
                println!("Options:");
                println!("  --config <path> Read [logging].namespace from this config");
                println!("                  (default: DNS_LIGASE_CONFIG or /etc/dns-ligase/config.toml)");
                println!("  --blocked       Show only blocked queries");
                println!("  --allowed       Show only allowed queries");
                println!("  --forwarded     Show only forwarded queries");
                println!("  --bypassed      Show only queries from unfiltered clients");
                println!("  --domain <str>  Filter by domain substring");
                println!("  --src <ip>      Filter by source IP substring");
                println!("  --since <time>  journalctl time spec (e.g. \"1 hour ago\")");
                println!("  --summary       Print aggregate summary instead of list");
                println!();
                println!("Pipe to fzf or grep for ad-hoc search:");
                println!("  dns-ligase stats | fzf");
                println!("  dns-ligase stats --blocked | grep doubleclick");
                return Ok(());
            }
            other => {
                return Err(format!("unknown stats flag: {other}").into());
            }
        }
        i += 1;
    }
    let config_path =
        config_path.or_else(|| std::env::var_os("DNS_LIGASE_CONFIG").map(PathBuf::from));
    let namespace = stats_namespace(config_path.as_deref())?;
    stats::run_stats_in_namespace(filter, namespace.as_deref())
}

fn stats_namespace(explicit: Option<&Path>) -> Result<Option<String>, Box<dyn std::error::Error>> {
    #[derive(serde::Deserialize)]
    struct StatsConfig {
        #[serde(default)]
        logging: config::LoggingConfig,
    }

    let path = explicit.unwrap_or(Path::new("/etc/dns-ligase/config.toml"));
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if explicit.is_none() && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display()).into()),
    };
    let config: StatsConfig =
        toml::from_str(&text).map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
    Ok(config.logging.namespace)
}

fn stats_value(
    args: &[String],
    index: usize,
    flag: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    args.get(index)
        .filter(|value| !value.starts_with("--"))
        .cloned()
        .ok_or_else(|| format!("{flag} requires a value").into())
}
