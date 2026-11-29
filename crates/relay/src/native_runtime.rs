//! Installed native relay runtime and configuration.

use crate::{
    native_access::{AllowedDevices, NativeAccessPolicy},
    native_service::{NativeRelayService, NativeServiceLimits},
    native_store::{NativeStore, NativeStoreLimits},
};
use anyhow::{Context, Result};
use clap::Parser;
use glacialcast_protocol::{
    config_path::{self, ConfigSource},
    encode_noise_public_key, load_or_create_noise_keypair, parse_human_bytes,
};
use serde::Deserialize;
use std::{
    fs,
    io::{IsTerminal, Read},
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{net::TcpListener, sync::watch};
use tracing::{error, info, warn};

const DEFAULT_VIEWER_ADDR: &str = "0.0.0.0:8899";
const DEFAULT_PUBLISHER_ADDR: &str = "0.0.0.0:8900";
const DEFAULT_RETENTION_BYTES: u64 = 100 * 1024 * 1024;
const DEFAULT_RETENTION_SECONDS: u64 = 24 * 60 * 60;
const MAX_PUBLIC_MATERIAL_BYTES: u64 = 4 * 1024 * 1024;
const MAX_CONNECTIONS: usize = 65_536;

#[derive(Debug, Parser)]
#[command(version, about = "Store and relay opaque GlacialCast streams")]
struct Args {
    /// Relay TOML configuration file.
    #[arg(long, env = "GLACIALCAST_CONFIG")]
    config: Option<PathBuf>,
    /// Ignore discovered configuration and use built-in public-mode defaults.
    #[arg(long, conflicts_with = "config")]
    no_config: bool,
    /// Override the publisher listener.
    #[arg(long)]
    publisher_addr: Option<SocketAddr>,
    /// Override the viewer listener.
    #[arg(long)]
    viewer_addr: Option<SocketAddr>,
    /// Override retained bytes per stream (for example `100MiB`).
    #[arg(long, value_parser = parse_human_bytes)]
    retention_bytes: Option<u64>,
    /// Override retained age per stream in seconds.
    #[arg(long)]
    retention_seconds: Option<u64>,
    /// Durable state directory.
    #[arg(long, default_value = "data")]
    data_dir: PathBuf,
    /// Persistent Noise XX identity file.
    #[arg(long)]
    noise_key_file: Option<PathBuf>,
    /// Print the relay Noise public key and exit.
    #[arg(long)]
    print_server_key: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct NativeConfig {
    listeners: ListenerConfig,
    retention: RetentionConfig,
    access: AccessConfig,
    limits: LimitConfig,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct LimitConfig {
    max_connections: usize,
    handshake_seconds: u64,
    idle_seconds: u64,
    live_channel_items: usize,
    max_streams: u64,
    max_streams_per_publisher: u64,
    max_objects_per_group: u64,
    max_group_bytes: u64,
    max_envelopes_per_group: u64,
    max_total_bytes: u64,
    max_publisher_bytes: u64,
}

impl Default for LimitConfig {
    fn default() -> Self {
        let defaults = NativeServiceLimits::default();
        let store = NativeStoreLimits::default();
        Self {
            max_connections: defaults.max_connections,
            handshake_seconds: defaults.handshake_timeout.as_secs(),
            idle_seconds: defaults.idle_timeout.as_secs(),
            live_channel_items: defaults.live_channel_capacity,
            max_streams: store.max_streams,
            max_streams_per_publisher: store.max_streams_per_publisher,
            max_objects_per_group: store.max_objects_per_group,
            max_group_bytes: store.max_group_bytes,
            max_envelopes_per_group: store.max_envelopes_per_group,
            max_total_bytes: store.max_total_bytes,
            max_publisher_bytes: store.max_publisher_bytes,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ListenerConfig {
    publisher: SocketAddr,
    viewer: SocketAddr,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            publisher: DEFAULT_PUBLISHER_ADDR.parse().expect("valid default"),
            viewer: DEFAULT_VIEWER_ADDR.parse().expect("valid default"),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RetentionConfig {
    bytes_per_stream: Option<u64>,
    seconds_per_stream: Option<u64>,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            bytes_per_stream: Some(DEFAULT_RETENTION_BYTES),
            seconds_per_stream: Some(DEFAULT_RETENTION_SECONDS),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
enum AccessConfig {
    /// Any Noise-authenticated connection may use the appropriate endpoint.
    // A struct variant, so that a key left over from another mode is refused, not ignored.
    Public {},
    /// Only the device keys listed in a file may connect.
    Allowlist {
        /// One `gcp1:` or `gcv1:` device key per line; reloaded when it changes.
        devices_file: PathBuf,
    },
    /// The removed certificate-authority mode, recognized only so that a configuration which
    /// still asks for it is refused with its replacement instead of a parse error.
    Signed {
        #[serde(default, rename = "authority_file")]
        _authority_file: Option<PathBuf>,
        #[serde(default, rename = "revocations_file")]
        _revocations_file: Option<PathBuf>,
    },
}

impl Default for AccessConfig {
    fn default() -> Self {
        Self::Public {}
    }
}

/// Parses configuration and serves native publisher and viewer listeners.
///
/// # Errors
///
/// Returns an error for invalid configuration, unsafe state, listener failure,
/// or a failed native service task.
pub fn run() -> Result<()> {
    let args = Args::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "glacialcast_relay=info".into()),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        .init();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building relay runtime")?
        .block_on(serve(args))
}

async fn serve(args: Args) -> Result<()> {
    let source = if args.no_config {
        ConfigSource::Defaults
    } else {
        config_path::resolve(args.config.clone(), "relay.toml")
    };
    let config = load_config(&source)?;
    let publisher_addr = args.publisher_addr.unwrap_or(config.listeners.publisher);
    let viewer_addr = args.viewer_addr.unwrap_or(config.listeners.viewer);
    let retention_bytes = args.retention_bytes.or(config.retention.bytes_per_stream);
    let retention_age = args
        .retention_seconds
        .or(config.retention.seconds_per_stream)
        .map(Duration::from_secs);
    if retention_bytes == Some(0) || retention_age == Some(Duration::ZERO) {
        anyhow::bail!("retention limits must be positive or omitted");
    }
    if config.limits.max_connections == 0
        || config.limits.max_connections > MAX_CONNECTIONS
        || config.limits.handshake_seconds == 0
        || config.limits.idle_seconds == 0
        || config.limits.handshake_seconds > 300
        || config.limits.idle_seconds > 3_600
        || config.limits.live_channel_items == 0
        || config.limits.live_channel_items > 4_096
        || config.limits.max_streams == 0
        || config.limits.max_streams_per_publisher == 0
        || config.limits.max_streams_per_publisher > config.limits.max_streams
        || config.limits.max_objects_per_group == 0
        || config.limits.max_group_bytes == 0
        || config.limits.max_envelopes_per_group == 0
        || config.limits.max_total_bytes == 0
        || config.limits.max_publisher_bytes == 0
        || config.limits.max_publisher_bytes > config.limits.max_total_bytes
    {
        anyhow::bail!(
            "limits require positive, internally consistent connection, timeout, stream, group, envelope, and byte bounds"
        );
    }

    fs::create_dir_all(&args.data_dir)
        .with_context(|| format!("creating relay data directory {}", args.data_dir.display()))?;
    fs::set_permissions(&args.data_dir, fs::Permissions::from_mode(0o700))?;
    let noise_path = args
        .noise_key_file
        .unwrap_or_else(|| args.data_dir.join("relay-noise.key"));
    let noise_identity = load_or_create_noise_keypair(&noise_path)?;
    if args.print_server_key {
        println!("{}", encode_noise_public_key(&noise_identity.public));
        return Ok(());
    }

    let devices_path = match &config.access {
        AccessConfig::Allowlist { devices_file } => Some(devices_file.clone()),
        AccessConfig::Public {} | AccessConfig::Signed { .. } => None,
    };
    let access = load_access(config.access)?;
    let reload_access = access.clone();
    let store = NativeStore::open_with_limits(
        args.data_dir.join("native"),
        retention_bytes,
        retention_age,
        NativeStoreLimits {
            max_streams: config.limits.max_streams,
            max_streams_per_publisher: config.limits.max_streams_per_publisher,
            max_objects_per_group: config.limits.max_objects_per_group,
            max_group_bytes: config.limits.max_group_bytes,
            max_envelopes_per_group: config.limits.max_envelopes_per_group,
            max_total_bytes: config.limits.max_total_bytes,
            max_publisher_bytes: config.limits.max_publisher_bytes,
        },
    )?;
    if let Some(path) = store.quarantined_v1_path() {
        tracing::warn!(path = %path.display(), "quarantined incompatible version 1 store");
    }
    // Earlier versions queued pairing requests here. Nothing reads or expires them any more.
    let unused_pairing = store.root().join("pairing");
    if unused_pairing.exists() {
        tracing::warn!(
            path = %unused_pairing.display(),
            "pairing data from an earlier version is no longer used; delete it, since it holds viewer identities and network addresses"
        );
    }
    let service = NativeRelayService::new_with_limits(
        store.clone(),
        access,
        noise_identity,
        NativeServiceLimits {
            max_connections: config.limits.max_connections,
            handshake_timeout: Duration::from_secs(config.limits.handshake_seconds),
            idle_timeout: Duration::from_secs(config.limits.idle_seconds),
            live_channel_capacity: config.limits.live_channel_items,
        },
    )?;
    let publisher_listener = TcpListener::bind(publisher_addr)
        .await
        .with_context(|| format!("binding publisher listener {publisher_addr}"))?;
    let viewer_listener = TcpListener::bind(viewer_addr)
        .await
        .with_context(|| format!("binding viewer listener {viewer_addr}"))?;
    info!(
        %publisher_addr,
        %viewer_addr,
        server_key = %encode_noise_public_key(&service.noise_public_key()),
        "native relay listening"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let publisher_service = service.clone();
    let publisher_shutdown = shutdown_rx.clone();
    let publishers = tokio::spawn(async move {
        publisher_service
            .serve_publishers(publisher_listener, publisher_shutdown)
            .await
    });
    let viewer_service = service.clone();
    let viewer_shutdown = shutdown_rx.clone();
    let viewers = tokio::spawn(async move {
        viewer_service
            .serve_viewers(viewer_listener, viewer_shutdown)
            .await
    });
    let retention = tokio::spawn(run_retention(store, shutdown_rx));
    let access_reload = tokio::spawn(run_access_reload(
        reload_access,
        devices_path,
        shutdown_tx.subscribe(),
    ));
    tokio::signal::ctrl_c()
        .await
        .context("installing Ctrl-C handler")?;
    let _ = shutdown_tx.send(true);
    for (name, task) in [
        ("publisher", publishers),
        ("viewer", viewers),
        ("retention", retention),
        ("access", access_reload),
    ] {
        match task.await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                error!(?error, task = name, "relay task failed");
                return Err(error);
            }
            Err(error) => anyhow::bail!("{name} relay task panicked: {error}"),
        }
    }
    Ok(())
}

async fn run_access_reload(
    access: NativeAccessPolicy,
    devices_path: Option<PathBuf>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let Some(path) = devices_path else {
        while !*shutdown.borrow() && shutdown.changed().await.is_ok() {}
        return Ok(());
    };
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_bytes = None;
    let mut last_error = None;
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() { return Ok(()); }
            }
            _ = interval.tick() => {
                match read_bounded(&path, MAX_PUBLIC_MATERIAL_BYTES, false)
                    .and_then(|bytes| {
                        if last_bytes.as_ref() == Some(&bytes) {
                            return Ok(None);
                        }
                        access.reload(&bytes)?;
                        Ok(Some(bytes))
                    }) {
                    Ok(Some(bytes)) => {
                        last_bytes = Some(bytes);
                        last_error = None;
                        info!(path = %path.display(), "reloaded relay access list");
                    }
                    Ok(None) => {}
                    Err(error) => {
                        let detail = format!("{error:#}");
                        if last_error.as_deref() != Some(detail.as_str()) {
                            warn!(path = %path.display(), %error, "preserving last valid relay access list");
                            last_error = Some(detail);
                        }
                    }
                }
            }
        }
    }
}

async fn run_retention(store: NativeStore, mut shutdown: watch::Receiver<bool>) -> Result<()> {
    let mut interval = tokio::time::interval(Duration::from_secs(1));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() { return Ok(()); }
            }
            _ = interval.tick() => {
                let retained = store.clone();
                tokio::task::spawn_blocking(move || retained.enforce_retention_at(glacialcast_protocol::now_ms()))
                    .await
                    .context("retention worker panicked")??;
            }
        }
    }
}

fn load_config(source: &ConfigSource) -> Result<NativeConfig> {
    let Some(path) = source.path() else {
        return Ok(NativeConfig::default());
    };
    if source.must_exist() && !path.exists() {
        anyhow::bail!("relay config {} does not exist", path.display());
    }
    if !path.exists() {
        return Ok(NativeConfig::default());
    }
    let raw = read_bounded(path, 1024 * 1024, true)?;
    toml::from_str(std::str::from_utf8(&raw).context("relay config is not UTF-8")?)
        .with_context(|| format!("parsing relay config {}", path.display()))
}

fn load_access(config: AccessConfig) -> Result<NativeAccessPolicy> {
    match config {
        AccessConfig::Public {} => Ok(NativeAccessPolicy::Public),
        AccessConfig::Signed { .. } => anyhow::bail!(
            "access mode \"signed\" and its certificate authority were removed; set mode = \
             \"allowlist\" with devices_file listing the device keys printed by `gcpub identity` \
             and `gcview --identity`"
        ),
        AccessConfig::Allowlist { devices_file } => {
            let listed = read_bounded(&devices_file, MAX_PUBLIC_MATERIAL_BYTES, false)?;
            let devices = AllowedDevices::parse(&String::from_utf8_lossy(&listed))
                .with_context(|| format!("reading {}", devices_file.display()))?;
            Ok(NativeAccessPolicy::Allowlist {
                devices: std::sync::Arc::new(std::sync::RwLock::new(devices)),
            })
        }
    }
}

fn read_bounded(path: &Path, max_len: u64, require_private: bool) -> Result<Vec<u8>> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > max_len {
        anyhow::bail!("{} is not a bounded regular file", path.display());
    }
    if require_private && metadata.permissions().mode() & 0o077 != 0 {
        anyhow::bail!("{} must have mode 0600", path.display());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn defaults_are_public_and_bounded_to_one_day_or_one_hundred_mibibytes() {
        let config = NativeConfig::default();
        assert!(matches!(config.access, AccessConfig::Public {}));
        assert_eq!(config.retention.bytes_per_stream, Some(100 * 1024 * 1024));
        assert_eq!(config.retention.seconds_per_stream, Some(86_400));
    }

    #[test]
    fn allowlist_mode_requires_its_devices_file() {
        let config: NativeConfig =
            toml::from_str("[access]\nmode = \"allowlist\"\ndevices_file = \"/etc/gc/devices\"")
                .unwrap();
        assert!(matches!(
            config.access,
            AccessConfig::Allowlist { devices_file } if devices_file == Path::new("/etc/gc/devices")
        ));
        assert!(toml::from_str::<NativeConfig>("[access]\nmode = \"allowlist\"").is_err());
        assert!(
            load_access(AccessConfig::Allowlist {
                devices_file: "/nonexistent/glacialcast-devices".into()
            })
            .is_err(),
            "a relay must not start in allowlist mode without a readable list"
        );
    }

    #[test]
    fn removed_signed_mode_is_refused_with_its_replacement() {
        let config: NativeConfig = toml::from_str(
            "[access]\nmode = \"signed\"\nauthority_file = \"ca.pub\"\nrevocations_file = \"ca.crl\"",
        )
        .unwrap();
        let refusal = load_access(config.access).unwrap_err().to_string();
        assert!(refusal.contains("allowlist"), "got {refusal}");
        assert!(
            toml::from_str::<NativeConfig>(
                "[access]\nmode = \"public\"\nauthority_file = \"ca.pub\""
            )
            .is_err(),
            "a leftover authority file under another mode must not be silently ignored"
        );
    }

    #[test]
    fn unknown_config_and_zero_retention_are_rejected() {
        assert!(toml::from_str::<NativeConfig>("unknown = 1").is_err());
        let args = Args::try_parse_from(["gcrelay", "--retention-bytes", "0"]);
        assert!(args.is_ok(), "semantic validation happens after parsing");
    }
}
