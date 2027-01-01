//! GlacialCast Wayland publisher for direct browser sharing and native relay streaming.
//!
//! `gcpub share` controls the desktop service. It serves low-rate JPEG pictures,
//! independent cursor updates and bounded playback to invited LAN or VPN browsers
//! through a local HTTPS proxy.
//!
//! The native publisher captures a portal/PipeWire or deterministic test source.
//! It encrypts and signs H.264 and cursor objects before publishing them over
//! Noise XX. The relay receives neither content keys nor plaintext media.
//! Both paths keep capture buffers leased until CPU or DMA-BUF conversion completes.

#![deny(missing_docs)]

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use clap::{Parser, ValueEnum};
use futures_util::StreamExt;
use glacialcast_protocol::{
    config_path::{self, ConfigSource},
    cursor::{CursorBitmap as NativeCursorBitmap, CursorEvent as NativeCursorEvent},
    daemon::{
        daemonize_if_requested, install_signal_handlers, manager_command,
        sanitize_socket_component, serve_control_socket,
    },
    now_ms, parse_human_bytes,
    private_state::{PrivateLockMode, lock_private},
};
use image::{ImageBuffer, Rgb, imageops::FilterType};
use pipewire as pw;
use pw::{properties::properties, spa};
use serde::Deserialize;
use std::os::fd::BorrowedFd;
use std::{
    cell::RefCell,
    io::{IsTerminal, Read, Write},
    os::fd::{FromRawFd, OwnedFd, RawFd},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    ptr,
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{sync::watch, time::timeout};
use tracing::{debug, info, warn};
use zbus::{
    Connection, OwnedFd as ZbusOwnedFd, OwnedObjectPath, OwnedVariant, Proxy, Variant,
    proxy::SignalStream,
};

mod egl_readback;
mod encoder;
mod native_admin;
mod native_publish;
mod share;

use egl_readback::{DmaBufPlane, EglReadback, ReadbackLayout};
use encoder::{
    DmaBufInputFrame, EncoderInputFrame, EncoderMode, FrameRelease, H264Encoder,
    should_capture_dmabuf,
};

const PORTAL_SOURCE_MONITOR: u32 = 1;
const PORTAL_SOURCE_WINDOW: u32 = 2;
const PORTAL_CURSOR_HIDDEN: u32 = 1;
const PORTAL_CURSOR_EMBEDDED: u32 = 2;
const PORTAL_CURSOR_METADATA: u32 = 4;
const PORTAL_PERSIST_DO_NOT: u32 = 0;
/// Ask the portal to remember the grant until the application revokes it.
const PORTAL_PERSIST_UNTIL_REVOKED: u32 = 2;
const DRM_FORMAT_MOD_LINEAR: u64 = 0;
const DRM_FORMAT_MOD_INVALID: i64 = 0x00ff_ffff_ffff_ffff;
const SPA_DATA_FLAG_MAPPABLE: u32 = 1 << 3;
const DMA_BUF_IOCTL_SYNC: libc::c_ulong = 0x4008_6200;
const DMA_BUF_SYNC_READ: u64 = 1 << 0;
const DMA_BUF_SYNC_END: u64 = 1 << 2;
const PIPEWIRE_CURSOR_MIN_BITMAP_SIDE: usize = 1;
const PIPEWIRE_CURSOR_DEFAULT_BITMAP_SIDE: usize = 64;
// WebRTC and niri accept cursor metadata through 384×384. Advertising a range
// lets producers that reserve the full capacity negotiate with this consumer.
const PIPEWIRE_CURSOR_NEGOTIATED_MAX_BITMAP_SIDE: usize = 384;
const PIPEWIRE_CURSOR_MAX_BITMAP_SIDE: usize = 512;
const CURSOR_BITMAP_REFRESH_TICKS: u64 = glacialcast_protocol::native::STREAM_TIMESCALE as u64 * 60;
const PIPEWIRE_CURSOR_METADATA_GRACE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
struct CursorBitmap {
    width: u32,
    height: u32,
    hotspot_x: i32,
    hotspot_y: i32,
    rgba: Arc<[u8]>,
}

#[derive(Debug, Clone)]
struct CursorMessage {
    x: f32,
    y: f32,
    visible: bool,
    source_width: u32,
    source_height: u32,
    bitmap: Option<Arc<CursorBitmap>>,
}

#[derive(Debug, Clone)]
struct CaptureSource {
    backend: String,
}

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Direct browser sharing on your LAN or VPN
  gcpub share ui        Open settings and approve viewers on the desktop
  gcpub share start     Start sharing and print the private link
  gcpub share status    Show the current link and viewer requests
  gcpub share --help    List all sharing commands

Native relay publishing"
)]
struct Args {
    /// Configuration file. Without it the standard locations are searched:
    /// `$XDG_CONFIG_HOME/glacialcast/client.toml`, `/etc/glacialcast/client.toml`,
    /// then `client.toml` in the working directory.
    #[arg(long, env = "GLACIALCAST_CONFIG")]
    config: Option<PathBuf>,
    /// Ignores every configuration file and runs on built-in defaults.
    ///
    /// For a test or a deliberately minimal deployment that must not inherit
    /// whatever happens to sit in a standard location on the host.
    #[arg(long, conflicts_with = "config")]
    no_config: bool,
    #[arg(long, default_value = "127.0.0.1:8900")]
    ingest_addr: String,
    #[arg(
        long,
        env = "GLACIALCAST_INGEST_SERVER_KEY",
        allow_hyphen_values = true
    )]
    ingest_server_key: Option<String>,
    /// Publisher key history size bound (default `100MiB`).
    #[arg(long, value_parser = parse_human_bytes)]
    history_bytes: Option<u64>,
    /// Publisher key history age bound in seconds (default 24 hours).
    #[arg(long)]
    history_seconds: Option<u64>,
    #[arg(long)]
    client_id: Option<String>,
    #[arg(long)]
    display_name: Option<String>,
    #[arg(long, value_enum, default_value_t = CaptureMode::Wayland)]
    capture: CaptureMode,
    #[arg(long, value_enum, default_value_t = TestPatternMode::Motion)]
    test_pattern: TestPatternMode,
    #[arg(long, value_enum, default_value_t = PortalSourceMode::Monitor)]
    portal_source: PortalSourceMode,
    #[arg(long, value_enum, default_value_t = ScreenCastBackend::Auto)]
    screencast_backend: ScreenCastBackend,
    #[arg(long)]
    monitor_name: Vec<String>,
    #[arg(long, conflicts_with = "monitor_name")]
    all_monitors: bool,
    #[arg(long)]
    list_monitors: bool,
    #[arg(long)]
    portal_token_file: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = PortalCursorMode::Auto)]
    portal_cursor: PortalCursorMode,
    #[arg(long)]
    require_cursor_metadata: bool,
    #[arg(long, default_value_t = 1280)]
    width: u32,
    #[arg(long, default_value_t = 720)]
    height: u32,
    #[arg(long, default_value_t = 2560)]
    max_frame_width: u32,
    #[arg(long, default_value_t = 1440)]
    max_frame_height: u32,
    /// Captured updates per second, between 0.5 and 15.
    #[arg(long, value_parser = parse_update_rate, default_value = "5")]
    fps: f64,
    /// Longest time an unchanged picture is held before being re-sent, in
    /// seconds. Fractions are accepted.
    ///
    /// This bounds latency after an unchanged picture and limits idle traffic.
    #[arg(long, value_parser = parse_idle_heartbeat_seconds, default_value_t = 0.5)]
    idle_heartbeat_seconds: f64,
    #[arg(long, default_value_t = 60)]
    cursor_hz: u64,
    #[arg(long, default_value_t = 2_500_000)]
    video_bitrate: u32,
    #[arg(long, value_enum, default_value_t = EncoderMode::Auto)]
    encoder: EncoderMode,
    #[arg(long, default_value = "/dev/dri/renderD128")]
    vaapi_device: PathBuf,
    #[arg(long)]
    openh264_library: Option<PathBuf>,
    #[arg(long)]
    foreground: bool,
    #[arg(long, hide = true)]
    daemon_child: bool,
    #[arg(long)]
    daemon_socket: Option<PathBuf>,
    #[arg(long)]
    daemon_stop: bool,
    #[arg(long)]
    daemon_status: bool,
    #[arg(long)]
    log_file: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ClientConfig {
    client_id: Option<String>,
    ingest_server_key: Option<String>,
    display_name: Option<String>,
    /// Publishes every connected output rather than the primary one.
    all_monitors: Option<bool>,
    /// Maximum encoded content whose group keys remain available to newly approved viewers.
    history_bytes: Option<u64>,
    /// Maximum age in seconds of group keys offered to newly approved viewers.
    history_seconds: Option<u64>,
}

/// Identifies one published stream to the relay.
///
/// A publisher casting several screens shares one client identity across them
/// and distinguishes each stream by its label.
#[derive(Clone, Copy)]
struct StreamIdentity<'a> {
    client: &'a ClientIdentity,
    /// Per-output label, or `None` when this process publishes one stream.
    label: Option<&'a str>,
}

struct ClientIdentity {
    client_id: String,
    ingest_server_key: Option<[u8; 32]>,
    display_name: String,
    /// Configuration actually read, so the summary and the log can say which
    /// file a detached publisher is running on.
    config_path: Option<PathBuf>,
    /// Publish every output, from `all_monitors` in the configuration file.
    /// The `--all-monitors` flag turns it on independently.
    all_monitors: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CaptureMode {
    Test,
    Wayland,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TestPatternMode {
    Static,
    Typing,
    Scroll,
    Motion,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PortalSourceMode {
    Monitor,
    Window,
    Any,
}

impl PortalSourceMode {
    fn mask(self) -> u32 {
        match self {
            Self::Monitor => PORTAL_SOURCE_MONITOR,
            Self::Window => PORTAL_SOURCE_WINDOW,
            Self::Any => PORTAL_SOURCE_MONITOR | PORTAL_SOURCE_WINDOW,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ScreenCastBackend {
    Auto,
    Portal,
    Mutter,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PortalCursorMode {
    Auto,
    Metadata,
    Embedded,
    Hidden,
}

impl PortalCursorMode {
    fn portal_value(self) -> Option<u32> {
        match self {
            Self::Auto => None,
            Self::Metadata => Some(PORTAL_CURSOR_METADATA),
            Self::Embedded => Some(PORTAL_CURSOR_EMBEDDED),
            Self::Hidden => Some(PORTAL_CURSOR_HIDDEN),
        }
    }
}

/// Runs a direct sharing command, a native viewer grant command or the native publisher.
///
/// `gcpub share serve` stays in the foreground and starts idle. Without a
/// subcommand the native publisher detaches unless `--foreground` is given.
/// The native publisher returns after a daemon-management action, clean
/// shutdown, or a fatal configuration, capture, encoding, or transport error.
pub fn run() -> Result<()> {
    if std::env::args_os().nth(1).is_some_and(|arg| arg == "share") {
        return share::run();
    }
    if native_admin::is_admin_command() {
        return native_admin::run();
    }
    let mut args = Args::parse();
    let config_source = if args.no_config {
        ConfigSource::Defaults
    } else {
        config_path::resolve(args.config.clone(), "client.toml")
    };
    let config = load_client_config_from(&config_source)?;
    args.history_bytes = Some(
        args.history_bytes
            .or(config.history_bytes)
            .unwrap_or(100 * 1024 * 1024),
    );
    args.history_seconds = Some(
        args.history_seconds
            .or(config.history_seconds)
            .unwrap_or(24 * 60 * 60),
    );
    if args.history_bytes == Some(0) || args.history_seconds == Some(0) {
        bail!("history byte and time limits must be positive");
    }
    let identity = resolve_client_identity(&args)?;
    let daemon_socket = client_daemon_socket(&args, &identity);

    if args.list_monitors {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("building monitor listing runtime")?;
        return runtime.block_on(print_monitor_list(&args));
    }

    if args.daemon_stop || args.daemon_status {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("building manager runtime")?;
        let command = if args.daemon_stop {
            "signal TERM"
        } else {
            "status"
        };
        let response = runtime.block_on(manager_command(&daemon_socket, command))?;
        print!("{response}");
        return Ok(());
    }

    let detach = !args.foreground && !args.daemon_child;
    let log_file = args
        .log_file
        .clone()
        .unwrap_or_else(|| default_log_file(&identity.client_id));
    // Ownership of the state directory is probed before daemonizing, so a
    // start against a running publisher fails in the caller's terminal
    // instead of printing a started daemon and dying in the log file nobody
    // is watching. The daemon re-execs, so this fd does not survive into the
    // child; the parent's lock releases at exit and the child re-acquires it
    // here on its own pass. The moment between the two is the re-exec
    // design's window, and losing it still fails safe: whoever wins the
    // flock owns the directory, and the loser's log says so.
    let _publisher_lock = lock_private(
        &client_state_dir().join("publisher-process.lock"),
        PrivateLockMode::TryExclusive,
    )
    .context("another gcpub process already owns this publisher state directory")?;
    // Viewer grants that cannot be read would otherwise surface as an endless reconnect in the
    // daemon's log; fail here, in the caller's terminal, with what to do about it.
    native_admin::check_grants(&client_state_dir())?;
    if detach {
        print_sharing_summary(&identity, &daemon_socket, &log_file, false);
    }
    if daemonize_if_requested(
        detach,
        args.daemon_child,
        &daemon_socket,
        "--daemon-socket",
        "--daemon-child",
        Some(&log_file),
    )? {
        return Ok(());
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "glacialcast_publisher=info".into()),
        )
        // Diagnostics go to stderr, leaving stdout for values a caller
        // captures, such as `--print-viewer-key`.
        .with_writer(std::io::stderr)
        // A detached publisher writes this stream to a log file, so colour it
        // only when a human is actually watching a terminal.
        .with_ansi(std::io::stderr().is_terminal())
        .init();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("building client runtime")?;
    runtime.block_on(run_client(args, identity, daemon_socket))
}

/// Prints the publisher control locations before detaching.
fn print_sharing_summary(
    identity: &ClientIdentity,
    daemon_socket: &std::path::Path,
    log_file: &std::path::Path,
    _unencrypted: bool,
) {
    println!("GlacialCast publisher \"{}\"", identity.display_name);
    println!("  viewer access  device keys (`gcpub allow VIEWER_KEY`)");
    if let Some(path) = &identity.config_path {
        println!("  config       {}", path.display());
    }
    println!("  log file     {}", log_file.display());
    println!("  control      {}", daemon_socket.display());
    println!();
    println!(
        "Streams are end-to-end encrypted; the relay never receives a content key.\n\
         Give a viewer access from its own machine with:\n\
         \x20 gcview --trust \"$(ssh THIS_HOST gcpub allow \"$(gcview --identity)\")\""
    );
}

fn client_daemon_socket(args: &Args, identity: &ClientIdentity) -> PathBuf {
    args.daemon_socket.clone().unwrap_or_else(|| {
        let client_id = sanitize_socket_component(&identity.client_id);
        PathBuf::from(format!("/tmp/gcpub-{client_id}.sock"))
    })
}

async fn run_client(args: Args, identity: ClientIdentity, daemon_socket: PathBuf) -> Result<()> {
    let serve_control = args.daemon_child || args.daemon_socket.is_some();
    info!(
        client_id = %identity.client_id,
        e2e_encrypted = true,
        config = identity
            .config_path
            .as_ref()
            .map_or_else(|| "<defaults>".to_string(), |path| path.display().to_string()),
        "stream credentials ready"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(install_signal_handlers(shutdown_tx.clone()));
    let _approval_worker = tokio::spawn(native_admin::run_live_approvals(
        args.ingest_addr.clone(),
        client_state_dir(),
        identity.ingest_server_key,
        shutdown_rx.clone(),
    ));
    if serve_control {
        let control_shutdown = shutdown_tx.clone();
        tokio::spawn(async move {
            if let Err(err) = serve_control_socket(daemon_socket, control_shutdown).await {
                warn!(?err, "daemon control socket stopped");
            }
        });
    }

    let targets = resolve_publish_targets(&args, &identity).await?;
    info!(
        streams = targets.len(),
        labels = ?targets.iter().map(|target| target.label.as_deref()).collect::<Vec<_>>(),
        "publishing capture targets"
    );

    // Each target runs on its own thread. Giving every stream its own encoder
    // worker keeps one slow encode from delaying another output's cadence.
    let args = Arc::new(args);
    let identity = Arc::new(identity);
    let mut publishers = Vec::new();
    for target in targets {
        let args = Arc::clone(&args);
        let identity = Arc::clone(&identity);
        let shutdown_rx = shutdown_rx.clone();
        let name = target
            .label
            .clone()
            .unwrap_or_else(|| "default".to_string());
        let handle = std::thread::Builder::new()
            .name(format!("glacialcast-publish-{name}"))
            .spawn(move || -> Result<()> {
                // Two threads, not one, because the cursor timeline has to be
                // able to run while video work is running.
                //
                // On a current-thread runtime the capture loop and the cursor
                // task share the only thread that can poll them, so every
                // readback and encode delays cursor sampling by however long it
                // takes. Measured on three 2560x1440 outputs at the shipped
                // defaults, that put the worst cursor tick 12-17ms late in every
                // five-second window -- about one missed tick per five seconds,
                // which is where the occasional two-frame painted gap came from.
                //
                // `block_on` keeps the capture loop on this thread, where the
                // capture handle's non-Send state belongs; spawned tasks, which
                // is what the cursor timeline is, get the worker.
                let runtime = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .thread_name(format!("glacialcast-cursor-{name}"))
                    .enable_all()
                    .build()
                    .context("building publisher runtime")?;
                let label = target.label.clone();
                let mut capture: Box<dyn Capture> = match args.capture {
                    CaptureMode::Test => Box::new(TestPatternCapture::new(
                        args.width,
                        args.height,
                        args.test_pattern,
                    )),
                    CaptureMode::Wayland => Box::new(WaylandPipewireCapture::new(&args, target)),
                };
                let mut reconnect_attempt = 0u32;
                loop {
                    let result = runtime.block_on(native_publish::run_native_client(
                        &args,
                        StreamIdentity {
                            client: &identity,
                            label: label.as_deref(),
                        },
                        capture.as_mut(),
                        shutdown_rx.clone(),
                    ));
                    match result {
                        Ok(()) => break Ok(()),
                        Err(_) if *shutdown_rx.borrow() => break Ok(()),
                        Err(error) => {
                            if is_fatal_publisher_error(&error) {
                                break Err(error.context("fatal publisher error"));
                            }
                            let delay = reconnect_delay(reconnect_attempt);
                            reconnect_attempt = reconnect_attempt.saturating_add(1);
                            warn!(
                                stream = %name,
                                error = %format!("{error:#}"),
                                retry_ms = delay.as_millis(),
                                "native publication disconnected; retrying with a fresh epoch"
                            );
                            let stopped = runtime.block_on(async {
                                let mut retry_shutdown = shutdown_rx.clone();
                                tokio::select! {
                                    _ = tokio::time::sleep(delay) => false,
                                    _ = retry_shutdown.changed() => true,
                                }
                            });
                            if stopped {
                                break Ok(());
                            }
                        }
                    }
                }
            })
            .context("spawning publisher thread")?;
        publishers.push(handle);
    }

    let results = tokio::task::spawn_blocking(move || {
        publishers
            .into_iter()
            .map(|handle| match handle.join() {
                Ok(result) => result,
                Err(_) => Err(anyhow::anyhow!("publisher thread panicked")),
            })
            .collect::<Vec<_>>()
    })
    .await
    .context("joining publisher threads")?;

    let mut first_error = None;
    for result in results {
        if let Err(err) = result {
            warn!(error = %format!("{err:#}"), "capture publisher stopped with an error");
            if first_error.is_none() {
                first_error = Some(err);
            }
        }
    }
    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn reconnect_delay(attempt: u32) -> Duration {
    Duration::from_millis(250u64.saturating_mul(1u64 << attempt.min(5)))
}

/// One capture source this process publishes as its own stream.
struct PublishTarget {
    /// Per-output label appended to the durable relay identity, or `None` when
    /// this process publishes a single stream under the bare identity.
    label: Option<String>,
    /// The interface that opens this target.
    backend: ScreenCastBackend,
    /// Monitor connector for the Mutter interface; the portal chooser decides
    /// its own source, so this is `None` there.
    connector: Option<String>,
    /// A session opened before the publisher threads started.
    ///
    /// One portal dialog grants every selected output at once, so the portal
    /// path opens its session up front and hands each thread one already-open
    /// stream. The Mutter path opens its own session per output instead.
    opened: Option<ScreenCastCapture>,
}

/// Resolves which sources this process will publish.
///
/// A single target keeps the historical unlabelled identity so existing
/// deployments recover the same relay stream. Publishing several outputs
/// labels each one, because the relay keys durable streams on that identity and
/// unlabelled outputs would collide on a single record.
async fn resolve_publish_targets(
    args: &Args,
    identity: &ClientIdentity,
) -> Result<Vec<PublishTarget>> {
    if args.capture != CaptureMode::Wayland {
        return Ok(vec![PublishTarget {
            label: None,
            backend: args.screencast_backend,
            connector: None,
            opened: None,
        }]);
    }
    let backend = match args.screencast_backend {
        ScreenCastBackend::Auto => resolve_screencast_backend(args.portal_source).await,
        selected => selected,
    };
    if backend != ScreenCastBackend::Mutter {
        if !args.monitor_name.is_empty() {
            bail!(
                "--monitor-name needs the compositor's ScreenCast interface; the desktop \
                 portal chooses its own sources in its dialog"
            );
        }
        if args.all_monitors || identity.all_monitors {
            // Silently ignoring it would look like the setting worked. The
            // portal's own chooser decides how many sources a session grants,
            // and this process only learns the answer afterwards.
            warn!(
                "all_monitors has no effect on the desktop portal: its chooser decides \
                 which outputs are shared. Select them in the dialog, or use a compositor \
                 with a ScreenCast interface this can drive directly"
            );
        }
        // One dialog grants the whole selection, so the session is opened here
        // rather than once per publisher thread.
        let restore = PortalRestoreToken::load(
            args.portal_token_file
                .clone()
                .unwrap_or_else(|| default_portal_token_file(&identity.client_id)),
        );
        let captures =
            open_screencast_portal_sources(args.portal_source, args.portal_cursor, Some(&restore))
                .await?;
        let labelled = captures.len() > 1;
        return Ok(captures
            .into_iter()
            .enumerate()
            .map(|(index, capture)| PublishTarget {
                label: labelled.then(|| format!("source-{}", index + 1)),
                backend,
                connector: None,
                opened: Some(capture),
            })
            .collect());
    }

    let connectors = if args.all_monitors || identity.all_monitors {
        let connection = Connection::session().await?;
        let all = list_mutter_connectors(&connection).await?;
        if all.is_empty() {
            bail!("--all-monitors found no connected monitor to record");
        }
        all
    } else if args.monitor_name.is_empty() {
        let connection = Connection::session().await?;
        vec![default_mutter_connector(&connection).await?]
    } else {
        args.monitor_name.clone()
    };

    let labelled = connectors.len() > 1;
    Ok(connectors
        .into_iter()
        .map(|connector| PublishTarget {
            label: labelled.then(|| sanitize_source_label(&connector)),
            backend,
            connector: Some(connector),
            opened: None,
        })
        .collect())
}

/// A portal grant this publisher may reuse instead of prompting again.
///
/// The portal issues an opaque token when it agrees to remember a selection.
/// It is stored with mode 0600 in publisher state: it is not a content
/// secret, but anyone holding it can resume this publisher's screen-capture
/// grant, so it does not belong in a world-readable file.
struct PortalRestoreToken {
    path: PathBuf,
    value: Option<String>,
}

/// The longest token this client will store or present.
///
/// The portal chooses the format, so the only safe assumption is that it is
/// bounded and printable; a file that fails either check is ignored rather
/// than replayed.
const MAX_PORTAL_RESTORE_TOKEN_LEN: usize = 512;

impl PortalRestoreToken {
    /// Loads any token previously stored for `client_id`.
    ///
    /// A missing, unreadable, or malformed file is not an error: the portal
    /// simply prompts, which is the behaviour without a token at all.
    fn load(path: PathBuf) -> Self {
        let value = std::fs::read_to_string(&path).ok().and_then(|raw| {
            let token = raw.trim().to_string();
            let acceptable = !token.is_empty()
                && token.len() <= MAX_PORTAL_RESTORE_TOKEN_LEN
                && token
                    .chars()
                    .all(|ch| !ch.is_control() && !ch.is_whitespace());
            if acceptable {
                Some(token)
            } else {
                warn!(path = %path.display(), "ignoring a malformed portal restore token");
                None
            }
        });
        Self { path, value }
    }

    fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }

    /// Replaces the stored token, reporting rather than failing on error.
    ///
    /// Losing a token costs one dialog on the next start, which must never be
    /// escalated into a failure to publish.
    fn save(&self, token: &str) {
        if token.len() > MAX_PORTAL_RESTORE_TOKEN_LEN {
            warn!("portal returned an implausibly long restore token; not storing it");
            return;
        }
        if let Err(err) = self.write(token) {
            warn!(
                path = %self.path.display(),
                error = %format!("{err:#}"),
                "could not store the portal restore token; the next start will prompt"
            );
        }
    }

    fn write(&self, token: &str) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let temporary = self.path.with_extension("tmp");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(token.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        std::fs::rename(&temporary, &self.path)?;
        Ok(())
    }
}

/// Returns the default portal restore-token path for `client_id`.
fn default_portal_token_file(client_id: &str) -> PathBuf {
    let component = sanitize_socket_component(client_id);
    let component = if component.is_empty() {
        "client".to_string()
    } else {
        component
    };
    client_state_dir().join(format!("portal-{component}.token"))
}

/// Reduces a connector name to the characters the relay accepts in a label.
fn sanitize_source_label(connector: &str) -> String {
    let label: String = connector
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    let label = label.trim_matches('-').to_string();
    if label.is_empty() {
        "output".to_string()
    } else {
        label
    }
}

/// Runs the H.264 encoder on a thread of its own.
///
/// The VA-API encoder holds thread-affine handles and is deliberately not
/// `Send`, so it cannot simply be moved onto a blocking pool. Owning it on a
/// dedicated thread and talking to it over channels keeps every millisecond of
/// encoding off the runtime thread, which is what lets the cursor task be
/// scheduled while a frame is encoded.
struct EncoderActor {
    requests: std::sync::mpsc::Sender<EncodeRequest>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// One frame to encode, with the channel its result comes back on.
struct EncodeRequest {
    frame: EncoderInputFrame,
    segment_start: bool,
    reply: tokio::sync::oneshot::Sender<Result<encoder::EncodedH264Frame>>,
}

impl EncoderActor {
    /// Starts the encoder on its own thread.
    ///
    /// Construction happens on that thread too, because the encoder is not
    /// `Send` and so cannot be built here and moved across.
    fn spawn(config: EncoderConfig) -> Result<Self> {
        let (requests, rx) = std::sync::mpsc::channel::<EncodeRequest>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<&'static str>>();
        let thread = std::thread::Builder::new()
            .name("glacialcast-encode".to_string())
            .spawn(move || {
                let mut encoder = match H264Encoder::new(
                    config.mode,
                    &config.vaapi_device,
                    config.openh264_library.as_deref(),
                    config.width,
                    config.height,
                    config.fps,
                    config.bitrate,
                    config.segment_frames,
                ) {
                    Ok(encoder) => {
                        let _ = ready_tx.send(Ok(encoder.backend_name()));
                        encoder
                    }
                    Err(err) => {
                        let _ = ready_tx.send(Err(err));
                        return;
                    }
                };
                while let Ok(request) = rx.recv() {
                    let result = encoder
                        .encode(&request.frame, request.segment_start)
                        .and_then(|encoded| {
                            if request.segment_start && !encoded.keyframe {
                                bail!(
                                    "H.264 encoder did not produce an IDR at the segment boundary"
                                );
                            }
                            Ok(encoded)
                        });
                    // A caller that went away simply drops the result.
                    let _ = request.reply.send(result);
                }
            })
            .context("spawning encoder thread")?;
        let backend_name = ready_rx
            .recv()
            .context("encoder thread stopped before reporting readiness")??;
        info!(backend = backend_name, "H.264 encoder ready");
        Ok(Self {
            requests,
            thread: Some(thread),
        })
    }

    /// Encodes one frame, awaiting the dedicated thread rather than blocking.
    async fn encode(
        &self,
        frame: EncoderInputFrame,
        segment_start: bool,
    ) -> Result<encoder::EncodedH264Frame> {
        let (reply, response) = tokio::sync::oneshot::channel();
        self.requests
            .send(EncodeRequest {
                frame,
                segment_start,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("encoder thread stopped"))?;
        response
            .await
            .context("encoder thread dropped the request")?
    }
}

impl Drop for EncoderActor {
    fn drop(&mut self) {
        // Closing the request channel ends the loop; join so the encoder is
        // fully torn down before the capture it borrows from goes away.
        let (dead, _) = std::sync::mpsc::channel();
        let _ = std::mem::replace(&mut self.requests, dead);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Everything the encoder thread needs to build its encoder.
struct EncoderConfig {
    mode: EncoderMode,
    vaapi_device: PathBuf,
    openh264_library: Option<PathBuf>,
    width: u32,
    height: u32,
    fps: f64,
    bitrate: u32,
    segment_frames: u16,
}

fn fit_even_dimensions(width: u32, height: u32, max_width: u32, max_height: u32) -> (u32, u32) {
    let max_width = max_width.max(2);
    let max_height = max_height.max(2);
    let scale =
        (max_width as f64 / width.max(1) as f64).min(max_height as f64 / height.max(1) as f64);
    let scale = scale.min(1.0);
    let width = ((width.max(1) as f64 * scale).floor() as u32)
        .max(2)
        .min(max_width)
        & !1;
    let height = ((height.max(1) as f64 * scale).floor() as u32)
        .max(2)
        .min(max_height)
        & !1;
    (width.max(2), height.max(2))
}

fn cursor_to_event(
    cursor: CursorMessage,
    timestamp: u64,
    output_width: u32,
    output_height: u32,
    bitmap_state: &mut CursorBitmapState,
) -> Result<NativeCursorEvent> {
    let source_width = cursor.source_width.max(1);
    let source_height = cursor.source_height.max(1);
    let x_micropixels =
        scaled_cursor_coordinate(cursor.x, source_width, output_width, cursor.visible);
    let y_micropixels =
        scaled_cursor_coordinate(cursor.y, source_height, output_height, cursor.visible);
    let (bitmap_id, bitmap) = match cursor.bitmap {
        Some(bitmap) if bitmap_state.last.as_ref() == Some(&bitmap) => {
            let refresh_due = bitmap_state
                .last_sent_timestamp
                .is_none_or(|last| timestamp.saturating_sub(last) >= CURSOR_BITMAP_REFRESH_TICKS);
            if refresh_due {
                bitmap_state.last_sent_timestamp = Some(timestamp);
                (bitmap_state.current_id, Some(cursor_bitmap(&bitmap)?))
            } else {
                (bitmap_state.current_id, None)
            }
        }
        Some(bitmap) => {
            bitmap_state.current_id = bitmap_state.current_id.wrapping_add(1).max(1);
            bitmap_state.last = Some(Arc::clone(&bitmap));
            bitmap_state.last_sent_timestamp = Some(timestamp);
            (bitmap_state.current_id, Some(cursor_bitmap(&bitmap)?))
        }
        None => (bitmap_state.current_id, None),
    };
    Ok(NativeCursorEvent {
        timestamp,
        x_micropixels,
        y_micropixels,
        visible: cursor.visible,
        bitmap_id,
        bitmap,
    })
}

fn scaled_cursor_coordinate(
    value: f32,
    source_extent: u32,
    output_extent: u32,
    visible: bool,
) -> i64 {
    if !visible || !value.is_finite() || output_extent == 0 {
        return 0;
    }
    let scaled = f64::from(value) * f64::from(output_extent) / f64::from(source_extent.max(1));
    (scaled.clamp(0.0, f64::from(output_extent)) * 1_000_000.0).round() as i64
}

fn cursor_bitmap(bitmap: &CursorBitmap) -> Result<NativeCursorBitmap> {
    let expected_len = usize::try_from(bitmap.width)
        .ok()
        .and_then(|width| {
            usize::try_from(bitmap.height)
                .ok()
                .and_then(|height| width.checked_mul(height))
        })
        .and_then(|pixels| pixels.checked_mul(4))
        .context("PipeWire cursor bitmap dimensions overflow")?;
    if bitmap.rgba.len() != expected_len {
        bail!("PipeWire cursor bitmap dimensions do not match its RGBA payload");
    }
    Ok(NativeCursorBitmap {
        width: bitmap.width,
        height: bitmap.height,
        hotspot_x: bitmap.hotspot_x,
        hotspot_y: bitmap.hotspot_y,
        rgba: bitmap.rgba.to_vec(),
    })
}

#[derive(Default)]
struct CursorBitmapState {
    current_id: u64,
    last: Option<Arc<CursorBitmap>>,
    last_sent_timestamp: Option<u64>,
}

impl CursorBitmapState {
    /// Makes the next cursor event carry the image again; used when a key group starts.
    fn resend_image(&mut self) {
        self.last_sent_timestamp = None;
    }
}

fn is_fatal_publisher_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        let message = cause.to_string();
        message.contains("non-mappable DMA-BUF")
            || message.contains("GPU import/readback is required")
            || message.contains("requires GPU readback")
            || message.contains("GPU readback failed")
            || message.contains("CPU-readable PipeWire buffers")
            || message.contains("no more input formats")
            || message.contains("error alloc buffers: Invalid argument")
            || message.contains("OpenH264")
            || message.contains("openh264")
            || message.contains("VA-API H.264")
            || message.contains("required VA-API")
            || message.contains("encoder dimensions changed")
            || message.contains("requires non-zero, even dimensions")
            || message.contains("requested portal cursor mode Metadata is not available")
            || message
                .contains("does not include SPA_META_Cursor while --require-cursor-metadata is set")
    })
}

fn resolve_client_identity(args: &Args) -> Result<ClientIdentity> {
    let config_source = if args.no_config {
        ConfigSource::Defaults
    } else {
        config_path::resolve(args.config.clone(), "client.toml")
    };
    let config = load_client_config_from(&config_source)?;
    let client_id = non_empty_trimmed(
        "client_id",
        args.client_id
            .clone()
            .or(config.client_id)
            .unwrap_or_else(hostname),
    )?;
    let ingest_server_key = args
        .ingest_server_key
        .clone()
        .or(config.ingest_server_key)
        .map(|key| glacialcast_protocol::decode_noise_public_key(&key))
        .transpose()
        .context("ingest_server_key must be URL-safe base64 for a 32-byte Noise public key")?;
    let display_name = non_empty_trimmed(
        "display_name",
        args.display_name
            .clone()
            .or(config.display_name)
            .unwrap_or_else(|| "GlacialCast publisher".to_string()),
    )?;

    Ok(ClientIdentity {
        client_id,
        ingest_server_key,
        display_name,
        config_path: config_source.path().map(std::path::Path::to_path_buf),
        all_monitors: config.all_monitors.unwrap_or(false),
    })
}
fn client_state_dir() -> PathBuf {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .map(|home| home.join(".local").join("state"))
        })
        .unwrap_or_else(std::env::temp_dir);
    base.join("glacialcast")
}

fn default_log_file(client_id: &str) -> PathBuf {
    let component = sanitize_socket_component(client_id);
    let component = if component.is_empty() {
        "client".to_string()
    } else {
        component
    };
    client_state_dir().join(format!("client-{component}.log"))
}

fn non_empty_trimmed(field: &str, value: String) -> Result<String> {
    let value = value.trim().to_string();
    if value.is_empty() {
        bail!("{field} must not be empty");
    }
    Ok(value)
}

/// Loads the configuration named by `source`.
///
/// A file the operator named must exist. Falling back to defaults there would
/// publish with a generated client id and no ingest token because of a typo in
/// a unit file, which looks like a working service until nobody can find the
/// stream.
fn load_client_config_from(source: &ConfigSource) -> Result<ClientConfig> {
    let Some(path) = source.path() else {
        return Ok(ClientConfig::default());
    };
    if source.must_exist() && !path.exists() {
        bail!(
            "client config {} does not exist.\nSearched when none is given: {}",
            path.display(),
            config_path::search_paths("client.toml")
                .iter()
                .map(|candidate| candidate.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    load_client_config(&path.to_path_buf())
}

fn load_client_config(path: &PathBuf) -> Result<ClientConfig> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ClientConfig::default());
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting client config {}", path.display()));
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .with_context(|| format!("opening client config {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        bail!(
            "client config {} must be a private regular file with mode 0600",
            path.display()
        );
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)
        .with_context(|| format!("reading client config {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("parsing client config {}", path.display()))
}

fn parse_update_rate(value: &str) -> std::result::Result<f64, String> {
    let fps = value
        .trim()
        .parse::<f64>()
        .map_err(|_| format!("invalid update rate {value:?}"))?;
    if !(0.5..=15.0).contains(&fps) {
        return Err("update rate must be between 0.5 and 15 updates per second".to_string());
    }
    Ok(fps)
}

fn parse_idle_heartbeat_seconds(value: &str) -> std::result::Result<f64, String> {
    let seconds = value
        .trim()
        .parse::<f64>()
        .map_err(|_| format!("invalid idle heartbeat {value:?}"))?;
    if !seconds.is_finite() || !(0.2..=300.0).contains(&seconds) {
        return Err("idle heartbeat must be between 0.2 and 300 seconds".to_string());
    }
    Ok(seconds)
}

struct PipewireThreadStop {
    mainloop_ptr: Arc<Mutex<Option<usize>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl PipewireThreadStop {
    fn stop(&mut self) {
        let mut mainloop_ptr = self
            .mainloop_ptr
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(ptr) = mainloop_ptr.take() {
            // SAFETY: the PipeWire thread clears this slot while holding the
            // same mutex before it drops the main loop. Holding the lock here
            // therefore keeps `ptr` alive for the duration of the call.
            unsafe {
                pw::sys::pw_main_loop_quit(ptr as *mut _);
            }
        }
        drop(mainloop_ptr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct PublishedPipewireMainloop {
    slot: Arc<Mutex<Option<usize>>>,
}

impl PublishedPipewireMainloop {
    fn new(slot: Arc<Mutex<Option<usize>>>, ptr: usize) -> Self {
        *slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(ptr);
        Self { slot }
    }
}

impl Drop for PublishedPipewireMainloop {
    fn drop(&mut self) {
        *self
            .slot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    }
}

impl Drop for PipewireThreadStop {
    fn drop(&mut self) {
        self.stop();
    }
}

#[async_trait]
trait Capture: Send {
    async fn source(&mut self) -> Result<CaptureSource>;
    async fn capture_rgb(
        &mut self,
        max_width: u32,
        max_height: u32,
    ) -> Result<ImageBuffer<Rgb<u8>, Vec<u8>>>;
    async fn capture_frame(&mut self, max_width: u32, max_height: u32) -> Result<CapturedFrame> {
        Ok(CapturedFrame {
            frame: EncoderInputFrame::Rgb(self.capture_rgb(max_width, max_height).await?),
        })
    }
    async fn cursor(&mut self, seq: u64) -> Result<Option<CursorMessage>>;
}

struct CapturedFrame {
    frame: EncoderInputFrame,
}

struct TestPatternCapture {
    width: u32,
    height: u32,
    tick: u32,
    mode: TestPatternMode,
}

impl TestPatternCapture {
    fn new(width: u32, height: u32, mode: TestPatternMode) -> Self {
        Self {
            width,
            height,
            tick: 0,
            mode,
        }
    }

    fn next_rgb(&mut self) -> ImageBuffer<Rgb<u8>, Vec<u8>> {
        self.tick = self.tick.wrapping_add(1);
        let mut image = ImageBuffer::<Rgb<u8>, Vec<u8>>::new(self.width, self.height);
        for (x, y, pixel) in image.enumerate_pixels_mut() {
            *pixel = test_pattern_pixel(self.mode, self.tick, x, y);
        }
        image
    }
}

#[async_trait]
impl Capture for TestPatternCapture {
    async fn source(&mut self) -> Result<CaptureSource> {
        Ok(CaptureSource {
            backend: "test-pattern".to_string(),
        })
    }

    async fn capture_rgb(
        &mut self,
        max_width: u32,
        max_height: u32,
    ) -> Result<ImageBuffer<Rgb<u8>, Vec<u8>>> {
        Ok(resize_rgb_image_to_fit(
            self.next_rgb(),
            max_width,
            max_height,
        ))
    }

    async fn capture_frame(&mut self, max_width: u32, max_height: u32) -> Result<CapturedFrame> {
        let image = resize_rgb_image_to_fit(self.next_rgb(), max_width, max_height);
        Ok(CapturedFrame {
            frame: EncoderInputFrame::Rgb(image),
        })
    }

    async fn cursor(&mut self, seq: u64) -> Result<Option<CursorMessage>> {
        let t = seq as f32 / 30.0;
        Ok(Some(CursorMessage {
            x: ((t.sin() + 1.0) * 0.5) * self.width as f32,
            y: ((t.cos() + 1.0) * 0.5) * self.height as f32,
            visible: test_pattern_cursor_visible(seq),
            source_width: self.width,
            source_height: self.height,
            bitmap: None,
        }))
    }
}

fn test_pattern_pixel(mode: TestPatternMode, tick: u32, x: u32, y: u32) -> Rgb<u8> {
    match mode {
        TestPatternMode::Static => Rgb([
            (x % 251) as u8,
            (y % 241) as u8,
            (((x / 8) + (y / 8)) % 239) as u8,
        ]),
        TestPatternMode::Typing => {
            let typed = (tick / 4).saturating_mul(24);
            if (64..88).contains(&y) && (64..64u32.saturating_add(typed)).contains(&x) {
                Rgb([235, 235, 225])
            } else {
                Rgb([24, 28, 34])
            }
        }
        TestPatternMode::Scroll => {
            let shifted_y = y.wrapping_add(tick.saturating_mul(12));
            let band = (shifted_y / 48) % 4;
            Rgb([
                (40 + band * 35) as u8,
                ((x / 8 + band * 17) % 255) as u8,
                (90 + band * 25) as u8,
            ])
        }
        TestPatternMode::Motion => Rgb([
            ((x + tick * 17) % 255) as u8,
            ((y + tick * 29) % 255) as u8,
            (((x / 8) + (y / 8) + tick * 11) % 255) as u8,
        ]),
    }
}

fn test_pattern_cursor_visible(sequence: u64) -> bool {
    sequence % 30 < 20
}

struct WaylandPipewireCapture {
    /// A session already granted before this capture started, used by the
    /// portal path where one dialog approves every selected output.
    opened: Option<ScreenCastCapture>,
    fps: f64,
    cursor_hz: u64,
    /// Longest an unchanged picture is held before it is encoded again.
    idle_heartbeat: Duration,
    /// Frame size the encoder wants, so the readback can shrink on the GPU
    /// rather than moving full-size pixels the CPU is about to discard.
    target_width: u32,
    target_height: u32,
    portal_source: PortalSourceMode,
    screencast_backend: ScreenCastBackend,
    monitor_name: Option<String>,
    portal_cursor: PortalCursorMode,
    require_cursor_metadata: bool,
    prefer_dmabuf: bool,
    gpu_device: PathBuf,
    inner: Option<NativePipewireCapture>,
}

impl WaylandPipewireCapture {
    fn new(args: &Args, target: PublishTarget) -> Self {
        Self {
            opened: target.opened,
            fps: args.fps,
            cursor_hz: args.cursor_hz,
            idle_heartbeat: Duration::from_secs_f64(args.idle_heartbeat_seconds),
            portal_source: args.portal_source,
            screencast_backend: target.backend,
            monitor_name: target.connector,
            portal_cursor: args.portal_cursor,
            require_cursor_metadata: args.require_cursor_metadata,
            target_width: args.max_frame_width,
            target_height: args.max_frame_height,
            prefer_dmabuf: args.capture == CaptureMode::Wayland
                && should_capture_dmabuf(args.encoder, &args.vaapi_device),
            gpu_device: args.vaapi_device.clone(),
            inner: None,
        }
    }

    async fn ensure_started(&mut self) -> Result<&mut NativePipewireCapture> {
        if self.inner.is_none() {
            // A grant opened before the publisher threads started is consumed
            // once. Reconnecting after that reopens through the normal path,
            // which is also what re-prompts if the portal grant has lapsed.
            self.inner = Some(
                NativePipewireCapture::start(
                    NativePipewireCaptureConfig {
                        fps: self.fps,
                        cursor_hz: self.cursor_hz,
                        idle_heartbeat: self.idle_heartbeat,
                        target_width: self.target_width,
                        target_height: self.target_height,
                        portal_source: self.portal_source,
                        screencast_backend: self.screencast_backend,
                        monitor_name: self.monitor_name.as_deref(),
                        portal_cursor: self.portal_cursor,
                        require_cursor_metadata: self.require_cursor_metadata,
                        prefer_dmabuf: self.prefer_dmabuf,
                        gpu_device: &self.gpu_device,
                    },
                    self.opened.take(),
                )
                .await?,
            );
        }
        Ok(self.inner.as_mut().expect("capture initialized"))
    }
}

#[async_trait]
impl Capture for WaylandPipewireCapture {
    async fn source(&mut self) -> Result<CaptureSource> {
        Ok(self.ensure_started().await?.source.clone())
    }

    async fn capture_rgb(
        &mut self,
        max_width: u32,
        max_height: u32,
    ) -> Result<ImageBuffer<Rgb<u8>, Vec<u8>>> {
        let capture = self.ensure_started().await?;
        match capture.next_rgb(max_width, max_height).await {
            Ok(image) => Ok(image),
            Err(err) => {
                self.inner = None;
                Err(err)
            }
        }
    }

    async fn capture_frame(&mut self, max_width: u32, max_height: u32) -> Result<CapturedFrame> {
        let capture = self.ensure_started().await?;
        match capture.next_encoded_frame(max_width, max_height).await {
            Ok(frame) => Ok(frame),
            Err(err) => {
                self.inner = None;
                Err(err)
            }
        }
    }

    async fn cursor(&mut self, _seq: u64) -> Result<Option<CursorMessage>> {
        Ok(self
            .ensure_started()
            .await?
            .next_cursor_sample()
            .map(|sample| sample.to_message()))
    }
}

struct NativePipewireCapture {
    source: CaptureSource,
    latest: NativePipewireFrames,
    cursor_latest: watch::Receiver<Option<PipewireCursorSample>>,
    pipewire_error: Arc<Mutex<Option<String>>>,
    last_encoded_serial: u64,
    idle_heartbeat: Duration,
    last_cursor_serial: u64,
    _screencast_session: ScreenCastSession,
    _pipewire_thread: PipewireThreadStop,
}

enum NativePipewireFrames {
    Cpu(watch::Receiver<Option<RawFrame>>),
    DmaBuf(watch::Receiver<Option<PipewireVideoFrame>>),
}

struct NativePipewireCaptureConfig<'a> {
    fps: f64,
    cursor_hz: u64,
    /// Longest an unchanged picture is held before it is encoded again.
    idle_heartbeat: Duration,
    /// Frame size the encoder wants, so the readback can shrink on the GPU
    /// rather than moving full-size pixels the CPU is about to discard.
    target_width: u32,
    target_height: u32,
    portal_source: PortalSourceMode,
    screencast_backend: ScreenCastBackend,
    monitor_name: Option<&'a str>,
    portal_cursor: PortalCursorMode,
    require_cursor_metadata: bool,
    prefer_dmabuf: bool,
    gpu_device: &'a std::path::Path,
}

impl NativePipewireCapture {
    async fn start(
        config: NativePipewireCaptureConfig<'_>,
        opened: Option<ScreenCastCapture>,
    ) -> Result<Self> {
        let NativePipewireCaptureConfig {
            fps,
            cursor_hz,
            idle_heartbeat,
            target_width,
            target_height,
            portal_source,
            screencast_backend,
            monitor_name,
            portal_cursor,
            require_cursor_metadata,
            prefer_dmabuf,
            gpu_device,
        } = config;
        let capture = match opened {
            Some(capture) => capture,
            None => {
                open_screencast_capture(
                    screencast_backend,
                    portal_source,
                    monitor_name,
                    portal_cursor,
                )
                .await?
            }
        };
        let (cursor_tx, cursor_rx) = watch::channel(None);
        let pipewire_error = Arc::new(Mutex::new(None));
        let thread_stop = Arc::new(Mutex::new(None));
        let thread_config = PipewireThreadConfig {
            node_id: capture.node_id,
            width: capture.width,
            height: capture.height,
            target_width,
            target_height,
            remote: capture.remote,
            fps,
            cursor_hz,
            require_cursor_metadata,
            gpu_device: gpu_device.to_path_buf(),
            pipewire_error: pipewire_error.clone(),
            mainloop_ptr_out: thread_stop.clone(),
        };
        let (latest, pipewire_thread) = if prefer_dmabuf {
            let (tx, rx) = watch::channel(None);
            let thread = start_pipewire_video_thread(thread_config, tx, cursor_tx)?;
            (NativePipewireFrames::DmaBuf(rx), thread)
        } else {
            let (tx, rx) = watch::channel(None);
            let thread = start_pipewire_thread(thread_config, tx, cursor_tx)?;
            (NativePipewireFrames::Cpu(rx), thread)
        };

        info!(
            node_id = capture.node_id,
            width = capture.width,
            height = capture.height,
            requested_backend = ?screencast_backend,
            backend = ?capture.backend,
            dmabuf = prefer_dmabuf,
            "Wayland/PipeWire native capture started"
        );

        Ok(Self {
            source: CaptureSource {
                backend: match capture.backend {
                    ScreenCastBackend::Mutter => "mutter-screencast+pipewire-rs",
                    ScreenCastBackend::Auto | ScreenCastBackend::Portal => {
                        "xdg-desktop-portal+pipewire-rs"
                    }
                }
                .to_string(),
            },
            latest,
            cursor_latest: cursor_rx,
            pipewire_error,
            last_encoded_serial: 0,
            idle_heartbeat,
            last_cursor_serial: 0,
            _screencast_session: capture.session,
            _pipewire_thread: pipewire_thread,
        })
    }

    fn next_cursor_sample(&mut self) -> Option<PipewireCursorSample> {
        let sample = self.cursor_latest.borrow().clone()?;
        if sample.serial == self.last_cursor_serial {
            return None;
        }
        self.last_cursor_serial = sample.serial;
        Some(sample)
    }

    async fn next_rgb(
        &mut self,
        max_width: u32,
        max_height: u32,
    ) -> Result<ImageBuffer<Rgb<u8>, Vec<u8>>> {
        let frame = self.next_frame().await?;
        // Unpacking and scaling a full-resolution frame is tens of
        // milliseconds of pure CPU. The cursor now samples on its own task, so
        // getting this off the runtime thread is what lets that task actually
        // be scheduled while a video frame is being prepared.
        tokio::task::spawn_blocking(move || {
            Ok(resize_rgb_image_to_fit(
                raw_frame_to_rgb_image(&frame)?,
                max_width,
                max_height,
            ))
        })
        .await
        .context("frame conversion task panicked")?
    }

    async fn next_frame(&mut self) -> Result<RawFrame> {
        let NativePipewireFrames::Cpu(latest) = &mut self.latest else {
            bail!("CPU image capture was requested from a DMA-BUF PipeWire stream");
        };
        let frame = next_raw_frame(
            latest,
            &mut self.cursor_latest,
            self.last_cursor_serial,
            &self.pipewire_error,
            self.last_encoded_serial,
            self.idle_heartbeat,
        )
        .await?;
        self.last_encoded_serial = frame.serial;
        Ok(frame)
    }

    async fn next_encoded_frame(
        &mut self,
        max_width: u32,
        max_height: u32,
    ) -> Result<CapturedFrame> {
        if matches!(&self.latest, NativePipewireFrames::Cpu(_)) {
            let frame = self.next_frame().await?;
            return Ok(CapturedFrame {
                frame: EncoderInputFrame::Rgb(resize_rgb_image_to_fit(
                    raw_frame_to_rgb_image(&frame)?,
                    max_width,
                    max_height,
                )),
            });
        }
        let NativePipewireFrames::DmaBuf(latest) = &mut self.latest else {
            unreachable!("PipeWire frame source was checked above");
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(err) = self
                .pipewire_error
                .lock()
                .expect("PipeWire error mutex poisoned")
                .clone()
            {
                bail!("PipeWire stream failed: {err}");
            }
            if let Some(frame) = latest.borrow().clone()
                && frame.serial() != self.last_encoded_serial
            {
                self.last_encoded_serial = frame.serial();
                return match frame {
                    PipewireVideoFrame::Cpu(frame) => Ok(CapturedFrame {
                        frame: EncoderInputFrame::Rgb(resize_rgb_image_to_fit(
                            raw_frame_to_rgb_image(&frame)?,
                            max_width,
                            max_height,
                        )),
                    }),
                    PipewireVideoFrame::DmaBuf(frame) => {
                        let (output_width, output_height) =
                            fit_even_dimensions(frame.width, frame.height, max_width, max_height);
                        Ok(CapturedFrame {
                            frame: EncoderInputFrame::DmaBuf(DmaBufInputFrame {
                                fd: Arc::clone(&frame.fd),
                                release: frame.release.clone(),
                                offset: frame.offset,
                                size: frame.size,
                                stride: usize::try_from(frame.stride)
                                    .context("PipeWire DMA-BUF stride is negative")?,
                                drm_format: frame.drm_format,
                                modifier: frame.modifier,
                                source_width: frame.width,
                                source_height: frame.height,
                                output_width,
                                output_height,
                            }),
                        })
                    }
                };
            }
            if Instant::now() >= deadline {
                bail!("timed out waiting for a PipeWire frame from portal stream");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let _ = timeout(remaining, latest.changed()).await;
        }
    }
}

/// Longest wait for a stream's first frame before the capture is treated as failed.
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_secs(10);

/// Waits for the next frame to encode: a new one, or the held one again once `heartbeat` passes
/// without a new buffer or the cursor has a sample newer than `last_cursor_serial`.
///
/// A compositor that sends buffers only on damage is silent while the screen is unchanged.
/// Encoding the held picture again keeps the stream alive, and gives a cursor moving over an
/// unchanged screen a frame to be published with. Only a stream that never produced a frame,
/// reported an error, or lost its capture thread fails.
async fn next_raw_frame(
    latest: &mut watch::Receiver<Option<RawFrame>>,
    cursor: &mut watch::Receiver<Option<PipewireCursorSample>>,
    last_cursor_serial: u64,
    pipewire_error: &Mutex<Option<String>>,
    last_encoded_serial: u64,
    heartbeat: Duration,
) -> Result<RawFrame> {
    let started = tokio::time::Instant::now();
    loop {
        if let Some(error) = pipewire_error
            .lock()
            .expect("PipeWire error mutex poisoned")
            .clone()
        {
            bail!("PipeWire stream failed: {error}");
        }
        let waited = started.elapsed();
        let cursor_moved = cursor
            .borrow_and_update()
            .as_ref()
            .is_some_and(|sample| sample.serial != last_cursor_serial);
        let wake_after = match latest.borrow_and_update().as_ref() {
            Some(frame)
                if frame.serial != last_encoded_serial || waited >= heartbeat || cursor_moved =>
            {
                return Ok(frame.clone());
            }
            Some(_) => heartbeat,
            None if waited >= FIRST_FRAME_TIMEOUT => {
                bail!("timed out waiting for a PipeWire frame from portal stream");
            }
            None => FIRST_FRAME_TIMEOUT,
        };
        tokio::select! {
            changed = timeout(wake_after.saturating_sub(waited), latest.changed()) => {
                if let Ok(Err(_)) = changed {
                    bail!("PipeWire capture thread stopped");
                }
            }
            Ok(()) = cursor.changed() => {}
        }
    }
}

#[derive(Clone)]
struct RawFrame {
    serial: u64,
    width: u32,
    height: u32,
    stride: usize,
    format: RawFrameFormat,
    data: Vec<u8>,
}

#[derive(Clone)]
struct PipewireCursorSample {
    serial: u64,
    x: f32,
    y: f32,
    visible: bool,
    source_width: u32,
    source_height: u32,
    bitmap: Option<Arc<CursorBitmap>>,
}

impl PipewireCursorSample {
    fn to_message(&self) -> CursorMessage {
        CursorMessage {
            x: self.x,
            y: self.y,
            visible: self.visible,
            source_width: self.source_width,
            source_height: self.source_height,
            bitmap: self.bitmap.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PipewireCursorState {
    id: u32,
    x: i32,
    y: i32,
    bitmap: Option<Arc<CursorBitmap>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PipewireCursorUpdate {
    Unchanged,
    Hidden,
    Visible(PipewireCursorState),
}

struct DequeuedPipewireBuffer<'a> {
    stream: &'a pw::stream::Stream,
    buffer: *mut pw::sys::pw_buffer,
}

impl<'a> DequeuedPipewireBuffer<'a> {
    fn dequeue(stream: &'a pw::stream::Stream) -> Option<Self> {
        // SAFETY: this wrapper queues every non-null buffer exactly once in
        // `Drop`, unless ownership is explicitly transferred by `defer_queue`.
        let buffer = unsafe { stream.dequeue_raw_buffer() };
        (!buffer.is_null()).then_some(Self { stream, buffer })
    }

    fn spa_buffer_ptr(&self) -> *mut spa::sys::spa_buffer {
        // SAFETY: `self.buffer` is a non-null dequeued PipeWire buffer that
        // remains owned by this guard; PipeWire owns its nested SPA buffer.
        unsafe {
            self.buffer
                .as_ref()
                .and_then(|buffer| buffer.buffer.as_mut())
        }
        .map_or(ptr::null_mut(), |buffer| buffer as *mut _)
    }

    fn datas_mut(&mut self) -> &mut [spa::buffer::Data] {
        let buffer = self.spa_buffer_ptr();
        if buffer.is_null() {
            return &mut [];
        }
        // SAFETY: the SPA buffer remains exclusively dequeued through
        // `&mut self`; PipeWire supplies `n_datas` elements at `datas`.
        unsafe {
            if (*buffer).n_datas == 0 || (*buffer).datas.is_null() {
                &mut []
            } else {
                std::slice::from_raw_parts_mut(
                    (*buffer).datas as *mut spa::buffer::Data,
                    (*buffer).n_datas as usize,
                )
            }
        }
    }

    fn defer_queue(self) -> *mut pw::sys::pw_buffer {
        let buffer = self.buffer;
        std::mem::forget(self);
        buffer
    }
}

impl Drop for DequeuedPipewireBuffer<'_> {
    fn drop(&mut self) {
        // SAFETY: `buffer` came from this stream and has not been queued or
        // transferred, because `defer_queue` forgets the guard.
        unsafe {
            self.stream.queue_raw_buffer(self.buffer);
        }
    }
}

fn maybe_emit_pipewire_cursor(
    user_data: &mut PipewireUserData,
    buffer: *const spa::sys::spa_buffer,
    source_width: u32,
    source_height: u32,
) -> bool {
    let _ = log_pipewire_buffer_metas_once(buffer, &mut user_data.cursor_meta_logged, "PipeWire");
    match pipewire_cursor_metadata_gate(
        buffer,
        user_data.require_cursor_metadata,
        &mut user_data.cursor_meta_verified,
        &mut user_data.cursor_meta_missing_since,
        Instant::now(),
    ) {
        PipewireCursorMetadataGate::Ready => {}
        PipewireCursorMetadataGate::Pending => return false,
        PipewireCursorMetadataGate::Fatal => {
            record_pipewire_error(
                user_data,
                "PipeWire buffer does not include SPA_META_Cursor while --require-cursor-metadata is set"
                    .to_string(),
            );
            return false;
        }
    }
    let sample = pipewire_cursor_sample(
        buffer,
        source_width,
        source_height,
        &mut user_data.cursor_serial,
        &mut user_data.last_cursor_state,
    );
    let changed = sample.is_some();
    if let Some(sample) = sample {
        let _ = user_data.cursor_latest.send(Some(sample));
    }
    report_capture_rate(&mut user_data.rate_meter, changed, "PipeWire");
    true
}

/// Emits the periodic capture-rate line for one delivered buffer.
fn report_capture_rate(meter: &mut CaptureRateMeter, cursor_changed: bool, label: &str) {
    if let Some(rates) = meter.record(Instant::now(), cursor_changed) {
        debug!(
            label,
            buffer_hz = format!("{:.1}", rates.buffer_hz),
            cursor_hz = format!("{:.1}", rates.cursor_hz),
            max_cursor_gap_ms = rates.max_cursor_gap.as_millis(),
            "compositor capture rate"
        );
    }
}

fn maybe_emit_pipewire_video_cursor(
    user_data: &mut PipewireVideoUserData,
    buffer: *const spa::sys::spa_buffer,
    source_width: u32,
    source_height: u32,
) -> bool {
    let _ =
        log_pipewire_buffer_metas_once(buffer, &mut user_data.cursor_meta_logged, "PipeWire video");
    match pipewire_cursor_metadata_gate(
        buffer,
        user_data.require_cursor_metadata,
        &mut user_data.cursor_meta_verified,
        &mut user_data.cursor_meta_missing_since,
        Instant::now(),
    ) {
        PipewireCursorMetadataGate::Ready => {}
        PipewireCursorMetadataGate::Pending => return false,
        PipewireCursorMetadataGate::Fatal => {
            record_pipewire_video_error(
                user_data,
                "PipeWire video buffer does not include SPA_META_Cursor while --require-cursor-metadata is set"
                    .to_string(),
            );
            return false;
        }
    }
    let sample = pipewire_cursor_sample(
        buffer,
        source_width,
        source_height,
        &mut user_data.cursor_serial,
        &mut user_data.last_cursor_state,
    );
    let changed = sample.is_some();
    if let Some(sample) = sample {
        let _ = user_data.cursor_latest.send(Some(sample));
    }
    report_capture_rate(&mut user_data.rate_meter, changed, "PipeWire video");
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PipewireCursorMetadataGate {
    Ready,
    Pending,
    Fatal,
}

fn pipewire_cursor_metadata_gate(
    buffer: *const spa::sys::spa_buffer,
    required: bool,
    verified: &mut bool,
    missing_since: &mut Option<Instant>,
    now: Instant,
) -> PipewireCursorMetadataGate {
    if !required {
        return PipewireCursorMetadataGate::Ready;
    }
    if pipewire_buffer_has_cursor_meta(buffer) {
        *verified = true;
        *missing_since = None;
        return PipewireCursorMetadataGate::Ready;
    }
    let first_missing = *missing_since.get_or_insert(now);
    if now.duration_since(first_missing) >= PIPEWIRE_CURSOR_METADATA_GRACE {
        PipewireCursorMetadataGate::Fatal
    } else {
        PipewireCursorMetadataGate::Pending
    }
}

fn pipewire_cursor_sample(
    buffer: *const spa::sys::spa_buffer,
    source_width: u32,
    source_height: u32,
    cursor_serial: &mut u64,
    last_cursor_state: &mut Option<PipewireCursorState>,
) -> Option<PipewireCursorSample> {
    match pipewire_cursor_update(buffer) {
        PipewireCursorUpdate::Unchanged => None,
        PipewireCursorUpdate::Hidden => {
            let previous = last_cursor_state.take()?;
            *cursor_serial = cursor_serial.wrapping_add(1).max(1);
            Some(PipewireCursorSample {
                serial: *cursor_serial,
                x: clamped_cursor_position(previous.x, source_width),
                y: clamped_cursor_position(previous.y, source_height),
                visible: false,
                source_width,
                source_height,
                bitmap: None,
            })
        }
        PipewireCursorUpdate::Visible(mut state) => {
            if state.bitmap.is_none()
                && let Some(previous) = last_cursor_state.as_ref()
                && previous.id == state.id
            {
                state.bitmap = previous.bitmap.clone();
            }
            if last_cursor_state
                .as_ref()
                .is_some_and(|last| *last == state)
            {
                return None;
            }
            *cursor_serial = cursor_serial.wrapping_add(1).max(1);
            let sample = PipewireCursorSample {
                serial: *cursor_serial,
                x: clamped_cursor_position(state.x, source_width),
                y: clamped_cursor_position(state.y, source_height),
                visible: true,
                source_width,
                source_height,
                bitmap: state.bitmap.clone(),
            };
            *last_cursor_state = Some(state);
            Some(sample)
        }
    }
}

fn clamped_cursor_position(position: i32, extent: u32) -> f32 {
    position.clamp(0, extent.min(i32::MAX as u32) as i32) as f32
}

fn pipewire_cursor_update(buffer: *const spa::sys::spa_buffer) -> PipewireCursorUpdate {
    if buffer.is_null() {
        return PipewireCursorUpdate::Unchanged;
    }
    // SAFETY: PipeWire owns `buffer` for the duration of the process callback.
    // Null pointers, counts, metadata sizes, and cursor data are checked before
    // each dereference or slice construction.
    unsafe {
        if (*buffer).n_metas == 0 || (*buffer).metas.is_null() {
            return PipewireCursorUpdate::Unchanged;
        }
        let metas = std::slice::from_raw_parts((*buffer).metas, (*buffer).n_metas as usize);
        for meta in metas {
            if meta.type_ != spa::sys::SPA_META_Cursor
                || meta.data.is_null()
                || meta.size < std::mem::size_of::<spa::sys::spa_meta_cursor>() as u32
            {
                continue;
            }
            let cursor = &*(meta.data as *const spa::sys::spa_meta_cursor);
            if cursor.id == 0 {
                return PipewireCursorUpdate::Hidden;
            }
            return PipewireCursorUpdate::Visible(PipewireCursorState {
                id: cursor.id,
                x: cursor.position.x,
                y: cursor.position.y,
                bitmap: pipewire_cursor_bitmap(meta, cursor),
            });
        }
    }
    PipewireCursorUpdate::Unchanged
}

fn pipewire_cursor_bitmap(
    meta: &spa::sys::spa_meta,
    cursor: &spa::sys::spa_meta_cursor,
) -> Option<Arc<CursorBitmap>> {
    let cursor_meta_size = std::mem::size_of::<spa::sys::spa_meta_cursor>();
    let bitmap_meta_size = std::mem::size_of::<spa::sys::spa_meta_bitmap>();
    let meta_size = meta.size as usize;
    let bitmap_offset = cursor.bitmap_offset as usize;
    if meta.data.is_null()
        || bitmap_offset < cursor_meta_size
        || bitmap_offset.checked_add(bitmap_meta_size)? > meta_size
        // The offset is written by the producing compositor, so it is no more
        // trusted than the sizes and strides checked around it. A reference
        // must be aligned as well as in bounds, and every other field here is
        // already treated as hostile; this one was not.
        || !bitmap_offset.is_multiple_of(std::mem::align_of::<spa::sys::spa_meta_bitmap>())
    {
        return None;
    }

    // SAFETY: `meta.data` is callback-owned PipeWire storage of `meta_size`
    // bytes, and PipeWire aligns it. The bitmap header and every strided pixel
    // row are checked to lie within that allocation, and `bitmap_offset` is
    // checked to be a multiple of the header's alignment, before a reference or
    // slice is formed.
    unsafe {
        let meta_base = meta.data.cast::<u8>();
        let bitmap = &*(meta_base
            .add(bitmap_offset)
            .cast::<spa::sys::spa_meta_bitmap>());
        let width = bitmap.size.width;
        let height = bitmap.size.height;
        if bitmap.format == spa::sys::SPA_VIDEO_FORMAT_UNKNOWN
            || width == 0
            || height == 0
            || width as usize > PIPEWIRE_CURSOR_MAX_BITMAP_SIDE
            || height as usize > PIPEWIRE_CURSOR_MAX_BITMAP_SIDE
            || bitmap.stride <= 0
            || bitmap.offset < bitmap_meta_size as u32
        {
            return None;
        }
        let width = width as usize;
        let height = height as usize;
        let stride = bitmap.stride as usize;
        let row_bytes = width.checked_mul(4)?;
        if stride < row_bytes {
            return None;
        }
        let data_start = bitmap_offset.checked_add(bitmap.offset as usize)?;
        let data_end = data_start.checked_add(stride.checked_mul(height.saturating_sub(1))?)?;
        let data_end = data_end.checked_add(row_bytes)?;
        if data_end > meta_size {
            return None;
        }
        let bytes = std::slice::from_raw_parts(meta_base.add(data_start), data_end - data_start);
        let mut rgba = Vec::with_capacity(width.checked_mul(height)?.checked_mul(4)?);
        for row in 0..height {
            let start = row.checked_mul(stride)?;
            let row_bytes = &bytes[start..start + row_bytes];
            for pixel in row_bytes.chunks_exact(4) {
                rgba.extend_from_slice(&cursor_pixel_as_rgba(bitmap.format, pixel)?);
            }
        }
        let hotspot_x = cursor.hotspot.x.clamp(0, width.saturating_sub(1) as i32);
        let hotspot_y = cursor.hotspot.y.clamp(0, height.saturating_sub(1) as i32);
        Some(Arc::new(CursorBitmap {
            width: width as u32,
            height: height as u32,
            hotspot_x,
            hotspot_y,
            rgba: rgba.into(),
        }))
    }
}

fn cursor_pixel_as_rgba(format: spa::sys::spa_video_format, pixel: &[u8]) -> Option<[u8; 4]> {
    let [first, second, third, fourth] = *pixel else {
        return None;
    };
    match format {
        x if x == spa::sys::SPA_VIDEO_FORMAT_RGBA => Some([first, second, third, fourth]),
        x if x == spa::sys::SPA_VIDEO_FORMAT_BGRA => Some([third, second, first, fourth]),
        x if x == spa::sys::SPA_VIDEO_FORMAT_ARGB => Some([second, third, fourth, first]),
        x if x == spa::sys::SPA_VIDEO_FORMAT_ABGR => Some([fourth, third, second, first]),
        x if x == spa::sys::SPA_VIDEO_FORMAT_RGBx => Some([first, second, third, 255]),
        x if x == spa::sys::SPA_VIDEO_FORMAT_BGRx => Some([third, second, first, 255]),
        x if x == spa::sys::SPA_VIDEO_FORMAT_xRGB => Some([second, third, fourth, 255]),
        x if x == spa::sys::SPA_VIDEO_FORMAT_xBGR => Some([fourth, third, second, 255]),
        _ => None,
    }
}

fn log_pipewire_buffer_metas_once(
    buffer: *const spa::sys::spa_buffer,
    logged: &mut bool,
    label: &str,
) -> Option<bool> {
    if *logged || buffer.is_null() {
        return None;
    }
    *logged = true;
    let summary = pipewire_buffer_meta_summary(buffer);
    let has_cursor_meta = pipewire_buffer_has_cursor_meta(buffer);
    if has_cursor_meta {
        debug!(%label, %summary, "inspected first PipeWire buffer metadata");
    } else {
        warn!(
            %label,
            %summary,
            "first PipeWire buffer does not include SPA_META_Cursor; separate cursor overlay is unavailable until cursor metadata appears"
        );
    }
    Some(has_cursor_meta)
}

fn pipewire_buffer_has_cursor_meta(buffer: *const spa::sys::spa_buffer) -> bool {
    if buffer.is_null() {
        return false;
    }
    // SAFETY: PipeWire owns `buffer` for the active callback; the metadata
    // pointer is checked before constructing its `n_metas`-element slice.
    unsafe {
        if (*buffer).n_metas == 0 || (*buffer).metas.is_null() {
            return false;
        }
        let metas = std::slice::from_raw_parts((*buffer).metas, (*buffer).n_metas as usize);
        metas.iter().any(|meta| {
            meta.type_ == spa::sys::SPA_META_Cursor
                && !meta.data.is_null()
                && meta.size >= std::mem::size_of::<spa::sys::spa_meta_cursor>() as u32
        })
    }
}

fn pipewire_buffer_meta_summary(buffer: *const spa::sys::spa_buffer) -> String {
    if buffer.is_null() {
        return "null buffer".to_string();
    }
    // SAFETY: PipeWire owns `buffer` for the active callback; the metadata
    // pointer is checked before constructing its `n_metas`-element slice.
    unsafe {
        if (*buffer).n_metas == 0 || (*buffer).metas.is_null() {
            return format!(
                "n_metas={} metas_null={}",
                (*buffer).n_metas,
                (*buffer).metas.is_null()
            );
        }
        let metas = std::slice::from_raw_parts((*buffer).metas, (*buffer).n_metas as usize);
        metas
            .iter()
            .map(|meta| {
                format!(
                    "{}({}) size={} data_null={}",
                    pipewire_meta_type_name(meta.type_),
                    meta.type_,
                    meta.size,
                    meta.data.is_null()
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn pipewire_meta_type_name(type_: u32) -> &'static str {
    match type_ {
        x if x == spa::sys::SPA_META_Header => "Header",
        x if x == spa::sys::SPA_META_VideoCrop => "VideoCrop",
        x if x == spa::sys::SPA_META_VideoDamage => "VideoDamage",
        x if x == spa::sys::SPA_META_Bitmap => "Bitmap",
        x if x == spa::sys::SPA_META_Cursor => "Cursor",
        x if x == spa::sys::SPA_META_Control => "Control",
        x if x == spa::sys::SPA_META_Busy => "Busy",
        _ => "Unknown",
    }
}

#[derive(Clone)]
enum PipewireVideoFrame {
    Cpu(RawFrame),
    DmaBuf(DmaBufFrame),
}

impl PipewireVideoFrame {
    fn serial(&self) -> u64 {
        match self {
            Self::Cpu(frame) => frame.serial,
            Self::DmaBuf(frame) => frame.serial,
        }
    }
}

#[derive(Clone)]
struct DmaBufFrame {
    serial: u64,
    width: u32,
    height: u32,
    fd: Arc<OwnedFd>,
    release: FrameRelease,
    offset: usize,
    size: usize,
    stride: i32,
    drm_format: u32,
    modifier: u64,
}

struct PipewireBufferLease {
    sender: pw::channel::Sender<usize>,
    buffer: usize,
    released: AtomicBool,
}

impl PipewireBufferLease {
    fn new(sender: pw::channel::Sender<usize>, buffer: *mut pw::sys::pw_buffer) -> Self {
        Self {
            sender,
            buffer: buffer as usize,
            released: AtomicBool::new(false),
        }
    }

    fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            let _ = self.sender.send(self.buffer);
        }
    }
}

impl Drop for PipewireBufferLease {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Clone, Copy, Debug)]
enum RawFrameFormat {
    Rgb,
    Rgba,
    Rgbx,
    Bgr,
    Bgra,
    Bgrx,
    Xrgb,
    Xbgr,
    Argb,
    Abgr,
    Yuy2,
    I420,
}

struct ScreenCastCapture {
    node_id: u32,
    width: u32,
    height: u32,
    /// The interface that actually opened the session, which differs from the
    /// requested value when the operator asked for automatic selection.
    backend: ScreenCastBackend,
    remote: PipewireRemote,
    session: ScreenCastSession,
}

enum PipewireRemote {
    PortalFd(OwnedFd),
    Default,
}

enum ScreenCastSession {
    /// A portal grant. One dialog can approve several outputs, so the session
    /// is shared by every capture taken from it and closes when the last one
    /// is dropped. The handle is held, never read: dropping it revokes the
    /// grant and tears down the PipeWire nodes.
    Portal(#[allow(dead_code)] Arc<PortalSession>),
    Mutter {
        _connection: Connection,
        _session_handle: OwnedObjectPath,
    },
}

/// A live XDG ScreenCast grant.
struct PortalSession {
    _connection: Connection,
    handle: OwnedObjectPath,
}

async fn open_screencast_capture(
    backend: ScreenCastBackend,
    source_mode: PortalSourceMode,
    monitor_name: Option<&str>,
    cursor_preference: PortalCursorMode,
) -> Result<ScreenCastCapture> {
    let backend = match backend {
        ScreenCastBackend::Auto => resolve_screencast_backend(source_mode).await,
        selected => selected,
    };
    match backend {
        ScreenCastBackend::Portal | ScreenCastBackend::Auto => {
            open_screencast_portal(source_mode, cursor_preference).await
        }
        ScreenCastBackend::Mutter => {
            open_mutter_screencast(source_mode, monitor_name, cursor_preference).await
        }
    }
}

/// Chooses the ScreenCast interface that fits the running compositor.
///
/// niri implements the Mutter ScreenCast API as its own native interface, and
/// using it directly lets a detached publisher select a monitor without a
/// desktop dialog. Every other desktop keeps the XDG portal, whose permission
/// prompt is the sanctioned consent step there: GNOME exposes the same Mutter
/// API, but reaching past its portal would bypass that prompt.
async fn resolve_screencast_backend(source_mode: PortalSourceMode) -> ScreenCastBackend {
    if source_mode != PortalSourceMode::Monitor || !session_desktop_is_niri() {
        return ScreenCastBackend::Portal;
    }
    match mutter_screencast_version().await {
        Ok(version) => {
            info!(
                version,
                "niri session detected; using its Mutter-compatible ScreenCast interface"
            );
            ScreenCastBackend::Mutter
        }
        Err(err) => {
            warn!(
                ?err,
                "niri session detected but its ScreenCast interface is unavailable; using the XDG portal"
            );
            ScreenCastBackend::Portal
        }
    }
}

/// Reports whether the session identifies itself as niri.
fn session_desktop_is_niri() -> bool {
    std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .split(':')
        .any(|entry| entry.eq_ignore_ascii_case("niri"))
}

/// Identifies one physical output as `(connector, vendor, product, serial)`.
type MutterMonitorSpec = (String, String, String, String);
/// One advertised output mode; only the identifier and extent are used here.
type MutterMode = (
    String,
    i32,
    i32,
    f64,
    f64,
    Vec<f64>,
    std::collections::HashMap<String, OwnedVariant>,
);
/// A physical output with its modes and properties.
type MutterMonitor = (
    MutterMonitorSpec,
    Vec<MutterMode>,
    std::collections::HashMap<String, OwnedVariant>,
);
/// A laid-out region of the desktop, which may drive several outputs.
type MutterLogicalMonitor = (
    i32,
    i32,
    f64,
    u32,
    bool,
    Vec<MutterMonitorSpec>,
    std::collections::HashMap<String, OwnedVariant>,
);
/// The reply of `org.gnome.Mutter.DisplayConfig.GetCurrentState`.
type MutterCurrentState = (
    u32,
    Vec<MutterMonitor>,
    Vec<MutterLogicalMonitor>,
    std::collections::HashMap<String, OwnedVariant>,
);

/// Picks the output to record when the operator named none.
///
/// The primary logical monitor wins, then the first laid-out logical monitor,
/// then the first physical output. Selecting explicitly with `--monitor-name`
/// is still the only way to guarantee a particular output across replugs.
async fn default_mutter_connector(connection: &Connection) -> Result<String> {
    let (monitors, logical_monitors) = read_mutter_display_state(connection).await?;
    let from_logical = logical_monitors
        .iter()
        .find(|logical| logical.4)
        .or_else(|| logical_monitors.first())
        .and_then(|logical| logical.5.first())
        .map(|spec| spec.0.clone());
    let connector = from_logical
        .or_else(|| monitors.first().map(|monitor| monitor.0.0.clone()))
        .context("the compositor reported no connected monitor to record")?;
    info!(
        connector,
        monitor_count = monitors.len(),
        "selected a monitor to record; pass --monitor-name to choose another"
    );
    Ok(connector)
}

/// Reads the compositor's monitor and layout tables.
async fn read_mutter_display_state(
    connection: &Connection,
) -> Result<(Vec<MutterMonitor>, Vec<MutterLogicalMonitor>)> {
    let proxy = Proxy::new(
        connection,
        "org.gnome.Mutter.DisplayConfig",
        "/org/gnome/Mutter/DisplayConfig",
        "org.gnome.Mutter.DisplayConfig",
    )
    .await
    .context("connecting to the compositor display configuration")?;
    let (_, monitors, logical_monitors, _): MutterCurrentState = proxy
        .call("GetCurrentState", &())
        .await
        .context("reading the compositor display configuration")?;
    Ok((monitors, logical_monitors))
}

/// Lists every laid-out monitor connector, primary output first.
async fn list_mutter_connectors(connection: &Connection) -> Result<Vec<String>> {
    let (monitors, logical_monitors) = read_mutter_display_state(connection).await?;
    // Only laid-out outputs can be recorded; a connected but disabled monitor
    // appears in `monitors` without a logical monitor.
    let mut connectors: Vec<String> = logical_monitors
        .iter()
        .flat_map(|logical| logical.5.iter().map(|spec| spec.0.clone()))
        .collect();
    if let Some(primary) = logical_monitors
        .iter()
        .find(|logical| logical.4)
        .and_then(|logical| logical.5.first())
        .map(|spec| spec.0.clone())
        && let Some(index) = connectors.iter().position(|entry| *entry == primary)
    {
        connectors.swap(0, index);
    }
    if connectors.is_empty() {
        connectors.extend(monitors.iter().map(|monitor| monitor.0.0.clone()));
    }
    connectors.dedup();
    Ok(connectors)
}

/// Prints the recordable monitors for `--list-monitors`.
async fn print_monitor_list(args: &Args) -> Result<()> {
    let backend = match args.screencast_backend {
        ScreenCastBackend::Auto => resolve_screencast_backend(args.portal_source).await,
        selected => selected,
    };
    if backend != ScreenCastBackend::Mutter {
        println!(
            "This desktop selects capture sources in its portal dialog, so there is no list \
             to print. Start the publisher and choose there."
        );
        return Ok(());
    }
    let connection = Connection::session().await?;
    let (monitors, logical_monitors) = read_mutter_display_state(&connection).await?;
    let primary = logical_monitors
        .iter()
        .find(|logical| logical.4)
        .and_then(|logical| logical.5.first())
        .map(|spec| spec.0.clone());
    for connector in list_mutter_connectors(&connection).await? {
        let described = monitors
            .iter()
            .find(|monitor| monitor.0.0 == connector)
            .map(|monitor| format!("{} {}", monitor.0.1, monitor.0.2))
            .unwrap_or_default();
        let marker = if primary.as_deref() == Some(connector.as_str()) {
            " (primary)"
        } else {
            ""
        };
        println!("{connector}\t{described}{marker}");
    }
    Ok(())
}

/// Returns the advertised Mutter ScreenCast interface version.
async fn mutter_screencast_version() -> Result<i32> {
    let connection = Connection::session().await?;
    let proxy = Proxy::new(
        &connection,
        "org.gnome.Mutter.ScreenCast",
        "/org/gnome/Mutter/ScreenCast",
        "org.gnome.Mutter.ScreenCast",
    )
    .await?;
    proxy
        .get_property::<i32>("Version")
        .await
        .context("reading Mutter ScreenCast version")
}

async fn open_mutter_screencast(
    source_mode: PortalSourceMode,
    monitor_name: Option<&str>,
    cursor_preference: PortalCursorMode,
) -> Result<ScreenCastCapture> {
    if source_mode != PortalSourceMode::Monitor {
        bail!("--screencast-backend mutter currently requires --portal-source monitor");
    }
    let connection = Connection::session().await?;
    info!("connected to D-Bus session bus for Mutter ScreenCast");
    let requested = monitor_name.map(str::trim).filter(|name| !name.is_empty());
    let discovered = match requested {
        Some(_) => None,
        None => Some(default_mutter_connector(&connection).await?),
    };
    let connector = requested.unwrap_or_else(|| {
        discovered
            .as_deref()
            .expect("a connector is discovered when none was requested")
    });
    let root_proxy = Proxy::new(
        &connection,
        "org.gnome.Mutter.ScreenCast",
        "/org/gnome/Mutter/ScreenCast",
        "org.gnome.Mutter.ScreenCast",
    )
    .await?;
    let version = root_proxy.get_property::<i32>("Version").await.unwrap_or(1);
    let cursor_mode = select_mutter_cursor_mode(version, cursor_preference)?;
    let options = std::collections::HashMap::<&str, Variant<'_>>::new();
    let session_handle: OwnedObjectPath = root_proxy.call("CreateSession", &(options)).await?;
    let session_proxy = Proxy::new(
        &connection,
        "org.gnome.Mutter.ScreenCast",
        session_handle.clone(),
        "org.gnome.Mutter.ScreenCast.Session",
    )
    .await?;
    let mut record_options = std::collections::HashMap::<&str, Variant<'_>>::new();
    record_options.insert("cursor-mode", Variant::from(cursor_mode));
    if version >= 4 {
        record_options.insert("is-recording", Variant::from(true));
    }
    let stream_handle: OwnedObjectPath = session_proxy
        .call("RecordMonitor", &(connector, record_options))
        .await?;
    let stream_proxy = Proxy::new(
        &connection,
        "org.gnome.Mutter.ScreenCast",
        stream_handle,
        "org.gnome.Mutter.ScreenCast.Stream",
    )
    .await?;
    let mut signals = stream_proxy.receive_signal("PipeWireStreamAdded").await?;
    let _: () = session_proxy.call("Start", &()).await?;
    let message = timeout(Duration::from_secs(5), signals.next())
        .await
        .context("timed out waiting for Mutter PipeWireStreamAdded signal")?
        .context("Mutter ScreenCast stream closed before PipeWireStreamAdded")?;
    let (node_id,): (u32,) = message.body().deserialize()?;
    let props = stream_proxy
        .get_property::<std::collections::HashMap<String, OwnedVariant>>("Parameters")
        .await
        .unwrap_or_default();
    let prop_summary = portal_prop_summary(&props);
    let (width, height) = props
        .get("size")
        .and_then(|value| value.try_clone().ok())
        .and_then(|value| <(i32, i32)>::try_from(value).ok())
        .map(|(w, h)| (w.max(1) as u32, h.max(1) as u32))
        .unwrap_or((1, 1));
    info!(
        node_id,
        connector,
        width,
        height,
        version,
        cursor_mode,
        props = %prop_summary,
        "opened Mutter ScreenCast PipeWire stream"
    );
    Ok(ScreenCastCapture {
        node_id,
        width,
        height,
        backend: ScreenCastBackend::Mutter,
        remote: PipewireRemote::Default,
        session: ScreenCastSession::Mutter {
            _connection: connection,
            _session_handle: session_handle,
        },
    })
}

async fn open_screencast_portal(
    source_mode: PortalSourceMode,
    cursor_preference: PortalCursorMode,
) -> Result<ScreenCastCapture> {
    let mut captures = open_screencast_portal_sources(source_mode, cursor_preference, None).await?;
    Ok(captures.remove(0))
}

/// Opens one XDG ScreenCast grant and returns a capture per approved output.
///
/// The portal dialog approves the whole selection at once. Each PipeWire core
/// opens its own connection under the same session. When `restore_token` is
/// set the portal may skip the dialog entirely; a stale or rejected token
/// simply falls back to prompting, which is why it is passed as a hint rather
/// than required to succeed.
async fn open_screencast_portal_sources(
    source_mode: PortalSourceMode,
    cursor_preference: PortalCursorMode,
    restore_token: Option<&PortalRestoreToken>,
) -> Result<Vec<ScreenCastCapture>> {
    let connection = Connection::session().await?;
    info!("connected to D-Bus session bus for XDG ScreenCast portal");
    let proxy = Proxy::new(
        &connection,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.ScreenCast",
    )
    .await?;
    let available_source_types = proxy
        .get_property::<u32>("AvailableSourceTypes")
        .await
        .unwrap_or(PORTAL_SOURCE_MONITOR | PORTAL_SOURCE_WINDOW);
    let available_cursor_modes = proxy
        .get_property::<u32>("AvailableCursorModes")
        .await
        .unwrap_or(PORTAL_CURSOR_HIDDEN);
    let source_mask = source_mode.mask() & available_source_types;
    if source_mask == 0 {
        bail!(
            "portal source mode {source_mode:?} is not available; portal advertised source mask {available_source_types}"
        );
    }
    let cursor_mode = select_portal_cursor_mode(available_cursor_modes, cursor_preference)?;
    if cursor_mode == PORTAL_CURSOR_HIDDEN {
        warn!(
            available_cursor_modes,
            cursor_mode,
            cursor_preference = ?cursor_preference,
            "portal cursor mode is hidden; no Wayland cursor will be visible in frames or overlay messages"
        );
    }
    info!(
        available_source_types,
        source_mask,
        available_cursor_modes,
        cursor_mode,
        cursor_preference = ?cursor_preference,
        "XDG ScreenCast portal capabilities selected"
    );

    let session_token = portal_token("glacialcast_session");
    let session_handle = {
        let request_token = portal_token("glacialcast_request");
        let (_request_proxy, signals) =
            prepare_portal_response(&connection, &request_token).await?;
        info!("creating XDG ScreenCast portal session");
        let mut options = std::collections::HashMap::<&str, Variant<'_>>::new();
        options.insert("handle_token", Variant::from(request_token));
        options.insert("session_handle_token", Variant::from(session_token));
        let _handle: OwnedObjectPath = proxy.call("CreateSession", &(options)).await?;
        let results = wait_portal_response(signals).await?;
        let value = results
            .get("session_handle")
            .context("CreateSession response did not include session_handle")?
            .try_clone()?;
        let session_handle: String = value.try_into()?;
        OwnedObjectPath::try_from(session_handle.as_str())
            .context("portal returned invalid session object path")?
    };

    {
        let request_token = portal_token("glacialcast_request");
        let (_request_proxy, signals) =
            prepare_portal_response(&connection, &request_token).await?;
        info!("selecting XDG ScreenCast sources; portal chooser appears during Start");
        let mut options = std::collections::HashMap::<&str, Variant<'_>>::new();
        options.insert("handle_token", Variant::from(request_token));
        options.insert("types", Variant::from(source_mask));
        // Several outputs may be approved in one dialog; every returned stream
        // is published, so a selection of three screens yields three streams.
        options.insert("multiple", Variant::from(true));
        options.insert("cursor_mode", Variant::from(cursor_mode));
        match restore_token.and_then(|token| token.value()) {
            Some(token) => {
                options.insert("persist_mode", Variant::from(PORTAL_PERSIST_UNTIL_REVOKED));
                options.insert("restore_token", Variant::from(token.to_string()));
            }
            None => {
                let persist = if restore_token.is_some() {
                    PORTAL_PERSIST_UNTIL_REVOKED
                } else {
                    PORTAL_PERSIST_DO_NOT
                };
                options.insert("persist_mode", Variant::from(persist));
            }
        }
        let _handle: OwnedObjectPath = proxy
            .call("SelectSources", &(session_handle.clone(), options))
            .await?;
        let _ = wait_portal_response(signals).await?;
    }

    let results = {
        let request_token = portal_token("glacialcast_request");
        let (_request_proxy, signals) =
            prepare_portal_response(&connection, &request_token).await?;
        if restore_token.and_then(PortalRestoreToken::value).is_some() {
            info!("starting XDG ScreenCast session with a stored grant; no chooser expected");
        } else {
            info!("starting XDG ScreenCast session; accept the desktop chooser to continue");
        }
        let mut options = std::collections::HashMap::<&str, Variant<'_>>::new();
        options.insert("handle_token", Variant::from(request_token));
        let _handle: OwnedObjectPath = proxy
            .call("Start", &(session_handle.clone(), "", options))
            .await?;
        wait_portal_response(signals).await?
    };

    // A grant the portal agreed to remember comes back with a token to present
    // next time. Storing it is what lets a detached publisher restart without
    // another dialog.
    if let Some(store) = restore_token {
        match results
            .get("restore_token")
            .and_then(|value| value.try_clone().ok())
            .and_then(|value| String::try_from(value).ok())
        {
            Some(token) if !token.is_empty() => store.save(&token),
            _ => info!("portal did not return a restore token; it will prompt again"),
        }
    }

    let streams_value = results
        .get("streams")
        .context("Start response did not include streams")?
        .try_clone()?;
    let streams: Vec<(u32, std::collections::HashMap<String, OwnedVariant>)> =
        streams_value.try_into()?;
    if streams.is_empty() {
        bail!("portal returned no PipeWire streams");
    }

    let cursor_description = match cursor_mode {
        PORTAL_CURSOR_EMBEDDED => "embedded cursor requested",
        PORTAL_CURSOR_METADATA => "cursor metadata requested",
        _ => "cursor hidden by portal",
    };

    let session = Arc::new(PortalSession {
        _connection: connection,
        handle: session_handle,
    });
    let mut captures = Vec::with_capacity(streams.len());
    for (node_id, props) in streams {
        // Duplicating a connected socket would let independent PipeWire
        // cores consume each other's messages and object IDs.
        let fd: ZbusOwnedFd = proxy
            .call(
                "OpenPipeWireRemote",
                &(
                    &session.handle,
                    std::collections::HashMap::<&str, Variant<'_>>::new(),
                ),
            )
            .await?;
        let prop_summary = portal_prop_summary(&props);
        let (width, height) = props
            .get("size")
            .and_then(|value| value.try_clone().ok())
            .and_then(|value| <(i32, i32)>::try_from(value).ok())
            .map(|(w, h)| (w.max(1) as u32, h.max(1) as u32))
            .unwrap_or((1, 1));
        info!(
            node_id,
            width,
            height,
            cursor = cursor_description,
            props = %prop_summary,
            "opened PipeWire remote from portal"
        );
        captures.push(ScreenCastCapture {
            node_id,
            width,
            height,
            backend: ScreenCastBackend::Portal,
            remote: PipewireRemote::PortalFd(fd.into()),
            session: ScreenCastSession::Portal(Arc::clone(&session)),
        });
    }
    Ok(captures)
}

fn select_portal_cursor_mode(
    available_cursor_modes: u32,
    preference: PortalCursorMode,
) -> Result<u32> {
    if let Some(cursor_mode) = preference.portal_value() {
        if available_cursor_modes & cursor_mode != 0 {
            return Ok(cursor_mode);
        }
        bail!(
            "requested portal cursor mode {preference:?} is not available; portal advertised cursor mode mask {available_cursor_modes}"
        );
    }
    if available_cursor_modes & PORTAL_CURSOR_METADATA != 0 {
        Ok(PORTAL_CURSOR_METADATA)
    } else if available_cursor_modes & PORTAL_CURSOR_EMBEDDED != 0 {
        Ok(PORTAL_CURSOR_EMBEDDED)
    } else {
        Ok(PORTAL_CURSOR_HIDDEN)
    }
}

fn select_mutter_cursor_mode(version: i32, preference: PortalCursorMode) -> Result<u32> {
    if version < 2 && !matches!(preference, PortalCursorMode::Hidden) {
        bail!("Mutter ScreenCast API version {version} does not support cursor-mode metadata");
    }
    Ok(match preference {
        PortalCursorMode::Auto | PortalCursorMode::Metadata => 2,
        PortalCursorMode::Embedded => 1,
        PortalCursorMode::Hidden => 0,
    })
}

fn portal_prop_summary(props: &std::collections::HashMap<String, OwnedVariant>) -> String {
    let mut entries = props
        .iter()
        .map(|(key, value)| format!("{key}={value:?}"))
        .collect::<Vec<_>>();
    entries.sort();
    entries.join(", ")
}

async fn prepare_portal_response(
    connection: &Connection,
    handle_token: &str,
) -> Result<(Proxy<'static>, SignalStream<'static>)> {
    let handle = portal_request_path(connection, handle_token)?;
    let request = Proxy::new(
        connection,
        "org.freedesktop.portal.Desktop",
        handle,
        "org.freedesktop.portal.Request",
    )
    .await?;
    let signals = request.receive_signal("Response").await?;
    Ok((request, signals))
}

async fn wait_portal_response(
    mut signals: SignalStream<'static>,
) -> Result<std::collections::HashMap<String, OwnedVariant>> {
    let message = signals
        .next()
        .await
        .context("portal request closed without a Response signal")?;
    let (response, results): (u32, std::collections::HashMap<String, OwnedVariant>) =
        message.body().deserialize()?;
    if response != 0 {
        bail!("portal request failed or was cancelled with response code {response}");
    }
    Ok(results)
}

fn portal_request_path(connection: &Connection, handle_token: &str) -> Result<OwnedObjectPath> {
    let unique_name = connection
        .unique_name()
        .context("D-Bus connection does not have a unique name")?;
    let sender = unique_name.trim_start_matches(':').replace('.', "_");
    let path = format!("/org/freedesktop/portal/desktop/request/{sender}/{handle_token}");
    OwnedObjectPath::try_from(path).context("failed to construct portal request object path")
}

fn portal_token(prefix: &str) -> String {
    format!("{prefix}_{}_{}", std::process::id(), now_ms())
}

struct PipewireThreadConfig {
    node_id: u32,
    width: u32,
    height: u32,
    target_width: u32,
    target_height: u32,
    remote: PipewireRemote,
    fps: f64,
    cursor_hz: u64,
    require_cursor_metadata: bool,
    gpu_device: PathBuf,
    pipewire_error: Arc<Mutex<Option<String>>>,
    mainloop_ptr_out: Arc<Mutex<Option<usize>>>,
}

/// How long the PipeWire loop has to publish the pointer that stops it.
///
/// Generous, because exceeding it fails the capture: this is the difference
/// between a slow machine and a loop that never came up, and only the second
/// deserves an error.
const PIPEWIRE_START_TIMEOUT: Duration = Duration::from_secs(5);

fn start_pipewire_thread(
    config: PipewireThreadConfig,
    latest: watch::Sender<Option<RawFrame>>,
    cursor_latest: watch::Sender<Option<PipewireCursorSample>>,
) -> Result<PipewireThreadStop> {
    let thread_error = Arc::new(Mutex::new(None::<String>));
    let thread_error_for_spawn = thread_error.clone();
    let mainloop_ptr = config.mainloop_ptr_out.clone();
    let handle = std::thread::Builder::new()
        .name("glacialcast-pipewire".to_string())
        .spawn(move || {
            if let Err(err) = run_pipewire_loop(config, latest, cursor_latest) {
                let mut slot = thread_error_for_spawn.lock().expect("error mutex poisoned");
                *slot = Some(err.to_string());
            }
        })?;
    // Wait for the loop to publish the pointer that stops it, rather than
    // sleeping a fixed 25ms and hoping. A slower start left this holding `None`
    // -- so `stop()` had nothing to signal, the thread outlived the capture it
    // belonged to, and the failure was a leak rather than an error.
    let deadline = Instant::now() + PIPEWIRE_START_TIMEOUT;
    let started = loop {
        if thread_error.lock().expect("error mutex poisoned").is_some() {
            break false;
        }
        if mainloop_ptr
            .lock()
            .expect("mainloop pointer mutex poisoned")
            .is_some()
        {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    let mut stop = PipewireThreadStop {
        mainloop_ptr,
        handle: Some(handle),
    };
    if let Some(err) = thread_error.lock().expect("error mutex poisoned").clone() {
        stop.stop();
        bail!("PipeWire thread failed to start: {err}");
    }
    if !started {
        stop.stop();
        bail!(
            "PipeWire thread did not start within {}ms",
            PIPEWIRE_START_TIMEOUT.as_millis()
        );
    }
    Ok(stop)
}

fn start_pipewire_video_thread(
    config: PipewireThreadConfig,
    latest: watch::Sender<Option<PipewireVideoFrame>>,
    cursor_latest: watch::Sender<Option<PipewireCursorSample>>,
) -> Result<PipewireThreadStop> {
    let thread_error = Arc::new(Mutex::new(None::<String>));
    let thread_error_for_spawn = thread_error.clone();
    let mainloop_ptr = config.mainloop_ptr_out.clone();
    let handle = std::thread::Builder::new()
        .name("glacialcast-pipewire-video".to_string())
        .spawn(move || {
            if let Err(err) = run_pipewire_video_loop(config, latest, cursor_latest) {
                let mut slot = thread_error_for_spawn.lock().expect("error mutex poisoned");
                *slot = Some(err.to_string());
            }
        })?;
    std::thread::sleep(Duration::from_millis(25));
    let mut stop = PipewireThreadStop {
        mainloop_ptr,
        handle: Some(handle),
    };
    if let Some(err) = thread_error.lock().expect("error mutex poisoned").clone() {
        stop.stop();
        bail!("PipeWire video thread failed to start: {err}");
    }
    Ok(stop)
}

// A paused source can resume or disconnect. A disconnected source will
// never wake picture consumers again, regardless of the preceding state.
fn pipewire_stream_failure(state: pw::stream::StreamState) -> Option<String> {
    use pw::stream::StreamState;

    match state {
        StreamState::Error(error) => Some(error),
        StreamState::Unconnected => Some("PipeWire stream disconnected".into()),
        StreamState::Connecting | StreamState::Paused | StreamState::Streaming => None,
    }
}

fn run_pipewire_loop(
    config: PipewireThreadConfig,
    latest: watch::Sender<Option<RawFrame>>,
    cursor_latest: watch::Sender<Option<PipewireCursorSample>>,
) -> Result<()> {
    let PipewireThreadConfig {
        node_id,
        width,
        height,
        target_width,
        target_height,
        remote,
        fps,
        cursor_hz,
        require_cursor_metadata,
        gpu_device,
        pipewire_error,
        mainloop_ptr_out,
    } = config;
    let use_target_object = matches!(&remote, PipewireRemote::PortalFd(_));
    pw::init();

    let mainloop = pw::main_loop::MainLoopRc::new(None)?;
    let context = pw::context::ContextRc::new(&mainloop, None)?;
    let core = match remote {
        PipewireRemote::PortalFd(fd) => context.connect_fd_rc(fd, None)?,
        PipewireRemote::Default => context.connect_rc(None)?,
    };
    let portal_target = discover_portal_target_object(&mainloop, &core, node_id)?;
    let mainloop_ptr = mainloop.as_raw_ptr() as usize;
    let _published_mainloop =
        PublishedPipewireMainloop::new(mainloop_ptr_out.clone(), mainloop_ptr);
    let interval = Duration::from_secs_f64(1.0 / fps.clamp(0.5, 15.0));
    let data = Rc::new(RefCell::new(PipewireUserData {
        target_width,
        target_height,
        format: Default::default(),
        latest,
        cursor_latest,
        error: pipewire_error,
        expected_width: width,
        expected_height: height,
        require_cursor_metadata,
        pending: None,
        last_cursor_state: None,
        cursor_meta_missing_since: None,
        cursor_meta_verified: false,
        mainloop_ptr,
        gpu_readback: GpuReadback::new(gpu_device),
        unmapped_buffer_logged: false,
        cursor_meta_logged: false,
        rate_meter: CaptureRateMeter::new(Instant::now()),
        serial: 0,
        cursor_serial: 0,
    }));

    let mut stream_properties = properties! {
            *pw::keys::MEDIA_TYPE => "Video",
            *pw::keys::MEDIA_CATEGORY => "Capture",
            *pw::keys::MEDIA_ROLE => "Screen",
    };
    if use_target_object && let Some(target_object) = &portal_target.target_object {
        stream_properties.insert("target.object", target_object.clone());
    }
    let stream = pw::stream::StreamRc::new(core, "glacialcast-screen", stream_properties)?;

    let _listener = stream
        .add_local_listener_with_user_data(data.clone())
        .state_changed(|_, data, old, new| {
            let user_data = &*data.borrow();
            info!(?old, ?new, "PipeWire stream state changed");
            if let Some(error) = pipewire_stream_failure(new) {
                record_pipewire_error(user_data, error);
            }
        })
        .param_changed(move |stream, data, id, param| {
            if id != pw::spa::param::ParamType::Format.as_raw() {
                return;
            }

            let user_data = &mut *data.borrow_mut();
            drop(user_data.take_pending(stream));
            let Some(param) = param else {
                return;
            };
            let Ok((media_type, media_subtype)) = pw::spa::param::format_utils::parse_format(param)
            else {
                return;
            };
            if media_type != pw::spa::param::format::MediaType::Video
                || media_subtype != pw::spa::param::format::MediaSubtype::Raw
            {
                return;
            }

            if let Err(err) = user_data.format.parse(param) {
                warn!(?err, "failed to parse PipeWire video format");
                return;
            }
            let size = user_data.format.size();
            let framerate = user_data.format.framerate();
            if !negotiated_size_matches_source(
                (user_data.expected_width, user_data.expected_height),
                (size.width, size.height),
            ) {
                let message = format!(
                    "portal selected {}x{} node {node_id}, but PipeWire negotiated {}x{}; refusing likely wrong source",
                    user_data.expected_width, user_data.expected_height, size.width, size.height
                );
                warn!(message, "PipeWire negotiated an unexpected source size");
                record_pipewire_error(user_data, message);
                return;
            }
            let modifier = user_data.format.modifier();
            match build_buffers_param_pod(
                user_data.format.format(),
                size.width,
                size.height,
                modifier,
            ) {
                Ok(buffer_param_bytes) => {
                    update_pipewire_buffer_params_with_metadata(
                        stream,
                        buffer_param_bytes,
                        "PipeWire",
                    );
                }
                Err(err) => warn!(?err, "failed to serialize PipeWire buffer params"),
            }
            if format_param_has_video_modifier(param)
                && modifier != DRM_FORMAT_MOD_LINEAR
                && modifier != DRM_FORMAT_MOD_INVALID as u64
            {
                warn!(
                    modifier,
                    "PipeWire negotiated a non-linear DMA-BUF modifier; CPU readback may require GPU import"
                );
            }
            info!(
                format = ?user_data.format.format(),
                width = size.width,
                height = size.height,
                framerate = %format!("{}/{}", framerate.num, framerate.denom),
                flags = ?user_data.format.flags(),
                modifier,
                has_modifier = format_param_has_video_modifier(param),
                "negotiated PipeWire video format"
            );
        })
        .remove_buffer(|_, data, removed| {
            let mut data = data.borrow_mut();
            if data.pending == Some(removed) {
                data.pending = None;
            }
        })
        .process(move |stream, data| {
            let user_data = &mut *data.borrow_mut();
            let Some(mut buffer) = DequeuedPipewireBuffer::dequeue(stream) else {
                return;
            };
            let video_size = user_data.format.size();
            if video_size.width == 0 || video_size.height == 0 {
                return;
            }
            if !maybe_emit_pipewire_cursor(
                user_data,
                buffer.spa_buffer_ptr(),
                video_size.width,
                video_size.height,
            ) {
                return;
            }

            // A cursor-only buffer can point at old or uninitialized pixels.
            // It must never replace the last complete damage update.
            let Some(data) = buffer.datas_mut().first() else { return };
            let chunk = data.chunk();
            if !has_picture(data.type_(), chunk.stride(), chunk.size(), chunk.as_raw().flags) {
                return;
            }

            // Capture the initial picture immediately. Keep just the newest
            // subsequent lease until the tick, even if damage then stops.
            drop(user_data.take_pending(stream));
            if user_data.serial == 0 {
                copy_pipewire_frame(user_data, buffer, node_id);
            } else {
                user_data.pending = Some(buffer.defer_queue());
            }
        })
        .register()?;

    let pipewire_fps = pipewire_capture_rate(fps, cursor_hz);
    let derived_format_pods = build_pipewire_format_pods_from_node_formats(
        &portal_target.enum_format_pods,
        pipewire_fps,
    )?;
    let format_param_bytes = if derived_format_pods.is_empty() {
        vec![build_default_pipewire_format_pod(
            width,
            height,
            pipewire_fps,
        )?]
    } else {
        info!(
            advertised_count = portal_target.enum_format_pods.len(),
            offered_count = derived_format_pods.len(),
            "using PipeWire formats derived from selected portal node"
        );
        derived_format_pods
    };
    let mut params = format_param_bytes
        .iter()
        .map(|bytes| {
            spa::pod::Pod::from_bytes(bytes).context("failed to build PipeWire format pod")
        })
        .collect::<Result<Vec<_>>>()?;

    // Losing the selected output must end capture. A reconnectable node
    // otherwise just pauses, leaving the invitation and history available.
    let stream_flags = pw::stream::StreamFlags::AUTOCONNECT
        | pw::stream::StreamFlags::MAP_BUFFERS
        | pw::stream::StreamFlags::DONT_RECONNECT;
    info!(
        ?stream_flags,
        node_id,
        target_object = ?portal_target.target_object,
        pipewire_fps,
        frame_fps = fps,
        cursor_hz,
        "connecting PipeWire portal stream"
    );
    stream.connect(
        spa::utils::Direction::Input,
        if use_target_object && portal_target.target_object.is_some() {
            None
        } else {
            Some(node_id)
        },
        stream_flags,
        &mut params,
    )?;

    let sample = data.clone();
    let source = stream.clone();
    let timer = mainloop.loop_().add_timer(move |_| {
        let mut data = sample.borrow_mut();
        if let Some(buffer) = data.take_pending(&source) {
            copy_pipewire_frame(&mut data, buffer, node_id);
        }
    });
    timer
        .update_timer(Some(interval), Some(interval))
        .into_result()?;
    mainloop.run();
    drop(data.borrow_mut().take_pending(&stream));
    Ok(())
}

/// A DMA-BUF can describe its layout with stride and format alone. For
/// mapped memory, zero bytes means that only metadata changed.
fn has_picture(kind: spa::buffer::DataType, stride: i32, size: u32, flags: i32) -> bool {
    let unusable = spa::sys::SPA_CHUNK_FLAG_CORRUPTED | spa::sys::SPA_CHUNK_FLAG_EMPTY;
    stride > 0
        && flags as u32 & unusable == 0
        && (size > 0 || kind == spa::buffer::DataType::DmaBuf)
}

impl PipewireUserData {
    /// Restore the one unqueued lease on this stream's main loop. Removal
    /// invalidates it and format changes return it before negotiation.
    fn take_pending<'s>(
        &mut self,
        stream: &'s pw::stream::Stream,
    ) -> Option<DequeuedPipewireBuffer<'s>> {
        self.pending
            .take()
            .map(|buffer| DequeuedPipewireBuffer { stream, buffer })
    }
}

/// Copy a sampled picture while its PipeWire lease is still held.
fn copy_pipewire_frame(
    user_data: &mut PipewireUserData,
    mut buffer: DequeuedPipewireBuffer<'_>,
    node_id: u32,
) {
    let video_size = user_data.format.size();
    let datas = buffer.datas_mut();
    if datas.is_empty() {
        return;
    }
    let data = &mut datas[0];
    let Some(format) = raw_frame_format_for_video_format(user_data.format.format()) else {
        warn!(
            format = ?user_data.format.format(),
            "unsupported PipeWire video format"
        );
        return;
    };
    let (offset, chunk_size, stride) = {
        let chunk = data.chunk();
        if chunk.stride() <= 0 {
            return;
        }
        (
            chunk.offset() as usize,
            chunk.size() as usize,
            chunk.stride() as usize,
        )
    };
    let size = if chunk_size == 0 {
        let Some(size) =
            expected_frame_size_from_stride(format, stride, video_size.width, video_size.height)
        else {
            return;
        };
        size
    } else {
        chunk_size
    };
    let data_type = data.type_();
    let data_flags = data.flags();
    let fd = data.fd();
    let map_offset = data.as_raw().mapoffset as usize;
    let modifier = user_data.format.modifier();
    let needs_gpu_readback = dmabuf_requires_gpu_readback(
        data_type == spa::buffer::DataType::DmaBuf,
        data_is_mappable(data),
        modifier,
    );
    let (frame_data, frame_stride, frame_format, frame_width, frame_height) = if needs_gpu_readback
    {
        let Some(fd_offset) = map_offset.checked_add(offset) else {
            return;
        };
        // Shrinking on the GPU means glReadPixels only transfers the
        // pixels that survive scaling. The driver may decline, in which
        // case the readback comes back at source size and the CPU path
        // scales it exactly as before.
        let (target_width, target_height) = fit_even_dimensions(
            video_size.width,
            video_size.height,
            user_data.target_width,
            user_data.target_height,
        );
        match user_data.gpu_readback.copy_dmabuf_scaled(
            fd,
            fd_offset,
            video_size.width,
            video_size.height,
            stride,
            user_data.format.format(),
            modifier,
            target_width,
            target_height,
        ) {
            Ok(readback) => {
                if !user_data.unmapped_buffer_logged {
                    user_data.unmapped_buffer_logged = true;
                    info!(
                        ?data_type,
                        ?data_flags,
                        fd,
                        map_offset,
                        offset,
                        source_stride = stride,
                        mapped_stride = readback.stride,
                        readback_format = ?readback.format,
                        readback_path = readback.path,
                        modifier,
                        "copied PipeWire DMA-BUF through driver-backed GPU readback"
                    );
                }
                (
                    readback.data,
                    readback.stride,
                    readback.format,
                    readback.width,
                    readback.height,
                )
            }
            Err(err) => {
                let message = format!(
                    "PipeWire DMA-BUF requires GPU readback, but no driver path produced linear pixels for node {node_id}: {err:#}"
                );
                warn!(
                    ?data_type,
                    ?data_flags,
                    fd,
                    map_offset,
                    offset,
                    size,
                    chunk_size,
                    stride,
                    modifier,
                    %message
                );
                record_pipewire_error(user_data, message);
                return;
            }
        }
    } else {
        let frame_data = match data.data() {
            Some(bytes) => {
                if offset.saturating_add(size) > bytes.len() {
                    return;
                }
                bytes[offset..offset + size].to_vec()
            }
            None => {
                let Some(fd_offset) = map_offset.checked_add(offset) else {
                    return;
                };
                let Some(mapped) = mmap_fd_slice(fd, fd_offset, size, false) else {
                    let message = format!(
                        "PipeWire delivered an fd buffer that could not be read from CPU memory for node {node_id}"
                    );
                    warn!(
                        ?data_type,
                        ?data_flags,
                        fd,
                        map_offset,
                        offset,
                        size,
                        chunk_size,
                        stride,
                        modifier = user_data.format.modifier(),
                        %message
                    );
                    record_pipewire_error(user_data, message);
                    return;
                };
                if !user_data.unmapped_buffer_logged {
                    user_data.unmapped_buffer_logged = true;
                    info!(
                        ?data_type,
                        ?data_flags,
                        fd,
                        map_offset,
                        offset,
                        size,
                        stride,
                        mappable = data_is_mappable(data),
                        "PipeWire delivered an unmapped fd buffer; copied it with mmap"
                    );
                }
                mapped
            }
        };
        (
            frame_data,
            stride,
            format,
            video_size.width,
            video_size.height,
        )
    };
    user_data.serial = user_data.serial.wrapping_add(1);
    let frame = RawFrame {
        serial: user_data.serial,
        width: frame_width,
        height: frame_height,
        stride: frame_stride,
        format: frame_format,
        data: frame_data,
    };
    let _ = user_data.latest.send(Some(frame));
}

fn run_pipewire_video_loop(
    config: PipewireThreadConfig,
    latest: watch::Sender<Option<PipewireVideoFrame>>,
    cursor_latest: watch::Sender<Option<PipewireCursorSample>>,
) -> Result<()> {
    let PipewireThreadConfig {
        node_id,
        width,
        height,
        // This loop forwards the DMA-BUF to the encoder, which scales it
        // itself through VA-API video processing, so there is nothing to
        // shrink during readback here.
        target_width: _target_width,
        target_height: _target_height,
        remote,
        fps,
        cursor_hz,
        require_cursor_metadata,
        gpu_device: _,
        pipewire_error,
        mainloop_ptr_out,
    } = config;
    let use_target_object = matches!(&remote, PipewireRemote::PortalFd(_));
    pw::init();

    let mainloop = pw::main_loop::MainLoopBox::new(None)?;
    let context = pw::context::ContextBox::new(mainloop.loop_(), None)?;
    let core = match remote {
        PipewireRemote::PortalFd(fd) => context.connect_fd(fd, None)?,
        PipewireRemote::Default => context.connect(None)?,
    };
    let portal_target = discover_portal_target_object(&mainloop, &core, node_id)?;
    let mainloop_ptr = mainloop.as_raw_ptr() as usize;
    let _published_mainloop =
        PublishedPipewireMainloop::new(mainloop_ptr_out.clone(), mainloop_ptr);
    let data = PipewireVideoUserData {
        format: Default::default(),
        latest,
        cursor_latest,
        error: pipewire_error,
        expected_width: width,
        expected_height: height,
        min_frame_interval: Duration::from_secs_f64(1.0 / fps.clamp(0.5, 15.0)),
        require_cursor_metadata,
        next_frame_due: None,
        last_cursor_state: None,
        cursor_meta_missing_since: None,
        cursor_meta_verified: false,
        mainloop_ptr,
        first_frame_logged: false,
        cursor_meta_logged: false,
        rate_meter: CaptureRateMeter::new(Instant::now()),
        serial: 0,
        cursor_serial: 0,
    };

    let mut stream_properties = properties! {
            *pw::keys::MEDIA_TYPE => "Video",
            *pw::keys::MEDIA_CATEGORY => "Capture",
            *pw::keys::MEDIA_ROLE => "Screen",
    };
    if use_target_object && let Some(target_object) = &portal_target.target_object {
        stream_properties.insert("target.object", target_object.clone());
    }
    let stream = pw::stream::StreamBox::new(&core, "glacialcast-screen-video", stream_properties)?;
    let (buffer_release_tx, buffer_release_rx) = pw::channel::channel::<usize>();
    let stream_ptr = stream.as_raw_ptr() as usize;
    let _buffer_release = buffer_release_rx.attach(mainloop.loop_(), move |buffer| {
        // SAFETY: the channel is attached to the owning PipeWire main loop;
        // `stream` outlives this receiver and each value is a buffer explicitly
        // deferred from that same stream.
        unsafe {
            pw::sys::pw_stream_queue_buffer(
                stream_ptr as *mut pw::sys::pw_stream,
                buffer as *mut pw::sys::pw_buffer,
            );
        }
    });
    let buffer_release_for_process = buffer_release_tx.clone();

    let _listener = stream
        .add_local_listener_with_user_data(data)
        .state_changed(|_, user_data, old, new| {
            info!(?old, ?new, "PipeWire video stream state changed");
            if let pw::stream::StreamState::Error(error) = new {
                record_pipewire_video_error(user_data, error);
            }
        })
        .param_changed(move |stream, user_data, id, param| {
            let Some(param) = param else {
                return;
            };
            if id != pw::spa::param::ParamType::Format.as_raw() {
                return;
            }

            let Ok((media_type, media_subtype)) = pw::spa::param::format_utils::parse_format(param)
            else {
                return;
            };
            if media_type != pw::spa::param::format::MediaType::Video
                || media_subtype != pw::spa::param::format::MediaSubtype::Raw
            {
                return;
            }

            if let Err(err) = user_data.format.parse(param) {
                warn!(?err, "failed to parse PipeWire video format");
                return;
            }
            let size = user_data.format.size();
            if !negotiated_size_matches_source(
                (user_data.expected_width, user_data.expected_height),
                (size.width, size.height),
            ) {
                let message = format!(
                    "portal selected {}x{} node {node_id}, but PipeWire video negotiated {}x{}; refusing likely wrong source",
                    user_data.expected_width, user_data.expected_height, size.width, size.height
                );
                warn!(message, "PipeWire video negotiated an unexpected source size");
                record_pipewire_video_error(user_data, message);
                return;
            }
            if drm_fourcc_for_video_format(user_data.format.format()).is_none() {
                let message = format!(
                    "PipeWire video negotiated unsupported DMA-BUF raw format {:?}",
                    user_data.format.format()
                );
                warn!(%message);
                record_pipewire_video_error(user_data, message);
                return;
            }
            match build_buffers_param_pod(
                user_data.format.format(),
                size.width,
                size.height,
                user_data.format.modifier(),
            ) {
                Ok(buffer_param_bytes) => {
                    update_pipewire_buffer_params_with_metadata(
                        stream,
                        buffer_param_bytes,
                        "PipeWire video",
                    );
                }
                Err(err) => warn!(?err, "failed to serialize PipeWire video buffer params"),
            }
            let framerate = user_data.format.framerate();
            info!(
                format = ?user_data.format.format(),
                width = size.width,
                height = size.height,
                framerate = %format!("{}/{}", framerate.num, framerate.denom),
                flags = ?user_data.format.flags(),
                modifier = user_data.format.modifier(),
                has_modifier = format_param_has_video_modifier(param),
                "negotiated PipeWire video DMA-BUF format"
            );
        })
        .process(move |stream, user_data| {
            let Some(mut buffer) = DequeuedPipewireBuffer::dequeue(stream) else {
                return;
            };
            let video_size = user_data.format.size();
            if video_size.width == 0 || video_size.height == 0 {
                return;
            }
            if !maybe_emit_pipewire_video_cursor(
                user_data,
                buffer.spa_buffer_ptr(),
                video_size.width,
                video_size.height,
            ) {
                return;
            }
            let datas = buffer.datas_mut();
            if datas.is_empty() {
                return;
            }
            let data = &mut datas[0];
            let video_format = user_data.format.format();
            let Some(raw_format) = raw_frame_format_for_video_format(video_format) else {
                warn!(format = ?video_format, "unsupported PipeWire video format");
                return;
            };
            let Some(drm_format) = drm_fourcc_for_video_format(video_format) else {
                warn!(format = ?video_format, "unsupported PipeWire DRM video format");
                return;
            };
            let (offset, chunk_size, stride) = {
                let chunk = data.chunk();
                if chunk.stride() <= 0 {
                    return;
                }
                (
                    chunk.offset() as usize,
                    chunk.size() as usize,
                    chunk.stride() as usize,
                )
            };
            let data_type = data.type_();
            let expected_size =
                expected_frame_size_from_stride(raw_format, stride, video_size.width, video_size.height);
            let size = match (data_type, expected_size) {
                (spa::buffer::DataType::DmaBuf, Some(expected)) if chunk_size < expected => expected,
                (_, Some(expected)) if chunk_size == 0 => expected,
                _ => chunk_size,
            };
            let now = Instant::now();
            let Some(next_frame_due) =
                next_frame_due(user_data.next_frame_due, now, user_data.min_frame_interval)
            else {
                return;
            };
            user_data.next_frame_due = Some(next_frame_due);

            let fd = data.fd();
            let map_offset = data.as_raw().mapoffset as usize;
            let total_offset = match map_offset.checked_add(offset) {
                Some(offset) => offset,
                None => return,
            };
            user_data.serial = user_data.serial.wrapping_add(1);
            if data_type == spa::buffer::DataType::DmaBuf {
                let Some(owned_fd) = dup_fd(fd) else {
                    warn!(fd, "failed to duplicate PipeWire DMA-BUF fd");
                    return;
                };
                if !user_data.first_frame_logged {
                    user_data.first_frame_logged = true;
                    info!(
                        fd,
                        offset = total_offset,
                        size,
                        stride,
                        modifier = user_data.format.modifier(),
                        drm_format = drm_fourcc_name(drm_format),
                        "PipeWire video delivered DMA-BUF frame for VAAPI import"
                    );
                }
                let buffer_ptr = buffer.defer_queue();
                let lease = Arc::new(PipewireBufferLease::new(
                    buffer_release_for_process.clone(),
                    buffer_ptr,
                ));
                let release = FrameRelease::new({
                    let lease = Arc::clone(&lease);
                    move || lease.release()
                });
                let frame = DmaBufFrame {
                    serial: user_data.serial,
                    width: video_size.width,
                    height: video_size.height,
                    fd: Arc::new(owned_fd),
                    release,
                    offset: total_offset,
                    size,
                    stride: stride as i32,
                    drm_format,
                    modifier: user_data.format.modifier(),
                };
                let _ = user_data.latest.send(Some(PipewireVideoFrame::DmaBuf(frame)));
                return;
            }

            let frame_data = match data.data() {
                Some(bytes) => {
                    if offset.saturating_add(size) > bytes.len() {
                        return;
                    }
                    bytes[offset..offset + size].to_vec()
                }
                None => {
                    let Some(mapped) = mmap_fd_slice(fd, total_offset, size, false) else {
                        warn!(
                            ?data_type,
                            fd,
                            offset = total_offset,
                            size,
                            "PipeWire video delivered non-DMA-BUF memory that could not be read"
                        );
                        return;
                    };
                    mapped
                }
            };
            if !user_data.first_frame_logged {
                user_data.first_frame_logged = true;
                info!(
                    ?data_type,
                    offset = total_offset,
                    size,
                    stride,
                    "PipeWire video delivered CPU-readable frame"
                );
            }
            let frame = RawFrame {
                serial: user_data.serial,
                width: video_size.width,
                height: video_size.height,
                stride,
                format: raw_format,
                data: frame_data,
            };
            let _ = user_data.latest.send(Some(PipewireVideoFrame::Cpu(frame)));
        })
        .register()?;

    let pipewire_fps = pipewire_capture_rate(fps, cursor_hz);
    let format_param_bytes =
        build_pipewire_video_format_pods_from_node_formats(&portal_target.enum_format_pods)?;
    let format_param_bytes = if format_param_bytes.is_empty() {
        vec![build_default_pipewire_format_pod(
            width,
            height,
            pipewire_fps,
        )?]
    } else {
        info!(
            advertised_count = portal_target.enum_format_pods.len(),
            offered_count = format_param_bytes.len(),
            "using PipeWire DMA-BUF formats from selected portal node"
        );
        format_param_bytes
    };
    let mut params = format_param_bytes
        .iter()
        .map(|bytes| {
            spa::pod::Pod::from_bytes(bytes).context("failed to build PipeWire video format pod")
        })
        .collect::<Result<Vec<_>>>()?;

    let stream_flags = pw::stream::StreamFlags::AUTOCONNECT;
    info!(
        ?stream_flags,
        node_id,
        target_object = ?portal_target.target_object,
        pipewire_fps,
        frame_fps = fps,
        cursor_hz,
        "connecting PipeWire portal video stream"
    );
    stream.connect(
        spa::utils::Direction::Input,
        if use_target_object && portal_target.target_object.is_some() {
            None
        } else {
            Some(node_id)
        },
        stream_flags,
        &mut params,
    )?;

    mainloop.run();
    Ok(())
}

fn build_pipewire_format_pods_from_node_formats(
    advertised_pods: &[Vec<u8>],
    fps: f64,
) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut cpu_count = 0usize;
    let mut skipped_modifier_count = 0usize;
    for bytes in advertised_pods {
        let Some(pod) = spa::pod::Pod::from_bytes(bytes) else {
            continue;
        };
        let Ok((media_type, media_subtype)) = spa::param::format_utils::parse_format(pod) else {
            continue;
        };
        if media_type != spa::param::format::MediaType::Video
            || media_subtype != spa::param::format::MediaSubtype::Raw
        {
            continue;
        }
        let mut info = spa::param::video::VideoInfoRaw::new();
        if info.parse(pod).is_err() {
            continue;
        }
        let format = info.format();
        if raw_frame_format_for_video_format(format).is_none() {
            warn!(?format, "skipping unsupported PipeWire video format");
            continue;
        }
        let size = info.size();
        if size.width == 0 || size.height == 0 {
            continue;
        }
        let modifier = if format_param_has_video_modifier(pod) {
            match preferred_safe_readback_modifier(pod) {
                Some(modifier) => Some(modifier),
                None => {
                    skipped_modifier_count += 1;
                    warn!(
                        format = ?format,
                        "skipping PipeWire format because its advertised modifiers have no safe readback path"
                    );
                    continue;
                }
            }
        } else {
            None
        };
        // A modifier-less offer asks for shared memory, the only buffer this
        // CPU readback path can read without driver help. Offer it first for
        // every advertised format: when it is emitted only alongside an
        // implicit modifier, a compositor advertising nothing but opaque vendor
        // modifiers is left with no CPU-readable option to accept at all.
        out.push(build_exact_cpu_pipewire_format_pod(
            format,
            size.width,
            size.height,
            fps,
            None,
        )?);
        cpu_count += 1;
        if modifier.is_some() {
            out.push(build_exact_cpu_pipewire_format_pod(
                format,
                size.width,
                size.height,
                fps,
                modifier,
            )?);
            cpu_count += 1;
        }
    }
    if !out.is_empty() {
        info!(
            cpu_count,
            skipped_modifier_count, "prepared PipeWire format offers from selected portal node"
        );
    }
    Ok(out)
}

fn build_pipewire_video_format_pods_from_node_formats(
    advertised_pods: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for bytes in advertised_pods {
        let Some(pod) = spa::pod::Pod::from_bytes(bytes) else {
            continue;
        };
        let Ok((media_type, media_subtype)) = spa::param::format_utils::parse_format(pod) else {
            continue;
        };
        if media_type != spa::param::format::MediaType::Video
            || media_subtype != spa::param::format::MediaSubtype::Raw
        {
            continue;
        }
        let mut info = spa::param::video::VideoInfoRaw::new();
        if info.parse(pod).is_err() {
            continue;
        }
        if drm_fourcc_for_video_format(info.format()).is_none() {
            warn!(
                format = ?info.format(),
                "skipping PipeWire format that cannot be represented as DRM PRIME"
            );
            continue;
        }
        out.push(bytes.clone());
    }
    Ok(out)
}

fn build_exact_cpu_pipewire_format_pod(
    format: spa::param::video::VideoFormat,
    width: u32,
    height: u32,
    fps: f64,
    modifier: Option<u64>,
) -> Result<Vec<u8>> {
    let fps = fps_fraction(fps);
    let mut obj = pw::spa::pod::object!(
        pw::spa::utils::SpaTypes::ObjectParamFormat,
        pw::spa::param::ParamType::EnumFormat,
        pw::spa::pod::property!(
            pw::spa::param::format::FormatProperties::MediaType,
            Id,
            pw::spa::param::format::MediaType::Video
        ),
        pw::spa::pod::property!(
            pw::spa::param::format::FormatProperties::MediaSubtype,
            Id,
            pw::spa::param::format::MediaSubtype::Raw
        ),
        pw::spa::pod::property!(
            pw::spa::param::format::FormatProperties::VideoFormat,
            Id,
            format
        ),
        pw::spa::pod::property!(
            pw::spa::param::format::FormatProperties::VideoSize,
            Rectangle,
            pw::spa::utils::Rectangle {
                width: width.max(1),
                height: height.max(1)
            }
        ),
        pw::spa::pod::property!(
            pw::spa::param::format::FormatProperties::VideoFramerate,
            Choice,
            Range,
            Fraction,
            fps,
            pw::spa::utils::Fraction { num: 0, denom: 1 },
            pw::spa::utils::Fraction { num: 240, denom: 1 }
        ),
        // Screen capture negotiates a variable framerate, so this cap rather
        // than `VideoFramerate` is what bounds delivery. Without it a 144 Hz
        // panel would hand over 144 buffers per second to feed a timeline that
        // consumes at most `fps`.
        pw::spa::pod::property!(
            pw::spa::param::format::FormatProperties::VideoMaxFramerate,
            Choice,
            Range,
            Fraction,
            fps,
            pw::spa::utils::Fraction { num: 1, denom: 1 },
            fps
        ),
    );
    if let Some(modifier) = modifier {
        let mut prop = spa::pod::Property::new(
            spa::param::format::FormatProperties::VideoModifier.as_raw(),
            spa::pod::Value::Choice(spa::pod::ChoiceValue::Long(spa::utils::Choice(
                spa::utils::ChoiceFlags::empty(),
                spa::utils::ChoiceEnum::Enum {
                    default: modifier as i64,
                    alternatives: vec![modifier as i64],
                },
            ))),
        );
        prop.flags = spa::pod::PropertyFlags::MANDATORY;
        obj.properties.push(prop);
    }
    serialize_pod_object(obj)
}

fn build_default_pipewire_format_pod(width: u32, height: u32, fps: f64) -> Result<Vec<u8>> {
    let fps = fps_fraction(fps);
    let obj = pw::spa::pod::object!(
        pw::spa::utils::SpaTypes::ObjectParamFormat,
        pw::spa::param::ParamType::EnumFormat,
        pw::spa::pod::property!(
            pw::spa::param::format::FormatProperties::MediaType,
            Id,
            pw::spa::param::format::MediaType::Video
        ),
        pw::spa::pod::property!(
            pw::spa::param::format::FormatProperties::MediaSubtype,
            Id,
            pw::spa::param::format::MediaSubtype::Raw
        ),
        pw::spa::pod::property!(
            pw::spa::param::format::FormatProperties::VideoFormat,
            Choice,
            Enum,
            Id,
            pw::spa::param::video::VideoFormat::RGB,
            pw::spa::param::video::VideoFormat::RGB,
            pw::spa::param::video::VideoFormat::BGR,
            pw::spa::param::video::VideoFormat::RGBA,
            pw::spa::param::video::VideoFormat::BGRA,
            pw::spa::param::video::VideoFormat::RGBx,
            pw::spa::param::video::VideoFormat::BGRx,
            pw::spa::param::video::VideoFormat::xRGB,
            pw::spa::param::video::VideoFormat::xBGR,
            pw::spa::param::video::VideoFormat::ARGB,
            pw::spa::param::video::VideoFormat::ABGR,
            pw::spa::param::video::VideoFormat::YUY2,
            pw::spa::param::video::VideoFormat::I420,
        ),
        pw::spa::pod::property!(
            pw::spa::param::format::FormatProperties::VideoSize,
            Choice,
            Range,
            Rectangle,
            pw::spa::utils::Rectangle {
                width: width.max(1),
                height: height.max(1)
            },
            pw::spa::utils::Rectangle {
                width: 1,
                height: 1
            },
            pw::spa::utils::Rectangle {
                width: 16384,
                height: 16384
            }
        ),
        pw::spa::pod::property!(
            pw::spa::param::format::FormatProperties::VideoFramerate,
            Choice,
            Range,
            Fraction,
            fps,
            pw::spa::utils::Fraction { num: 0, denom: 1 },
            pw::spa::utils::Fraction { num: 240, denom: 1 }
        ),
        // Screen capture negotiates a variable framerate, so this cap rather
        // than `VideoFramerate` is what bounds delivery. Without it a 144 Hz
        // panel would hand over 144 buffers per second to feed a timeline that
        // consumes at most `fps`.
        pw::spa::pod::property!(
            pw::spa::param::format::FormatProperties::VideoMaxFramerate,
            Choice,
            Range,
            Fraction,
            fps,
            pw::spa::utils::Fraction { num: 1, denom: 1 },
            fps
        ),
    );
    serialize_pod_object(obj)
}

fn fps_fraction(fps: f64) -> pw::spa::utils::Fraction {
    let denominator = 1000u32;
    let numerator = (fps.clamp(0.5, 60.0) * f64::from(denominator))
        .round()
        .max(1.0) as u32;
    let divisor = gcd(numerator, denominator).max(1);
    pw::spa::utils::Fraction {
        num: numerator / divisor,
        denom: denominator / divisor,
    }
}

fn gcd(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        let next = a % b;
        a = b;
        b = next;
    }
    a
}

/// Returns the PipeWire delivery rate that satisfies both timelines.
///
/// The cursor overlay is sampled from buffer metadata, so the stream has to be
/// fed at least as fast as the cursor rate even though video is published far
/// more slowly. The upper bound keeps a high-refresh panel from spending the
/// capture thread on buffers no timeline consumes.
fn pipewire_capture_rate(frame_fps: f64, cursor_hz: u64) -> f64 {
    frame_fps.max(cursor_hz.max(1) as f64).clamp(0.5, 120.0)
}

fn serialize_pod_object(obj: spa::pod::Object) -> Result<Vec<u8>> {
    Ok(pw::spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &pw::spa::pod::Value::Object(obj),
    )?
    .0
    .into_inner())
}

fn update_pipewire_buffer_params_with_metadata(
    stream: &pw::stream::Stream,
    buffer_param_bytes: Vec<u8>,
    label: &str,
) {
    let mut param_bytes = vec![buffer_param_bytes];
    match build_pipewire_cursor_meta_param_pod() {
        Ok(bytes) => param_bytes.push(bytes),
        Err(err) => warn!(?err, %label, "failed to serialize PipeWire cursor metadata params"),
    }
    let mut params = Vec::with_capacity(param_bytes.len());
    for bytes in &param_bytes {
        if let Some(param) = spa::pod::Pod::from_bytes(bytes) {
            params.push(param);
        } else {
            warn!(%label, "failed to build PipeWire update params pod");
        }
    }
    if let Err(err) = stream.update_params(&mut params) {
        warn!(?err, %label, "failed to update PipeWire buffer params");
    }
}

fn build_pipewire_cursor_meta_param_pod() -> Result<Vec<u8>> {
    let obj = spa::pod::Object {
        type_: spa::utils::SpaTypes::ObjectParamMeta.as_raw(),
        id: spa::param::ParamType::Meta.as_raw(),
        properties: vec![
            spa::pod::Property::new(
                spa::sys::SPA_PARAM_META_type,
                spa::pod::Value::Id(spa::utils::Id(spa::sys::SPA_META_Cursor)),
            ),
            spa::pod::Property::new(
                spa::sys::SPA_PARAM_META_size,
                spa::pod::Value::Choice(spa::pod::ChoiceValue::Int(spa::utils::Choice(
                    spa::utils::ChoiceFlags::empty(),
                    spa::utils::ChoiceEnum::Range {
                        default: pipewire_cursor_meta_size(PIPEWIRE_CURSOR_DEFAULT_BITMAP_SIDE),
                        min: pipewire_cursor_meta_size(PIPEWIRE_CURSOR_MIN_BITMAP_SIDE),
                        max: pipewire_cursor_meta_size(PIPEWIRE_CURSOR_NEGOTIATED_MAX_BITMAP_SIDE),
                    },
                ))),
            ),
        ],
    };
    serialize_pod_object(obj)
}

fn pipewire_cursor_meta_size(bitmap_side: usize) -> i32 {
    std::mem::size_of::<spa::sys::spa_meta_cursor>()
        .saturating_add(std::mem::size_of::<spa::sys::spa_meta_bitmap>())
        .saturating_add(bitmap_side.saturating_mul(bitmap_side).saturating_mul(4))
        .min(i32::MAX as usize) as i32
}

fn format_param_has_video_modifier(param: &spa::pod::Pod) -> bool {
    let Ok(object) = <&spa::pod::PodObject>::try_from(param) else {
        return false;
    };
    object
        .find_prop(spa::utils::Id(
            spa::param::format::FormatProperties::VideoModifier.as_raw(),
        ))
        .is_some()
}

fn preferred_safe_readback_modifier(param: &spa::pod::Pod) -> Option<u64> {
    let modifiers = video_modifier_values(param);
    preferred_safe_readback_modifier_from_values(&modifiers)
}

fn preferred_safe_readback_modifier_from_values(modifiers: &[u64]) -> Option<u64> {
    if modifiers.contains(&DRM_FORMAT_MOD_LINEAR) {
        Some(DRM_FORMAT_MOD_LINEAR)
    } else if let Some(modifier) = modifiers
        .iter()
        .copied()
        .find(|modifier| *modifier != DRM_FORMAT_MOD_INVALID as u64)
    {
        Some(modifier)
    } else if modifiers.contains(&(DRM_FORMAT_MOD_INVALID as u64)) {
        Some(DRM_FORMAT_MOD_INVALID as u64)
    } else {
        None
    }
}

fn video_modifier_values(param: &spa::pod::Pod) -> Vec<u64> {
    let Ok(object) = <&spa::pod::PodObject>::try_from(param) else {
        return Vec::new();
    };
    let Some(prop) = object.find_prop(spa::utils::Id(
        spa::param::format::FormatProperties::VideoModifier.as_raw(),
    )) else {
        return Vec::new();
    };
    let Ok((_, value)) = spa::pod::deserialize::PodDeserializer::deserialize_from::<spa::pod::Value>(
        prop.value().as_bytes(),
    ) else {
        return Vec::new();
    };
    modifier_values_from_pod_value(value)
}

fn modifier_values_from_pod_value(value: spa::pod::Value) -> Vec<u64> {
    match value {
        spa::pod::Value::Long(value) => vec![value as u64],
        spa::pod::Value::Choice(spa::pod::ChoiceValue::Long(choice)) => {
            modifier_values_from_choice(choice.1)
        }
        _ => Vec::new(),
    }
}

fn modifier_values_from_choice(choice: spa::utils::ChoiceEnum<i64>) -> Vec<u64> {
    match choice {
        spa::utils::ChoiceEnum::None(value) => vec![value as u64],
        spa::utils::ChoiceEnum::Range { default, min, max } => {
            vec![default as u64, min as u64, max as u64]
        }
        spa::utils::ChoiceEnum::Step {
            default, min, max, ..
        } => vec![default as u64, min as u64, max as u64],
        spa::utils::ChoiceEnum::Enum {
            default,
            mut alternatives,
        } => {
            alternatives.push(default);
            alternatives.into_iter().map(|value| value as u64).collect()
        }
        spa::utils::ChoiceEnum::Flags { default, mut flags } => {
            flags.push(default);
            flags.into_iter().map(|value| value as u64).collect()
        }
    }
}

fn build_buffers_param_pod(
    format: spa::param::video::VideoFormat,
    width: u32,
    height: u32,
    modifier: u64,
) -> Result<Vec<u8>> {
    const PARAM_BUFFERS_BUFFERS: u32 = 1;
    const PARAM_BUFFERS_BLOCKS: u32 = 2;
    const PARAM_BUFFERS_SIZE: u32 = 3;
    const PARAM_BUFFERS_STRIDE: u32 = 4;
    const PARAM_BUFFERS_ALIGN: u32 = 5;
    const PARAM_BUFFERS_DATA_TYPE: u32 = 6;

    let stride = expected_frame_stride(format, width).unwrap_or_else(|| width.saturating_mul(4));
    let size = expected_frame_size(format, width, height).unwrap_or_else(|| {
        stride
            .max(1)
            .saturating_mul(height.max(1))
            .min(i32::MAX as u32)
    });
    let memfd_mask = 1 << spa::buffer::DataType::MemFd.as_raw();
    let memptr_mask = 1 << spa::buffer::DataType::MemPtr.as_raw();
    let dmabuf_mask = 1 << spa::buffer::DataType::DmaBuf.as_raw();
    let requires_dmabuf =
        modifier != DRM_FORMAT_MOD_LINEAR && modifier != DRM_FORMAT_MOD_INVALID as u64;
    let implicit_modifier = modifier == DRM_FORMAT_MOD_INVALID as u64;
    let (default_data_type, data_type_flags) = if requires_dmabuf || implicit_modifier {
        (dmabuf_mask, vec![dmabuf_mask])
    } else {
        (memfd_mask, vec![memfd_mask, memptr_mask, dmabuf_mask])
    };
    let obj = spa::pod::Object {
        type_: spa::utils::SpaTypes::ObjectParamBuffers.as_raw(),
        id: spa::param::ParamType::Buffers.as_raw(),
        properties: vec![
            spa::pod::Property::new(
                PARAM_BUFFERS_BUFFERS,
                spa::pod::Value::Choice(spa::pod::ChoiceValue::Int(spa::utils::Choice(
                    spa::utils::ChoiceFlags::empty(),
                    spa::utils::ChoiceEnum::Range {
                        default: 8,
                        min: 2,
                        max: 16,
                    },
                ))),
            ),
            spa::pod::Property::new(PARAM_BUFFERS_BLOCKS, spa::pod::Value::Int(1)),
            spa::pod::Property::new(PARAM_BUFFERS_SIZE, spa::pod::Value::Int(size as i32)),
            spa::pod::Property::new(PARAM_BUFFERS_STRIDE, spa::pod::Value::Int(stride as i32)),
            spa::pod::Property::new(PARAM_BUFFERS_ALIGN, spa::pod::Value::Int(16)),
            spa::pod::Property::new(
                PARAM_BUFFERS_DATA_TYPE,
                spa::pod::Value::Choice(spa::pod::ChoiceValue::Int(spa::utils::Choice(
                    spa::utils::ChoiceFlags::empty(),
                    spa::utils::ChoiceEnum::Flags {
                        default: default_data_type,
                        flags: data_type_flags,
                    },
                ))),
            ),
        ],
    };
    serialize_pod_object(obj)
}

fn dmabuf_requires_gpu_readback(is_dmabuf: bool, mappable: bool, modifier: u64) -> bool {
    is_dmabuf && (!mappable || modifier != DRM_FORMAT_MOD_LINEAR)
}

/// Linear pixels recovered from one compositor DMA-BUF.
struct DmaBufReadback {
    /// Untiled pixel rows.
    data: Vec<u8>,
    /// Distance in bytes between consecutive rows of `data`.
    stride: usize,
    /// Extent of `data`, which is the requested target only when the driver
    /// scaled during readback; otherwise it is the source extent.
    width: u32,
    /// Height of `data`, on the same terms as `width`.
    height: u32,
    /// Byte order of `data`, which need not match the negotiated PipeWire
    /// format because the GPU path reads whatever the driver renders best.
    format: RawFrameFormat,
    /// Which driver path produced the pixels, for one-time operator logging.
    path: &'static str,
}

/// Reads compositor DMA-BUFs back into linear CPU pixels.
///
/// Two driver paths are tried in order. `gbm_bo_map` is cheap and correct on
/// Mesa, which detiles during the transfer. Drivers that refuse to map a
/// foreign buffer object — the proprietary NVIDIA stack returns `EAGAIN`
/// indefinitely — are served by importing the descriptor as an `EGLImage` and
/// reading a framebuffer instead. Whichever path fails first is latched off so
/// a permanently unsupported path is not retried once per frame.
struct GpuReadback {
    // Declared before `device` so the EGL context is torn down while the GBM
    // device it was created from is still alive.
    egl: Option<EglReadback>,
    device_path: PathBuf,
    device: Option<gbm::Device<std::fs::File>>,
    gbm_unusable: bool,
    egl_unusable: bool,
}

impl GpuReadback {
    fn new(device_path: PathBuf) -> Self {
        Self {
            egl: None,
            device_path,
            device: None,
            gbm_unusable: false,
            egl_unusable: false,
        }
    }

    fn device(&mut self) -> Result<&gbm::Device<std::fs::File>> {
        if self.device.is_none() {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.device_path)
                .with_context(|| {
                    format!("opening GBM readback device {}", self.device_path.display())
                })?;
            let device = gbm::Device::new(file).with_context(|| {
                format!(
                    "creating GBM readback device {}",
                    self.device_path.display()
                )
            })?;
            info!(
                device = %self.device_path.display(),
                backend = device.backend_name(),
                "initialized GBM DMA-BUF readback"
            );
            self.device = Some(device);
        }
        Ok(self.device.as_ref().expect("GBM device initialized"))
    }

    /// Returns the EGL importer, creating it on first use.
    ///
    /// The context is created on, and stays bound to, the PipeWire loop thread
    /// that owns this value.
    fn egl(&mut self) -> Result<&mut EglReadback> {
        if self.egl.is_none() {
            let device_ptr = {
                use gbm::AsRaw;
                self.device()?.as_raw_mut().cast::<std::ffi::c_void>()
            };
            // SAFETY: `self.device` owns the GBM device the pointer refers to,
            // it is declared after `self.egl` so it outlives the EGL context,
            // and neither field is replaced while the context exists.
            let readback = unsafe { EglReadback::new(device_ptr) }?;
            info!(
                device = %self.device_path.display(),
                driver = readback.describe(),
                "initialized EGL DMA-BUF readback"
            );
            self.egl = Some(readback);
        }
        Ok(self.egl.as_mut().expect("EGL readback initialized"))
    }

    #[allow(clippy::too_many_arguments)]
    /// Reads a DMA-BUF back, shrinking it on the GPU when a smaller target is
    /// asked for and the driver supports it.
    #[allow(clippy::too_many_arguments)]
    fn copy_dmabuf_scaled(
        &mut self,
        fd: RawFd,
        offset: usize,
        width: u32,
        height: u32,
        stride: usize,
        video_format: spa::param::video::VideoFormat,
        modifier: u64,
        target_width: u32,
        target_height: u32,
    ) -> Result<DmaBufReadback> {
        self.copy_dmabuf_inner(
            fd,
            offset,
            width,
            height,
            stride,
            video_format,
            modifier,
            target_width,
            target_height,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_dmabuf_inner(
        &mut self,
        fd: RawFd,
        offset: usize,
        width: u32,
        height: u32,
        stride: usize,
        video_format: spa::param::video::VideoFormat,
        modifier: u64,
        target_width: u32,
        target_height: u32,
    ) -> Result<DmaBufReadback> {
        let gbm_error = if self.gbm_unusable {
            None
        } else {
            match self.copy_dmabuf_with_gbm(
                fd,
                offset,
                width,
                height,
                stride,
                video_format,
                modifier,
            ) {
                Ok((data, stride)) => {
                    let format =
                        raw_frame_format_for_video_format(video_format).with_context(|| {
                            format!("unsupported PipeWire video format {video_format:?}")
                        })?;
                    // GBM maps the buffer as it is; scaling stays on the CPU
                    // for this path, so the extent is the source extent.
                    return Ok(DmaBufReadback {
                        data,
                        stride,
                        width,
                        height,
                        format,
                        path: "gbm",
                    });
                }
                Err(err) => {
                    self.gbm_unusable = true;
                    warn!(
                        modifier,
                        error = %format!("{err:#}"),
                        "GBM cannot map this compositor DMA-BUF; falling back to EGL readback"
                    );
                    Some(err)
                }
            }
        };
        if self.egl_unusable {
            bail!(
                "no driver-backed readback path remains for modifier {modifier:#018x}; refusing raw DMA-BUF mapping because it can publish tiled or corrupt pixels"
            );
        }
        match self.copy_dmabuf_with_egl(
            fd,
            offset,
            width,
            height,
            stride,
            video_format,
            modifier,
            target_width,
            target_height,
        ) {
            Ok(readback) => Ok(readback),
            Err(egl_error) => {
                self.egl_unusable = true;
                let egl_error = egl_error.context(format!(
                    "EGL readback failed for modifier {modifier:#018x}; refusing raw DMA-BUF mapping because it can publish tiled or corrupt pixels"
                ));
                Err(match gbm_error {
                    Some(gbm_error) => {
                        egl_error.context(format!("GBM readback also failed: {gbm_error:#}"))
                    }
                    None => egl_error,
                })
            }
        }
    }

    /// Imports the descriptor as an `EGLImage` and reads linear pixels back.
    #[allow(clippy::too_many_arguments)]
    fn copy_dmabuf_with_egl(
        &mut self,
        fd: RawFd,
        offset: usize,
        width: u32,
        height: u32,
        stride: usize,
        video_format: spa::param::video::VideoFormat,
        modifier: u64,
        target_width: u32,
        target_height: u32,
    ) -> Result<DmaBufReadback> {
        let fourcc = drm_fourcc_for_video_format(video_format)
            .with_context(|| format!("no DRM fourcc mapping for {video_format:?}"))?;
        let plane = DmaBufPlane {
            fd,
            offset: u32::try_from(offset).context("DMA-BUF offset exceeds EGL limits")?,
            stride: u32::try_from(stride).context("DMA-BUF stride exceeds EGL limits")?,
            width,
            height,
            fourcc,
            modifier,
        };
        let readback = self
            .egl()?
            .read_dmabuf_scaled(&plane, target_width, target_height)?;
        Ok(DmaBufReadback {
            data: readback.data,
            stride: readback.stride,
            width: readback.width,
            height: readback.height,
            format: match readback.layout {
                ReadbackLayout::Rgba => RawFrameFormat::Rgbx,
                ReadbackLayout::Bgra => RawFrameFormat::Bgrx,
            },
            path: "egl",
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn copy_dmabuf_with_gbm(
        &mut self,
        fd: RawFd,
        offset: usize,
        width: u32,
        height: u32,
        stride: usize,
        video_format: spa::param::video::VideoFormat,
        modifier: u64,
    ) -> Result<(Vec<u8>, usize)> {
        if fd < 0 {
            bail!("PipeWire supplied an invalid DMA-BUF descriptor");
        }
        let drm_fourcc = drm_fourcc_for_video_format(video_format)
            .with_context(|| format!("no DRM fourcc mapping for {video_format:?}"))?;
        let gbm_format = gbm::Format::try_from(drm_fourcc).map_err(|_| {
            anyhow::anyhow!(
                "GBM does not recognize DRM format {} ({drm_fourcc:#010x})",
                drm_fourcc_name(drm_fourcc)
            )
        })?;
        let stride = u32::try_from(stride).context("DMA-BUF stride exceeds GBM limits")?;
        // SAFETY: PipeWire owns this descriptor and keeps it valid while the
        // process callback and imported buffer object are alive.
        let borrowed_fd = unsafe { BorrowedFd::borrow_raw(fd) };
        let device = self.device()?;
        let buffer = if modifier == DRM_FORMAT_MOD_INVALID as u64 {
            if offset != 0 {
                bail!("implicit-modifier DMA-BUF has unsupported non-zero plane offset {offset}");
            }
            device
                .import_buffer_object_from_dma_buf::<()>(
                    borrowed_fd,
                    width,
                    height,
                    stride,
                    gbm_format,
                    gbm::BufferObjectFlags::empty(),
                )
                .context("importing implicit-modifier DMA-BUF into GBM")?
        } else {
            let offset = i32::try_from(offset).context("DMA-BUF offset exceeds GBM limits")?;
            let stride = i32::try_from(stride).context("DMA-BUF stride exceeds GBM limits")?;
            device
                .import_buffer_object_from_dma_buf_with_modifiers::<()>(
                    1,
                    [Some(borrowed_fd), None, None, None],
                    width,
                    height,
                    gbm_format,
                    gbm::BufferObjectFlags::empty(),
                    [stride, 0, 0, 0],
                    [offset, 0, 0, 0],
                    gbm::Modifier::from(modifier),
                )
                .context("importing explicit-modifier DMA-BUF into GBM")?
        };
        let deadline = Instant::now() + Duration::from_millis(100);
        loop {
            let mapped = buffer.map(0, 0, width, height, |mapped| {
                (mapped.buffer().to_vec(), mapped.stride() as usize)
            });
            match mapped {
                Ok(readback) => return Ok(readback),
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(err) => return Err(err).context("mapping imported DMA-BUF through GBM"),
            }
        }
    }
}

#[repr(C)]
struct DmaBufSync {
    flags: u64,
}

fn mmap_fd_slice(fd: RawFd, offset: usize, size: usize, sync_dmabuf: bool) -> Option<Vec<u8>> {
    if fd < 0 {
        return None;
    }
    if size == 0 {
        return Some(Vec::new());
    }
    let requested_end = offset.checked_add(size)?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `stat` points to writable storage for one `libc::stat`, and `fd`
    // remains borrowed from the PipeWire buffer for the duration of this call.
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } == 0 {
        // SAFETY: a successful `fstat` initialized the output structure.
        let extent = unsafe { stat.assume_init() }.st_size;
        if let Ok(extent) = usize::try_from(extent)
            && extent > 0
            && requested_end > extent
        {
            return None;
        }
    }
    // SAFETY: `sysconf` has no pointer arguments and `_SC_PAGESIZE` is a valid
    // query on the supported Unix platforms.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = if page_size > 0 {
        page_size as usize
    } else {
        4096
    };
    let aligned_offset = offset - (offset % page_size);
    let delta = offset - aligned_offset;
    let map_len = delta.checked_add(size)?;
    let map_offset = libc::off_t::try_from(aligned_offset).ok()?;
    if sync_dmabuf {
        sync_dmabuf_read(fd, false);
    }
    // SAFETY: the offset is page-aligned, the length is non-zero and checked,
    // and the borrowed descriptor remains valid until after `munmap`.
    let ptr = unsafe {
        libc::mmap(
            ptr::null_mut(),
            map_len,
            libc::PROT_READ,
            libc::MAP_SHARED,
            fd,
            map_offset,
        )
    };
    if ptr == libc::MAP_FAILED {
        if sync_dmabuf {
            sync_dmabuf_read(fd, true);
        }
        return None;
    }
    // SAFETY: the requested slice is contained in the successful mapping.
    let out = unsafe { std::slice::from_raw_parts((ptr as *const u8).add(delta), size).to_vec() };
    // SAFETY: `ptr` and `map_len` are exactly the mapping returned above.
    let _ = unsafe { libc::munmap(ptr, map_len) };
    if sync_dmabuf {
        sync_dmabuf_read(fd, true);
    }
    Some(out)
}

fn dup_fd(fd: RawFd) -> Option<OwnedFd> {
    if fd < 0 {
        return None;
    }
    // SAFETY: `dup(2)` accepts an integer descriptor and returns an error for
    // an invalid one; no pointer or Rust borrow crosses the FFI boundary.
    let duplicated = unsafe { libc::dup(fd) };
    if duplicated < 0 {
        return None;
    }
    // SAFETY: a non-negative result from `dup` is a new descriptor owned by
    // the caller and may be transferred into exactly one `OwnedFd`.
    Some(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

fn sync_dmabuf_read(fd: RawFd, end: bool) {
    let flags = DMA_BUF_SYNC_READ | if end { DMA_BUF_SYNC_END } else { 0 };
    let sync = DmaBufSync { flags };
    // SAFETY: `sync` has the kernel ABI layout and remains alive for the ioctl;
    // an invalid or non-DMA-BUF descriptor is reported as a syscall error.
    let _ = unsafe { libc::ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync) };
}

fn data_is_mappable(data: &spa::buffer::Data) -> bool {
    data.as_raw().flags & SPA_DATA_FLAG_MAPPABLE != 0
}

fn expected_frame_stride(format: spa::param::video::VideoFormat, width: u32) -> Option<u32> {
    let bytes_per_pixel = match raw_frame_format_for_video_format(format)? {
        RawFrameFormat::Rgb | RawFrameFormat::Bgr => 3,
        RawFrameFormat::Rgba
        | RawFrameFormat::Rgbx
        | RawFrameFormat::Bgra
        | RawFrameFormat::Bgrx
        | RawFrameFormat::Xrgb
        | RawFrameFormat::Xbgr
        | RawFrameFormat::Argb
        | RawFrameFormat::Abgr => 4,
        RawFrameFormat::Yuy2 => 2,
        RawFrameFormat::I420 => 1,
    };
    width.checked_mul(bytes_per_pixel)
}

fn expected_frame_size(
    format: spa::param::video::VideoFormat,
    width: u32,
    height: u32,
) -> Option<u32> {
    match raw_frame_format_for_video_format(format)? {
        RawFrameFormat::I420 => width.checked_mul(height)?.checked_mul(3)?.checked_div(2),
        _ => expected_frame_stride(format, width)?.checked_mul(height),
    }
}

fn expected_frame_size_from_stride(
    format: RawFrameFormat,
    stride: usize,
    width: u32,
    height: u32,
) -> Option<usize> {
    let width = width as usize;
    let height = height as usize;
    match format {
        RawFrameFormat::I420 => {
            let y_size = stride.checked_mul(height)?;
            let uv_stride = stride.div_ceil(2).max(width.div_ceil(2));
            y_size.checked_add(uv_stride.checked_mul(height.div_ceil(2))?.checked_mul(2)?)
        }
        _ => stride.checked_mul(height),
    }
}

fn discover_portal_target_object(
    mainloop: &pw::main_loop::MainLoop,
    core: &pw::core::Core,
    node_id: u32,
) -> Result<PipewirePortalTarget> {
    let registry = core.get_registry()?;
    let done = Arc::new(AtomicBool::new(false));
    let visible_nodes = Arc::new(Mutex::new(Vec::<PipewireNodeGlobal>::new()));
    let pending = core.sync(0)?;
    let mainloop_ptr = mainloop.as_raw_ptr() as usize;

    let done_for_listener = done.clone();
    let _core_listener = core
        .add_listener_local()
        .done(move |id, seq| {
            if id == pw::core::PW_ID_CORE && seq == pending {
                done_for_listener.store(true, Ordering::SeqCst);
                // SAFETY: the listener and captured pointer are scoped within
                // `discover_portal_target_object`, before `mainloop` is dropped.
                unsafe {
                    pw::sys::pw_main_loop_quit(mainloop_ptr as *mut _);
                }
            }
        })
        .register();

    let visible_nodes_for_listener = visible_nodes.clone();
    let _registry_listener = registry
        .add_listener_local()
        .global(move |global| {
            if global.type_ != pw::types::ObjectType::Node {
                return;
            }
            let props = global
                .props
                .as_ref()
                .map(|props| {
                    props
                        .as_ref()
                        .iter()
                        .map(|(key, value)| (key.to_string(), value.to_string()))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            info!(
                global_id = global.id,
                props = %format_prop_pairs(&props),
                "PipeWire portal remote node visible"
            );
            visible_nodes_for_listener
                .lock()
                .expect("PipeWire node list mutex poisoned")
                .push(PipewireNodeGlobal {
                    id: global.id,
                    permissions: global.permissions,
                    version: global.version,
                    props,
                });
        })
        .register();

    while !done.load(Ordering::SeqCst) {
        mainloop.run();
    }

    let nodes = visible_nodes
        .lock()
        .expect("PipeWire node list mutex poisoned");
    let selected = requested_pipewire_node(&nodes, node_id)?.clone();
    drop(nodes);
    let target = prop_value(&selected.props, "object.serial")
        .or_else(|| prop_value(&selected.props, "node.name"))
        .or_else(|| prop_value(&selected.props, "object.path"))
        .map(str::to_string);
    info!(
        node_id,
        selected_global_id = selected.id,
        target_object = ?target,
        "selected PipeWire portal target"
    );
    let enum_format_pods = enumerate_node_enum_formats(mainloop, core, &registry, &selected)?;
    Ok(PipewirePortalTarget {
        target_object: target,
        enum_format_pods,
    })
}

struct PipewirePortalTarget {
    target_object: Option<String>,
    enum_format_pods: Vec<Vec<u8>>,
}

#[derive(Clone)]
struct PipewireNodeGlobal {
    id: u32,
    permissions: pw::permissions::PermissionFlags,
    version: u32,
    props: Vec<(String, String)>,
}

// An output may disappear between selection and discovery. Even a single
// remaining node can be a different screen from the one requested.
fn requested_pipewire_node(
    nodes: &[PipewireNodeGlobal],
    node_id: u32,
) -> Result<&PipewireNodeGlobal> {
    nodes
        .iter()
        .find(|node| node.id == node_id)
        .with_context(|| format!("selected PipeWire node {node_id} is unavailable"))
}

fn enumerate_node_enum_formats(
    mainloop: &pw::main_loop::MainLoop,
    core: &pw::core::Core,
    registry: &pw::registry::Registry,
    selected: &PipewireNodeGlobal,
) -> Result<Vec<Vec<u8>>> {
    let global = pw::registry::GlobalObject::<pw::properties::PropertiesBox> {
        id: selected.id,
        permissions: selected.permissions,
        type_: pw::types::ObjectType::Node,
        version: selected.version,
        props: None,
    };
    let node: pw::node::Node = registry.bind(&global)?;
    let enum_format_pods = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let enum_format_pods_for_listener = enum_format_pods.clone();
    let _node_listener = node
        .add_listener_local()
        .param(move |_seq, id, index, next, param| {
            let Some(param) = param else {
                return;
            };
            if id != spa::param::ParamType::EnumFormat {
                return;
            }
            info!(
                index,
                next,
                summary = %describe_format_param(param),
                "selected PipeWire node advertised EnumFormat"
            );
            enum_format_pods_for_listener
                .lock()
                .expect("PipeWire EnumFormat mutex poisoned")
                .push(param.as_bytes().to_vec());
        })
        .register();

    node.enum_params(77, Some(spa::param::ParamType::EnumFormat), 0, u32::MAX);
    let done = Arc::new(AtomicBool::new(false));
    let pending = core.sync(0)?;
    let mainloop_ptr = mainloop.as_raw_ptr() as usize;
    let done_for_listener = done.clone();
    let _core_listener = core
        .add_listener_local()
        .done(move |id, seq| {
            if id == pw::core::PW_ID_CORE && seq == pending {
                done_for_listener.store(true, Ordering::SeqCst);
                // SAFETY: the listener and captured pointer are scoped within
                // this enumeration, before `mainloop` is dropped.
                unsafe {
                    pw::sys::pw_main_loop_quit(mainloop_ptr as *mut _);
                }
            }
        })
        .register();

    while !done.load(Ordering::SeqCst) {
        mainloop.run();
    }

    let enum_format_pods = enum_format_pods
        .lock()
        .expect("PipeWire EnumFormat mutex poisoned")
        .clone();
    if enum_format_pods.is_empty() {
        warn!(
            node_id = selected.id,
            "selected PipeWire node did not advertise EnumFormat params"
        );
    }
    Ok(enum_format_pods)
}

fn describe_format_param(param: &spa::pod::Pod) -> String {
    let mut parts = Vec::new();
    if let Ok((media_type, media_subtype)) = spa::param::format_utils::parse_format(param) {
        parts.push(format!("media={media_type:?}/{media_subtype:?}"));
        if media_type == spa::param::format::MediaType::Video
            && media_subtype == spa::param::format::MediaSubtype::Raw
        {
            let mut info = spa::param::video::VideoInfoRaw::new();
            if info.parse(param).is_ok() {
                let size = info.size();
                let framerate = info.framerate();
                parts.push(format!(
                    "raw={:?} {}x{} {}/{}",
                    info.format(),
                    size.width,
                    size.height,
                    framerate.num,
                    framerate.denom
                ));
            }
        }
    }

    if let Ok(object) = <&spa::pod::PodObject>::try_from(param) {
        let props = object
            .props()
            .map(|prop| {
                let key = format_property_key(prop.key());
                let value = describe_pod_value(prop.value());
                let flags = prop.flags();
                if flags.is_empty() {
                    format!("{key}:{value}")
                } else {
                    format!("{key}({flags:?}):{value}")
                }
            })
            .collect::<Vec<_>>();
        if !props.is_empty() {
            parts.push(format!("props=[{}]", props.join(", ")));
        }
    }

    if parts.is_empty() {
        format!(
            "pod_type={:?} bytes={}",
            param.type_(),
            param.as_bytes().len()
        )
    } else {
        parts.join("; ")
    }
}

fn format_property_key(key: spa::utils::Id) -> String {
    let raw = key.0;
    if raw == spa::param::format::FormatProperties::MediaType.as_raw() {
        "mediaType".to_string()
    } else if raw == spa::param::format::FormatProperties::MediaSubtype.as_raw() {
        "mediaSubtype".to_string()
    } else if raw == spa::param::format::FormatProperties::VideoFormat.as_raw() {
        "videoFormat".to_string()
    } else if raw == spa::param::format::FormatProperties::VideoModifier.as_raw() {
        "videoModifier".to_string()
    } else if raw == spa::param::format::FormatProperties::VideoSize.as_raw() {
        "videoSize".to_string()
    } else if raw == spa::param::format::FormatProperties::VideoFramerate.as_raw() {
        "videoFramerate".to_string()
    } else if raw == spa::param::format::FormatProperties::VideoMaxFramerate.as_raw() {
        "videoMaxFramerate".to_string()
    } else {
        raw.to_string()
    }
}

fn describe_pod_value(pod: &spa::pod::Pod) -> String {
    match spa::pod::deserialize::PodDeserializer::deserialize_from::<spa::pod::Value>(
        pod.as_bytes(),
    ) {
        Ok((_, value)) => format!("{value:?}"),
        Err(_) => format!("{:?}/{} bytes", pod.type_(), pod.as_bytes().len()),
    }
}

fn prop_value<'a>(props: &'a [(String, String)], key: &str) -> Option<&'a str> {
    props
        .iter()
        .find_map(|(candidate, value)| (candidate == key).then_some(value.as_str()))
}

fn format_prop_pairs(props: &[(String, String)]) -> String {
    let mut entries = props
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>();
    entries.sort();
    entries.join(", ")
}

/// Decides whether the compositor frame arriving at `now` is sampled, returning the next due
/// time when it is. Called for every PipeWire buffer before any copy or readback.
///
/// The schedule advances by whole intervals rather than from `now`, so waiting for the next
/// compositor frame does not lower the long-run rate. After a stall it restarts from `now`
/// instead of sampling a burst.
fn next_frame_due(due: Option<Instant>, now: Instant, interval: Duration) -> Option<Instant> {
    match due {
        Some(due) if now < due => None,
        Some(due) if now < due + interval => Some(due + interval),
        _ => Some(now + interval),
    }
}

/// Whether a negotiated PipeWire buffer size is the compositor-reported source under one uniform
/// scale, checked before any frame of a newly negotiated stream is accepted.
///
/// Compositors report the logical size while buffers carry physical pixels, so a 2160x3840 output
/// at scale 1.3 is announced as 1661x2953. A different aspect still marks a wrong source.
fn negotiated_size_matches_source(expected: (u32, u32), negotiated: (u32, u32)) -> bool {
    let (expected_width, expected_height) = (u64::from(expected.0), u64::from(expected.1));
    let (width, height) = (u64::from(negotiated.0), u64::from(negotiated.1));
    // Rounding each logical dimension by up to one pixel moves the cross product by at most the
    // opposite negotiated dimension.
    let aspect_error = (width * expected_height).abs_diff(height * expected_width);
    expected_width > 0
        && expected_height > 0
        && width > 0
        && height > 0
        && aspect_error <= width + height
}

struct PipewireUserData {
    /// Frame size the encoder wants, used to shrink during readback.
    target_width: u32,
    target_height: u32,
    format: spa::param::video::VideoInfoRaw,
    latest: watch::Sender<Option<RawFrame>>,
    cursor_latest: watch::Sender<Option<PipewireCursorSample>>,
    error: Arc<Mutex<Option<String>>>,
    expected_width: u32,
    expected_height: u32,
    require_cursor_metadata: bool,
    pending: Option<*mut pw::sys::pw_buffer>,
    last_cursor_state: Option<PipewireCursorState>,
    cursor_meta_missing_since: Option<Instant>,
    cursor_meta_verified: bool,
    mainloop_ptr: usize,
    gpu_readback: GpuReadback,
    unmapped_buffer_logged: bool,
    cursor_meta_logged: bool,
    rate_meter: CaptureRateMeter,
    serial: u64,
    cursor_serial: u64,
}

/// How long the capture rate meter averages before reporting.
const CAPTURE_RATE_WINDOW: Duration = Duration::from_secs(5);

/// Measures how fast a compositor actually feeds the capture stream.
///
/// The cursor overlay can only be as smooth as the rate PipeWire delivers
/// buffers carrying `SPA_META_Cursor`, and that rate is negotiated with the
/// compositor rather than chosen by this process. Reporting both the buffer
/// rate and the rate at which the cursor actually moved separates "the
/// compositor is slow" from "the cursor simply did not move".
struct CaptureRateMeter {
    window_started: Instant,
    buffers: u32,
    cursor_samples: u32,
    last_cursor_sample: Option<Instant>,
    max_cursor_gap: Duration,
}

/// One window's worth of what the compositor delivered.
struct CaptureRates {
    buffer_hz: f64,
    cursor_hz: f64,
    /// Longest interval between two cursor-carrying buffers in the window.
    ///
    /// The average rate hides a pause: thirty samples a second with a
    /// third-of-a-second hole in the middle averages the same as thirty evenly
    /// spaced ones, and only one of those looks smooth. This is also the number
    /// that separates a stall this process caused from one it merely relayed,
    /// because nothing downstream can be smoother than its input.
    max_cursor_gap: Duration,
}

impl CaptureRateMeter {
    fn new(now: Instant) -> Self {
        Self {
            window_started: now,
            buffers: 0,
            cursor_samples: 0,
            last_cursor_sample: None,
            max_cursor_gap: Duration::ZERO,
        }
    }

    /// Records one delivered buffer and returns the closed window's rates once
    /// `CAPTURE_RATE_WINDOW` has elapsed.
    fn record(&mut self, now: Instant, cursor_changed: bool) -> Option<CaptureRates> {
        self.buffers = self.buffers.saturating_add(1);
        if cursor_changed {
            self.cursor_samples = self.cursor_samples.saturating_add(1);
            if let Some(previous) = self.last_cursor_sample {
                self.max_cursor_gap = self
                    .max_cursor_gap
                    .max(now.saturating_duration_since(previous));
            }
            self.last_cursor_sample = Some(now);
        }
        let elapsed = now.saturating_duration_since(self.window_started);
        if elapsed < CAPTURE_RATE_WINDOW {
            return None;
        }
        let seconds = elapsed.as_secs_f64();
        let rates = CaptureRates {
            buffer_hz: f64::from(self.buffers) / seconds,
            cursor_hz: f64::from(self.cursor_samples) / seconds,
            max_cursor_gap: self.max_cursor_gap,
        };
        let last_cursor_sample = self.last_cursor_sample;
        *self = Self::new(now);
        // Carried across the boundary so a gap spanning two windows is still
        // measured rather than reset to zero halfway through.
        self.last_cursor_sample = last_cursor_sample;
        Some(rates)
    }
}

struct PipewireVideoUserData {
    format: spa::param::video::VideoInfoRaw,
    latest: watch::Sender<Option<PipewireVideoFrame>>,
    cursor_latest: watch::Sender<Option<PipewireCursorSample>>,
    error: Arc<Mutex<Option<String>>>,
    expected_width: u32,
    expected_height: u32,
    min_frame_interval: Duration,
    require_cursor_metadata: bool,
    next_frame_due: Option<Instant>,
    last_cursor_state: Option<PipewireCursorState>,
    cursor_meta_missing_since: Option<Instant>,
    cursor_meta_verified: bool,
    mainloop_ptr: usize,
    first_frame_logged: bool,
    cursor_meta_logged: bool,
    rate_meter: CaptureRateMeter,
    serial: u64,
    cursor_serial: u64,
}

fn record_pipewire_error(user_data: &PipewireUserData, message: String) {
    let mut slot = user_data
        .error
        .lock()
        .expect("PipeWire error mutex poisoned");
    *slot = Some(message);
    // SAFETY: user data and its main-loop pointer are created and destroyed on
    // the same capture thread, and callbacks cannot outlive that main loop.
    unsafe {
        pw::sys::pw_main_loop_quit(user_data.mainloop_ptr as *mut _);
    }
}

fn record_pipewire_video_error(user_data: &PipewireVideoUserData, message: String) {
    let mut slot = user_data
        .error
        .lock()
        .expect("PipeWire error mutex poisoned");
    *slot = Some(message);
    // SAFETY: user data and its main-loop pointer are created and destroyed on
    // the same capture thread, and callbacks cannot outlive that main loop.
    unsafe {
        pw::sys::pw_main_loop_quit(user_data.mainloop_ptr as *mut _);
    }
}

fn raw_frame_to_rgb_image(frame: &RawFrame) -> Result<ImageBuffer<Rgb<u8>, Vec<u8>>> {
    let mut image = ImageBuffer::<Rgb<u8>, Vec<u8>>::new(frame.width, frame.height);
    for y in 0..frame.height as usize {
        for x in 0..frame.width as usize {
            if let Some(rgb) = raw_pixel_rgb(frame, x, y) {
                image.put_pixel(x as u32, y as u32, Rgb(rgb));
            }
        }
    }
    Ok(image)
}

fn resize_rgb_image_to_fit(
    image: ImageBuffer<Rgb<u8>, Vec<u8>>,
    max_width: u32,
    max_height: u32,
) -> ImageBuffer<Rgb<u8>, Vec<u8>> {
    let max_width = max_width.max(1);
    let max_height = max_height.max(1);
    if image.width() <= max_width && image.height() <= max_height {
        return image;
    }
    let width_ratio = max_width as f32 / image.width().max(1) as f32;
    let height_ratio = max_height as f32 / image.height().max(1) as f32;
    let scale = width_ratio.min(height_ratio).min(1.0);
    let target_width = ((image.width() as f32 * scale).round() as u32).max(1);
    let target_height = ((image.height() as f32 * scale).round() as u32).max(1);
    image::imageops::resize(&image, target_width, target_height, FilterType::Triangle)
}

fn raw_pixel_rgb(frame: &RawFrame, x: usize, y: usize) -> Option<[u8; 3]> {
    match frame.format {
        RawFrameFormat::Rgb => packed_rgb(&frame.data, y, frame.stride, x, 3, [0, 1, 2]),
        RawFrameFormat::Bgr => packed_rgb(&frame.data, y, frame.stride, x, 3, [2, 1, 0]),
        RawFrameFormat::Rgba | RawFrameFormat::Rgbx => {
            packed_rgb(&frame.data, y, frame.stride, x, 4, [0, 1, 2])
        }
        RawFrameFormat::Bgra | RawFrameFormat::Bgrx => {
            packed_rgb(&frame.data, y, frame.stride, x, 4, [2, 1, 0])
        }
        RawFrameFormat::Xrgb | RawFrameFormat::Argb => {
            packed_rgb(&frame.data, y, frame.stride, x, 4, [1, 2, 3])
        }
        RawFrameFormat::Xbgr | RawFrameFormat::Abgr => {
            packed_rgb(&frame.data, y, frame.stride, x, 4, [3, 2, 1])
        }
        RawFrameFormat::Yuy2 => yuy2_rgb(frame, x, y),
        RawFrameFormat::I420 => i420_rgb(frame, x, y),
    }
}

fn raw_frame_format_for_video_format(
    format: spa::param::video::VideoFormat,
) -> Option<RawFrameFormat> {
    match format {
        spa::param::video::VideoFormat::RGB => Some(RawFrameFormat::Rgb),
        spa::param::video::VideoFormat::BGR => Some(RawFrameFormat::Bgr),
        spa::param::video::VideoFormat::RGBA => Some(RawFrameFormat::Rgba),
        spa::param::video::VideoFormat::BGRA => Some(RawFrameFormat::Bgra),
        spa::param::video::VideoFormat::RGBx => Some(RawFrameFormat::Rgbx),
        spa::param::video::VideoFormat::BGRx => Some(RawFrameFormat::Bgrx),
        spa::param::video::VideoFormat::xRGB => Some(RawFrameFormat::Xrgb),
        spa::param::video::VideoFormat::xBGR => Some(RawFrameFormat::Xbgr),
        spa::param::video::VideoFormat::ARGB => Some(RawFrameFormat::Argb),
        spa::param::video::VideoFormat::ABGR => Some(RawFrameFormat::Abgr),
        spa::param::video::VideoFormat::YUY2 => Some(RawFrameFormat::Yuy2),
        spa::param::video::VideoFormat::I420 => Some(RawFrameFormat::I420),
        _ => None,
    }
}

const fn drm_fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

fn drm_fourcc_for_video_format(format: spa::param::video::VideoFormat) -> Option<u32> {
    match format {
        spa::param::video::VideoFormat::BGRx => Some(drm_fourcc(b'X', b'R', b'2', b'4')),
        spa::param::video::VideoFormat::BGRA => Some(drm_fourcc(b'A', b'R', b'2', b'4')),
        spa::param::video::VideoFormat::RGBx => Some(drm_fourcc(b'X', b'B', b'2', b'4')),
        spa::param::video::VideoFormat::RGBA => Some(drm_fourcc(b'A', b'B', b'2', b'4')),
        spa::param::video::VideoFormat::xRGB => Some(drm_fourcc(b'B', b'G', b'R', b'X')),
        spa::param::video::VideoFormat::xBGR => Some(drm_fourcc(b'R', b'G', b'B', b'X')),
        spa::param::video::VideoFormat::ARGB => Some(drm_fourcc(b'B', b'G', b'R', b'A')),
        spa::param::video::VideoFormat::ABGR => Some(drm_fourcc(b'R', b'G', b'B', b'A')),
        spa::param::video::VideoFormat::RGB => Some(drm_fourcc(b'R', b'G', b'2', b'4')),
        spa::param::video::VideoFormat::BGR => Some(drm_fourcc(b'B', b'G', b'2', b'4')),
        spa::param::video::VideoFormat::YUY2 => Some(drm_fourcc(b'Y', b'U', b'Y', b'V')),
        _ => None,
    }
}

fn drm_fourcc_name(format: u32) -> String {
    let bytes = format.to_le_bytes();
    bytes
        .iter()
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '.'
            }
        })
        .collect()
}

fn packed_rgb(
    data: &[u8],
    y: usize,
    stride: usize,
    x: usize,
    bytes_per_pixel: usize,
    channels: [usize; 3],
) -> Option<[u8; 3]> {
    let base = y
        .checked_mul(stride)?
        .checked_add(x.checked_mul(bytes_per_pixel)?)?;
    let last = base.checked_add(*channels.iter().max()?)?;
    if last >= data.len() {
        return None;
    }
    Some([
        data[base + channels[0]],
        data[base + channels[1]],
        data[base + channels[2]],
    ])
}

fn yuy2_rgb(frame: &RawFrame, x: usize, y: usize) -> Option<[u8; 3]> {
    let base = y
        .checked_mul(frame.stride)?
        .checked_add((x / 2).checked_mul(4)?)?;
    if base + 3 >= frame.data.len() {
        return None;
    }
    let y_sample = frame.data[base + if x.is_multiple_of(2) { 0 } else { 2 }];
    let u = frame.data[base + 1];
    let v = frame.data[base + 3];
    Some(yuv_to_rgb(y_sample, u, v))
}

fn i420_rgb(frame: &RawFrame, x: usize, y: usize) -> Option<[u8; 3]> {
    let y_stride = frame.stride.max(frame.width as usize);
    let uv_stride = y_stride.div_ceil(2);
    let height = frame.height as usize;
    let uv_height = height.div_ceil(2);
    let y_offset = y.checked_mul(y_stride)?.checked_add(x)?;
    let u_plane = y_stride.checked_mul(height)?;
    let v_plane = u_plane.checked_add(uv_stride.checked_mul(uv_height)?)?;
    let uv_offset = (y / 2).checked_mul(uv_stride)?.checked_add(x / 2)?;
    let u_offset = u_plane.checked_add(uv_offset)?;
    let v_offset = v_plane.checked_add(uv_offset)?;
    if y_offset >= frame.data.len() || u_offset >= frame.data.len() || v_offset >= frame.data.len()
    {
        return None;
    }
    Some(yuv_to_rgb(
        frame.data[y_offset],
        frame.data[u_offset],
        frame.data[v_offset],
    ))
}

fn yuv_to_rgb(y: u8, u: u8, v: u8) -> [u8; 3] {
    let c = (y as i32 - 16).max(0);
    let d = u as i32 - 128;
    let e = v as i32 - 128;
    [
        clamp_u8((298 * c + 409 * e + 128) >> 8),
        clamp_u8((298 * c - 100 * d - 208 * e + 128) >> 8),
        clamp_u8((298 * c + 516 * d + 128) >> 8),
    ]
}

fn clamp_u8(value: i32) -> u8 {
    value.clamp(0, 255) as u8
}

fn hostname() -> String {
    std::env::var("HOSTNAME").unwrap_or_else(|_| "gcpub".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;
    use uuid::Uuid;

    #[test]
    fn native_reconnect_backoff_is_fast_then_bounded() {
        assert_eq!(reconnect_delay(0), Duration::from_millis(250));
        assert_eq!(reconnect_delay(5), Duration::from_secs(8));
        assert_eq!(reconnect_delay(u32::MAX), Duration::from_secs(8));
    }

    #[test]
    fn dmabuf_readback_only_bypasses_gpu_for_linear_mappable_memory() {
        assert!(!dmabuf_requires_gpu_readback(
            true,
            true,
            DRM_FORMAT_MOD_LINEAR
        ));
        assert!(dmabuf_requires_gpu_readback(
            true,
            false,
            DRM_FORMAT_MOD_LINEAR
        ));
        assert!(dmabuf_requires_gpu_readback(
            true,
            true,
            DRM_FORMAT_MOD_INVALID as u64
        ));
        assert!(dmabuf_requires_gpu_readback(true, true, 0x10));
        assert!(!dmabuf_requires_gpu_readback(
            false,
            false,
            DRM_FORMAT_MOD_INVALID as u64
        ));
    }

    #[test]
    fn explicit_modifier_is_preferred_to_implicit_when_linear_is_unavailable() {
        const EXPLICIT_MODIFIER: u64 = 0x0300_0000_0060_6010;
        assert_eq!(
            preferred_safe_readback_modifier_from_values(&[
                DRM_FORMAT_MOD_INVALID as u64,
                EXPLICIT_MODIFIER,
            ]),
            Some(EXPLICIT_MODIFIER)
        );
        assert_eq!(
            preferred_safe_readback_modifier_from_values(&[
                EXPLICIT_MODIFIER,
                DRM_FORMAT_MOD_INVALID as u64,
                DRM_FORMAT_MOD_LINEAR,
            ]),
            Some(DRM_FORMAT_MOD_LINEAR)
        );
    }

    #[test]
    fn publisher_help_shows_browser_sharing_before_native_options() {
        for flag in ["-h", "--help"] {
            let help = Args::try_parse_from(["gcpub", flag]).unwrap_err();
            assert_eq!(help.kind(), ErrorKind::DisplayHelp);
            let text = help.to_string();
            let (intro, _) = text.split_once("--ingest-addr").expect("native options");
            for command in ["gcpub share ui", "gcpub share --help"] {
                assert!(intro.contains(command), "{flag} should lead with {command}");
            }
        }
    }

    #[test]
    fn command_line_accepts_server_keys_that_begin_with_hyphens() {
        let args = Args::try_parse_from(["gcpub", "--ingest-server-key", "-server-key"]).unwrap();
        assert_eq!(args.ingest_server_key.as_deref(), Some("-server-key"));
    }

    #[test]
    fn client_config_must_be_private_regular_and_rejects_unknown_keys() {
        let root = std::env::temp_dir().join(format!("gcpub-config-{}", Uuid::new_v4()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("client.toml");
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(
            &mut file,
            b"client_id = \"desk\"\ndisplay_name = \"Desktop\"\n",
        )
        .unwrap();
        drop(file);
        assert_eq!(
            load_client_config(&path).unwrap().client_id.as_deref(),
            Some("desk")
        );

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_client_config(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&path, "unknown_security_setting = true\n").unwrap();
        assert!(load_client_config(&path).is_err());

        let link = root.join("client-link.toml");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(load_client_config(&link).is_err());
        let dangling = root.join("client-dangling.toml");
        std::os::unix::fs::symlink(root.join("missing.toml"), &dangling).unwrap();
        assert!(load_client_config(&dangling).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn generated_log_path_sanitizes_the_client_identity() {
        let log = default_log_file("desk/../../etc");
        assert_eq!(
            log.file_name().unwrap().to_string_lossy(),
            "client-desk-------etc.log"
        );
    }

    #[test]
    fn published_pipewire_mainloop_clears_pointer_before_owner_drop() {
        let slot = Arc::new(Mutex::new(None));
        {
            let _published = PublishedPipewireMainloop::new(slot.clone(), 42);
            assert_eq!(*slot.lock().unwrap(), Some(42));
        }
        assert_eq!(*slot.lock().unwrap(), None);
    }

    #[test]
    fn fd_mapping_rejects_a_slice_beyond_the_reported_extent() {
        let path = std::env::temp_dir().join(format!("glacialcast-mmap-test-{}", Uuid::new_v4()));
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.set_len(4096).unwrap();
        let fd = std::os::fd::AsRawFd::as_raw_fd(&file);

        assert_eq!(mmap_fd_slice(fd, 4000, 96, false).unwrap().len(), 96);
        assert!(mmap_fd_slice(fd, 4000, 97, false).is_none());
        assert!(mmap_fd_slice(fd, usize::MAX, 1, false).is_none());

        drop(file);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unavailable_required_portal_cursor_metadata_is_fatal() {
        let err = anyhow::anyhow!(
            "requested portal cursor mode Metadata is not available; portal advertised cursor mode mask 3"
        );
        assert!(is_fatal_publisher_error(&err));
    }

    #[test]
    fn missing_required_pipewire_cursor_metadata_is_fatal() {
        let err = anyhow::anyhow!(
            "PipeWire buffer does not include SPA_META_Cursor while --require-cursor-metadata is set"
        );
        assert!(is_fatal_publisher_error(&err));
    }

    #[test]
    fn a_missing_pipewire_output_never_falls_back_to_another_screen() {
        let node = |id| PipewireNodeGlobal {
            id,
            permissions: pw::permissions::PermissionFlags::empty(),
            version: 0,
            props: vec![],
        };
        assert!(requested_pipewire_node(&[], 17).is_err());
        assert!(requested_pipewire_node(&[node(32)], 17).is_err());
        assert_eq!(
            requested_pipewire_node(&[node(32), node(17)], 17)
                .unwrap()
                .id,
            17
        );
    }

    #[test]
    fn pipewire_disconnect_ends_capture_even_after_a_pause() {
        use pw::stream::StreamState::*;

        for states in [
            vec![Connecting, Paused, Streaming, Unconnected],
            vec![Streaming, Paused, Unconnected],
            vec![Streaming, Paused, Streaming, Unconnected],
        ] {
            let mut failures = states.into_iter().map(pipewire_stream_failure);
            assert_eq!(
                failures.next_back().flatten().as_deref(),
                Some("PipeWire stream disconnected")
            );
            assert!(failures.all(|failure| failure.is_none()));
        }
        assert_eq!(
            pipewire_stream_failure(Error("lost".into())).as_deref(),
            Some("lost")
        );
    }

    #[test]
    fn a_cursor_only_buffer_cannot_replace_the_last_picture() {
        use spa::buffer::DataType;

        assert!(has_picture(DataType::MemFd, 128, 4096, 0));
        assert!(!has_picture(DataType::MemFd, 128, 0, 0));
        assert!(!has_picture(DataType::MemPtr, 0, 4096, 0));
        assert!(has_picture(DataType::DmaBuf, 128, 0, 0));
        for flag in [
            spa::sys::SPA_CHUNK_FLAG_CORRUPTED,
            spa::sys::SPA_CHUNK_FLAG_EMPTY,
        ] {
            assert!(!has_picture(DataType::DmaBuf, 128, 4096, flag as i32));
        }
    }

    #[test]
    fn fractional_update_rate_accepts_half_to_fifteen() {
        assert_eq!(parse_update_rate("0.5").unwrap(), 0.5);
        assert_eq!(parse_update_rate("15").unwrap(), 15.0);
        assert!(parse_update_rate("0.25").is_err());
        assert!(parse_update_rate("16").is_err());
    }

    /// Counts the frames sampled from a compositor that presents one every `frame_period`.
    fn sampled_frames(frame_period: Duration, interval: Duration, span: Duration) -> u32 {
        let start = Instant::now();
        let mut due = None;
        let mut sampled = 0;
        let mut elapsed = Duration::ZERO;
        while elapsed < span {
            if let Some(next) = next_frame_due(due, start + elapsed, interval) {
                due = Some(next);
                sampled += 1;
            }
            elapsed += frame_period;
        }
        sampled
    }

    #[test]
    fn sampling_rate_does_not_drift_by_a_compositor_frame() {
        // At 165 Hz the eleventh frame lands just short of a 15 fps interval. Sampling "one
        // interval after the last sample" therefore took every twelfth: 13.75 fps, 138 frames.
        let sampled = sampled_frames(
            Duration::from_nanos(6_060_606),
            Duration::from_micros(66_667),
            Duration::from_secs(10),
        );
        assert!(
            (149..=151).contains(&sampled),
            "ten seconds at 15 fps must sample 150 frames, sampled {sampled}"
        );
    }

    #[test]
    fn sampling_does_not_burst_after_a_stall() {
        let start = Instant::now();
        let interval = Duration::from_millis(100);
        let due = next_frame_due(None, start, interval);
        let after_stall = start + Duration::from_secs(5);
        let resumed = next_frame_due(due, after_stall, interval);
        assert_eq!(
            resumed,
            Some(after_stall + interval),
            "the schedule must restart from the first frame after a stall"
        );
        assert_eq!(
            next_frame_due(resumed, after_stall + Duration::from_millis(10), interval),
            None,
            "a frame inside the restarted interval must be skipped"
        );
    }

    fn raw_frame(serial: u64) -> RawFrame {
        RawFrame {
            serial,
            width: 2,
            height: 2,
            stride: 8,
            format: RawFrameFormat::Rgbx,
            data: vec![0; 16],
        }
    }

    /// A cursor that never moves; its sender is leaked so the channel stays open.
    fn still_cursor() -> watch::Receiver<Option<PipewireCursorSample>> {
        let (sender, receiver) = watch::channel(None);
        std::mem::forget(sender);
        receiver
    }

    #[tokio::test(start_paused = true)]
    async fn cursor_moving_over_an_unchanged_screen_does_not_wait_for_the_heartbeat() {
        let (_frames, mut latest) = watch::channel(Some(raw_frame(7)));
        let (cursor_sender, mut cursor) = watch::channel(None);
        let started = tokio::time::Instant::now();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let moved = PipewireCursorSample {
                serial: 1,
                x: 10.0,
                y: 10.0,
                visible: true,
                source_width: 2,
                source_height: 2,
                bitmap: None,
            };
            cursor_sender.send(Some(moved)).unwrap();
            std::future::pending::<()>().await;
        });
        let heartbeat = Duration::from_secs(30);
        let frame = next_raw_frame(&mut latest, &mut cursor, 0, &Mutex::new(None), 7, heartbeat)
            .await
            .unwrap_or_else(|error| panic!("{error:#}"));
        assert_eq!(
            frame.serial, 7,
            "the held picture carries the cursor update"
        );
        assert_eq!(started.elapsed(), Duration::from_millis(40));
    }

    #[tokio::test(start_paused = true)]
    async fn unchanged_screen_is_encoded_again_after_the_heartbeat() {
        let (_sender, mut latest) = watch::channel(Some(raw_frame(7)));
        let started = tokio::time::Instant::now();
        let frame = next_raw_frame(
            &mut latest,
            &mut still_cursor(),
            0,
            &Mutex::new(None),
            7,
            Duration::from_secs(30),
        )
        .await
        .expect("a silent stream that already produced a frame must not fail");
        assert_eq!(frame.serial, 7);
        assert_eq!(started.elapsed(), Duration::from_secs(30));
    }

    #[tokio::test(start_paused = true)]
    async fn new_frame_is_encoded_without_waiting_for_the_heartbeat() {
        let (sender, mut latest) = watch::channel(Some(raw_frame(7)));
        let started = tokio::time::Instant::now();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            sender.send(Some(raw_frame(8))).unwrap();
            std::future::pending::<()>().await;
        });
        let frame = next_raw_frame(
            &mut latest,
            &mut still_cursor(),
            0,
            &Mutex::new(None),
            7,
            Duration::from_secs(30),
        )
        .await
        .unwrap();
        assert_eq!(frame.serial, 8);
        assert_eq!(started.elapsed(), Duration::from_millis(40));
    }

    #[tokio::test(start_paused = true)]
    async fn stream_that_never_produces_a_frame_fails() {
        let (_sender, mut latest) = watch::channel(None);
        let error = next_raw_frame(
            &mut latest,
            &mut still_cursor(),
            0,
            &Mutex::new(None),
            0,
            Duration::from_secs(300),
        )
        .await
        .err()
        .expect("the wait must fail");
        assert!(
            error
                .to_string()
                .contains("timed out waiting for a PipeWire frame")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn stopped_capture_thread_fails_instead_of_repeating_the_held_frame() {
        let (sender, mut latest) = watch::channel(Some(raw_frame(7)));
        drop(sender);
        let error = next_raw_frame(
            &mut latest,
            &mut still_cursor(),
            0,
            &Mutex::new(None),
            7,
            Duration::from_secs(30),
        )
        .await
        .err()
        .expect("the wait must fail");
        assert!(error.to_string().contains("capture thread stopped"));
    }

    #[test]
    fn fractionally_scaled_output_is_not_refused_as_wrong_source() {
        // niri reports these 3840x2160 outputs at scale 1.3 as 1661x2953 (rotated) and 2953x1661.
        assert!(negotiated_size_matches_source((1661, 2953), (2160, 3840)));
        assert!(negotiated_size_matches_source((2953, 1661), (3840, 2160)));
        assert!(negotiated_size_matches_source((1920, 1080), (1920, 1080)));
    }

    #[test]
    fn source_with_another_aspect_is_still_refused() {
        assert!(!negotiated_size_matches_source((1661, 2953), (3840, 2160)));
        assert!(!negotiated_size_matches_source((1920, 1080), (1280, 1024)));
        assert!(!negotiated_size_matches_source((1920, 1080), (0, 0)));
    }

    #[test]
    fn idle_heartbeat_is_bounded() {
        assert!((parse_idle_heartbeat_seconds("0.5").unwrap() - 0.5).abs() < f64::EPSILON);
        assert!((parse_idle_heartbeat_seconds("1").unwrap() - 1.0).abs() < f64::EPSILON);
        assert!((parse_idle_heartbeat_seconds("300").unwrap() - 300.0).abs() < f64::EPSILON);
        assert!(parse_idle_heartbeat_seconds("0.1").is_err());
        assert!(parse_idle_heartbeat_seconds("0").is_err());
        assert!(parse_idle_heartbeat_seconds("301").is_err());
        assert!(parse_idle_heartbeat_seconds("NaN").is_err());
    }

    #[test]
    fn test_patterns_model_static_typing_scroll_and_motion_damage() {
        let mut static_pattern = TestPatternCapture::new(96, 96, TestPatternMode::Static);
        let static_first = static_pattern.next_rgb();
        let static_second = static_pattern.next_rgb();
        assert_eq!(static_first, static_second);

        let mut typing = TestPatternCapture::new(96, 96, TestPatternMode::Typing);
        let first = typing.next_rgb();
        let second = typing.next_rgb();
        assert_eq!(first, second);
        typing.next_rgb();
        let fourth = typing.next_rgb();
        assert_ne!(second, fourth);

        for mode in [TestPatternMode::Scroll, TestPatternMode::Motion] {
            let mut pattern = TestPatternCapture::new(96, 96, mode);
            let first = pattern.next_rgb();
            let second = pattern.next_rgb();
            assert_ne!(first, second);
        }
    }

    #[test]
    fn pipewire_capture_rate_tracks_cursor_rate_above_frame_rate() {
        assert_eq!(pipewire_capture_rate(1.0, 30), 30.0);
        assert_eq!(pipewire_capture_rate(15.0, 10), 15.0);
        // The default cursor rate must survive intact: niri delivers cursor
        // metadata at the panel rate, and clamping here would discard half of
        // it before the publisher ever sees it.
        assert_eq!(pipewire_capture_rate(1.0, 60), 60.0);
        assert_eq!(pipewire_capture_rate(15.0, 240), 120.0);
    }

    #[test]
    fn capture_rate_meter_reports_once_per_window() {
        let start = Instant::now();
        let mut meter = CaptureRateMeter::new(start);
        assert!(meter.record(start + Duration::from_secs(1), true).is_none());
        let rates = meter
            .record(start + CAPTURE_RATE_WINDOW, false)
            .expect("the window closes once it is full");
        assert!((rates.buffer_hz - 0.4).abs() < 1e-9, "{}", rates.buffer_hz);
        assert!((rates.cursor_hz - 0.2).abs() < 1e-9, "{}", rates.cursor_hz);
        // A closed window restarts empty rather than accumulating forever.
        assert!(
            meter
                .record(start + CAPTURE_RATE_WINDOW + Duration::from_secs(1), true)
                .is_none()
        );
    }

    /// An average rate hides a pause, and a pause is what a person sees. The
    /// gap has to survive a window boundary too, or a stall straddling one
    /// would be reported as two short ones.
    #[test]
    fn capture_rate_meter_measures_the_worst_pause_across_windows() {
        let start = Instant::now();
        let mut meter = CaptureRateMeter::new(start);
        let step = Duration::from_millis(20);
        meter.record(start, true);
        meter.record(start + step, true);
        // One 500 ms hole, with steady sampling either side of it, so the
        // reported gap has to be the hole rather than the sampling interval.
        meter.record(start + Duration::from_millis(520), true);
        let mut at = Duration::from_millis(520);
        let mut closed = None;
        while closed.is_none() {
            at += step;
            closed = meter.record(start + at, true);
        }
        let rates = closed.expect("the window closes once it is full");
        assert_eq!(rates.max_cursor_gap, Duration::from_millis(500));

        // The next window starts fresh, but still remembers when the last
        // sample was, so a gap straddling the boundary is measured whole
        // rather than as two shorter ones.
        at += Duration::from_millis(300);
        let mut closed = meter.record(start + at, true);
        while closed.is_none() {
            at += step;
            closed = meter.record(start + at, true);
        }
        let next = closed.expect("the second window closes too");
        assert!(
            next.max_cursor_gap >= Duration::from_millis(300),
            "a gap across the window boundary was lost: {:?}",
            next.max_cursor_gap
        );
    }

    #[test]
    fn portal_restore_tokens_round_trip_and_reject_junk() {
        let root = std::env::temp_dir().join(format!("glacialcast-portal-{}", Uuid::new_v4()));
        let path = root.join("portal.token");

        // Nothing stored yet means "prompt", not an error.
        assert_eq!(PortalRestoreToken::load(path.clone()).value(), None);

        PortalRestoreToken::load(path.clone()).save("opaque-token-value");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "the grant token must not be readable by other users"
        );
        assert_eq!(
            PortalRestoreToken::load(path.clone()).value(),
            Some("opaque-token-value")
        );

        // Replacing it is atomic and leaves no temporary behind.
        PortalRestoreToken::load(path.clone()).save("second-token");
        assert_eq!(
            PortalRestoreToken::load(path.clone()).value(),
            Some("second-token")
        );
        assert!(!path.with_extension("tmp").exists());

        // A malformed file falls back to prompting rather than replaying junk.
        std::fs::write(&path, "  \n").unwrap();
        assert_eq!(PortalRestoreToken::load(path.clone()).value(), None);
        std::fs::write(&path, "has space").unwrap();
        assert_eq!(PortalRestoreToken::load(path.clone()).value(), None);
        std::fs::write(&path, "x".repeat(MAX_PORTAL_RESTORE_TOKEN_LEN + 1)).unwrap();
        assert_eq!(PortalRestoreToken::load(path.clone()).value(), None);

        // An implausibly long token from the portal is not stored at all.
        std::fs::remove_file(&path).unwrap();
        PortalRestoreToken::load(path.clone()).save(&"y".repeat(MAX_PORTAL_RESTORE_TOKEN_LEN + 1));
        assert!(!path.exists());

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn portal_token_paths_sanitize_the_client_identity() {
        assert_eq!(
            default_portal_token_file("desk/../etc")
                .file_name()
                .unwrap(),
            "portal-desk----etc.token"
        );
        assert_eq!(
            default_portal_token_file("///").file_name().unwrap(),
            "portal-client.token"
        );
    }

    #[test]
    fn source_labels_are_reduced_to_relay_safe_characters() {
        assert_eq!(sanitize_source_label("DP-3"), "DP-3");
        assert_eq!(sanitize_source_label("HDMI-A-1"), "HDMI-A-1");
        // The relay splits the durable identity on the first colon, so a
        // connector containing one must never survive into a label.
        assert_eq!(sanitize_source_label("desk:evil"), "desk-evil");
        assert_eq!(sanitize_source_label("../../etc"), "etc");
        assert_eq!(sanitize_source_label(""), "output");
        assert_eq!(sanitize_source_label("---"), "output");
        assert!(sanitize_source_label(&"x".repeat(200)).len() <= 64);
    }

    #[test]
    fn dmabuf_dimensions_preserve_aspect_ratio_and_encoder_constraints() {
        assert_eq!(fit_even_dimensions(3840, 2160, 1280, 720), (1280, 720));
        assert_eq!(fit_even_dimensions(1920, 1200, 1280, 720), (1152, 720));
        assert_eq!(fit_even_dimensions(1279, 719, 1280, 720), (1278, 718));
        assert_eq!(fit_even_dimensions(1, 1, 1, 1), (2, 2));
    }

    #[test]
    fn portal_cursor_mode_prefers_metadata_and_accepts_explicit_embedded() {
        let available = PORTAL_CURSOR_HIDDEN | PORTAL_CURSOR_EMBEDDED | PORTAL_CURSOR_METADATA;
        assert_eq!(
            select_portal_cursor_mode(available, PortalCursorMode::Auto).unwrap(),
            PORTAL_CURSOR_METADATA
        );
        assert_eq!(
            select_portal_cursor_mode(available, PortalCursorMode::Embedded).unwrap(),
            PORTAL_CURSOR_EMBEDDED
        );
        assert_eq!(
            select_portal_cursor_mode(available, PortalCursorMode::Hidden).unwrap(),
            PORTAL_CURSOR_HIDDEN
        );
    }

    #[test]
    fn portal_cursor_mode_rejects_unavailable_explicit_mode() {
        assert!(
            select_portal_cursor_mode(PORTAL_CURSOR_EMBEDDED, PortalCursorMode::Metadata).is_err()
        );
    }

    #[test]
    fn mutter_cursor_mode_uses_mutter_numbering() {
        assert_eq!(
            select_mutter_cursor_mode(4, PortalCursorMode::Metadata).unwrap(),
            2
        );
        assert_eq!(
            select_mutter_cursor_mode(4, PortalCursorMode::Embedded).unwrap(),
            1
        );
        assert_eq!(
            select_mutter_cursor_mode(4, PortalCursorMode::Hidden).unwrap(),
            0
        );
        assert!(select_mutter_cursor_mode(1, PortalCursorMode::Metadata).is_err());
    }

    #[test]
    fn pipewire_cursor_meta_request_reserves_bitmap_space() {
        assert!(
            pipewire_cursor_meta_size(PIPEWIRE_CURSOR_DEFAULT_BITMAP_SIDE)
                >= (std::mem::size_of::<spa::sys::spa_meta_cursor>()
                    + std::mem::size_of::<spa::sys::spa_meta_bitmap>()
                    + PIPEWIRE_CURSOR_DEFAULT_BITMAP_SIDE * PIPEWIRE_CURSOR_DEFAULT_BITMAP_SIDE * 4)
                    as i32
        );
    }

    #[test]
    fn pipewire_cursor_meta_request_negotiates_ecosystem_bitmap_range() {
        let bytes = build_pipewire_cursor_meta_param_pod().unwrap();
        let pod = spa::pod::Pod::from_bytes(&bytes).unwrap();
        let object = <&spa::pod::PodObject>::try_from(pod).unwrap();
        let meta_type = object
            .find_prop(spa::utils::Id(spa::sys::SPA_PARAM_META_type))
            .expect("cursor meta request type property");
        assert_eq!(
            meta_type.value().get_id().unwrap(),
            spa::utils::Id(spa::sys::SPA_META_Cursor)
        );
        let size = object
            .find_prop(spa::utils::Id(spa::sys::SPA_PARAM_META_size))
            .expect("cursor meta request size property");
        let mut size_bytes = size.value().as_bytes().to_vec();
        size_bytes.resize(size_bytes.len().next_multiple_of(8), 0);
        let (_, value) =
            spa::pod::deserialize::PodDeserializer::deserialize_from::<spa::pod::Value>(
                &size_bytes,
            )
            .unwrap();
        let spa::pod::Value::Choice(spa::pod::ChoiceValue::Int(choice)) = value else {
            panic!("cursor meta size must be an integer choice range");
        };
        assert_eq!(
            choice.1,
            spa::utils::ChoiceEnum::Range {
                default: pipewire_cursor_meta_size(PIPEWIRE_CURSOR_DEFAULT_BITMAP_SIDE),
                min: pipewire_cursor_meta_size(PIPEWIRE_CURSOR_MIN_BITMAP_SIDE),
                max: pipewire_cursor_meta_size(PIPEWIRE_CURSOR_NEGOTIATED_MAX_BITMAP_SIDE),
            }
        );
    }

    #[test]
    fn pipewire_cursor_metadata_coalesces_duplicates_without_losing_changes() {
        let mut cursor = spa::sys::spa_meta_cursor {
            id: 7,
            flags: 0,
            position: spa::sys::spa_point { x: 25, y: 40 },
            hotspot: spa::sys::spa_point { x: 0, y: 0 },
            bitmap_offset: 0,
        };
        let mut meta = spa::sys::spa_meta {
            type_: spa::sys::SPA_META_Cursor,
            size: std::mem::size_of::<spa::sys::spa_meta_cursor>() as u32,
            data: (&mut cursor as *mut spa::sys::spa_meta_cursor).cast(),
        };
        let buffer = spa::sys::spa_buffer {
            n_metas: 1,
            n_datas: 0,
            metas: &mut meta,
            datas: ptr::null_mut(),
        };
        let mut serial = 0;
        let mut last_state = None;

        let first = pipewire_cursor_sample(&buffer, 100, 80, &mut serial, &mut last_state)
            .expect("first cursor sample");
        assert_eq!(first.serial, 1);
        assert_eq!(first.x, 25.0);
        assert_eq!(first.y, 40.0);
        assert!(first.visible);
        assert!(first.bitmap.is_none());
        assert!(pipewire_cursor_sample(&buffer, 100, 80, &mut serial, &mut last_state).is_none());

        // SAFETY: `meta.data` points to the live `cursor` fixture.
        unsafe {
            (*meta.data.cast::<spa::sys::spa_meta_cursor>()).position.x = 30;
        }
        let moved = pipewire_cursor_sample(&buffer, 100, 80, &mut serial, &mut last_state)
            .expect("changed cursor sample");
        assert_eq!(moved.serial, 2);
        assert_eq!(moved.x, 30.0);
    }

    #[test]
    fn pipewire_cursor_metadata_decodes_bitmap_and_hotspot() {
        #[repr(C)]
        struct CursorMetaFixture {
            cursor: spa::sys::spa_meta_cursor,
            bitmap: spa::sys::spa_meta_bitmap,
            pixels: [u8; 16],
        }

        let bitmap_offset = std::mem::offset_of!(CursorMetaFixture, bitmap);
        let pixel_offset = std::mem::offset_of!(CursorMetaFixture, pixels) - bitmap_offset;
        let rgba_pixels = [
            255, 0, 0, 255, 0, 255, 0, 128, 0, 0, 255, 64, 255, 255, 255, 0,
        ];
        let mut fixture = CursorMetaFixture {
            cursor: spa::sys::spa_meta_cursor {
                id: 11,
                flags: 0,
                position: spa::sys::spa_point { x: 25, y: 40 },
                hotspot: spa::sys::spa_point { x: 3, y: 4 },
                bitmap_offset: bitmap_offset as u32,
            },
            bitmap: spa::sys::spa_meta_bitmap {
                format: spa::sys::SPA_VIDEO_FORMAT_RGBA,
                size: spa::sys::spa_rectangle {
                    width: 2,
                    height: 2,
                },
                stride: 8,
                offset: pixel_offset as u32,
            },
            pixels: rgba_pixels,
        };
        let mut meta = spa::sys::spa_meta {
            type_: spa::sys::SPA_META_Cursor,
            size: std::mem::size_of::<CursorMetaFixture>() as u32,
            data: (&mut fixture.cursor as *mut spa::sys::spa_meta_cursor).cast(),
        };
        let buffer = spa::sys::spa_buffer {
            n_metas: 1,
            n_datas: 0,
            metas: &mut meta,
            datas: ptr::null_mut(),
        };

        let PipewireCursorUpdate::Visible(state) = pipewire_cursor_update(&buffer) else {
            panic!("expected visible cursor state");
        };
        let bitmap = state.bitmap.expect("cursor bitmap");
        assert_eq!(bitmap.width, 2);
        assert_eq!(bitmap.height, 2);
        assert_eq!(bitmap.hotspot_x, 1);
        assert_eq!(bitmap.hotspot_y, 1);
        assert_eq!(bitmap.rgba.as_ref(), &rgba_pixels);

        let mut serial = 0;
        let mut last_state = None;
        let first = pipewire_cursor_sample(&buffer, 100, 80, &mut serial, &mut last_state)
            .expect("bitmap cursor sample");
        // SAFETY: `meta.data` points to the live cursor fixture.
        unsafe {
            let cursor = &mut *meta.data.cast::<spa::sys::spa_meta_cursor>();
            cursor.position.x = 26;
            cursor.bitmap_offset = 0;
        }
        let moved = pipewire_cursor_sample(&buffer, 100, 80, &mut serial, &mut last_state)
            .expect("position-only cursor sample");
        assert!(Arc::ptr_eq(
            first.bitmap.as_ref().unwrap(),
            moved.bitmap.as_ref().unwrap()
        ));
    }

    #[test]
    fn cursor_image_is_sent_again_when_a_key_group_starts() {
        let bitmap = Arc::new(CursorBitmap {
            width: 1,
            height: 1,
            hotspot_x: 0,
            hotspot_y: 0,
            rgba: Arc::from([1, 2, 3, 4]),
        });
        let message = || CursorMessage {
            x: 10.0,
            y: 20.0,
            visible: true,
            source_width: 100,
            source_height: 100,
            bitmap: Some(Arc::clone(&bitmap)),
        };
        let mut state = CursorBitmapState::default();
        let first = cursor_to_event(message(), 10, 100, 100, &mut state).unwrap();
        let repeated = cursor_to_event(message(), 20, 100, 100, &mut state).unwrap();
        state.resend_image();
        let group_start = cursor_to_event(message(), 30, 100, 100, &mut state).unwrap();
        assert!(first.bitmap.is_some() && repeated.bitmap.is_none());
        assert!(
            group_start.bitmap.is_some(),
            "a viewer that joins at a key group must receive the cursor image with it"
        );
        assert_eq!(group_start.bitmap_id, first.bitmap_id);
    }

    #[test]
    fn cursor_sends_bitmap_pixels_on_change_and_periodic_refresh() {
        let rgba = [255, 0, 0, 255, 0, 255, 0, 255];
        let bitmap = Arc::new(CursorBitmap {
            width: 2,
            height: 1,
            hotspot_x: 1,
            hotspot_y: 0,
            rgba: Arc::from(rgba),
        });
        let message = |bitmap| CursorMessage {
            x: 10.0,
            y: 20.0,
            visible: true,
            source_width: 100,
            source_height: 100,
            bitmap,
        };
        let mut state = CursorBitmapState::default();
        let first =
            cursor_to_event(message(Some(Arc::clone(&bitmap))), 10, 100, 100, &mut state).unwrap();
        let repeated =
            cursor_to_event(message(Some(Arc::clone(&bitmap))), 20, 100, 100, &mut state).unwrap();
        let refreshed = cursor_to_event(
            message(Some(bitmap)),
            CURSOR_BITMAP_REFRESH_TICKS + 10,
            100,
            100,
            &mut state,
        )
        .unwrap();
        let position_only = cursor_to_event(
            message(None),
            CURSOR_BITMAP_REFRESH_TICKS + 20,
            100,
            100,
            &mut state,
        )
        .unwrap();

        assert!(first.bitmap.is_some());
        assert!(repeated.bitmap.is_none());
        assert!(refreshed.bitmap.is_some());
        assert_eq!(repeated.bitmap_id, first.bitmap_id);
        assert_eq!(refreshed.bitmap_id, first.bitmap_id);
        assert_eq!(position_only.bitmap_id, first.bitmap_id);
    }

    #[test]
    fn cursor_scales_clamps_and_hides_coordinates() {
        let message = |x, y, visible| CursorMessage {
            x,
            y,
            visible,
            source_width: 200,
            source_height: 100,
            bitmap: None,
        };
        let mut state = CursorBitmapState::default();

        let scaled = cursor_to_event(message(50.0, 25.0, true), 1, 100, 200, &mut state).unwrap();
        assert_eq!(scaled.x_micropixels, 25_000_000);
        assert_eq!(scaled.y_micropixels, 50_000_000);
        assert!(scaled.visible);

        let clamped =
            cursor_to_event(message(-10.0, f32::INFINITY, true), 2, 100, 200, &mut state).unwrap();
        assert_eq!(clamped.x_micropixels, 0);
        assert_eq!(clamped.y_micropixels, 0);

        let hidden = cursor_to_event(message(50.0, 25.0, false), 3, 100, 200, &mut state).unwrap();
        assert_eq!(hidden.x_micropixels, 0);
        assert_eq!(hidden.y_micropixels, 0);
        assert!(!hidden.visible);
    }

    #[test]
    fn test_pattern_cursor_cycles_through_visible_and_hidden_states() {
        assert!(test_pattern_cursor_visible(1));
        assert!(test_pattern_cursor_visible(19));
        assert!(!test_pattern_cursor_visible(20));
        assert!(!test_pattern_cursor_visible(29));
        assert!(test_pattern_cursor_visible(30));
    }

    #[test]
    fn cursor_rejects_inconsistent_bitmap_dimensions() {
        let cursor = CursorMessage {
            x: 0.0,
            y: 0.0,
            visible: true,
            source_width: 1,
            source_height: 1,
            bitmap: Some(Arc::new(CursorBitmap {
                width: 2,
                height: 2,
                hotspot_x: 0,
                hotspot_y: 0,
                rgba: Arc::from([0u8; 15]),
            })),
        };
        assert!(cursor_to_event(cursor, 0, 1, 1, &mut CursorBitmapState::default()).is_err());
    }

    #[test]
    fn pipewire_cursor_pixel_formats_convert_without_panicking_on_short_input() {
        let pixel = [10, 20, 30, 40];
        for (format, expected) in [
            (spa::sys::SPA_VIDEO_FORMAT_RGBA, [10, 20, 30, 40]),
            (spa::sys::SPA_VIDEO_FORMAT_BGRA, [30, 20, 10, 40]),
            (spa::sys::SPA_VIDEO_FORMAT_ARGB, [20, 30, 40, 10]),
            (spa::sys::SPA_VIDEO_FORMAT_ABGR, [40, 30, 20, 10]),
            (spa::sys::SPA_VIDEO_FORMAT_RGBx, [10, 20, 30, 255]),
            (spa::sys::SPA_VIDEO_FORMAT_BGRx, [30, 20, 10, 255]),
            (spa::sys::SPA_VIDEO_FORMAT_xRGB, [20, 30, 40, 255]),
            (spa::sys::SPA_VIDEO_FORMAT_xBGR, [40, 30, 20, 255]),
        ] {
            assert_eq!(cursor_pixel_as_rgba(format, &pixel), Some(expected));
        }
        assert_eq!(
            cursor_pixel_as_rgba(spa::sys::SPA_VIDEO_FORMAT_RGBA, &[1, 2, 3]),
            None
        );
        assert_eq!(
            cursor_pixel_as_rgba(spa::sys::SPA_VIDEO_FORMAT_UNKNOWN, &pixel),
            None
        );
    }

    #[test]
    fn pipewire_cursor_bitmap_rejects_malformed_layouts_and_excessive_dimensions() {
        #[repr(C)]
        struct CursorMetaFixture {
            cursor: spa::sys::spa_meta_cursor,
            bitmap: spa::sys::spa_meta_bitmap,
            pixels: [u8; 16],
        }

        let bitmap_offset = std::mem::offset_of!(CursorMetaFixture, bitmap);
        let pixel_offset = std::mem::offset_of!(CursorMetaFixture, pixels) - bitmap_offset;
        let mut fixture = CursorMetaFixture {
            cursor: spa::sys::spa_meta_cursor {
                id: 1,
                flags: 0,
                position: spa::sys::spa_point { x: 0, y: 0 },
                hotspot: spa::sys::spa_point { x: 0, y: 0 },
                bitmap_offset: bitmap_offset as u32,
            },
            bitmap: spa::sys::spa_meta_bitmap {
                format: spa::sys::SPA_VIDEO_FORMAT_RGBA,
                size: spa::sys::spa_rectangle {
                    width: 2,
                    height: 2,
                },
                stride: 8,
                offset: pixel_offset as u32,
            },
            pixels: [0; 16],
        };
        let meta = spa::sys::spa_meta {
            type_: spa::sys::SPA_META_Cursor,
            size: std::mem::size_of::<CursorMetaFixture>() as u32,
            data: (&mut fixture.cursor as *mut spa::sys::spa_meta_cursor).cast(),
        };

        fixture.bitmap.stride = 7;
        assert!(pipewire_cursor_bitmap(&meta, &fixture.cursor).is_none());
        fixture.bitmap.stride = 8;
        fixture.bitmap.offset = 0;
        assert!(pipewire_cursor_bitmap(&meta, &fixture.cursor).is_none());
        fixture.bitmap.offset = pixel_offset as u32;
        fixture.bitmap.size.width = PIPEWIRE_CURSOR_MAX_BITMAP_SIDE as u32 + 1;
        assert!(pipewire_cursor_bitmap(&meta, &fixture.cursor).is_none());
        fixture.bitmap.size.width = 2;
        fixture.cursor.bitmap_offset = 1;
        assert!(pipewire_cursor_bitmap(&meta, &fixture.cursor).is_none());
    }

    #[test]
    fn pipewire_cursor_metadata_zero_id_hides_a_visible_cursor_once() {
        let mut cursor = spa::sys::spa_meta_cursor {
            id: 7,
            flags: 0,
            position: spa::sys::spa_point { x: 12, y: 18 },
            hotspot: spa::sys::spa_point { x: 0, y: 0 },
            bitmap_offset: 0,
        };
        let mut meta = spa::sys::spa_meta {
            type_: spa::sys::SPA_META_Cursor,
            size: std::mem::size_of::<spa::sys::spa_meta_cursor>() as u32,
            data: (&mut cursor as *mut spa::sys::spa_meta_cursor).cast(),
        };
        let buffer = spa::sys::spa_buffer {
            n_metas: 1,
            n_datas: 0,
            metas: &mut meta,
            datas: ptr::null_mut(),
        };

        let mut serial = 0;
        let mut last_state = None;
        assert!(
            pipewire_cursor_sample(&buffer, 100, 80, &mut serial, &mut last_state)
                .unwrap()
                .visible
        );

        // SAFETY: `meta.data` points to the live `cursor` fixture.
        unsafe {
            (*meta.data.cast::<spa::sys::spa_meta_cursor>()).id = 0;
        }
        let hidden = pipewire_cursor_sample(&buffer, 100, 80, &mut serial, &mut last_state)
            .expect("cursor hidden update");
        assert!(!hidden.visible);
        assert!(hidden.bitmap.is_none());
        assert!(pipewire_cursor_sample(&buffer, 100, 80, &mut serial, &mut last_state).is_none());
    }

    #[test]
    fn pipewire_buffer_cursor_meta_detection_distinguishes_busy_meta() {
        let mut busy_meta = spa::sys::spa_meta {
            type_: spa::sys::SPA_META_Busy,
            size: 8,
            data: ptr::null_mut(),
        };
        let busy_buffer = spa::sys::spa_buffer {
            n_metas: 1,
            n_datas: 0,
            metas: &mut busy_meta,
            datas: ptr::null_mut(),
        };
        assert!(!pipewire_buffer_has_cursor_meta(&busy_buffer));

        let mut cursor = spa::sys::spa_meta_cursor {
            id: 0,
            flags: 0,
            position: spa::sys::spa_point { x: 0, y: 0 },
            hotspot: spa::sys::spa_point { x: 0, y: 0 },
            bitmap_offset: 0,
        };
        let mut metas = [
            spa::sys::spa_meta {
                type_: spa::sys::SPA_META_Busy,
                size: 8,
                data: ptr::null_mut(),
            },
            spa::sys::spa_meta {
                type_: spa::sys::SPA_META_Cursor,
                size: std::mem::size_of::<spa::sys::spa_meta_cursor>() as u32,
                data: (&mut cursor as *mut spa::sys::spa_meta_cursor).cast(),
            },
        ];
        let cursor_buffer = spa::sys::spa_buffer {
            n_metas: metas.len() as u32,
            n_datas: 0,
            metas: metas.as_mut_ptr(),
            datas: ptr::null_mut(),
        };
        assert!(pipewire_buffer_has_cursor_meta(&cursor_buffer));

        // SAFETY: `cursor_buffer.metas` points to the two-element `metas` fixture.
        unsafe {
            (*cursor_buffer.metas.add(1)).data = ptr::null_mut();
        }
        assert!(!pipewire_buffer_has_cursor_meta(&cursor_buffer));
        // SAFETY: the fixture and cursor both remain live for this assertion.
        unsafe {
            (*cursor_buffer.metas.add(1)).data =
                (&mut cursor as *mut spa::sys::spa_meta_cursor).cast();
            (*cursor_buffer.metas.add(1)).size =
                std::mem::size_of::<spa::sys::spa_meta_cursor>() as u32 - 1;
        }
        assert!(!pipewire_buffer_has_cursor_meta(&cursor_buffer));
    }

    #[test]
    fn required_pipewire_cursor_metadata_waits_during_grace() {
        let mut busy_meta = spa::sys::spa_meta {
            type_: spa::sys::SPA_META_Busy,
            size: 8,
            data: ptr::null_mut(),
        };
        let buffer = spa::sys::spa_buffer {
            n_metas: 1,
            n_datas: 0,
            metas: &mut busy_meta,
            datas: ptr::null_mut(),
        };
        let now = Instant::now();
        let mut verified = false;
        let mut missing_since = None;

        assert_eq!(
            pipewire_cursor_metadata_gate(&buffer, true, &mut verified, &mut missing_since, now,),
            PipewireCursorMetadataGate::Pending
        );
        assert!(!verified);
        assert!(missing_since.is_some());
    }

    #[test]
    fn required_pipewire_cursor_metadata_fails_after_grace() {
        let mut busy_meta = spa::sys::spa_meta {
            type_: spa::sys::SPA_META_Busy,
            size: 8,
            data: ptr::null_mut(),
        };
        let buffer = spa::sys::spa_buffer {
            n_metas: 1,
            n_datas: 0,
            metas: &mut busy_meta,
            datas: ptr::null_mut(),
        };
        let now = Instant::now();
        let mut verified = false;
        let mut missing_since = Some(now - PIPEWIRE_CURSOR_METADATA_GRACE);

        assert_eq!(
            pipewire_cursor_metadata_gate(&buffer, true, &mut verified, &mut missing_since, now,),
            PipewireCursorMetadataGate::Fatal
        );
        assert!(!verified);
    }

    #[test]
    fn required_pipewire_cursor_metadata_recovers_when_meta_appears() {
        let mut cursor = spa::sys::spa_meta_cursor {
            id: 0,
            flags: 0,
            position: spa::sys::spa_point { x: 0, y: 0 },
            hotspot: spa::sys::spa_point { x: 0, y: 0 },
            bitmap_offset: 0,
        };
        let mut cursor_meta = spa::sys::spa_meta {
            type_: spa::sys::SPA_META_Cursor,
            size: std::mem::size_of::<spa::sys::spa_meta_cursor>() as u32,
            data: (&mut cursor as *mut spa::sys::spa_meta_cursor).cast(),
        };
        let buffer = spa::sys::spa_buffer {
            n_metas: 1,
            n_datas: 0,
            metas: &mut cursor_meta,
            datas: ptr::null_mut(),
        };
        let now = Instant::now();
        let mut verified = false;
        let mut missing_since = Some(now - Duration::from_secs(1));

        assert_eq!(
            pipewire_cursor_metadata_gate(&buffer, true, &mut verified, &mut missing_since, now,),
            PipewireCursorMetadataGate::Ready
        );
        assert!(verified);
        assert!(missing_since.is_none());
    }

    #[test]
    fn required_pipewire_cursor_metadata_fails_if_allocation_disappears() {
        let mut cursor = spa::sys::spa_meta_cursor {
            id: 0,
            flags: 0,
            position: spa::sys::spa_point { x: 0, y: 0 },
            hotspot: spa::sys::spa_point { x: 0, y: 0 },
            bitmap_offset: 0,
        };
        let mut meta = spa::sys::spa_meta {
            type_: spa::sys::SPA_META_Cursor,
            size: std::mem::size_of::<spa::sys::spa_meta_cursor>() as u32,
            data: (&mut cursor as *mut spa::sys::spa_meta_cursor).cast(),
        };
        let buffer = spa::sys::spa_buffer {
            n_metas: 1,
            n_datas: 0,
            metas: &mut meta,
            datas: ptr::null_mut(),
        };
        let now = Instant::now();
        let mut verified = false;
        let mut missing_since = None;
        assert_eq!(
            pipewire_cursor_metadata_gate(&buffer, true, &mut verified, &mut missing_since, now),
            PipewireCursorMetadataGate::Ready
        );

        // SAFETY: `buffer.metas` points to the live one-element metadata fixture.
        unsafe {
            (*buffer.metas).data = ptr::null_mut();
        }
        assert_eq!(
            pipewire_cursor_metadata_gate(
                &buffer,
                true,
                &mut verified,
                &mut missing_since,
                now + Duration::from_millis(1)
            ),
            PipewireCursorMetadataGate::Pending
        );
        assert_eq!(
            pipewire_cursor_metadata_gate(
                &buffer,
                true,
                &mut verified,
                &mut missing_since,
                now + PIPEWIRE_CURSOR_METADATA_GRACE + Duration::from_millis(1)
            ),
            PipewireCursorMetadataGate::Fatal
        );
    }

    #[test]
    fn pipewire_buffer_meta_inspection_reports_cursor_presence_once() {
        let mut busy_meta = spa::sys::spa_meta {
            type_: spa::sys::SPA_META_Busy,
            size: 8,
            data: ptr::null_mut(),
        };
        let busy_buffer = spa::sys::spa_buffer {
            n_metas: 1,
            n_datas: 0,
            metas: &mut busy_meta,
            datas: ptr::null_mut(),
        };
        let mut logged = false;
        assert_eq!(
            log_pipewire_buffer_metas_once(&busy_buffer, &mut logged, "test"),
            Some(false)
        );
        assert_eq!(
            log_pipewire_buffer_metas_once(&busy_buffer, &mut logged, "test"),
            None
        );

        let mut cursor = spa::sys::spa_meta_cursor {
            id: 0,
            flags: 0,
            position: spa::sys::spa_point { x: 0, y: 0 },
            hotspot: spa::sys::spa_point { x: 0, y: 0 },
            bitmap_offset: 0,
        };
        let mut cursor_meta = spa::sys::spa_meta {
            type_: spa::sys::SPA_META_Cursor,
            size: std::mem::size_of::<spa::sys::spa_meta_cursor>() as u32,
            data: (&mut cursor as *mut spa::sys::spa_meta_cursor).cast(),
        };
        let cursor_buffer = spa::sys::spa_buffer {
            n_metas: 1,
            n_datas: 0,
            metas: &mut cursor_meta,
            datas: ptr::null_mut(),
        };
        let mut logged = false;
        assert_eq!(
            log_pipewire_buffer_metas_once(&cursor_buffer, &mut logged, "test"),
            Some(true)
        );
    }

    #[test]
    fn exact_cpu_pipewire_format_preserves_invalid_modifier() {
        let bytes = build_exact_cpu_pipewire_format_pod(
            spa::param::video::VideoFormat::BGRx,
            100,
            80,
            20.0,
            Some(DRM_FORMAT_MOD_INVALID as u64),
        )
        .unwrap();
        let pod = spa::pod::Pod::from_bytes(&bytes).unwrap();

        assert!(format_param_has_video_modifier(pod));
        assert_eq!(
            preferred_safe_readback_modifier(pod),
            Some(DRM_FORMAT_MOD_INVALID as u64)
        );
    }

    #[test]
    fn cpu_pipewire_formats_try_modifierless_before_implicit_dmabuf() {
        let advertised = build_exact_cpu_pipewire_format_pod(
            spa::param::video::VideoFormat::BGRx,
            100,
            80,
            20.0,
            Some(DRM_FORMAT_MOD_INVALID as u64),
        )
        .unwrap();

        let offers = build_pipewire_format_pods_from_node_formats(&[advertised], 15.0).unwrap();
        assert_eq!(offers.len(), 2);

        let shm_offer = spa::pod::Pod::from_bytes(&offers[0]).unwrap();
        assert!(!format_param_has_video_modifier(shm_offer));

        let implicit_dmabuf_offer = spa::pod::Pod::from_bytes(&offers[1]).unwrap();
        assert!(format_param_has_video_modifier(implicit_dmabuf_offer));
        assert_eq!(
            preferred_safe_readback_modifier(implicit_dmabuf_offer),
            Some(DRM_FORMAT_MOD_INVALID as u64)
        );
    }

    #[test]
    fn cpu_pipewire_formats_offer_shared_memory_for_vendor_only_modifiers() {
        // niri on NVIDIA advertises block-linear modifiers and no linear or
        // implicit alternative. Withholding the modifier-less offer here left
        // PipeWire with only a tiled DMA-BUF that GBM readback cannot map.
        const EXPLICIT_MODIFIER: u64 = 0x0300_0000_0060_6010;
        let advertised = build_exact_cpu_pipewire_format_pod(
            spa::param::video::VideoFormat::BGRx,
            100,
            80,
            20.0,
            Some(EXPLICIT_MODIFIER),
        )
        .unwrap();

        let offers = build_pipewire_format_pods_from_node_formats(&[advertised], 15.0).unwrap();
        assert_eq!(offers.len(), 2);

        let shm_offer = spa::pod::Pod::from_bytes(&offers[0]).unwrap();
        assert!(!format_param_has_video_modifier(shm_offer));

        let dmabuf_offer = spa::pod::Pod::from_bytes(&offers[1]).unwrap();
        assert_eq!(
            preferred_safe_readback_modifier(dmabuf_offer),
            Some(EXPLICIT_MODIFIER)
        );
    }

    #[test]
    fn implicit_modifier_buffers_require_dmabuf() {
        let bytes = build_buffers_param_pod(
            spa::param::video::VideoFormat::BGRx,
            100,
            80,
            DRM_FORMAT_MOD_INVALID as u64,
        )
        .unwrap();
        let pod = spa::pod::Pod::from_bytes(&bytes).unwrap();
        let (default, flags) = buffers_data_type_default_and_flags(pod);
        let dmabuf_mask = 1 << spa::buffer::DataType::DmaBuf.as_raw();

        assert_eq!(default, dmabuf_mask);
        assert_eq!(flags, vec![dmabuf_mask]);
    }

    fn buffers_data_type_default_and_flags(param: &spa::pod::Pod) -> (i32, Vec<i32>) {
        const PARAM_BUFFERS_DATA_TYPE: u32 = 6;
        let object = <&spa::pod::PodObject>::try_from(param).unwrap();
        let prop = object
            .find_prop(spa::utils::Id(PARAM_BUFFERS_DATA_TYPE))
            .unwrap();
        let (_, value) =
            spa::pod::deserialize::PodDeserializer::deserialize_from::<spa::pod::Value>(
                prop.value().as_bytes(),
            )
            .unwrap();
        match value {
            spa::pod::Value::Choice(spa::pod::ChoiceValue::Int(choice)) => match choice.1 {
                spa::utils::ChoiceEnum::Flags { default, flags } => (default, flags),
                other => panic!("unexpected data type choice: {other:?}"),
            },
            other => panic!("unexpected data type value: {other:?}"),
        }
    }
}
