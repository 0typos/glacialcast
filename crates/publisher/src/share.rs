//! Direct, browser sharing and the local service's command line.

use std::{collections::HashMap, env, net::Ipv4Addr, path::PathBuf, time::Duration};

use anyhow::{Context, Result, ensure};
use axum::{
    body::{Body, to_bytes},
    http::{Request, header},
};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use clap::{Parser, Subcommand};
use glacialcast_protocol::private_state::read_private;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::{net::TcpStream, time::timeout};
use zbus::{Connection, OwnedObjectPath, Proxy, Variant};

mod access;
mod archive;
mod capture;
mod history;
mod service;
mod viewer;

const CONTROL_LIMIT: usize = 64 * 1024;

#[derive(Parser)]
#[command(
    bin_name = "gcpub share",
    about = "Control direct browser sharing in this user's desktop session"
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the idle user service in the foreground.
    Serve {
        /// Viewer backend port on 127.0.0.1 for the local HTTPS proxy.
        #[arg(long, default_value_t = 8897)]
        port: u16,
    },

    /// Open the private configuration and approval page on this desktop.
    Ui,

    #[command(flatten)]
    Control(Action),
}

/// One command vocabulary for the terminal and the desktop page.
#[derive(Subcommand, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    /// Show settings, available screens, the current link and viewer codes.
    Status,

    /// Save settings while idle. Omitted options keep their current values.
    Set(Update),

    /// Start capture with a new invitation and print the link.
    Start,

    /// Allow the browser showing this request code.
    Approve { code: u32 },

    /// Decline a pending request.
    Deny { code: u32 },

    /// Disconnect a viewer and require approval for its address until stop.
    Revoke { code: u32 },

    /// End capture, invalidate the invitation and disconnect everyone.
    Stop,
}

#[derive(Default, clap::Args, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Update {
    /// Viewer HTTPS origin, for example https://desk.example.
    #[arg(long)]
    origin: Option<String>,

    /// Save every currently enabled Niri monitor by name.
    #[arg(long, conflicts_with = "outputs")]
    all_monitors: bool,

    /// Clear saved connectors and choose screens at start on a portal desktop.
    #[arg(long, conflicts_with_all = ["outputs", "all_monitors"])]
    portal: bool,

    /// Save one monitor by connector name. Repeat for more monitors.
    #[arg(long = "monitor-name")]
    outputs: Vec<String>,

    /// Maximum pictures per second per screen, 0.5 to 15. Default 1.
    #[arg(long, value_parser = crate::parse_update_rate)]
    fps: Option<f64>,

    /// Longest picture edge in pixels (320–4096). Never upscale. Default 2560.
    #[arg(long)]
    max_edge: Option<u32>,

    /// JPEG quality (1–100). Higher values preserve more detail. Default 85.
    #[arg(long)]
    jpeg_quality: Option<u8>,

    /// Maximum temporary disk space for this share in MiB. 0 keeps playback in memory.
    #[arg(long, value_name = "MIB")]
    playback_disk_mib: Option<u32>,

    /// Invitees on this private IPv4 subnet join automatically, or 'off'.
    #[arg(long, value_name = "CIDR|off")]
    auto_approve: Option<String>,
}

/// A fresh loopback endpoint and secret for each daemon process.
#[derive(Serialize, Deserialize)]
struct Control {
    port: u16,
    secret: String,
}

impl Control {
    fn path() -> Result<PathBuf> {
        let runtime = env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .context("XDG_RUNTIME_DIR is required for the desktop service")?;
        Ok(runtime.join("glacialcast-share/control.json"))
    }

    fn address(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    /// Ask the desktop portal to launch the browser. No secret appears in
    /// shell history, process arguments, request paths or the system journal.
    async fn open(&self) -> Result<()> {
        let connection = Connection::session().await?;
        let proxy = Proxy::new(
            &connection,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.OpenURI",
        )
        .await?;
        let token = crate::portal_token("glacialcast_open");
        let (_request, signals) = crate::prepare_portal_response(&connection, &token).await?;
        let url = format!("http://{}/#{}", self.address(), self.secret);
        let options = HashMap::from([("handle_token", Variant::from(token))]);
        let _: OwnedObjectPath = proxy.call("OpenURI", &("", url, options)).await?;
        crate::wait_portal_response(signals).await?;
        Ok(())
    }

    /// Only ever send the admin credential to the loopback port in our
    /// private runtime file. There is no proxy or redirect handling here.
    async fn call(&self, action: &Action) -> Result<String> {
        let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port))
            .await
            .context("cannot reach glacialcast-share.service")?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let request = Request::post("/control")
            .header(header::HOST, self.address())
            .header(header::AUTHORIZATION, format!("Bearer {}", self.secret))
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "text/plain")
            .body(Body::from(serde_json::to_vec(action)?))?;
        let response = sender.send_request(request).await?;
        let status = response.status();
        let data = to_bytes(Body::new(response.into_body()), CONTROL_LIMIT).await?;
        let text = String::from_utf8(data.to_vec())?;
        ensure!(status.is_success(), "{status} — {text}");
        Ok(text)
    }
}

fn secret() -> String {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).expect("operating-system entropy source");
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

pub(super) fn run() -> Result<()> {
    let args = Args::parse_from(env::args_os().skip(1));
    if let Command::Serve { port } = args.command {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "warn".into()),
            )
            .with_writer(std::io::stderr)
            .init();
        // Each output already owns a PipeWire thread. JPEG encoding runs on
        // the blocking pool, leaving these workers for sockets and timers.
        return tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?
            .block_on(service::serve(port));
    }
    let bytes = read_private(&Control::path()?, CONTROL_LIMIT)
        .context("start glacialcast-share.service in the graphical user session first")?;
    let control: Control = serde_json::from_slice(&bytes)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            match args.command {
                Command::Ui => timeout(Duration::from_secs(60), control.open()).await??,
                Command::Control(action) => {
                    let reply = timeout(Duration::from_secs(150), control.call(&action)).await??;
                    println!("{reply}");
                }
                Command::Serve { .. } => unreachable!(),
            }
            Ok(())
        })
}
