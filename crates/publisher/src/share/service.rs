//! Local control endpoint, persistence and ownership of the current share.
use std::{
    env,
    fmt::Write,
    fs, io,
    net::Ipv4Addr,
    os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    },
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use glacialcast_protocol::private_state::{
    PrivateLockMode, lock_private, read_private, replace_private,
};
use serde::Serialize;
use tokio::{
    net::TcpListener,
    sync::{oneshot, watch},
    task::JoinSet,
    time::timeout,
};

use super::{
    Action, CONTROL_LIMIT, Control,
    access::{Admission, Audience, Browser, Settings, matches_secret},
    capture::{self, Capture, Feed},
    history::Playback,
    secret, viewer,
};

pub(super) struct Service {
    control: Control,
    port: u16,
    path: PathBuf,
    pub desk: Mutex<Desktop>,
    pub changed: watch::Sender<()>,
}

pub(super) struct Desktop {
    pub settings: Settings,
    pub share: Option<Share>,
    pub next_code: u32,
    error: Option<String>,
}

/// Dropping this owner cancels even an in-progress desktop portal request.
pub(super) struct Share {
    pub invitation: String,
    pub audience: Audience,
    pub scene: Option<Feed>,
    tasks: JoinSet<()>,
}

#[derive(Serialize)]
struct Status {
    settings: Settings,
    port: u16,
    available: Option<Vec<String>>,
    starting: bool,
    link: Option<String>,
    focused: Option<String>,
    viewers: Vec<Browser>,
    playback: Option<Playback>,
    error: Option<String>,
}

impl Status {
    fn text(&self) -> String {
        let mut text = if self.starting {
            "Starting"
        } else if self.link.is_some() {
            "Live"
        } else {
            "Idle"
        }
        .to_owned();
        let origin = &self.settings.origin;
        let _ = write!(
            text,
            "  |  127.0.0.1:{}  |  {} fps  |  {origin}",
            self.port, self.settings.fps
        );
        let _ = write!(
            text,
            "\nPictures   {} px max edge  |  JPEG quality {}",
            self.settings.max_edge, self.settings.jpeg_quality
        );
        if self.settings.playback_disk_mib == 0 {
            text.push_str("\nPlayback   Memory only");
        } else {
            let _ = write!(
                text,
                "\nPlayback   Temporary disk  |  {} MiB max",
                self.settings.playback_disk_mib
            );
        }
        if let Some(usage) = &self.playback {
            let _ = write!(
                text,
                "  |  {} s retained  |  {} bytes on disk  |  ~{} bytes in memory",
                usage.retained_ms / 1000,
                usage.disk_bytes,
                usage.memory_bytes
            );
        }
        let auto: String = self
            .settings
            .auto_approve
            .map(String::from)
            .unwrap_or_else(|| "off".into());
        let _ = write!(text, "\nLAN auto-approval  {auto}");
        if let Some(names) = &self.available {
            let _ = write!(
                text,
                "\nAvailable  {}\nSelected   {}",
                names.join(", "),
                self.settings.outputs.join(", ")
            );
        } else {
            text.push_str("\nSelect screens in the desktop portal on start");
        }
        if let Some(name) = &self.focused {
            let _ = write!(text, "\nFocused    {name}");
        }
        if let Some(link) = &self.link {
            let _ = write!(text, "\n{link}");
        }
        for viewer in &self.viewers {
            let status = match viewer.admission {
                Admission::Pending => "Pending",
                Admission::Approved => "Watching",
                Admission::Lan => "Watching (LAN)",
            };
            let _ = write!(text, "\n{}  {}  {status}", viewer.code, viewer.address);
        }
        if let Some(error) = &self.error {
            let _ = write!(text, "\n{error}");
        }
        text
    }
}

impl Service {
    /// Mark the desktop busy before asking the compositor. The Stop command
    /// remains usable while a portal chooser or the first picture is pending.
    async fn start(self: &Arc<Self>) -> Result<()> {
        let (send, ready) = oneshot::channel();
        {
            let mut desk = self.desk.lock().expect("desktop lock");
            ensure!(desk.share.is_none(), "already sharing or starting");
            let settings = desk.settings.clone();
            ensure!(
                !settings.origin.is_empty(),
                "set the viewer HTTPS address first"
            );
            let invitation = secret();
            let mut share = Share {
                invitation: invitation.clone(),
                audience: Audience::default(),
                scene: None,
                tasks: JoinSet::new(),
            };
            let state_dir = self
                .path
                .parent()
                .context("missing settings directory")?
                .to_owned();
            let service = Arc::downgrade(self);
            share.tasks.spawn(async move {
                let result = timeout(
                    Duration::from_secs(120),
                    Capture::open(&settings, state_dir),
                )
                .await
                .context("screen selection timed out")
                .and_then(|r| r);
                let Some(service) = service.upgrade() else {
                    return;
                };
                let failure = match result {
                    Ok(capture) => {
                        {
                            let mut desk = service.desk.lock().expect("desktop lock");
                            let Some(live) =
                                desk.share.as_mut().filter(|s| s.invitation == invitation)
                            else {
                                return;
                            };
                            live.scene = Some(capture.feed.clone());
                        }
                        let _ = send.send(Ok(()));
                        capture
                            .until_lost()
                            .await
                            .expect_err("capture runs until a source is lost")
                    }
                    Err(error) => {
                        let _ = send.send(Err(anyhow::anyhow!("{error:#}")));
                        error
                    }
                };
                let mut desk = service.desk.lock().expect("desktop lock");
                if desk
                    .share
                    .as_ref()
                    .is_some_and(|s| s.invitation == invitation)
                {
                    desk.share = None;
                    desk.error = Some(format!("{failure:#}"));
                    service.changed.send_replace(());
                }
            });
            desk.error = None;
            desk.share = Some(share);
        }
        ready.await.context("sharing was stopped")?
    }

    async fn command(self: &Arc<Self>, action: Action) -> Result<Status> {
        match action {
            Action::Start => self.start().await?,
            Action::Set(update) => {
                let outputs = capture::available().await?;
                let mut desk = self.desk.lock().expect("desktop lock");
                ensure!(
                    desk.share.is_none(),
                    "stop sharing before changing settings"
                );
                let settings = desk.settings.updated(update, outputs.as_deref())?;
                replace_private(
                    &self.path,
                    toml::to_string_pretty(&settings)?.as_bytes(),
                    CONTROL_LIMIT,
                )?;
                desk.settings = settings;
                desk.error = None;
            }
            Action::Stop => {
                let mut desk = self.desk.lock().expect("desktop lock");
                desk.share = None;
                desk.error = None;
                self.changed.send_replace(());
            }
            Action::Status => (),
            decision => {
                let mut desk = self.desk.lock().expect("desktop lock");
                let share = desk.share.as_mut().context("no active share")?;
                share.audience.decide(&decision, Instant::now())?;
                self.changed.send_replace(());
            }
        }
        self.status().await
    }

    async fn status(&self) -> Result<Status> {
        let idle = self.desk.lock().expect("desktop lock").share.is_none();
        let available = if idle {
            capture::available().await?
        } else {
            None
        };
        let desk = self.desk.lock().expect("desktop lock");
        let share = desk.share.as_ref();
        let scene = share
            .and_then(|s| s.scene.as_ref())
            .map(|s| s.history.lock().expect("history lock"));
        let now = Instant::now();
        let available = if share.is_some() && !desk.settings.outputs.is_empty() {
            Some(desk.settings.outputs.clone())
        } else {
            available
        };
        Ok(Status {
            settings: desk.settings.clone(),
            port: self.port,
            available,
            starting: share.is_some() && scene.is_none(),
            link: share
                .filter(|_| scene.is_some())
                .map(|s| format!("{}/#{}", desk.settings.origin, s.invitation)),
            focused: scene.as_ref().and_then(|s| {
                s.latest()
                    .focused
                    .map(|i| s.latest().screens[i].name.clone())
            }),
            playback: scene.as_ref().map(|s| s.playback(now)),
            viewers: share
                .into_iter()
                .flat_map(|s| &s.audience.browsers)
                .filter(|b| b.current(now))
                .cloned()
                .collect(),
            error: desk.error.clone(),
        })
    }
}

pub(super) fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub(super) fn bearer(headers: &HeaderMap) -> Option<&str> {
    single(headers, "authorization")?.strip_prefix("Bearer ")
}

async fn control(State(service): State<Arc<Service>>, headers: HeaderMap, body: Bytes) -> Response {
    let address = service.control.address();
    if single(&headers, "host") != Some(&address)
        || (headers.contains_key(header::ORIGIN)
            && single(&headers, "origin") != Some(&format!("http://{address}")))
        || !bearer(&headers).is_some_and(|key| matches_secret(key, &service.control.secret))
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(action) = serde_json::from_slice::<Action>(&body) else {
        return (StatusCode::BAD_REQUEST, "invalid command").into_response();
    };
    match service.command(action).await {
        Ok(status) if single(&headers, "accept") == Some("text/plain") => {
            status.text().into_response()
        }
        Ok(status) => (
            [(header::CONTENT_TYPE, "application/json")],
            serde_json::to_vec(&status).expect("serializable status"),
        )
            .into_response(),
        Err(error) => (StatusCode::BAD_REQUEST, format!("{error:#}")).into_response(),
    }
}

fn settings_path() -> Result<PathBuf> {
    let base = env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".local/state"))
        })
        .context("set XDG_STATE_HOME or HOME for sharing settings")?;
    Ok(base.join("glacialcast-share/settings.toml"))
}

fn load(path: &std::path::Path) -> Result<Settings> {
    let bytes = match read_private(path, CONTROL_LIMIT) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Settings::default()),
        Err(error) => return Err(error.into()),
    };
    let settings: Settings = toml::from_str(std::str::from_utf8(&bytes)?)?;
    settings.validate()?;
    Ok(settings)
}

/// Both sites contain only bundled assets. Neither uses cookies, CORS or
/// query-string credentials, and neither can be embedded in another page.
async fn protect(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let h = response.headers_mut();
    h.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    h.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    h.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert(header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'".parse().unwrap());
    response
}

fn site(page: &'static str, javascript: &'static str) -> Router<Arc<Service>> {
    Router::new()
        .route("/", get(move || async move { Html(page) }))
        .route(
            "/favicon.ico",
            get((
                [(header::CONTENT_TYPE, "image/x-icon")],
                include_bytes!("../../../../assets/favicon.ico").as_slice(),
            )),
        )
        .route(
            "/favicon.svg",
            get((
                [(header::CONTENT_TYPE, "image/svg+xml")],
                include_bytes!("../../../../assets/favicon.svg").as_slice(),
            )),
        )
        .route(
            "/apple-touch-icon.png",
            get((
                [(header::CONTENT_TYPE, "image/png")],
                include_bytes!("../../../../assets/apple-touch-icon.png").as_slice(),
            )),
        )
        .route(
            "/app.js",
            get(move || async move { ([(header::CONTENT_TYPE, "text/javascript")], javascript) }),
        )
        .route(
            "/app.css",
            get(|| async {
                (
                    [(header::CONTENT_TYPE, "text/css")],
                    include_str!("share.css"),
                )
            }),
        )
}

// A single datagram completes Type=notify startup. Foreground runs have no socket.
fn notify_ready() -> io::Result<()> {
    let Some(socket) = env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    let address = match socket.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name)?,
        None => SocketAddr::from_pathname(socket)?,
    };
    let sender = UnixDatagram::unbound()?;
    sender.set_nonblocking(true)?;
    sender.send_to_addr(b"READY=1", &address)?;
    Ok(())
}

pub(super) async fn serve(port: u16) -> Result<()> {
    let path = settings_path()?;
    let control_path = Control::path()?;
    let _lock = lock_private(
        &control_path.with_file_name("service.lock"),
        PrivateLockMode::TryExclusive,
    )
    .context("another sharing service may be running")?;
    let settings = load(&path)?;
    let viewers = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
        .await
        .context("binding viewer backend")?;
    let admin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let service = Arc::new(Service {
        control: Control {
            port: admin.local_addr()?.port(),
            secret: secret(),
        },
        port: viewers.local_addr()?.port(),
        path,
        desk: Mutex::new(Desktop {
            settings,
            share: None,
            error: None,
            next_code: 100_000 + (uuid::Uuid::new_v4().as_u128() % 400_000) as u32,
        }),
        changed: watch::Sender::new(()),
    });
    let local = site(include_str!("admin.html"), include_str!("admin.js"))
        .route("/control", post(control))
        .layer(DefaultBodyLimit::max(CONTROL_LIMIT))
        .layer(middleware::from_fn(protect))
        .with_state(service.clone());
    let public = site(include_str!("viewer.html"), include_str!("viewer.js"))
        .route("/watch", post(viewer::watch))
        .route("/frame/{index}/{revision}", post(viewer::picture))
        .route("/seek", post(viewer::seek))
        .layer(DefaultBodyLimit::max(512))
        .layer(middleware::from_fn(protect))
        .with_state(service.clone());
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    replace_private(
        &control_path,
        &serde_json::to_vec(&service.control)?,
        CONTROL_LIMIT,
    )?;
    if let Err(error) = notify_ready() {
        fs::remove_file(control_path)?;
        return Err(error).context("notifying systemd that sharing is ready");
    }
    let result = tokio::select! {
        r = axum::serve(viewers, public) => r,
        r = axum::serve(admin, local) => r,
        _ = term.recv() => Ok(()),
        r = tokio::signal::ctrl_c() => r,
    };
    service.desk.lock().expect("desktop lock").share = None;
    fs::remove_file(control_path)?;
    if let Err(error) = result {
        bail!("sharing service failed: {error}")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, extract::Path};
    use futures_util::StreamExt;
    use serde_json::Value;

    const ORIGIN: &str = "https://desk.example";
    const LAN: &str = "192.168.1.3";
    const VPN: &str = "10.0.2.1";

    fn service() -> Arc<Service> {
        let settings = Settings {
            origin: ORIGIN.to_string(),
            outputs: vec!["DP-3".into()],
            auto_approve: Some("192.168.1.0/24".to_owned().try_into().unwrap()),
            ..Default::default()
        };
        let scene = Feed::new(
            vec![("DP-3".to_owned(), Bytes::from_static(b"picture"))],
            None,
        );
        Arc::new(Service {
            control: Control {
                port: 8880,
                secret: "desktop".into(),
            },
            port: 8897,
            path: PathBuf::new(),
            desk: Mutex::new(Desktop {
                settings,
                share: Some(Share {
                    invitation: "invite".into(),
                    scene: Some(scene),
                    tasks: JoinSet::new(),
                    audience: Audience::default(),
                }),
                next_code: 123456,
                error: None,
            }),
            changed: watch::Sender::new(()),
        })
    }

    fn headers(ip: &str, key: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("host", "desk.example".parse().unwrap());
        headers.insert("origin", ORIGIN.parse().unwrap());
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        headers.insert("x-forwarded-for", ip.parse().unwrap());
        headers.insert("authorization", format!("Bearer {key}").parse().unwrap());
        headers
    }

    #[tokio::test]
    async fn reject_missing_or_ambiguous_proxy_headers_before_creating_any_request() {
        let service = service();
        let mut requests = vec![
            headers(LAN, "wrong"),
            headers("203.0.113.8", "invite"),
            headers("192.168.1.2, 10.0.2.2", "invite"),
            headers("invalid", "invite"),
        ];
        for (name, value) in [
            ("host", "other"),
            ("origin", "https://another.example"),
            ("x-forwarded-proto", "http"),
            ("authorization", "Bearer desktop"),
        ] {
            let mut request = headers(LAN, "invite");
            request.insert(name, value.parse().unwrap());
            requests.push(request);
        }
        for name in [
            "host",
            "origin",
            "x-forwarded-for",
            "x-forwarded-proto",
            "authorization",
        ] {
            let mut request = headers(LAN, "invite");
            request.remove(name);
            requests.push(request);
            let mut duplicate = headers(LAN, "invite");
            duplicate.append(name, "duplicate".parse().unwrap());
            requests.push(duplicate);
        }
        for request in requests {
            assert_eq!(
                viewer::watch(State(service.clone()), request)
                    .await
                    .unwrap_err(),
                StatusCode::FORBIDDEN
            );
        }
        assert!(service.status().await.unwrap().viewers.is_empty());
    }

    #[tokio::test]
    async fn a_pending_viewer_has_no_screen_metadata_or_replay_access_and_revocation_is_immediate()
    {
        let service = service();
        let state = || State(service.clone());
        let open = viewer::watch(state(), headers(VPN, "invite"))
            .await
            .unwrap();
        let mut data = open.into_body().into_data_stream();
        let pending: Value = serde_json::from_slice(&data.next().await.unwrap().unwrap()).unwrap();
        assert_eq!(pending, serde_json::json!({"pending":123456}));
        let picture =
            |ip: &str, key: &str| viewer::picture(state(), Path((0, 1)), headers(ip, key));
        let rewind = |key: &str| {
            viewer::seek(
                state(),
                headers(VPN, key),
                Bytes::from_static(br#"{"at":0,"paused":true}"#),
            )
        };
        assert_eq!(
            picture(VPN, "invite").await.unwrap_err(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(rewind("invite").await.unwrap_err(), StatusCode::FORBIDDEN);
        service
            .command(Action::Approve { code: 123456 })
            .await
            .unwrap();
        let grant: Value = serde_json::from_slice(&data.next().await.unwrap().unwrap()).unwrap();
        assert_eq!(grant["screens"][0]["name"], "DP-3");
        let key = grant["key"].as_str().unwrap();
        assert_eq!(picture(LAN, key).await.unwrap_err(), StatusCode::FORBIDDEN);
        let payload = picture(VPN, key).await.unwrap().into_body();
        assert_eq!(to_bytes(payload, 32).await.unwrap(), "picture");
        assert_eq!(rewind(key).await.unwrap(), StatusCode::NO_CONTENT);
        let paused: Value = serde_json::from_slice(&data.next().await.unwrap().unwrap()).unwrap();
        assert_eq!(paused["paused"], true);
        service
            .command(Action::Revoke { code: 123456 })
            .await
            .unwrap();
        assert_eq!(picture(VPN, key).await.unwrap_err(), StatusCode::FORBIDDEN);
        assert_eq!(rewind(key).await.unwrap_err(), StatusCode::FORBIDDEN);
        assert!(
            timeout(Duration::from_secs(1), data.next())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn each_lan_connection_gets_a_separate_revocable_grant() {
        let service = service();
        let state = || State(service.clone());
        let first = viewer::watch(state(), headers(LAN, "invite"))
            .await
            .unwrap();
        let second = viewer::watch(state(), headers(LAN, "invite"))
            .await
            .unwrap();
        let mut a = first.into_body().into_data_stream();
        let mut b = second.into_body().into_data_stream();
        let first: Value = serde_json::from_slice(&a.next().await.unwrap().unwrap()).unwrap();
        let second: Value = serde_json::from_slice(&b.next().await.unwrap().unwrap()).unwrap();
        assert_ne!(first["key"], second["key"]);
        drop(a);
        assert_eq!(service.status().await.unwrap().viewers.len(), 1);
        let fetch = |grant: &Value| {
            viewer::picture(
                state(),
                Path((0, 1)),
                headers(LAN, grant["key"].as_str().unwrap()),
            )
        };
        assert_eq!(fetch(&first).await.unwrap_err(), StatusCode::FORBIDDEN);
        assert!(fetch(&second).await.is_ok());
        service.desk.lock().unwrap().share = None;
        assert_eq!(fetch(&second).await.unwrap_err(), StatusCode::FORBIDDEN);
        assert_eq!(
            viewer::watch(state(), headers(LAN, "invite"))
                .await
                .unwrap_err(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn disk_replay_checks_the_grant_again_after_waiting_for_the_file() {
        use crate::share::archive::Archive;
        use std::{num::NonZeroU64, pin::pin};

        let service = service();
        let state = || State(service.clone());
        let disk = Archive::open(&env::temp_dir(), NonZeroU64::new(8).unwrap()).unwrap();
        let feed = Feed::new(
            vec![("DP-3".into(), Bytes::from_static(b"initial"))],
            Some(disk),
        );
        service.desk.lock().unwrap().share.as_mut().unwrap().scene = Some(feed.clone());
        let open = viewer::watch(state(), headers(LAN, "invite"))
            .await
            .unwrap();
        let mut frames = open.into_body().into_data_stream();
        let grant: Value = serde_json::from_slice(&frames.next().await.unwrap().unwrap()).unwrap();
        let key = grant["key"].as_str().unwrap();
        let fetch = |revision| viewer::picture(state(), Path((0, revision)), headers(LAN, key));

        feed.publish(0, Bytes::from_static(b"initial"))
            .await
            .unwrap();
        assert_eq!(
            service.status().await.unwrap().playback.unwrap().disk_bytes,
            0
        );
        feed.publish(0, Bytes::from_static(b"oversized"))
            .await
            .unwrap();
        let replay = fetch(1).await.unwrap().into_body();
        assert_eq!(to_bytes(replay, 32).await.unwrap(), "initial");
        let usage = service.status().await.unwrap().playback.unwrap();
        assert_eq!((usage.disk_bytes, usage.retained_disk_bytes), (7, 7));

        // Hold just the disk queue. A pending request must not prevent a live
        // read, lock out controls or outlive a concurrent revocation.
        let lock = feed.archive.as_ref().unwrap().lock().await;
        let mut pending = pin!(fetch(1));
        assert!(futures_util::poll!(&mut pending).is_pending());
        assert_eq!(
            to_bytes(fetch(2).await.unwrap().into_body(), 32)
                .await
                .unwrap(),
            "oversized"
        );
        service
            .command(Action::Revoke { code: 123456 })
            .await
            .unwrap();
        drop(lock);
        assert_eq!(pending.await.unwrap_err(), StatusCode::FORBIDDEN);

        // An oversized previous image cannot leave a hole in the timeline.
        feed.publish(0, Bytes::from_static(b"new")).await.unwrap();
        let history = feed.history.lock().unwrap();
        assert!(history.picture(0, 1).is_none());
        assert!(history.picture(0, 2).is_none());
        assert_eq!(history.live(0), "new");
        assert_eq!(history.playback(Instant::now()).retained_disk_bytes, 0);
    }

    #[tokio::test]
    async fn control_rejects_the_invitation_foreign_origins_and_host_rebinding() {
        let service = service();
        let mut headers = HeaderMap::new();
        headers.insert("host", "127.0.0.1:8880".parse().unwrap());
        headers.insert("authorization", "Bearer invite".parse().unwrap());
        let request = |h| {
            control(
                State(service.clone()),
                h,
                Bytes::from_static(br#"{"command":"status"}"#),
            )
        };
        assert_eq!(
            request(headers.clone()).await.status(),
            StatusCode::FORBIDDEN
        );
        headers.insert("authorization", "Bearer desktop".parse().unwrap());
        assert_eq!(request(headers.clone()).await.status(), StatusCode::OK);
        headers.insert("origin", ORIGIN.parse().unwrap());
        assert_eq!(
            request(headers.clone()).await.status(),
            StatusCode::FORBIDDEN
        );
        headers.remove("origin");
        headers.insert("host", "desk.example".parse().unwrap());
        assert_eq!(request(headers).await.status(), StatusCode::FORBIDDEN);
    }
}
