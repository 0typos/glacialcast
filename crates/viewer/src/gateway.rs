//! Browser gateway: serves this viewer's decrypted live streams to a page on loopback.
//!
//! The gateway is an ordinary viewer device. It holds the identity and content keys, verifies and
//! decrypts every object, and forwards the H.264 undecoded; the page only decodes and paints.
//! Whoever can reach the listener sees the screens, so it binds loopback addresses only.

use super::{
    Command, ConnectionProfile, CursorUpdate, EncodedUnit, Event, command_worker,
    verified_publishers,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Request, State},
    http::{HeaderName, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use futures_util::stream;
use glacialcast_protocol::wire::{CatalogEntry, SubscriptionStart};
use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio::{
    net::TcpListener,
    sync::{broadcast, mpsc},
};
use uuid::Uuid;

const PAGE: &str = include_str!("gateway.html");
/// Records a browser may fall behind before it is disconnected to resume at the newest group.
const LIVE_QUEUE_RECORDS: usize = 512;
/// Bounds on the retained newest group of one stream, replayed to a browser that joins.
const MAX_GROUP_RECORDS: usize = 1024;
const MAX_GROUP_BYTES: usize = 64 * 1024 * 1024;
/// Open `/live` responses; each holds a replay and a place in the live queue.
const MAX_BROWSERS: usize = 16;
/// Bytes before the payload in a `/live` record.
const RECORD_HEADER: usize = 30;

const KIND_CONFIG: u8 = 0;
const KIND_MEDIA: u8 = 1;
const KIND_NAME: u8 = 2;
/// Payload: hotspot x and y (i32 each), width and height (u32 each), then RGBA rows.
const KIND_CURSOR_IMAGE: u8 = 3;
/// Payload: x and y in millionths of a frame pixel (i64 each), then a visible flag (u8).
const KIND_CURSOR_POSITION: u8 = 4;

/// Encodes one record of the `/live` byte stream, little endian: stream id (16), kind (1),
/// keyframe flag (1), 90 kHz timestamp (8), payload length (4), payload. `gateway.html` parses
/// exactly this layout.
fn record(
    stream_id: Uuid,
    kind: u8,
    keyframe: bool,
    timestamp: u64,
    payload: &[u8],
) -> Result<Bytes> {
    let length = u32::try_from(payload.len()).context("gateway record payload exceeds 4 GiB")?;
    let mut bytes = Vec::with_capacity(RECORD_HEADER + payload.len());
    bytes.extend(stream_id.as_bytes());
    bytes.extend([kind, u8::from(keyframe)]);
    bytes.extend(timestamp.to_le_bytes());
    bytes.extend(length.to_le_bytes());
    bytes.extend(payload);
    Ok(bytes.into())
}

/// The newest keyframe group of one stream: its configuration record and every picture since.
#[derive(Default)]
struct Group {
    records: Vec<Bytes>,
    bytes: usize,
    /// False after the group outgrew its bounds, until the next configuration starts a new one.
    retained: bool,
}

/// The newest cursor records of one stream, replayed to a browser that joins.
#[derive(Default)]
struct Cursor {
    image: Option<Bytes>,
    position: Option<Bytes>,
}

#[derive(Default)]
struct Streams {
    names: HashMap<Uuid, Bytes>,
    groups: HashMap<Uuid, Group>,
    cursors: HashMap<Uuid, Cursor>,
}

/// State shared by the stream forwarder and every connected browser.
struct Gateway {
    streams: Mutex<Streams>,
    live: broadcast::Sender<Bytes>,
    /// Every `Host` value that names this listener.
    hosts: Vec<String>,
}

impl Gateway {
    fn new(listener: SocketAddr) -> Self {
        let port = listener.port();
        let mut hosts = vec![listener.to_string(), format!("localhost:{port}")];
        if port == 80 {
            // Browsers omit the default port from `Host`.
            hosts.extend([listener.ip().to_string(), "localhost".into()]);
        }
        Self {
            streams: Mutex::default(),
            live: broadcast::channel(LIVE_QUEUE_RECORDS).0,
            hosts,
        }
    }

    /// Publishes a stream's display name to connected and future browsers when it changes.
    fn name(&self, stream_id: Uuid, name: &str) -> Result<()> {
        let record = record(stream_id, KIND_NAME, false, 0, name.as_bytes())?;
        let mut streams = self.streams.lock().expect("gateway state poisoned");
        if streams.names.get(&stream_id) != Some(&record) {
            streams.names.insert(stream_id, record.clone());
            let _ = self.live.send(record);
        }
        Ok(())
    }

    /// Forwards one decrypted unit and keeps the stream's newest group for browsers that join.
    fn publish(&self, unit: &EncodedUnit) -> Result<()> {
        let kind = if unit.config { KIND_CONFIG } else { KIND_MEDIA };
        let record = record(
            unit.stream_id,
            kind,
            unit.keyframe,
            unit.timestamp,
            &unit.annex_b,
        )?;
        // Sending under the lock keeps a joining browser's replay and subscription gapless.
        let mut streams = self.streams.lock().expect("gateway state poisoned");
        let group = streams.groups.entry(unit.stream_id).or_default();
        if unit.config {
            *group = Group {
                retained: true,
                ..Group::default()
            };
        }
        if group.retained {
            group.bytes += record.len();
            group.records.push(record.clone());
            if group.records.len() > MAX_GROUP_RECORDS || group.bytes > MAX_GROUP_BYTES {
                *group = Group::default();
            }
        }
        let _ = self.live.send(record);
        Ok(())
    }

    /// Forwards a cursor update: its image when the publisher sent one, then its position.
    fn cursor(&self, update: &CursorUpdate) -> Result<()> {
        let image = update
            .bitmap
            .as_ref()
            .map(|bitmap| {
                let mut payload = Vec::with_capacity(16 + bitmap.rgba.len());
                payload.extend(bitmap.hotspot_x.to_le_bytes());
                payload.extend(bitmap.hotspot_y.to_le_bytes());
                payload.extend(bitmap.width.to_le_bytes());
                payload.extend(bitmap.height.to_le_bytes());
                payload.extend(&bitmap.rgba);
                record(update.stream_id, KIND_CURSOR_IMAGE, false, 0, &payload)
            })
            .transpose()?;
        let mut payload = Vec::with_capacity(17);
        payload.extend(update.x_micropixels.to_le_bytes());
        payload.extend(update.y_micropixels.to_le_bytes());
        payload.push(u8::from(update.visible));
        let position = record(update.stream_id, KIND_CURSOR_POSITION, false, 0, &payload)?;
        let mut streams = self.streams.lock().expect("gateway state poisoned");
        let cursor = streams.cursors.entry(update.stream_id).or_default();
        // The publisher repeats the image at each key group; browsers need it only when it changes.
        if let Some(image) = image
            && cursor.image.as_ref() != Some(&image)
        {
            cursor.image = Some(image.clone());
            let _ = self.live.send(image);
        }
        cursor.position = Some(position.clone());
        let _ = self.live.send(position);
        Ok(())
    }

    /// Returns what a joining browser needs first (names, each stream's newest group, then its
    /// cursor) and the live records that follow it without a gap.
    fn join(&self) -> (Vec<Bytes>, broadcast::Receiver<Bytes>) {
        let streams = self.streams.lock().expect("gateway state poisoned");
        let mut replay: Vec<Bytes> = streams.names.values().cloned().collect();
        for group in streams.groups.values() {
            replay.extend(group.records.iter().cloned());
        }
        for cursor in streams.cursors.values() {
            replay.extend(cursor.image.iter().chain(&cursor.position).cloned());
        }
        (replay, self.live.subscribe())
    }

    /// Whether a request names this loopback listener as its host.
    ///
    /// A page on another site can point its own name at 127.0.0.1 (DNS rebinding) and would then
    /// read these responses as same-origin; it sends that name here and is refused.
    fn is_local_request(&self, request: &Request) -> bool {
        let names_listener = |host: &str| self.hosts.iter().any(|known| known == host);
        let host_header = request
            .headers()
            .get(header::HOST)
            .and_then(|host| host.to_str().ok());
        // An absolute request target carries its own authority; it must name the listener too.
        let target = request
            .uri()
            .authority()
            .map(|authority| authority.as_str());
        host_header.is_some_and(names_listener) && target.is_none_or(names_listener)
    }
}

/// Refuses any address another machine could reach.
fn ensure_loopback(address: SocketAddr) -> Result<()> {
    // shortcut: loopback only because the gateway has no authentication; add authentication
    // before allowing an address a phone or another machine can reach.
    ensure!(
        address.ip().is_loopback(),
        "--serve accepts only a loopback address: the gateway does not authenticate browsers"
    );
    Ok(())
}

/// Runs the gateway until the listener fails or the viewer session ends.
pub(super) async fn serve(profile: ConnectionProfile, address: SocketAddr) -> Result<()> {
    ensure_loopback(address)?;
    let listener = TcpListener::bind(address)
        .await
        .with_context(|| format!("binding the browser gateway to {address}"))?;
    let local = listener.local_addr()?;
    let gateway = Arc::new(Gateway::new(local));
    let (events, received) = mpsc::unbounded_channel();
    let (commands, command_queue) = mpsc::unbounded_channel();
    println!("serving trusted publishers' streams at http://{local}/");
    tokio::select! {
        served = axum::serve(listener, router(gateway.clone())) => served.context("browser gateway listener failed"),
        () = command_worker(profile.clone(), events, command_queue) => Ok(()),
        () = forward_streams(&profile, &gateway, received, &commands) => Ok(()),
    }
}

/// Every route sits behind [`guard`], so a route added here cannot be reached unchecked.
fn router(gateway: Arc<Gateway>) -> Router {
    Router::new()
        .route("/", get(page))
        .route(
            "/favicon.ico",
            get((
                [(header::CONTENT_TYPE, "image/x-icon")],
                include_bytes!("../../../assets/favicon.ico").as_slice(),
            )),
        )
        .route(
            "/favicon.svg",
            get((
                [(header::CONTENT_TYPE, "image/svg+xml")],
                include_bytes!("../../../assets/favicon.svg").as_slice(),
            )),
        )
        .route(
            "/apple-touch-icon.png",
            get((
                [(header::CONTENT_TYPE, "image/png")],
                include_bytes!("../../../assets/apple-touch-icon.png").as_slice(),
            )),
        )
        .route("/live", get(live))
        .layer(middleware::from_fn_with_state(gateway.clone(), guard))
        .with_state(gateway)
}

/// Refuses a request for another host, and marks every response as unusable from another site.
async fn guard(State(gateway): State<Arc<Gateway>>, request: Request, next: Next) -> Response {
    if !gateway.is_local_request(&request) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    response
}

async fn page() -> Html<&'static str> {
    Html(PAGE)
}

/// Streams records for every trusted stream over one response: the replay, then live.
async fn live(State(gateway): State<Arc<Gateway>>) -> Response {
    if gateway.live.receiver_count() >= MAX_BROWSERS {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let (replay, live) = gateway.join();
    let records = stream::unfold((replay.into_iter(), live), next_record);
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from_stream(records),
    )
        .into_response()
}

type RecordSource = (std::vec::IntoIter<Bytes>, broadcast::Receiver<Bytes>);

/// Yields the replay, then live records. A browser that falls a full queue behind ends its
/// response here; the page reconnects and resumes from the newest group instead of drifting.
async fn next_record(
    (mut replay, mut live): RecordSource,
) -> Option<(Result<Bytes, Infallible>, RecordSource)> {
    let record = match replay.next() {
        Some(record) => record,
        None => live.recv().await.ok()?,
    };
    Some((Ok(record), (replay, live)))
}

/// Forwards what the viewer session decrypts, following the catalog as it refreshes.
async fn forward_streams(
    profile: &ConnectionProfile,
    gateway: &Gateway,
    mut events: mpsc::UnboundedReceiver<Event>,
    commands: &mpsc::UnboundedSender<Command>,
) {
    let mut subscribed = HashSet::new();
    while let Some(event) = events.recv().await {
        let forwarded = match event {
            Event::Catalog(entries) => {
                follow_catalog(profile, gateway, &entries, &mut subscribed, commands)
            }
            Event::Encoded(unit) => gateway.publish(&unit),
            Event::Cursor(update) => gateway.cursor(&update),
            Event::StreamError(stream_id, error) => {
                tracing::warn!(%stream_id, error, "gateway stream failed");
                Ok(())
            }
            // The page cannot show session trouble such as an unreachable relay; the log must.
            Event::Status(status) => {
                tracing::info!(status, "viewer session");
                Ok(())
            }
            _ => Ok(()),
        };
        if let Err(error) = forwarded {
            tracing::warn!(?error, "gateway could not forward a stream record");
        }
    }
}

/// Subscribes to each newly listed stream whose publisher this viewer has verified, and
/// publishes its name. A stream from any other publisher is left out.
fn follow_catalog(
    profile: &ConnectionProfile,
    gateway: &Gateway,
    entries: &[CatalogEntry],
    subscribed: &mut HashSet<Uuid>,
    commands: &mpsc::UnboundedSender<Command>,
) -> Result<()> {
    let verified = verified_publishers(profile).context("reading verified publishers")?;
    for entry in entries {
        let stream = &entry.descriptor.body;
        let Some(publisher) = verified.get(&stream.stream_id) else {
            continue;
        };
        if subscribed.insert(stream.stream_id) {
            let _ = commands.send(Command::Subscribe(
                stream.stream_id,
                *publisher,
                SubscriptionStart::Live,
            ));
        }
        gateway.name(stream.stream_id, &stream.name)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::timeout,
    };

    fn local() -> SocketAddr {
        "127.0.0.1:8898".parse().unwrap()
    }

    fn unit(config: bool, payload: &[u8]) -> EncodedUnit {
        EncodedUnit {
            stream_id: Uuid::from_u128(7),
            config,
            keyframe: !config,
            timestamp: 0,
            annex_b: payload.to_vec(),
        }
    }

    /// Serves the real router on an ephemeral loopback port.
    async fn listening_gateway() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let gateway = Arc::new(Gateway::new(address));
        tokio::spawn(async move { axum::serve(listener, router(gateway)).await });
        address
    }

    /// Sends raw request text and returns the response head.
    async fn response_head(address: SocketAddr, request: &str) -> String {
        timeout(Duration::from_secs(5), async {
            let mut stream = TcpStream::connect(address).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = Vec::new();
            let mut chunk = [0; 1024];
            while !response.windows(4).any(|window| window == b"\r\n\r\n") {
                match stream.read(&mut chunk).await.unwrap() {
                    0 => break,
                    read => response.extend_from_slice(&chunk[..read]),
                }
            }
            String::from_utf8_lossy(&response).to_ascii_lowercase()
        })
        .await
        .expect("gateway response timed out")
    }

    #[test]
    fn late_joiner_starts_at_the_newest_configuration() {
        let gateway = Gateway::new(local());
        for (config, payload) in [(true, b"A"), (false, b"a"), (true, b"B"), (false, b"b")] {
            gateway.publish(&unit(config, payload)).unwrap();
        }
        let (replay, _live) = gateway.join();
        let payloads: Vec<&[u8]> = replay
            .iter()
            .map(|record| &record[RECORD_HEADER..])
            .collect();
        assert_eq!(
            payloads,
            [b"B", b"b"],
            "a browser that joins must decode from the newest configuration, never an older group"
        );
    }

    #[test]
    fn late_joiner_receives_the_current_cursor_image_and_position() {
        use glacialcast_protocol::cursor::CursorBitmap;

        let gateway = Gateway::new(local());
        let update = |x_micropixels, bitmap| CursorUpdate {
            stream_id: Uuid::from_u128(7),
            x_micropixels,
            y_micropixels: 0,
            visible: true,
            bitmap,
        };
        let arrow = CursorBitmap {
            width: 1,
            height: 1,
            hotspot_x: 0,
            hotspot_y: 0,
            rgba: vec![1, 2, 3, 4],
        };
        gateway.cursor(&update(1_000_000, Some(arrow))).unwrap();
        // The publisher sends the image once and positions afterwards.
        gateway.cursor(&update(2_000_000, None)).unwrap();
        let (replay, _live) = gateway.join();
        let kinds: Vec<u8> = replay.iter().map(|record| record[16]).collect();
        assert_eq!(kinds, [KIND_CURSOR_IMAGE, KIND_CURSOR_POSITION]);
        assert_eq!(&replay[0][RECORD_HEADER + 16..], [1, 2, 3, 4]);
        assert_eq!(
            replay[1][RECORD_HEADER..RECORD_HEADER + 8],
            2_000_000_i64.to_le_bytes(),
            "a browser that joins must see where the cursor is now"
        );
    }

    #[test]
    fn replay_and_live_have_no_gap() {
        let gateway = Gateway::new(local());
        gateway.publish(&unit(true, b"A")).unwrap();
        let (replay, mut live) = gateway.join();
        gateway.publish(&unit(false, b"a")).unwrap();
        assert_eq!(replay.len(), 1);
        assert_eq!(
            &live.try_recv().unwrap()[RECORD_HEADER..],
            b"a",
            "the first record after the replay must be the next one published"
        );
    }

    #[tokio::test]
    async fn request_naming_another_host_is_refused_on_every_route() {
        let address = listening_gateway().await;
        let port = address.port();
        let foreign = [
            format!("GET /live HTTP/1.1\r\nHost: attacker.example:{port}\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: attacker.example:{port}\r\n\r\n"),
            format!("GET /favicon.svg HTTP/1.1\r\nHost: attacker.example:{port}\r\n\r\n"),
            format!(
                "GET /live HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                port.wrapping_add(1)
            ),
            "GET /live HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_string(),
            "GET /live HTTP/1.0\r\n\r\n".to_string(),
            format!(
                "GET http://attacker.example:{port}/live HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
            ),
        ];
        for request in foreign {
            let head = response_head(address, &request).await;
            assert!(
                head.starts_with("http/1.1 403") || head.starts_with("http/1.0 403"),
                "screen content must not be served for {request:?}, got {head:?}"
            );
        }
    }

    #[tokio::test]
    async fn local_request_is_served_and_marked_unusable_from_other_sites() {
        let address = listening_gateway().await;
        let port = address.port();
        for host in [format!("127.0.0.1:{port}"), format!("localhost:{port}")] {
            let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            let head = response_head(address, &request).await;
            assert!(
                head.starts_with("http/1.1 200"),
                "{host} must be served, got {head:?}"
            );
            assert!(head.contains("x-frame-options: deny"));
            assert!(head.contains("cross-origin-resource-policy: same-origin"));
        }
    }

    #[tokio::test]
    async fn browser_icons_are_served_with_image_types() {
        let address = listening_gateway().await;
        for (path, mime) in [
            ("/favicon.ico", "image/x-icon"),
            ("/favicon.svg", "image/svg+xml"),
            ("/apple-touch-icon.png", "image/png"),
        ] {
            assert!(PAGE.contains(&format!(r#"href="{path}""#)));
            let request =
                format!("GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
            let head = response_head(address, &request).await;
            assert!(head.starts_with("http/1.1 200"), "{path}");
            assert!(
                head.contains(&format!("content-type: {mime}\r\n")),
                "{path}"
            );
            assert!(head.contains("cross-origin-resource-policy: same-origin"));
        }
    }

    #[tokio::test]
    async fn live_connections_beyond_the_bound_are_refused() {
        let gateway = Arc::new(Gateway::new(local()));
        let _open: Vec<_> = (0..MAX_BROWSERS).map(|_| gateway.join()).collect();
        let response = live(State(gateway)).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn address_reachable_from_another_machine_is_refused() {
        assert!(ensure_loopback("0.0.0.0:8898".parse().unwrap()).is_err());
        assert!(ensure_loopback("192.168.1.2:8898".parse().unwrap()).is_err());
        assert!(ensure_loopback("127.0.0.1:8898".parse().unwrap()).is_ok());
        assert!(ensure_loopback("[::1]:8898".parse().unwrap()).is_ok());
    }
}
