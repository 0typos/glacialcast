//! Only this router is reachable through the desktop's HTTPS reverse proxy.
use std::{
    convert::Infallible,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes},
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, prelude::BASE64_STANDARD};
use futures_util::stream;
use serde_json::{Value, json};
use tokio::{
    sync::{OwnedSemaphorePermit, watch},
    time::sleep,
};

use super::{
    access::{Admission, matches_secret, private_peer},
    archive::SharedArchive,
    history::{Picture, Playhead, Seek, View},
    recording::Replay,
    secret,
    service::{Desktop, Service, Source, bearer, single},
};
use crate::CursorBitmap;

const HEARTBEAT: Duration = Duration::from_secs(1);

/// Accept exactly one literal source from the trusted local reverse proxy.
/// Its first hop must replace forwarded headers and restrict the LAN/VPN.
fn peer(headers: &HeaderMap, origin: &str) -> Option<IpAddr> {
    if single(headers, "host")? != origin.strip_prefix("https://")?
        || single(headers, "origin")? != origin
        || single(headers, "x-forwarded-proto")? != "https"
    {
        return None;
    }
    let ip = single(headers, "x-forwarded-for")?
        .parse::<IpAddr>()
        .ok()?
        .to_canonical();
    private_peer(ip).then_some(ip)
}

fn authorized<'a>(desk: &'a Desktop, headers: &HeaderMap) -> Result<&'a Source, StatusCode> {
    let ip = peer(headers, &desk.settings.origin).ok_or(StatusCode::FORBIDDEN)?;
    let key = bearer(headers).ok_or(StatusCode::FORBIDDEN)?;
    let share = desk
        .share
        .as_ref()
        .filter(|s| s.audience.can_fetch(key, ip))
        .ok_or(StatusCode::FORBIDDEN)?;
    Ok(&share.source)
}

/// A grant must still cover this exact folder and file after disk I/O.
fn recording(service: &Service, headers: &HeaderMap) -> Result<Arc<Replay>, StatusCode> {
    let desk = service.desk.lock().expect("desktop lock");
    let Source::Recording(files) = authorized(&desk, headers)? else {
        return Err(StatusCode::GONE);
    };
    Ok(files.clone())
}

/// Keep the permit until the transport releases the final byte slice, even
/// when a slow client stalls or disconnects during a blocking read.
struct FileResponse {
    data: Bytes,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for FileResponse {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

pub(super) async fn chunk(
    State(service): State<Arc<Service>>,
    Path(number): Path<u32>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let files = recording(&service, &headers)?;
    let permit = files
        .reads
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let reader = files.clone();
    let bytes = tokio::task::spawn_blocking(move || {
        reader.read(number).map(|data| {
            Bytes::from_owner(FileResponse {
                data,
                _permit: permit,
            })
        })
    })
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .map_err(|_| StatusCode::GONE)?;
    let current = recording(&service, &headers)?;
    if !Arc::ptr_eq(&files, &current) || !current.current(number, &bytes) {
        return Err(StatusCode::GONE);
    }
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], bytes).into_response())
}

/// Keep disk access outside both the admission and the history lock.
fn lookup(
    service: &Service,
    headers: &HeaderMap,
    index: usize,
    revision: u64,
) -> Result<(Picture, Option<SharedArchive>), StatusCode> {
    let desk = service.desk.lock().expect("desktop lock");
    let Source::Desktop(feed) = authorized(&desk, headers)? else {
        return Err(StatusCode::GONE);
    };
    let picture = feed
        .history
        .lock()
        .expect("history lock")
        .picture(index, revision)
        .ok_or(StatusCode::GONE)?;
    Ok((picture, feed.archive.clone()))
}

pub(super) async fn picture(
    State(service): State<Arc<Service>>,
    Path((index, revision)): Path<(usize, u64)>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let (source, archive) = lookup(&service, &headers, index, revision)?;
    let picture = match source {
        Picture::Memory(bytes) => bytes,
        Picture::Disk(extent) => {
            let archive = archive.ok_or(StatusCode::GONE)?;
            let reader = archive.clone().lock_owned().await;
            let bytes = tokio::task::spawn_blocking(move || reader.read(extent))
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                .ok_or(StatusCode::GONE)?;

            // During I/O the image can expire, the viewer can be revoked,
            // or a new share can reuse the same monitor and revision numbers.
            let (current, active) = lookup(&service, &headers, index, revision)?;
            if !active.is_some_and(|a| Arc::ptr_eq(&a, &archive))
                || !matches!(current, Picture::Disk(saved) if saved == extent)
            {
                return Err(StatusCode::GONE);
            }
            bytes
        }
    };
    Ok(([(header::CONTENT_TYPE, "image/jpeg")], picture).into_response())
}

pub(super) async fn seek(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, StatusCode> {
    let request: Seek = serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut desk = service.desk.lock().expect("desktop lock");
    let ip = peer(&headers, &desk.settings.origin).ok_or(StatusCode::FORBIDDEN)?;
    let key = bearer(&headers).ok_or(StatusCode::FORBIDDEN)?;
    let share = desk.share.as_mut().ok_or(StatusCode::FORBIDDEN)?;
    let browser = share
        .audience
        .browsers
        .iter_mut()
        .find(|b| {
            b.admission != Admission::Pending && b.address == ip && matches_secret(key, &b.key)
        })
        .ok_or(StatusCode::FORBIDDEN)?;
    let Source::Desktop(feed) = &share.source else {
        return Err(StatusCode::GONE);
    };
    browser.playhead = feed
        .history
        .lock()
        .expect("history lock")
        .seek(Instant::now(), request);
    browser.generation += 1;
    service.changed.send_replace(());
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn watch(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let key = secret();
    let changed = service.changed.subscribe();
    let updates = {
        let mut desk = service.desk.lock().expect("desktop lock");
        let ip = peer(&headers, &desk.settings.origin).ok_or(StatusCode::FORBIDDEN)?;
        let link = bearer(&headers).ok_or(StatusCode::FORBIDDEN)?;
        let code = desk.next_code;
        let lan = desk.settings.auto_approve;
        let share = desk
            .share
            .as_mut()
            .filter(|s| matches_secret(link, &s.invitation))
            .ok_or(StatusCode::FORBIDDEN)?;
        let updates = match &share.source {
            Source::Starting => return Err(StatusCode::FORBIDDEN),
            Source::Desktop(feed) => feed.updates.subscribe(),
            Source::Recording(_) => service.changed.subscribe(),
        };
        share
            .audience
            .join(code, ip, key.clone(), lan, Instant::now())
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        desk.next_code += 1;
        updates
    };
    let connection = Connection {
        service,
        key,
        changed,
        updates,
        shapes: Vec::new(),
        admitted: false,
        await_capture: false,
        wait: Duration::ZERO,
    };
    let body = Body::from_stream(stream::unfold(connection, |mut client| async move {
        let data = client.next().await?;
        Some((Ok::<_, Infallible>(data), client))
    }));
    Ok(([(header::CONTENT_TYPE, "application/x-ndjson")], body).into_response())
}

/// Each grant lasts for exactly this streaming response. There is no
/// unbounded frame queue or per-viewer copy of retained history.
struct Connection {
    service: Arc<Service>,
    key: String,
    changed: watch::Receiver<()>,
    updates: watch::Receiver<()>,
    shapes: Vec<Option<Arc<CursorBitmap>>>,
    admitted: bool,
    await_capture: bool,
    wait: Duration,
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut desk = self.service.desk.lock().expect("desktop lock");
        if let Some(share) = &mut desk.share {
            share.audience.browsers.retain(|b| b.key != self.key);
        }
    }
}

impl Connection {
    async fn next(&mut self) -> Option<Bytes> {
        if !self.wait.is_zero() {
            tokio::select! {
                _ = self.changed.changed() => (),
                _ = self.updates.changed(), if self.await_capture => (),
                _ = sleep(self.wait) => (),
            }
        }
        self.wait = HEARTBEAT;
        let (view, mode, generation) = {
            let desk = self.service.desk.lock().expect("desktop lock");
            let share = desk.share.as_ref()?;
            let now = Instant::now();
            let browser = share
                .audience
                .browsers
                .iter()
                .find(|b| b.key == self.key && b.current(now))?;
            if browser.admission == Admission::Pending {
                return Some(line(json!({"pending":browser.code})));
            }
            if let Source::Recording(files) = &share.source {
                let mut message = json!({"recording":files.window()});
                if !self.admitted {
                    message["key"] = json!(self.key);
                    self.admitted = true;
                }
                return Some(line(message));
            }
            let history = share.feed()?.history.lock().expect("history lock");
            (
                history.view(Instant::now(), browser.playhead),
                browser.playhead,
                browser.generation,
            )
        };
        self.await_capture = match (mode, view.next) {
            (Playhead::Paused(_), _) => false,
            (Playhead::Delayed(_), Some(next)) => {
                self.wait = next.min(HEARTBEAT);
                false
            }
            (Playhead::Live, _) | (Playhead::Delayed(_), None) => true,
        };
        let mut message = self.message(view, mode, generation);
        if !self.admitted {
            message["key"] = json!(self.key);
            self.admitted = true;
        }
        Some(line(message))
    }

    fn message(&mut self, view: View, mode: Playhead, generation: u64) -> Value {
        let mut screens = Vec::with_capacity(view.scene.screens.len());
        self.shapes.resize(view.scene.screens.len(), None);
        for (s, last) in view.scene.screens.iter().zip(&mut self.shapes) {
            let pointer = s.pointer.as_ref().filter(|p| p.visible);
            let position = pointer.map(|p| json!([p.x, p.y, p.source_width, p.source_height]));
            let mut screen = json!({"name":s.name, "revision":s.revision, "pointer":position});
            let shape = pointer.and_then(|p| p.bitmap.as_ref());
            if last.as_ref() != shape {
                screen["shape"] = shape.map_or(Value::Null, |b| {
                    json!({"width":b.width, "height":b.height, "x":b.hotspot_x, "y":b.hotspot_y,
                           "pixels":BASE64_STANDARD.encode(b.rgba.as_ref())})
                });
                *last = shape.cloned();
            }
            screens.push(screen);
        }
        json!({
            "screens":screens, "focused":view.scene.focused, "generation":generation,
            "now":view.now, "position":view.position, "oldest":view.oldest,
            "live":mode == Playhead::Live, "paused":matches!(mode,Playhead::Paused(_))
        })
    }
}

fn line(message: Value) -> Bytes {
    let mut bytes = serde_json::to_vec(&message).expect("serializable frame state");
    bytes.push(b'\n');
    bytes.into()
}
