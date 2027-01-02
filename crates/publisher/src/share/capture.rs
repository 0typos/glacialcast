//! Capture each screen once. Viewers consume snapshots, never own a capture.

use std::{
    env,
    num::NonZeroU64,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use axum::body::Bytes;
use futures_util::future::try_join_all;
use image::codecs::jpeg::JpegEncoder;
use serde::Deserialize;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::{Mutex as AsyncMutex, watch},
    task::JoinSet,
    time::timeout,
};
use zbus::Connection;

use super::{
    access::{MAX_OUTPUTS, Settings},
    archive::{Archive, SharedArchive},
    history::History,
    recording::{INTERVAL, Progress, Store},
};
use crate::{
    NativePipewireCapture, NativePipewireCaptureConfig, PipewireCursorSample, PortalCursorMode,
    PortalSourceMode, RawFrame, ScreenCastBackend, list_mutter_connectors,
    open_screencast_portal_sources, raw_frame_to_rgb_image, resize_rgb_image_to_fit,
    resolve_screencast_backend,
};

/// The encoding settings are fixed until the next share.
#[derive(Clone, Copy)]
struct Encoding {
    edge: u32,
    quality: u8,
}

/// None means the desktop portal owns screen selection for this session.
pub(super) async fn available() -> Result<Option<Vec<String>>> {
    if resolve_screencast_backend(PortalSourceMode::Monitor).await != ScreenCastBackend::Mutter {
        return Ok(None);
    }
    Ok(Some(
        list_mutter_connectors(&Connection::session().await?).await?,
    ))
}

#[derive(Clone)]
pub(super) struct Screen {
    pub name: String,
    pub revision: u64,
    pub pointer: Option<PipewireCursorSample>,
}

#[derive(Clone)]
pub(super) struct Scene {
    pub screens: Vec<Arc<Screen>>,
    pub focused: Option<usize>,
}

/// A stalled browser only keeps a notification receiver. Dropping capture
/// releases the history even if a transport never reads its next byte.
#[derive(Clone)]
pub(super) struct Feed {
    pub history: Arc<Mutex<History>>,
    pub updates: watch::Sender<()>,
    pub archive: Option<SharedArchive>,
}

impl Feed {
    pub fn new(images: Vec<(String, Bytes)>, archive: Option<Archive>) -> Self {
        let limit = archive.as_ref().map_or(0, Archive::limit);
        Self {
            history: Arc::new(Mutex::new(History::new(Instant::now(), images, limit))),
            updates: watch::Sender::new(()),
            archive: archive.map(|a| Arc::new(AsyncMutex::new(a))),
        }
    }

    /// Each monitor has one producer. Waiting for storage never holds the
    /// timeline lock or stalls delivery of cursor and keyboard focus changes.
    pub async fn publish(&self, index: usize, image: Bytes) -> Result<()> {
        let prior = self
            .history
            .lock()
            .expect("history lock")
            .live(index)
            .clone();
        if prior == image {
            return Ok(());
        }
        if let Some(archive) = &self.archive {
            let history = self.history.clone();
            let mut writer = archive.clone().lock_owned().await;
            tokio::task::spawn_blocking(move || {
                let saved = writer
                    .append(&prior)
                    .context("writing temporary playback")?;
                history
                    .lock()
                    .expect("history lock")
                    .replace(Instant::now(), index, image, saved);
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        } else {
            self.history
                .lock()
                .expect("history lock")
                .replace(Instant::now(), index, image, None);
        }
        self.updates.send_replace(());
        Ok(())
    }

    fn record(&self, change: impl FnOnce(&mut Scene) -> bool) {
        let mut history = self.history.lock().expect("history lock");
        if history.record(Instant::now(), change) {
            self.updates.send_replace(());
        }
    }
}

pub(super) struct Capture {
    pub feed: Feed,
    pub recording: Option<Progress>,
    tasks: JoinSet<Result<()>>,
}

impl Capture {
    /// Open only the saved connectors, or use a fresh portal grant. Publish
    /// the invitation only once every selected stream has a real picture.
    pub async fn open(settings: &Settings, state_dir: PathBuf, record: bool) -> Result<Self> {
        let encoding = Encoding {
            edge: settings.max_edge,
            quality: settings.jpeg_quality,
        };
        let archive = if let Some(limit) = NonZeroU64::new(settings.disk_limit()) {
            let state_dir = state_dir.clone();
            Some(tokio::task::spawn_blocking(move || Archive::open(&state_dir, limit))
                .await?.context("cannot open temporary playback in the settings directory, choose memory only or a filesystem supporting O_TMPFILE")?)
        } else {
            None
        };
        let mut inputs = Vec::new();
        if let Some(names) = available().await? {
            settings.check_outputs(&names)?;
            for name in &settings.outputs {
                inputs.push((name.clone(), None));
            }
        } else {
            ensure!(
                settings.outputs.is_empty(),
                "saved Niri screens are unavailable in this session"
            );
            let selected = open_screencast_portal_sources(
                PortalSourceMode::Monitor,
                PortalCursorMode::Metadata,
                None,
            )
            .await?;
            for (index, source) in selected.into_iter().enumerate() {
                inputs.push((format!("Screen {}", index + 1), Some(source)));
            }
        }
        ensure!(
            (1..=MAX_OUTPUTS).contains(&inputs.len()),
            "select 1 to {MAX_OUTPUTS} screens"
        );
        let mut captures = Vec::new();
        for (name, source) in inputs {
            let backend = if source.is_some() {
                ScreenCastBackend::Portal
            } else {
                ScreenCastBackend::Mutter
            };
            let capture = NativePipewireCapture::start(
                NativePipewireCaptureConfig {
                    fps: settings.fps,
                    cursor_hz: 60,
                    idle_heartbeat: Duration::from_secs(2),
                    target_width: encoding.edge,
                    target_height: encoding.edge,
                    portal_source: PortalSourceMode::Monitor,
                    screencast_backend: backend,
                    monitor_name: Some(&name),
                    portal_cursor: PortalCursorMode::Metadata,
                    require_cursor_metadata: true,
                    gpu_device: Path::new("/dev/dri/renderD128"),
                },
                source,
            )
            .await
            .with_context(|| format!("opening {name}"))?;
            captures.push((name, capture));
        }
        let screens = timeout(
            Duration::from_secs(15),
            try_join_all(captures.iter_mut().map(|(name, source)| async move {
                let picture = next_picture(source, encoding)
                    .await
                    .with_context(|| format!("reading {name}"))?;
                Ok::<_, anyhow::Error>((name.clone(), picture))
            })),
        )
        .await
        .context("timed out waiting for the first screen pictures")??;
        let tx = Feed::new(screens, archive);
        let mut tasks = JoinSet::new();
        let recording = if record {
            let limit = settings.recording_limit();
            let store =
                tokio::task::spawn_blocking(move || Store::open(&state_dir, limit)).await??;
            let history = tx.history.clone();
            let now = Instant::now();
            let progress = history
                .lock()
                .expect("history lock")
                .start_recording(store, now)?;
            tasks.spawn(async move {
                let mut timer = tokio::time::interval_at((now + INTERVAL).into(), INTERVAL);
                loop {
                    timer.tick().await;
                    if let Some(recorder) = &mut history.lock().expect("history lock").recorder {
                        recorder.tick(Instant::now());
                    }
                }
            });
            Some(progress)
        } else {
            None
        };
        if !settings.outputs.is_empty() && env::var_os("NIRI_SOCKET").is_some() {
            tasks.spawn(follow_focus(tx.clone()));
        }
        for (index, (_, source)) in captures.into_iter().enumerate() {
            tasks.spawn(pointers(index, source.cursor_latest.clone(), tx.clone()));
            tasks.spawn(pictures(index, source, tx.clone(), encoding));
        }
        Ok(Self {
            feed: tx,
            recording,
            tasks,
        })
    }

    /// Losing a source ends the whole share. Dropping the set cancels all
    /// other producers and closes the desktop's capture sessions.
    pub async fn until_lost(mut self) -> Result<()> {
        self.tasks
            .join_next()
            .await
            .context("no capture tasks")???;
        bail!("capture stopped")
    }
}

fn encode(frame: RawFrame, encoding: Encoding) -> Result<Bytes> {
    let image = resize_rgb_image_to_fit(
        raw_frame_to_rgb_image(&frame)?,
        encoding.edge,
        encoding.edge,
    );
    let mut data = Vec::new();
    JpegEncoder::new_with_quality(&mut data, encoding.quality).encode_image(&image)?;
    Ok(Bytes::from(data.into_boxed_slice()))
}

async fn next_picture(source: &mut NativePipewireCapture, encoding: Encoding) -> Result<Bytes> {
    let frames = &mut source.latest;
    loop {
        if frames.changed().await.is_err() {
            let failure = source
                .pipewire_error
                .lock()
                .expect("PipeWire error lock")
                .clone();
            bail!(
                "{}",
                failure.unwrap_or_else(|| "screen capture disconnected".into())
            );
        }
        let frame = frames.borrow_and_update().clone();
        if let Some(frame) = frame {
            return tokio::task::spawn_blocking(move || encode(frame, encoding)).await?;
        }
    }
}

async fn pictures(
    index: usize,
    mut source: NativePipewireCapture,
    tx: Feed,
    encoding: Encoding,
) -> Result<()> {
    loop {
        tx.publish(index, next_picture(&mut source, encoding).await?)
            .await?;
    }
}

async fn pointers(
    index: usize,
    mut cursor: watch::Receiver<Option<PipewireCursorSample>>,
    tx: Feed,
) -> Result<()> {
    // Include the initial position even if the pointer never moves again.
    cursor.mark_changed();
    loop {
        cursor
            .changed()
            .await
            .context("pointer stream disconnected")?;
        let sample = cursor.borrow_and_update().clone();
        tx.record(|scene| {
            if sample.is_none() {
                return false;
            }
            Arc::make_mut(&mut scene.screens[index]).pointer = sample;
            true
        });
    }
}

/// Only the workspace subset of Niri's event stream is relevant. Do not
/// retain or publish unrelated window titles or workspace names.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Event {
    workspaces_changed: Option<Workspaces>,
    workspace_activated: Option<Activation>,
}

#[derive(Deserialize)]
struct Workspaces {
    workspaces: Vec<Workspace>,
}

#[derive(Deserialize)]
struct Workspace {
    id: u64,
    output: Option<String>,
    is_focused: bool,
}

#[derive(Deserialize)]
struct Activation {
    id: u64,
    focused: bool,
}

#[derive(Default)]
struct Focus {
    workspaces: Vec<Workspace>,
}

impl Focus {
    /// Inner None means focus left the selected outputs. Outer None means
    /// the event did not move keyboard focus at all.
    fn update(&mut self, event: Event) -> Option<Option<&str>> {
        if let Some(change) = event.workspaces_changed {
            self.workspaces = change.workspaces;
            return Some(
                self.workspaces
                    .iter()
                    .find(|w| w.is_focused)
                    .and_then(|w| w.output.as_deref()),
            );
        }
        let activation = event.workspace_activated.filter(|a| a.focused)?;
        Some(
            self.workspaces
                .iter()
                .find(|w| w.id == activation.id)
                .and_then(|w| w.output.as_deref()),
        )
    }
}

async fn follow_focus(tx: Feed) -> Result<()> {
    let mut socket =
        UnixStream::connect(env::var_os("NIRI_SOCKET").context("Niri socket is missing")?).await?;
    socket.write_all(b"\"EventStream\"\n").await?;
    let mut input = BufReader::new(socket);
    let mut focus = Focus::default();
    let mut line = Vec::new();
    loop {
        line.clear();
        (&mut input)
            .take(4 * 1024 * 1024)
            .read_until(b'\n', &mut line)
            .await?;
        ensure!(
            line.last() == Some(&b'\n'),
            "Niri event stream closed or oversized"
        );
        let Some(name) = focus.update(serde_json::from_slice(&line)?) else {
            continue;
        };
        tx.record(|scene| {
            let active = scene
                .screens
                .iter()
                .position(|s| Some(s.name.as_str()) == name);
            let changed = scene.focused != active;
            scene.focused = active;
            changed
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyboard_focus_ignores_pointer_motion_and_unfocused_workspace_switches() {
        let mut focus = Focus::default();
        let mut update = |text: &str| {
            let event = serde_json::from_str::<Event>(text).unwrap();
            focus.update(event).map(|name| name.map(str::to_string))
        };
        assert_eq!(update(r#"{"Ok":"Handled"}"#), None);
        assert_eq!(
            update(
                r#"{"WorkspacesChanged":{"workspaces":[{"id":1,"output":"DP-3","is_focused":true},{"id":20,"output":"DP-1","is_focused":false}]}}"#
            ),
            Some(Some("DP-3".into()))
        );
        assert_eq!(
            update(r#"{"WorkspaceActivated":{"id":20,"focused":false}}"#),
            None
        );
        assert_eq!(update(r#"{"PointerMoved":{"x":23,"y":9}}"#), None);
        assert_eq!(
            update(r#"{"WorkspaceActivated":{"id":20,"focused":true}}"#),
            Some(Some("DP-1".into()))
        );
        assert_eq!(
            update(r#"{"WorkspacesChanged":{"workspaces":[]}}"#),
            Some(None)
        );
        assert_eq!(
            update(r#"{"WorkspaceActivated":{"id":20,"focused":true}}"#),
            Some(None)
        );
    }

    #[test]
    fn niri_requires_a_complete_single_event() {
        let event = br#"{"WorkspaceActivated":{"id":7,"focused":true}}"#;
        for end in 0..event.len() {
            assert!(serde_json::from_slice::<Event>(&event[..end]).is_err());
        }
        assert!(serde_json::from_slice::<Event>(&[event.as_slice(), b"{}"].concat()).is_err());
        assert!(serde_json::from_slice::<Event>(br#"{"WorkspaceActivated":{"id":0}}"#).is_err());
    }
}
