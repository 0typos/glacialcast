//! Opt-in persistent recording. While the history lock is held, capture only
//! retains shared images and timestamps. A single writer owns publication.
use std::{
    mem,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use axum::body::Bytes;
use base64::{Engine, prelude::BASE64_STANDARD};
use serde::Serialize;
use tokio::{sync::mpsc, task::JoinHandle};
use uuid::Uuid;

use super::capture::Scene;
use crate::CursorBitmap;
use chunk::{Chunk, MAX_FILE, MAX_INDEX, MAX_SAMPLES, PERIOD, Picture, Pointer, Shape, Track};

mod chunk;
mod export;
mod replay;
mod storage;
#[cfg(test)]
pub(super) mod tests;
pub(super) use export::{Format, export};
pub(super) use replay::{Replay, Window, copy};
pub(super) use storage::Store;

pub(super) const INTERVAL: Duration = Duration::from_millis(PERIOD as u64);

/// Bundle trusted assets separately from the passive files crossing the link.
pub(super) fn player() -> String {
    let mut page = include_str!("viewer.html")
        .lines()
        .filter(|line| !line.contains("<link ") && !line.contains("<script "))
        .collect::<Vec<_>>()
        .join("\n");
    page = page.replace("</head>", concat!(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src blob:; base-uri 'none'; form-action 'none'\">",
        "<style>", include_str!("share.css"), "</style></head>"
    ));
    page.replace(
        "</body>",
        concat!(
            "<script>",
            include_str!("recording.js"),
            "</script>",
            "<script>",
            include_str!("viewer.js"),
            "</script></body>"
        ),
    )
}

/// Local-only status survives Stop so a terminal can find the last recording.
#[derive(Clone, Serialize)]
pub(super) struct Report {
    pub directory: PathBuf,
    pub files: usize,
    pub bytes: u64,
    pub finished: bool,
    pub error: Option<String>,
}

pub(super) type Progress = Arc<Mutex<Report>>;

/// Keep shared cursor pixels out of the JSON encoder until after handoff.
struct Batch {
    chunk: Chunk,
    bitmaps: Vec<Arc<CursorBitmap>>,
    pixel_bytes: usize,
    image_bytes: usize,
    samples: usize,
    last: Scene,
}

impl Batch {
    fn new(
        session: Uuid,
        number: u32,
        scene: &Scene,
        images: impl Fn(usize) -> Bytes,
    ) -> Result<Self> {
        let screens = scene
            .screens
            .iter()
            .map(|screen| Track {
                name: screen.name.clone(),
                pictures: Vec::new(),
                pointers: Vec::new(),
            })
            .collect();
        let mut batch = Self {
            chunk: Chunk {
                session,
                number,
                duration: PERIOD,
                screens,
                focus: Vec::new(),
                shapes: Vec::new(),
            },
            bitmaps: Vec::new(),
            pixel_bytes: 0,
            image_bytes: 0,
            samples: 0,
            last: scene.clone(),
        };
        batch.append(0, scene, images)?;
        Ok(batch)
    }

    /// Snapshot the state immediately before applying any change on the cut.
    fn next(&self) -> Result<Self> {
        let number = self
            .chunk
            .number
            .checked_add(1)
            .context("recording sequence exhausted")?;
        Self::new(self.chunk.session, number, &self.last, |i| {
            self.chunk.screens[i]
                .pictures
                .last()
                .expect("initial JPEG")
                .jpeg
                .clone()
        })
    }

    fn append(&mut self, at: u16, scene: &Scene, images: impl Fn(usize) -> Bytes) -> Result<()> {
        ensure!(
            self.samples < MAX_SAMPLES,
            "too many changes in one recording file"
        );
        let first = self.samples == 0;
        if first || scene.focused != self.last.focused {
            self.chunk.focus.pop_if(|f| f.0 == at);
            self.chunk.focus.push((at, scene.focused));
        }
        for (i, screen) in scene.screens.iter().enumerate() {
            let old = &self.last.screens[i];
            if !first && Arc::ptr_eq(old, screen) {
                continue;
            }
            let track = &mut self.chunk.screens[i];
            if first || screen.revision != old.revision {
                let jpeg = images(i);
                if let Some(previous) = track.pictures.pop_if(|p| p.at == at) {
                    self.image_bytes -= previous.length;
                }
                ensure!(
                    jpeg.len() <= MAX_FILE - self.image_bytes,
                    "recording pictures exceed 64 MiB"
                );
                self.image_bytes += jpeg.len();
                track.pictures.push(Picture::new(at, jpeg));
            }
            if !first
                && screen.pointer.as_ref().map(|p| p.serial)
                    == old.pointer.as_ref().map(|p| p.serial)
            {
                continue;
            }
            let visible = screen.pointer.as_ref().filter(|p| p.visible);
            let position = visible.map(|p| (p.x, p.y, p.source_width, p.source_height));
            let shape = if let Some(bitmap) = visible.and_then(|p| p.bitmap.as_ref()) {
                // Some compositors resend the same pixels with every motion.
                let idx = self.bitmaps.iter().position(|b| b == bitmap);
                if let Some(idx) = idx {
                    Some(idx)
                } else {
                    ensure!(
                        bitmap.rgba.len() <= MAX_INDEX - self.pixel_bytes,
                        "recorded cursor data exceeds 4 MiB"
                    );
                    self.pixel_bytes += bitmap.rgba.len();
                    self.bitmaps.push(bitmap.clone());
                    Some(self.bitmaps.len() - 1)
                }
            } else {
                None
            };
            track.pointers.pop_if(|p| p.at == at);
            track.pointers.push(Pointer {
                at,
                position,
                shape,
            });
        }
        self.samples += 1;
        self.last = scene.clone();
        self.chunk.duration = at + 1;
        Ok(())
    }

    fn encode(mut self) -> Result<Vec<u8>> {
        self.chunk.shapes = self
            .bitmaps
            .iter()
            .map(|b| Shape {
                x: b.hotspot_x,
                y: b.hotspot_y,
                width: b.width,
                height: b.height,
                pixels: BASE64_STANDARD.encode(b.rgba.as_ref()),
            })
            .collect();
        self.chunk.encode()
    }
}

/// At most two sealed intervals can queue behind the active write. A failed
/// recorder stops itself and reports why without disrupting the live share.
pub(super) struct Recorder {
    start: Instant,
    pending: Option<Batch>,
    queue: mpsc::Sender<Batch>,
    writer: JoinHandle<()>,
    pub progress: Progress,
}

impl Recorder {
    pub fn start(
        mut store: Store,
        now: Instant,
        scene: &Scene,
        images: impl Fn(usize) -> Bytes,
    ) -> Result<Self> {
        let pending = Batch::new(store.session, 1, scene, images)?;
        let progress = Arc::new(Mutex::new(Report {
            directory: store.directory.clone(),
            bytes: 0,
            files: 0,
            finished: false,
            error: None,
        }));
        let report = progress.clone();
        let (queue, mut rx) = mpsc::channel::<Batch>(2);
        let writer = tokio::task::spawn_blocking(move || {
            while let Some(batch) = rx.blocking_recv() {
                let number = batch.chunk.number;
                let result = batch
                    .encode()
                    .and_then(|bytes| store.publish(number, &bytes));
                let mut status = report.lock().expect("recording status");
                (status.files, status.bytes) = store.usage();
                if let Err(e) = result {
                    status.error = Some(format!("{e:#}"));
                    break;
                }
            }
            report.lock().expect("recording status").finished = true;
        });
        Ok(Self {
            start: now,
            pending: Some(pending),
            queue,
            writer,
            progress,
        })
    }

    fn fail(&mut self, error: anyhow::Error) {
        self.pending = None;
        let mut report = self.progress.lock().expect("recording status");
        report.error.get_or_insert_with(|| format!("{error:#}"));
    }

    /// Tick on quiet screens as well as before each accepted change.
    pub fn tick(&mut self, now: Instant) {
        while now.saturating_duration_since(self.start) >= INTERVAL {
            let Some(batch) = &mut self.pending else {
                return;
            };
            let next = match batch.next() {
                Ok(next) => next,
                Err(e) => return self.fail(e),
            };
            batch.chunk.duration = PERIOD;
            if let Err(e) = self.queue.try_send(mem::replace(batch, next)) {
                return self.fail(anyhow::anyhow!("recording writer unavailable: {e}"));
            }
            self.start += INTERVAL;
        }
    }

    pub fn change(&mut self, now: Instant, scene: &Scene, images: impl Fn(usize) -> Bytes) {
        self.tick(now);
        if let Some(batch) = &mut self.pending {
            let at = now.saturating_duration_since(self.start).as_millis() as u16;
            if let Err(e) = batch.append(at, scene, images) {
                self.fail(e);
            }
        }
    }

    /// Close the last short file, then drain without holding any service locks.
    pub fn finish(mut self, now: Instant) -> JoinHandle<()> {
        self.tick(now);
        tokio::spawn(async move {
            let tail = now.saturating_duration_since(self.start).as_millis();
            if let Some(mut batch) = self.pending.take()
                && (tail != 0 || batch.samples > 1 || batch.chunk.number == 1)
            {
                batch.chunk.duration = batch.chunk.duration.max(tail as u16);
                let _ = self.queue.send(batch).await;
            }
            drop(self.queue);
            if let Err(e) = self.writer.await {
                let mut status = self.progress.lock().expect("recording status");
                status.error = Some(e.to_string());
                status.finished = true;
            }
        })
    }
}
