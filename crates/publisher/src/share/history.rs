//! Monotonic, share-scoped rewind. All viewers reference the same pictures.
use std::{
    collections::VecDeque,
    mem::{self, size_of},
    sync::Arc,
    time::{Duration, Instant},
};

use axum::body::Bytes;
use serde::{Deserialize, Serialize};

use super::{
    archive::Extent,
    capture::{Scene, Screen},
    recording::{Progress, Recorder, Store},
};

const BYTE_BUDGET: usize = 1024 * 1024 * 1024;

#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub(super) enum Playhead {
    #[default]
    Live,
    Paused(u64),
    Delayed(u64),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Seek {
    pub at: Option<u64>,
    pub paused: bool,
}

pub(super) struct History {
    start: Instant,
    samples: VecDeque<Sample>,
    pictures: Vec<Track>,
    bytes: usize,
    disk_limit: u64,
    retained_disk: u64,
    file_bytes: u64,
    pub recorder: Option<Recorder>,
}

/// A cursor sample holds only a revision. Superseding one monitor's JPEG
/// releases it from RAM even if thousands of old samples still refer to it.
struct Track {
    live: Bytes,
    past: VecDeque<Picture>,
}

#[derive(Clone)]
pub(super) enum Picture {
    Memory(Bytes),
    Disk(Extent),
}

/// Only the local publisher can inspect storage and exact retention.
#[derive(Serialize)]
pub(super) struct Playback {
    pub retained_ms: u64,
    pub memory_bytes: usize,
    pub disk_bytes: u64,
    pub retained_disk_bytes: u64,
}

struct Sample {
    at: u64,
    scene: Scene,
}

/// Compare adjacent snapshots in either direction, charging a run of
/// identical shared pictures and bitmap allocations just once.
impl Sample {
    fn extra_bytes(&self, adjacent: Option<&Self>) -> usize {
        let mut bytes =
            size_of::<Self>() * 2 + self.scene.screens.capacity() * size_of::<Arc<Screen>>();
        for (index, screen) in self.scene.screens.iter().enumerate() {
            let other = adjacent.map(|s| &s.scene.screens[index]);
            if other.is_some_and(|s| Arc::ptr_eq(s, screen)) {
                continue;
            }
            bytes += size_of::<Screen>() + screen.name.len() + 2 * size_of::<usize>();
            if let Some(shape) = screen.pointer.as_ref().and_then(|p| p.bitmap.as_ref())
                && other
                    .and_then(|s| s.pointer.as_ref()?.bitmap.as_ref())
                    .is_none_or(|b| !Arc::ptr_eq(b, shape))
            {
                bytes += shape.rgba.len();
            }
        }
        bytes
    }
}

pub(super) struct View {
    pub scene: Scene,
    pub now: u64,
    pub oldest: u64,
    pub position: u64,
    pub next: Option<Duration>,
}

impl History {
    pub fn new(start: Instant, images: Vec<(String, Bytes)>, disk_limit: u64) -> Self {
        let (screens, pictures): (Vec<_>, Vec<_>) = images
            .into_iter()
            .map(|(name, live)| {
                let screen = Screen {
                    name,
                    revision: 1,
                    pointer: None,
                };
                (
                    Arc::new(screen),
                    Track {
                        live,
                        past: VecDeque::new(),
                    },
                )
            })
            .unzip();
        let first = Sample {
            at: 0,
            scene: Scene {
                screens,
                focused: None,
            },
        };
        Self {
            start,
            bytes: first.extra_bytes(None) + pictures.iter().map(|p| p.live.len()).sum::<usize>(),
            samples: VecDeque::from([first]),
            pictures,
            disk_limit,
            retained_disk: 0,
            file_bytes: 0,
            recorder: None,
        }
    }

    pub fn playback(&self, now: Instant) -> Playback {
        Playback {
            retained_ms: self.elapsed(now) - self.oldest(),
            memory_bytes: self.bytes,
            disk_bytes: self.file_bytes,
            retained_disk_bytes: self.retained_disk,
        }
    }

    pub fn start_recording(&mut self, store: Store, now: Instant) -> anyhow::Result<Progress> {
        let recorder = Recorder::start(store, now, self.latest(), |i| self.live(i).clone())?;
        let progress = recorder.progress.clone();
        self.recorder = Some(recorder);
        Ok(progress)
    }

    fn elapsed(&self, now: Instant) -> u64 {
        // A reader can sample the clock just before a capture wins the lock.
        // Live must always be at or beyond the last committed sample.
        let elapsed = now.saturating_duration_since(self.start).as_millis();
        u64::try_from(elapsed)
            .unwrap_or(u64::MAX)
            .max(self.samples.back().expect("initial picture").at)
    }

    fn oldest(&self) -> u64 {
        self.samples[0].at
    }

    pub fn latest(&self) -> &Scene {
        &self.samples.back().expect("initial picture").scene
    }

    /// Share unchanged screen objects. Only the touched screen uses copy on write.
    pub fn record(&mut self, now: Instant, change: impl FnOnce(&mut Scene) -> bool) -> bool {
        let mut scene = self.latest().clone();
        if !change(&mut scene) {
            return false;
        }
        let at = self.elapsed(now);
        if let Some(recorder) = &mut self.recorder {
            recorder.change(now, &scene, |i| self.pictures[i].live.clone());
        }
        let sample = Sample { at, scene };
        self.bytes += sample.extra_bytes(self.samples.back());
        self.samples.push_back(sample);
        self.trim(BYTE_BUDGET);
        true
    }

    pub fn live(&self, index: usize) -> &Bytes {
        &self.pictures[index].live
    }

    /// Commit in the order that old pictures left the live set. Disk usage
    /// and the revision queues therefore evict the same prefix on wrap.
    pub fn replace(&mut self, now: Instant, index: usize, image: Bytes, saved: Option<Extent>) {
        let track = &mut self.pictures[index];
        self.bytes += image.len() + size_of::<Picture>() * 2;
        let previous = mem::replace(&mut track.live, image);
        let past = if let Some(extent) = saved {
            self.bytes -= previous.len();
            self.retained_disk += extent.bytes();
            self.file_bytes = extent.end().min(self.disk_limit);
            Picture::Disk(extent)
        } else {
            Picture::Memory(previous)
        };
        track.past.push_back(past);
        self.record(now, |scene| {
            Arc::make_mut(&mut scene.screens[index]).revision += 1;
            true
        });

        // A single old JPEG did not fit. Every preceding sample through the
        // last use of that revision must leave together to avoid a gap.
        if self.disk_limit != 0 && saved.is_none() {
            self.trim(0);
        }
    }

    /// Keep the picture in effect at the cutoff, including across silence.
    fn trim(&mut self, budget: usize) {
        while self.samples.len() > 1
            && (self.bytes > budget || self.retained_disk > self.disk_limit)
        {
            let removed = self.samples.pop_front().expect("at least two samples");
            let next = &self.samples[0];
            self.bytes -= removed.extra_bytes(Some(next));
            for (index, old) in removed.scene.screens.iter().enumerate() {
                if old.revision == next.scene.screens[index].revision {
                    continue;
                }
                self.bytes -= size_of::<Picture>() * 2;
                match self.pictures[index]
                    .past
                    .pop_front()
                    .expect("superseded picture")
                {
                    Picture::Memory(bytes) => self.bytes -= bytes.len(),
                    Picture::Disk(extent) => self.retained_disk -= extent.bytes(),
                }
            }
        }
    }

    pub fn seek(&self, now: Instant, request: Seek) -> Playhead {
        let now = self.elapsed(now);
        let at = request.at.unwrap_or(now).clamp(self.oldest(), now);
        if request.paused {
            Playhead::Paused(at)
        } else if at == now {
            Playhead::Live
        } else {
            Playhead::Delayed(now - at)
        }
    }

    pub fn view(&self, now: Instant, mode: Playhead) -> View {
        let now = self.elapsed(now);
        let oldest = self.oldest();
        let position = match mode {
            Playhead::Live => now,
            Playhead::Paused(at) => at,
            Playhead::Delayed(delay) => now.saturating_sub(delay),
        }
        .clamp(oldest, now);
        let after = self.samples.partition_point(|s| s.at <= position);
        let next = self
            .samples
            .get(after)
            .map(|s| Duration::from_millis(s.at - position));
        View {
            scene: self.samples[after - 1].scene.clone(),
            oldest,
            now,
            position,
            next,
        }
    }

    /// Never substitute a newer picture for an evicted revision, even if
    /// the request was in flight while the viewer changed their playhead.
    pub fn picture(&self, index: usize, revision: u64) -> Option<Picture> {
        let latest = self.latest().screens.get(index)?.revision;
        let offset = usize::try_from(latest.checked_sub(revision)?).ok()?;
        let track = &self.pictures[index];
        if offset == 0 {
            return Some(Picture::Memory(track.live.clone()));
        }
        track
            .past
            .get(track.past.len().checked_sub(offset)?)
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CursorBitmap, PipewireCursorSample};

    fn history(start: Instant, disk_limit: u64) -> History {
        let images = ["DP-3", "DP-1"]
            .into_iter()
            .map(|name| (name.to_owned(), Bytes::from_static(b"initial")))
            .collect();
        let mut log = History::new(start, images, disk_limit);
        log.samples[0].scene.focused = Some(0);
        log
    }

    fn image(log: &History, view: &Scene, index: usize) -> Bytes {
        let Picture::Memory(bytes) = log.picture(index, view.screens[index].revision).unwrap()
        else {
            panic!("expected in-memory picture");
        };
        bytes
    }

    #[test]
    fn live_view_includes_a_capture_that_won_the_history_lock() {
        let start = Instant::now();
        let mut log = history(start, 0);
        log.replace(
            start + Duration::from_millis(1),
            0,
            Bytes::from_static(b"newest"),
            None,
        );
        let live = log.view(start, Playhead::Live);
        assert_eq!(image(&log, &live.scene, 0), "newest");
        assert_eq!(live.position, 1);
        assert!(live.next.is_none());
        log.trim(1);
        assert_eq!(log.view(start, Playhead::Live).oldest, 1);
    }

    #[test]
    fn no_time_limit_and_a_new_viewer_can_seek_before_joining() {
        let start = Instant::now();
        let mut log = history(start, 0);
        let redraw = start + Duration::from_secs(5);
        let now = start + Duration::from_secs(7200);
        log.replace(redraw, 0, Bytes::from_static(b"redraw"), None);
        log.record(redraw, |s| {
            s.focused = Some(1);
            true
        });
        let paused = log.seek(
            now,
            Seek {
                at: Some(0),
                paused: true,
            },
        );
        let old = log.view(now, paused);
        assert_eq!(old.scene.focused, Some(0));
        assert_eq!(image(&log, &old.scene, 0), "initial");
        assert_eq!(old.next, Some(Duration::from_secs(5)));
        let playing = log.seek(
            now,
            Seek {
                at: Some(4999),
                paused: false,
            },
        );
        assert_eq!(log.view(now, playing).next, Some(Duration::from_millis(1)));
        let after = log.view(now + Duration::from_millis(1), playing);
        assert_eq!(after.scene.focused, Some(1));
        assert_eq!(image(&log, &after.scene, 0), "redraw");
        assert_eq!(image(&log, &after.scene, 1), "initial");
        assert_eq!(log.view(now, paused).position, 0);
        assert_eq!(log.view(now, Playhead::Live).position, 7_200_000);
        assert_eq!(
            log.seek(
                now,
                Seek {
                    at: Some(u64::MAX),
                    paused: false
                }
            ),
            Playhead::Live
        );
    }

    #[test]
    fn evict_unique_bytes_and_clamp_a_paused_view_without_replacing_old_revisions() {
        let start = Instant::now();
        let mut log = history(start, 0);
        let later = start + Duration::from_secs(1);
        log.replace(later, 0, Bytes::from(vec![7; 10000]), None);
        log.record(later, |s| {
            s.focused = Some(1);
            true
        });
        assert!(log.picture(99, 1).is_none());
        assert!(log.picture(0, 0).is_none());
        assert!(matches!(log.picture(0, 1), Some(Picture::Memory(b)) if b == "initial"));
        let cost = log.bytes;
        assert!((10_000..15_000).contains(&cost), "{cost}");
        log.trim(1);
        assert_eq!(log.samples.len(), 1);
        assert_eq!(log.bytes, log.samples[0].extra_bytes(None) + 10_007);
        assert_eq!(log.view(later, Playhead::Paused(0)).position, 1000);
        assert!(log.picture(0, 1).is_none());
        assert!(matches!(log.picture(1, 1), Some(Picture::Memory(b)) if b == "initial"));
    }

    #[test]
    fn wrap_evicts_at_the_last_use_including_equal_timestamps_across_monitors() {
        use crate::share::archive::Archive;
        use std::{env, num::NonZeroU64};

        let mut disk = Archive::open(&env::temp_dir(), NonZeroU64::new(14).unwrap()).unwrap();
        let start = Instant::now();
        let mut log = history(start, disk.limit());
        let redraw = start + Duration::from_secs(1);
        for i in 1..=100 {
            let old = disk.append(log.live(1)).unwrap();
            log.replace(redraw, 1, Bytes::from(vec![i; 7]), old);
            log.record(redraw, |s| {
                s.focused = Some(1);
                true
            });
        }
        let after = log.playback(redraw);
        assert_eq!(after.disk_bytes, 14);
        assert_eq!(after.retained_disk_bytes, 14);
        assert_eq!(after.retained_ms, 0);
        assert_eq!(log.samples.len(), 6);
        assert!(log.picture(1, 98).is_none());
        assert!(log.picture(1, 102).is_none());
        assert_eq!(log.live(0), "initial");
        let old = disk.append(log.live(0)).unwrap();
        log.replace(redraw, 0, Bytes::from_static(b"new"), old);
        assert!(log.picture(1, 99).is_none());
        for (idx, rev, expected) in [(0, 1, b"initial"), (1, 100, &[99; 7])] {
            let Some(Picture::Disk(extent)) = log.picture(idx, rev) else {
                panic!("lost {idx} {rev}")
            };
            assert_eq!(disk.read(extent).unwrap().unwrap().as_ref(), expected);
        }
        assert_eq!(
            log.view(redraw, Playhead::Paused(0)).scene.screens[0].revision,
            2
        );
    }

    #[test]
    fn shared_cursor_pixels_are_charged_once_and_survive_eviction() {
        let start = Instant::now();
        let mut log = history(start, 0);
        let bitmap = Arc::new(CursorBitmap {
            width: 128,
            height: 128,
            hotspot_x: 4,
            hotspot_y: 2,
            rgba: vec![42; 65536].into(),
        });
        for i in 1..=60 {
            log.record(start + Duration::from_millis(i * 16), |s| {
                Arc::make_mut(&mut s.screens[1]).pointer = Some(PipewireCursorSample {
                    serial: i,
                    x: i as f32,
                    y: 22.,
                    visible: true,
                    source_width: 1920,
                    source_height: 1080,
                    bitmap: Some(bitmap.clone()),
                });
                true
            });
        }
        assert!((65_536..131_072).contains(&log.bytes), "{}", log.bytes);
        let at = log.view(start + Duration::from_secs(2), Playhead::Paused(160));
        assert_eq!(at.scene.screens[1].pointer.as_ref().unwrap().x, 10.);
        log.trim(1);
        assert_eq!(log.bytes, log.samples[0].extra_bytes(None) + 14);
        assert_eq!(log.latest().screens[1].pointer.as_ref().unwrap().x, 60.);
    }
}
