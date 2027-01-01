//! Monotonic, share-scoped rewind. All viewers reference the same pictures.
use std::{
    collections::VecDeque,
    mem::size_of,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::body::Bytes;
use serde::Deserialize;

use super::capture::{Scene, Screen};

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
    bytes: usize,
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
            if other.is_none_or(|s| s.revision != screen.revision) {
                bytes += screen.picture.len();
            }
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
    pub fn new(start: Instant, scene: Scene) -> Self {
        let first = Sample { at: 0, scene };
        Self {
            start,
            bytes: first.extra_bytes(None),
            samples: VecDeque::from([first]),
        }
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
        let sample = Sample { at, scene };
        self.bytes += sample.extra_bytes(self.samples.back());
        self.samples.push_back(sample);
        self.trim(BYTE_BUDGET);
        true
    }

    /// Keep the picture in effect at the cutoff, including across silence.
    fn trim(&mut self, budget: usize) {
        while self.samples.len() > 1 && self.bytes > budget {
            let removed = self.samples.pop_front().expect("at least two samples");
            self.bytes -= removed.extra_bytes(self.samples.front());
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
    pub fn picture(&self, index: usize, revision: u64) -> Option<Bytes> {
        self.latest().screens.get(index)?;
        let end = self
            .samples
            .partition_point(|s| s.scene.screens[index].revision <= revision);
        let screen = &self.samples.get(end.checked_sub(1)?)?.scene.screens[index];
        (screen.revision == revision).then(|| screen.picture.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CursorBitmap, PipewireCursorSample};

    fn scene() -> Scene {
        let screens = ["DP-3", "DP-1"]
            .into_iter()
            .map(|name| {
                Arc::new(Screen {
                    name: name.into(),
                    revision: 1,
                    picture: Bytes::from_static(b"initial"),
                    pointer: None,
                })
            })
            .collect();
        Scene {
            screens,
            focused: Some(0),
        }
    }

    fn change(index: usize, data: Bytes) -> impl FnOnce(&mut Scene) -> bool {
        move |scene| {
            let screen = Arc::make_mut(&mut scene.screens[index]);
            screen.picture = data;
            screen.revision += 1;
            true
        }
    }

    #[test]
    fn live_view_includes_a_capture_that_won_the_history_lock() {
        let start = Instant::now();
        let mut log = History::new(start, scene());
        log.record(
            start + Duration::from_millis(1),
            change(0, Bytes::from_static(b"newest")),
        );
        let live = log.view(start, Playhead::Live);
        assert_eq!(live.scene.screens[0].picture, "newest");
        assert_eq!(live.position, 1);
        assert!(live.next.is_none());
        log.trim(1);
        assert_eq!(log.view(start, Playhead::Live).oldest, 1);
    }

    #[test]
    fn no_time_limit_and_a_new_viewer_can_seek_before_joining() {
        let start = Instant::now();
        let mut log = History::new(start, scene());
        let redraw = start + Duration::from_secs(5);
        let now = start + Duration::from_secs(7200);
        log.record(redraw, change(0, Bytes::from_static(b"redraw")));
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
        assert_eq!(old.scene.screens[0].picture, "initial");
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
        assert_eq!(after.scene.screens[0].picture, "redraw");
        assert_eq!(after.scene.screens[1].picture, "initial");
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
        let mut log = History::new(start, scene());
        let later = start + Duration::from_secs(1);
        log.record(later, change(0, Bytes::from(vec![7; 10000])));
        log.record(later, |s| {
            s.focused = Some(1);
            true
        });
        assert!(log.picture(99, 1).is_none());
        assert!(log.picture(0, 0).is_none());
        assert_eq!(log.picture(0, 1).unwrap(), "initial");
        let cost = log.bytes;
        assert!((10_000..15_000).contains(&cost), "{cost}");
        log.trim(1);
        assert_eq!(log.samples.len(), 1);
        assert_eq!(log.bytes, log.samples[0].extra_bytes(None));
        assert_eq!(log.view(later, Playhead::Paused(0)).position, 1000);
        assert!(log.picture(0, 1).is_none());
        assert_eq!(log.picture(1, 1).unwrap(), "initial");
    }

    #[test]
    fn shared_cursor_pixels_are_charged_once_and_survive_eviction() {
        let start = Instant::now();
        let mut log = History::new(start, scene());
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
        assert_eq!(log.bytes, log.samples[0].extra_bytes(None));
        assert_eq!(log.latest().screens[1].pointer.as_ref().unwrap().x, 60.);
    }
}
