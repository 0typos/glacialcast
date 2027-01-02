use std::{
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, MetadataExt, symlink},
};

use image::{Rgb, RgbImage, codecs::jpeg::JpegEncoder};
use sha2::{Digest, Sha256};

use super::{storage::filename, *};
use crate::{PipewireCursorSample, share::history::History};

pub(in crate::share) struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(format!("gcpub-test-{}", Uuid::new_v4()));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn image(color: u8) -> Bytes {
    let mut data = Vec::new();
    JpegEncoder::new(&mut data)
        .encode_image(&RgbImage::from_pixel(24, 16, Rgb([color, 12, 33])))
        .unwrap();
    data.into()
}

fn history(start: Instant) -> History {
    History::new(
        start,
        vec![
            ("DP-3".to_owned(), image(20)),
            ("DP-1".to_owned(), image(40)),
        ],
        0,
    )
}

pub(super) fn sample(session: Uuid, number: u32) -> Chunk {
    let source = history(Instant::now());
    Batch::new(session, number, source.latest(), |i| source.live(i).clone())
        .unwrap()
        .chunk
}

pub(in crate::share) fn file(session: Uuid, number: u32) -> Vec<u8> {
    sample(session, number).encode().unwrap()
}

#[tokio::test]
async fn boundaries_reseed_every_screen_focus_and_pointer_even_when_idle() {
    let dir = Scratch::new();
    let start = Instant::now();
    let mut source = history(start);
    let store = Store::open(&dir.0, 1024 * 1024).unwrap();
    let report = source.start_recording(store, start).unwrap();
    source.record(start + Duration::from_millis(150), |scene| {
        scene.focused = Some(1);
        Arc::make_mut(&mut scene.screens[1]).pointer = Some(PipewireCursorSample {
            serial: 1,
            visible: true,
            x: 18.0,
            y: 4.0,
            source_width: 24,
            source_height: 16,
            bitmap: Some(Arc::new(CursorBitmap {
                width: 2,
                height: 1,
                hotspot_x: 1,
                hotspot_y: 0,
                rgba: Arc::from([1, 2, 3, 255, 4, 5, 6, 255]),
            })),
        });
        true
    });
    source.replace(start + INTERVAL, 1, image(200), None);
    source.record(start + INTERVAL + Duration::from_millis(750), |scene| {
        scene.focused = Some(0);
        let cursor = Arc::make_mut(&mut scene.screens[1])
            .pointer
            .as_mut()
            .unwrap();
        cursor.serial = 2;
        cursor.x = 21.;
        true
    });
    let mut recorder = source.recorder.take().unwrap();
    recorder.tick(start + INTERVAL * 2);
    recorder
        .finish(start + Duration::from_millis(4250))
        .await
        .unwrap();
    let report = report.lock().unwrap();
    assert!(
        report.finished && report.error.is_none(),
        "{:?}",
        report.error
    );
    assert_eq!(report.files, 3);
    let reader = Replay::open(&report.directory, false).unwrap();
    let (one, a) = reader.load(1).unwrap();
    let (two, b) = reader.load(2).unwrap();
    let (three, c) = reader.load(3).unwrap();
    assert_eq!(report.bytes, (one.len() + two.len() + three.len()) as u64);
    assert_eq!(a.duration, 2000);
    assert_eq!(a.focus, [(0, None), (150, Some(1))]);
    assert_eq!(a.screens[1].pictures[0].jpeg, image(40));
    assert_eq!(b.focus, [(0, Some(1)), (750, Some(0))]);
    assert_eq!(b.screens[1].pictures.len(), 1);
    assert_eq!(b.screens[1].pictures[0].jpeg, image(200));
    assert_eq!(b.shapes.len(), 1);
    assert_eq!(b.screens[1].pointers[0].position, Some((18., 4., 24, 16)));
    assert_eq!(c.duration, 250);
    assert_eq!(c.screens[0].pictures[0].jpeg, image(20));
    assert_eq!(c.screens[1].pictures[0].jpeg, image(200));
    assert_eq!(c.focus, [(0, Some(0))]);
    assert_eq!(c.screens[1].pointers[0].position, Some((21., 4., 24, 16)));
    assert_eq!(c.screens[1].pointers[0].shape, Some(0));
    assert_eq!(c.shapes[0].x, 1);
    assert_eq!(c.shapes[0].rgba().unwrap(), [1, 2, 3, 255, 4, 5, 6, 255]);
}

#[tokio::test]
async fn distinct_copies_of_one_cursor_share_one_bitmap() {
    let start = Instant::now();
    let mut source = history(start);
    let dir = Scratch::new();
    let report = source
        .start_recording(Store::open(&dir.0, 1024 * 1024).unwrap(), start)
        .unwrap();
    for i in 1..=120 {
        source.record(start + Duration::from_millis(16 * i), |scene| {
            Arc::make_mut(&mut scene.screens[0]).pointer = Some(PipewireCursorSample {
                serial: i,
                visible: true,
                x: i as f32,
                y: 10.0,
                source_width: 1920,
                source_height: 1080,
                bitmap: Some(Arc::new(CursorBitmap {
                    width: 96,
                    height: 96,
                    hotspot_x: 3,
                    hotspot_y: 4,
                    rgba: vec![1; 96 * 96 * 4].into(),
                })),
            });
            true
        });
    }
    source
        .recorder
        .take()
        .unwrap()
        .finish(start + INTERVAL)
        .await
        .unwrap();
    let report = report.lock().unwrap();
    assert!(report.error.is_none(), "{:?}", report.error);
    let reader = Replay::open(&report.directory, false).unwrap();
    let (_, chunk) = reader.load(1).unwrap();
    assert_eq!(chunk.shapes.len(), 1);
    assert_eq!(chunk.screens[0].pointers.len(), 121);
    assert_eq!(reader.window().files, 1);
}

#[tokio::test]
async fn writer_failure_leaves_live_history_available() {
    let dir = Scratch::new();
    let start = Instant::now();
    let mut history = history(start);
    let report = history
        .start_recording(Store::open(&dir.0, 1).unwrap(), start)
        .unwrap();
    history
        .recorder
        .take()
        .unwrap()
        .finish(start + INTERVAL)
        .await
        .unwrap();
    history.replace(start + INTERVAL * 2, 0, image(230), None);
    assert_eq!(history.live(0), &image(230));
    let report = report.lock().unwrap();
    assert!(report.finished && report.error.as_ref().unwrap().contains("disk limit"));
    assert_eq!(report.files, 0);
}

#[test]
fn rolling_limit_covers_old_sessions_and_ignores_unrelated_files() {
    let dir = Scratch::new();
    let size = file(Uuid::nil(), 1).len() as u64;
    let mut old = Store::open(&dir.0, size * 2).unwrap();
    assert!(Store::open(&dir.0, size * 2).is_err());
    let folder = old.directory.clone();
    let other = folder.join("keep.txt");
    fs::write(&other, b"keep").unwrap();
    for n in 1..=3 {
        old.publish(n, &file(old.session, n)).unwrap();
    }
    assert_eq!(old.usage(), (2, size * 2));
    assert!(!folder.join(filename(1)).exists());
    assert_eq!(folder.metadata().unwrap().mode() & 0o777, 0o700);
    assert_eq!(
        folder.join(filename(2)).metadata().unwrap().mode() & 0o777,
        0o600
    );
    assert!(old.publish(3, &file(old.session, 3)).is_err());
    assert_eq!(old.usage(), (2, size * 2));
    assert_eq!(
        fs::read(folder.join(filename(2))).unwrap(),
        file(old.session, 2)
    );
    drop(old);
    let mut new = Store::open(&dir.0, size).unwrap();
    new.publish(1, &file(new.session, 1)).unwrap();
    assert_eq!(new.usage(), (1, size));
    assert!(!folder.join(filename(2)).exists());
    assert!(!folder.join(filename(3)).exists());
    assert_eq!(fs::read(other).unwrap(), b"keep");
}

#[test]
fn rotation_stops_before_removing_a_replaced_file() {
    let dir = Scratch::new();
    let size = file(Uuid::nil(), 1).len() as u64;
    let mut store = Store::open(&dir.0, size * 2).unwrap();
    store.publish(1, &file(store.session, 1)).unwrap();
    store.publish(2, &file(store.session, 2)).unwrap();
    let path = store.directory.join(filename(2));
    let changed = store.directory.join("replacement");
    let other = file(Uuid::new_v4(), 2);
    fs::write(&changed, &other).unwrap();
    fs::rename(changed, &path).unwrap();
    let mut large = sample(store.session, 3);
    large.duration = 2000;
    large.focus.push((10, Some(1)));
    assert!(store.publish(3, &large.encode().unwrap()).is_err());
    assert_eq!(fs::read(path).unwrap(), other);
    assert_eq!(
        fs::read(store.directory.join(filename(1))).unwrap(),
        file(store.session, 1)
    );
    assert!(!store.directory.join(filename(3)).exists());
    assert_eq!(store.usage(), (2, size * 2));
}

#[test]
fn receiver_handles_partial_late_and_missing_files_without_splicing_sessions() {
    let dir = Scratch::new();
    let path = |n| dir.0.join(filename(n));
    let id = Uuid::new_v4();
    let r = Replay::open(&dir.0, true).unwrap();
    assert!(Replay::open(&dir.0, false).is_err());
    assert_eq!(r.window().first, 0);
    fs::write(path(3), file(id, 3)).unwrap();
    fs::write(path(2), [1, 2, 3]).unwrap();
    fs::write(dir.0.join("0000000001.gcast.tmp"), file(id, 1)).unwrap();
    r.refresh().unwrap();
    assert_eq!((r.window().first, r.window().last), (3, 3));
    assert!(r.read(2).is_err());
    fs::write(path(1), file(id, 1)).unwrap();
    fs::write(path(4), file(Uuid::new_v4(), 4)).unwrap();
    fs::write(path(5), file(id, 6)).unwrap();
    r.refresh().unwrap();
    assert_eq!((r.window().first, r.window().files), (1, 2));
    assert!(r.read(2).is_err() && r.read(4).is_err() && r.read(5).is_err());
    assert!(Replay::open(&dir.0, false).is_err());
    fs::write(path(2), file(id, 2)).unwrap();
    r.refresh().unwrap();
    assert_eq!(r.window().files, 3);
    let bytes = r.read(2).unwrap();
    assert!(r.current(2, &bytes));
    let mut changed = sample(id, 2);
    changed.duration = 8;
    fs::write(path(2), changed.encode().unwrap()).unwrap();
    assert!(r.read(2).is_err());
    r.refresh().unwrap();
    r.refresh().unwrap();
    changed.duration = 12;
    fs::write(path(2), changed.encode().unwrap()).unwrap();
    r.refresh().unwrap();
    assert!(r.read(2).is_err());
    assert!(!r.current(2, &bytes));
    fs::remove_file(path(1)).unwrap();
    fs::remove_file(path(3)).unwrap();
    r.refresh().unwrap();
    assert_eq!(r.window().session, Some(id));
    assert_eq!(r.window().files, 0);
}

#[test]
fn handoff_is_idempotent_and_never_overwrites_or_mixes_recordings() {
    let dir = Scratch::new();
    let output = dir.0.join("outbox");
    let session = Uuid::new_v4();
    let first = file(session, 1);
    fs::write(dir.0.join(filename(1)), &first).unwrap();
    fs::write(dir.0.join(filename(2)), &first[..40]).unwrap();
    fs::write(dir.0.join(filename(3)), file(session, 3)).unwrap();
    copy(&dir.0, &output, false).unwrap();
    copy(&dir.0, &output, false).unwrap();
    assert_eq!(Replay::open(&output, false).unwrap().window().files, 2);
    assert!(!output.join(filename(2)).exists());
    assert!(copy(&dir.0, &dir.0, false).is_err());
    let mut different = sample(session, 1);
    different.duration = 10;
    fs::write(dir.0.join(filename(1)), different.encode().unwrap()).unwrap();
    assert!(copy(&dir.0, &output, false).is_err());
    assert_eq!(fs::read(output.join(filename(1))).unwrap(), first);
    let other = Scratch::new();
    fs::write(other.0.join(filename(4)), file(Uuid::new_v4(), 4)).unwrap();
    assert!(copy(&other.0, &output, false).is_err());
    assert!(!output.join(filename(4)).exists());
}

#[test]
fn reject_links_and_noncanonical_names() {
    let dir = Scratch::new();
    let id = Uuid::new_v4();
    let a = dir.0.join("1.gcast");
    let b = dir.0.join("2.gcast");
    fs::write(&a, file(id, 1)).unwrap();
    fs::write(&b, file(id, 2)).unwrap();
    symlink(&a, dir.0.join(filename(1))).unwrap();
    fs::hard_link(&b, dir.0.join(filename(2))).unwrap();
    assert!(Replay::open(&dir.0, false).is_err());
    let alias = dir.0.join("alias");
    symlink(&dir.0, &alias).unwrap();
    assert!(Replay::open(&alias, true).is_err());
    let directory = storage::Directory::open(&dir.0).unwrap();
    assert!(directory.read(1).is_err() && directory.read(2).is_err());
}

#[test]
fn reject_truncated_damaged_and_trailing_data() {
    let raw = file(Uuid::nil(), 1);
    for i in 0..raw.len() {
        assert!(Chunk::decode(&Bytes::copy_from_slice(&raw[..i])).is_err());
    }
    for at in [0, 4, 9, raw.len() - 33, raw.len() - 1] {
        let mut corrupt = raw.clone();
        corrupt[at] ^= 0xff;
        assert!(Chunk::decode(&corrupt.into()).is_err());
    }
    let mut trailing = raw[..raw.len() - 32].to_vec();
    trailing.push(1);
    trailing.extend_from_slice(&Sha256::digest(&trailing));
    assert!(Chunk::decode(&trailing.into()).is_err());
}

#[test]
fn reject_valid_checksums_with_invalid_data() {
    let reject = |mutate: fn(&mut Chunk)| {
        let mut chunk = sample(Uuid::nil(), 1);
        mutate(&mut chunk);
        assert!(Chunk::decode(&chunk.encode().unwrap().into()).is_err());
    };
    reject(|c| c.number = 0);
    reject(|c| c.duration = 0);
    reject(|c| c.duration = 2001);
    reject(|c| c.focus = vec![(0, Some(2))]);
    reject(|c| {
        c.duration = 8;
        c.focus = vec![(0, None), (7, None), (6, None)];
    });
    reject(|c| c.screens[0].pictures[0].length = usize::MAX);
    reject(|c| c.screens[0].pictures[0].at = 1);
    reject(|c| c.screens[0].pointers[0].position = Some((25., 4., 24, 16)));
    reject(|c| c.screens[0].pointers[0].shape = Some(0));
    reject(|c| c.screens[0].name = "DP-1".into());
    reject(|c| c.screens[0].pictures[0] = Picture::new(0, Bytes::from_static(b"oops")));
    reject(|c| {
        c.shapes.push(Shape {
            width: u32::MAX,
            height: 1,
            x: 0,
            y: 0,
            pixels: String::new(),
        })
    });
    reject(|c| {
        c.shapes.push(Shape {
            width: 1,
            height: 1,
            x: 0,
            y: 0,
            pixels: "AA==".into(),
        })
    });
    reject(|c| c.focus = vec![(0, None); MAX_SAMPLES + 1]);
}
