//! A single recording folder. File names are local sequence numbers, never
//! paths supplied by a viewer. A scan publishes its result as one snapshot.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, DirBuilder},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use axum::body::Bytes;
use glacialcast_protocol::private_state::create_private;
use serde::Serialize;
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::{
    chunk::{Chunk, MAX_FILE},
    storage::{Directory, MAX_ENTRIES, filename, number},
};

/// Sparse range communicated by the authenticated watch response. Missing
/// files inside it remain distinct from an unknown future file.
#[derive(Clone, Serialize)]
pub(in crate::share) struct Window {
    pub session: Option<Uuid>,
    pub first: u32,
    pub last: u32,
    pub duration: u16,
    pub files: usize,
    pub follow: bool,
}

#[derive(Clone, PartialEq)]
struct Stamp {
    inode: u64,
    bytes: u64,
    seconds: i64,
    nanos: i64,
}

impl Stamp {
    fn new(meta: &fs::Metadata) -> Self {
        Self {
            inode: meta.ino(),
            bytes: meta.len(),
            seconds: meta.ctime(),
            nanos: meta.ctime_nsec(),
        }
    }
}

#[derive(Clone)]
struct Verified {
    stamp: Stamp,
    duration: u16,
    checksum: [u8; 32],
}

#[derive(Default)]
struct Catalog {
    session: Option<Uuid>,
    screens: Vec<String>,
    entries: BTreeMap<u32, Verified>,
    rejected: BTreeMap<u32, Rejected>,
}

struct Rejected {
    stamp: Stamp,
    expected: Option<[u8; 32]>,
}

impl Catalog {
    fn scan(&self, folder: &Directory) -> Result<Self> {
        let mut next = Self {
            session: self.session,
            screens: self.screens.clone(),
            ..Default::default()
        };
        for (count, file) in fs::read_dir(folder.path())?.enumerate() {
            ensure!(
                count < MAX_ENTRIES,
                "too many entries in the recording directory"
            );
            let file = file?;
            let Some(n) = number(&file.path()) else {
                continue;
            };
            let Ok(meta) = file.metadata() else { continue };
            let stamp = Stamp::new(&meta);
            let old = self.rejected.get(&n);
            let expected = self
                .entries
                .get(&n)
                .map(|v| v.checksum)
                .or_else(|| old.and_then(|v| v.expected));
            if !meta.is_file()
                || meta.nlink() != 1
                || meta.len() > MAX_FILE as u64
                || old.is_some_and(|v| v.stamp == stamp)
            {
                next.rejected.insert(n, Rejected { stamp, expected });
                continue;
            }
            if let Some(entry) = self.entries.get(&n)
                && entry.stamp == stamp
            {
                next.entries.insert(n, entry.clone());
                continue;
            }
            // A copy still in progress may become valid on a later scan.
            let Ok((bytes, chunk)) = folder.read(n) else {
                next.rejected.insert(n, Rejected { stamp, expected });
                continue;
            };
            if let Some(session) = next.session {
                if session != chunk.session || next.screens != chunk.names() {
                    ensure!(
                        self.session.is_some(),
                        "choose a folder containing just one recording"
                    );
                    next.rejected.insert(n, Rejected { stamp, expected });
                    continue;
                }
            } else {
                next.session = Some(chunk.session);
                next.screens = chunk.names();
            }
            let checksum = bytes[bytes.len() - 32..].try_into()?;
            if expected.is_some_and(|v| v != checksum) {
                next.rejected.insert(n, Rejected { stamp, expected });
                continue;
            }
            next.entries.insert(
                n,
                Verified {
                    stamp,
                    duration: chunk.duration,
                    checksum,
                },
            );
        }
        Ok(next)
    }
}

pub(in crate::share) struct Replay {
    pub path: PathBuf,
    pub follow: bool,
    folder: Directory,
    index: RwLock<Arc<Catalog>>,
    pub reads: Arc<Semaphore>,
}

impl Replay {
    pub fn open(path: &Path, follow: bool) -> Result<Self> {
        ensure!(path.is_absolute(), "choose an absolute recording folder");
        let folder = Directory::open(path)?;
        let catalog = Catalog::default().scan(&folder)?;
        ensure!(
            follow || !catalog.entries.is_empty(),
            "no complete recording files in that folder"
        );
        Ok(Self {
            path: path.to_owned(),
            follow,
            folder,
            index: RwLock::new(Arc::new(catalog)),
            reads: Arc::new(Semaphore::new(2)),
        })
    }

    fn index(&self) -> Arc<Catalog> {
        self.index.read().expect("recording index").clone()
    }

    pub fn refresh(&self) -> Result<()> {
        let next = self.index().scan(&self.folder)?;
        *self.index.write().expect("recording index") = Arc::new(next);
        Ok(())
    }

    pub fn window(&self) -> Window {
        let index = self.index();
        let first = index.entries.first_key_value().map_or(0, |(&n, _)| n);
        let (last, duration) = index
            .entries
            .last_key_value()
            .map_or((0, 0), |(&n, v)| (n, v.duration));
        Window {
            session: index.session,
            first,
            last,
            duration,
            files: index.entries.len(),
            follow: self.follow,
        }
    }

    pub(super) fn intervals(&self) -> Vec<(u32, u16)> {
        self.index()
            .entries
            .iter()
            .map(|(&n, v)| (n, v.duration))
            .collect()
    }

    pub(super) fn load(&self, n: u32) -> Result<(Bytes, Chunk)> {
        let index = self.index();
        let expected = index
            .entries
            .get(&n)
            .context("recording file unavailable")?;
        let (bytes, chunk) = self.folder.read(n)?;
        ensure!(
            bytes.ends_with(&expected.checksum) && Some(chunk.session) == index.session,
            "recording file changed"
        );
        Ok((bytes, chunk))
    }

    pub fn read(&self, n: u32) -> Result<Bytes> {
        Ok(self.load(n)?.0)
    }

    pub fn current(&self, n: u32, data: &[u8]) -> bool {
        self.index()
            .entries
            .get(&n)
            .is_some_and(|v| data.ends_with(&v.checksum))
    }
}

/// Publish only closed files to the sender's drop folder. No connectivity
/// to the receiver or acknowledgement from the far side is required.
pub(in crate::share) fn copy(source: &Path, destination: &Path, follow: bool) -> Result<()> {
    let input = Replay::open(source, follow)?;
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(destination)?;
    let output = Directory::open(destination)?;
    let from = fs::metadata(input.folder.path())?;
    let to = fs::metadata(output.path())?;
    ensure!(
        (from.dev(), from.ino()) != (to.dev(), to.ino()),
        "choose a separate transfer folder"
    );
    let existing = Catalog::default().scan(&output)?;
    ensure!(
        existing.rejected.is_empty(),
        "incomplete recording files in transfer folder"
    );
    let mut sent = BTreeSet::new();
    loop {
        let index = input.index();
        if let (Some(source), Some(target)) = (index.session, existing.session) {
            ensure!(
                source == target && index.screens == existing.screens,
                "transfer folder belongs to a different recording"
            );
        }
        sent.retain(|n| index.entries.contains_key(n));
        let started = Instant::now();
        for &n in index.entries.keys().rev() {
            if sent.contains(&n) {
                continue;
            }
            let data = match input.read(n) {
                Ok(data) => data,
                Err(_) if follow && !input.folder.path().join(filename(n)).try_exists()? => {
                    continue;
                }
                Err(error) => return Err(error),
            };
            let target = output.path().join(filename(n));
            if target.try_exists()? {
                ensure!(
                    output.read(n)?.0 == data,
                    "conflicting file in transfer folder: {}",
                    filename(n)
                );
            } else {
                create_private(&target, &data)
                    .with_context(|| format!("copying {}", filename(n)))?;
                println!("{}", destination.join(filename(n)).display());
            }
            sent.insert(n);
            if follow && started.elapsed() >= Duration::from_secs(1) {
                break;
            }
        }
        if !follow {
            return Ok(());
        }
        std::thread::sleep(Duration::from_secs(1).saturating_sub(started.elapsed()));
        input.refresh()?;
    }
}
