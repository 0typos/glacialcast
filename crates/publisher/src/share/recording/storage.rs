//! Only the private publisher spool rotates. Imported folders are read-only.
use std::{
    collections::VecDeque,
    fs::{self, DirBuilder, File},
    io::Read,
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    time::SystemTime,
};

use anyhow::{Context, Result, ensure};
use axum::body::Bytes;
use glacialcast_protocol::private_state::{
    PrivateFileLock, PrivateLockMode, create_private, lock_private,
};
use uuid::Uuid;

use super::chunk::{Chunk, MAX_FILE};

pub(super) const MAX_ENTRIES: usize = 1_000_000;

pub(super) fn filename(number: u32) -> String {
    format!("{number:010}.gcast")
}

pub(super) fn number(path: &Path) -> Option<u32> {
    let name = path.file_name()?.to_str()?;
    let n = name.strip_suffix(".gcast")?.parse().ok()?;
    (n > 0 && name == filename(n)).then_some(n)
}

/// Anchor later operations to the opened directory, even during a rename.
pub(super) struct Directory(File);

impl Directory {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("opening recording folder {}", path.display()))?;
        Ok(Self(file))
    }

    pub fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }

    pub fn read(&self, n: u32) -> Result<(Bytes, Chunk)> {
        let path = self.path().join(filename(n));
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.nlink() == 1 && meta.len() <= MAX_FILE as u64,
            "expected a regular recording file up to 64 MiB"
        );
        let mut data = Vec::with_capacity(meta.len() as usize);
        file.take(meta.len() + 1).read_to_end(&mut data)?;
        ensure!(data.len() as u64 == meta.len(), "file changed during read");
        let bytes = Bytes::from(data);
        let chunk = Chunk::decode(&bytes)?;
        ensure!(
            chunk.number == n,
            "recording number does not match its file name"
        );
        Ok((bytes, chunk))
    }
}

struct Entry {
    session: Uuid,
    number: u32,
    modified: SystemTime,
    length: u64,
    inode: u64,
}

impl Entry {
    fn new(session: Uuid, number: u32, meta: &fs::Metadata) -> Result<Self> {
        ensure!(
            meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o077 == 0,
            "expected a private recording file"
        );
        Ok(Self {
            session,
            number,
            length: meta.len(),
            modified: meta.modified()?,
            inode: meta.ino(),
        })
    }

    fn directory(&self, root: &Directory) -> Result<Option<Directory>> {
        let path = root.path().join(self.session.to_string());
        if !path.try_exists()? {
            return Ok(None);
        }
        let dir = Directory::open(&path)?;
        Ok(dir
            .path()
            .join(filename(self.number))
            .try_exists()?
            .then_some(dir))
    }

    fn verify(&self, dir: &Directory) -> Result<PathBuf> {
        let file = dir.path().join(filename(self.number));
        let meta = fs::symlink_metadata(&file)?;
        ensure!(
            meta.ino() == self.inode
                && meta.len() == self.length
                && meta.modified()? == self.modified
                && dir.read(self.number)?.1.session == self.session,
            "recording changed before rotation"
        );
        Ok(file)
    }

    fn remove(&self, dir: &Directory) -> Result<()> {
        fs::remove_file(self.verify(dir)?)?;
        Ok(())
    }
}

/// One exclusive writer manages all saved shares together, oldest files first.
pub(in crate::share) struct Store {
    pub(super) session: Uuid,
    pub(super) directory: PathBuf,
    _lock: PrivateFileLock,
    root: Directory,
    current: Directory,
    entries: VecDeque<Entry>,
    limit: u64,
    total: u64,
    files: usize,
    bytes: u64,
}

impl Store {
    pub fn open(state: &Path, limit: u64) -> Result<Self> {
        let base = state.join("recordings");
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&base)?;
        let root = Directory::open(&base)?;
        ensure!(
            root.0.metadata()?.mode() & 0o077 == 0,
            "recordings directory must be private"
        );
        let lock = lock_private(
            &root.path().join("writer.lock"),
            PrivateLockMode::TryExclusive,
        )?;
        let mut entries = Vec::new();
        let mut total = 0_u64;
        for dir in fs::read_dir(root.path())? {
            let dir = dir?;
            let name = dir.file_name();
            let Some(id) = name.to_str().and_then(|s| Uuid::parse_str(s).ok()) else {
                continue;
            };
            if name != id.to_string().as_str() || !dir.file_type()?.is_dir() {
                continue;
            }
            let folder = Directory::open(&dir.path())?;
            for file in fs::read_dir(folder.path())? {
                let file = file?;
                let Some(n) = number(&file.path()) else {
                    continue;
                };
                ensure!(
                    entries.len() < MAX_ENTRIES,
                    "too many managed recording files"
                );
                let entry = Entry::new(id, n, &file.metadata()?)?;
                total = total
                    .checked_add(entry.length)
                    .context("recording size overflow")?;
                entries.push(entry);
            }
        }
        entries.sort_unstable_by_key(|e| (e.modified, e.session, e.number));
        let session = Uuid::new_v4();
        let directory = base.join(session.to_string());
        let path = root.path().join(session.to_string());
        DirBuilder::new().mode(0o700).create(&path)?;
        let current = Directory::open(&path)?;
        Ok(Self {
            session,
            directory,
            _lock: lock,
            root,
            current,
            entries: entries.into(),
            limit,
            total,
            files: 0,
            bytes: 0,
        })
    }

    pub fn usage(&self) -> (usize, u64) {
        (self.files, self.bytes)
    }

    /// When several files must go, check the whole prefix before removing
    /// even the first one. Each removal also rechecks the file at that time.
    fn check_rotation(&self, mut excess: u64) -> Result<()> {
        if self.entries.front().is_some_and(|e| e.length < excess) {
            for entry in &self.entries {
                if let Some(dir) = entry.directory(&self.root)? {
                    entry.verify(&dir)?;
                }
                if entry.length >= excess {
                    break;
                }
                excess -= entry.length;
            }
        }
        Ok(())
    }

    fn evict(&mut self) -> Result<()> {
        let entry = self
            .entries
            .front()
            .context("inconsistent recording budget")?;
        if let Some(dir) = entry.directory(&self.root)? {
            entry.remove(&dir)?;
        }
        self.total -= entry.length;
        if entry.session == self.session {
            self.files -= 1;
            self.bytes -= entry.length;
        } else {
            // A recording might still contain other chunks or unrelated files.
            let _ = fs::remove_dir(self.root.path().join(entry.session.to_string()));
        }
        self.entries.pop_front();
        Ok(())
    }

    pub fn publish(&mut self, number: u32, bytes: &[u8]) -> Result<()> {
        let size = bytes.len() as u64;
        ensure!(
            size <= self.limit,
            "one two-second recording file exceeds the disk limit"
        );
        ensure!(
            self.entries.len() < MAX_ENTRIES,
            "too many managed recording files"
        );
        self.check_rotation(self.total.saturating_sub(self.limit - size))?;

        // A failed write (including a collision) must not destroy older
        // recordings. Allow space for one new file while rotating.
        let path = self.current.path().join(filename(number));
        create_private(&path, bytes).context("publishing recording file")?;
        let new = Entry::new(self.session, number, &fs::symlink_metadata(&path)?)?;
        while self.total > self.limit - size {
            if let Err(e) = self.evict() {
                new.remove(&self.current)
                    .context("undoing a failed recording rotation")?;
                return Err(e.context("rotating saved recordings"));
            }
        }
        self.entries.push_back(new);
        self.total += size;
        self.files += 1;
        self.bytes += size;
        Ok(())
    }
}
