//! One anonymous circular file per share. Only superseded JPEGs go to disk.
//! Access is serialized on the blocking pool, independently of the timeline.
use std::{
    fs::File,
    io,
    num::NonZeroU64,
    ops::BitOr,
    os::unix::fs::{FileExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
};

use axum::body::Bytes;
use tokio::sync::Mutex;

/// Queue access before dispatching blocking I/O so a busy file cannot
/// consume a pool thread per waiting request.
pub(super) type SharedArchive = Arc<Mutex<Archive>>;

/// Absolute offsets do not alias after wrap. Only the writer creates extents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Extent {
    start: u64,
    len: usize,
}

impl Extent {
    pub fn bytes(self) -> u64 {
        self.len as u64
    }

    pub fn end(self) -> u64 {
        self.start + self.bytes()
    }
}

pub(super) struct Archive {
    file: File,
    capacity: NonZeroU64,
    end: u64,
}

impl Archive {
    /// No directory entry can survive a crash or be linked into a recording.
    /// Refuse unsupported filesystems instead of falling back to a named file.
    pub fn open(dir: &Path, capacity: NonZeroU64) -> io::Result<Self> {
        let file = File::options()
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_TMPFILE.bitor(libc::O_EXCL).bitor(libc::O_NOFOLLOW))
            .open(dir)?;
        Ok(Self {
            file,
            capacity,
            end: 0,
        })
    }

    pub fn limit(&self) -> u64 {
        self.capacity.get()
    }

    /// Physical start and length of the first contiguous piece.
    fn split(&self, extent: Extent) -> (u64, usize) {
        let offset = extent.start % self.capacity;
        let first = extent.bytes().min(self.capacity.get() - offset);
        (offset, first as usize)
    }

    /// If an image exceeds the whole budget, discard the history that
    /// depends on it while keeping the next live image available.
    pub fn append(&mut self, bytes: &[u8]) -> io::Result<Option<Extent>> {
        let extent = Extent {
            start: self.end,
            len: bytes.len(),
        };
        if extent.bytes() > self.capacity.get() {
            return Ok(None);
        }

        // Invalidate overwritten data even when only the first write succeeds.
        self.end = self
            .end
            .checked_add(extent.bytes())
            .ok_or_else(|| io::Error::other("playback offset exhausted"))?;
        let (offset, first) = self.split(extent);
        self.file.write_all_at(&bytes[..first], offset)?;
        self.file.write_all_at(&bytes[first..], 0)?;
        Ok(Some(extent))
    }

    /// A queued request may have lost its extent before acquiring the file.
    pub fn read(&self, extent: Extent) -> io::Result<Option<Bytes>> {
        if extent.start < self.end.saturating_sub(self.capacity.get()) || extent.end() > self.end {
            return Ok(None);
        }
        let (offset, first) = self.split(extent);
        let mut data = vec![0; extent.len];
        self.file.read_exact_at(&mut data[..first], offset)?;
        self.file.read_exact_at(&mut data[first..], 0)?;
        Ok(Some(data.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, os::unix::fs::MetadataExt};

    #[test]
    fn private_file_wraps_without_serving_a_replacement_to_an_older_request() {
        let mut disk = Archive::open(&env::temp_dir(), NonZeroU64::new(8).unwrap()).unwrap();
        let meta = disk.file.metadata().unwrap();
        assert_eq!(meta.nlink(), 0);
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(meta.len(), 0);
        let a = disk.append(b"abc").unwrap().unwrap();
        let b = disk.append(b"defg").unwrap().unwrap();
        assert_eq!(disk.read(a).unwrap().unwrap(), "abc");
        let c = disk.append(b"0123").unwrap().unwrap();
        assert!(disk.read(a).unwrap().is_none());
        assert_eq!(disk.read(b).unwrap().unwrap(), "defg");
        assert_eq!(disk.read(c).unwrap().unwrap(), "0123");
        assert!(disk.append(b"oversized").unwrap().is_none());
        for byte in 0..100 {
            let d = disk.append(&[byte; 8]).unwrap().unwrap();
            assert_eq!(disk.read(d).unwrap().unwrap().as_ref(), &[byte; 8]);
            assert_eq!(disk.file.metadata().unwrap().len(), 8);
        }
        assert!(disk.read(c).unwrap().is_none());
    }
}
