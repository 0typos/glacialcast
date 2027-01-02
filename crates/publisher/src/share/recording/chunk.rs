//! One independently playable interval. The JSON index describes the JPEG
//! payloads in screen order. No field can name a file or an external resource.
use std::io::Cursor;

use anyhow::{Context, Result, ensure};
use axum::body::Bytes;
use base64::{Engine, prelude::BASE64_STANDARD};
use image::{ImageDecoder, codecs::jpeg::JpegDecoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::super::access::MAX_OUTPUTS;

pub(crate) const PERIOD: u16 = 2000;
pub(crate) const MAX_FILE: usize = 64 * 1024 * 1024;
pub(super) const MAX_SAMPLES: usize = 4096;
pub(super) const MAX_INDEX: usize = 4 * 1024 * 1024;
const MAGIC: &[u8; 4] = b"GCR1";
const CHECKSUM: usize = 32;

/// Times are in milliseconds relative to the start of the numbered file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Chunk {
    pub session: Uuid,
    pub number: u32,
    pub duration: u16,
    pub screens: Vec<Track>,
    pub focus: Vec<(u16, Option<usize>)>,
    pub shapes: Vec<Shape>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Track {
    pub name: String,
    pub pictures: Vec<Picture>,
    pub pointers: Vec<Pointer>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Picture {
    pub at: u16,
    pub length: usize,
    #[serde(skip)]
    pub jpeg: Bytes,
}

impl Picture {
    pub fn new(at: u16, jpeg: Bytes) -> Self {
        Self {
            at,
            length: jpeg.len(),
            jpeg,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pointer {
    pub at: u16,
    pub position: Option<(f32, f32, u32, u32)>,
    pub shape: Option<usize>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Shape {
    pub width: u32,
    pub height: u32,
    pub x: i32,
    pub y: i32,
    pub pixels: String,
}

impl Shape {
    /// Check dimensions before computing a byte count or allocating pixels.
    pub fn rgba(&self) -> Result<Vec<u8>> {
        ensure!(
            (1..=512).contains(&self.width)
                && (1..=512).contains(&self.height)
                && self.x.unsigned_abs() <= 512
                && self.y.unsigned_abs() <= 512,
            "invalid cursor geometry"
        );
        let rgba = BASE64_STANDARD.decode(&self.pixels)?;
        ensure!(
            rgba.len() == (4 * self.width * self.height) as usize,
            "invalid cursor pixels"
        );
        Ok(rgba)
    }
}

fn ordered(mut times: impl Iterator<Item = u16>, duration: u16) -> bool {
    let mut prev = 0;
    times.next() == Some(0)
        && times.all(|at| {
            let valid = at >= prev && at < duration;
            prev = at;
            valid
        })
}

impl Chunk {
    pub fn names(&self) -> Vec<String> {
        self.screens.iter().map(|s| s.name.clone()).collect()
    }

    /// The checksum detects incomplete or damaged copies. A receiving folder
    /// must be populated by a trusted sender, since hashes do not identify it.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let index = serde_json::to_vec(self)?;
        ensure!(index.len() <= MAX_INDEX, "recording index exceeds 4 MiB");
        let size = self
            .screens
            .iter()
            .flat_map(|s| &s.pictures)
            .try_fold(8 + index.len() + CHECKSUM, |n, p| {
                n.checked_add(p.jpeg.len()).filter(|n| *n <= MAX_FILE)
            })
            .context("recording file exceeds 64 MiB")?;
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&u32::try_from(index.len())?.to_le_bytes());
        bytes.extend_from_slice(&index);
        for track in &self.screens {
            for picture in &track.pictures {
                bytes.extend_from_slice(&picture.jpeg);
            }
        }
        let checksum = Sha256::digest(&bytes);
        bytes.extend_from_slice(&checksum);
        Ok(bytes)
    }

    /// Validate the whole file before exposing any picture or time range.
    pub fn decode(bytes: &Bytes) -> Result<Self> {
        ensure!(
            (8 + CHECKSUM..=MAX_FILE).contains(&bytes.len()) && bytes.starts_with(MAGIC),
            "invalid recording file"
        );
        let end = bytes.len() - CHECKSUM;
        let len = u32::from_le_bytes(bytes[4..8].try_into()?) as usize;
        ensure!(
            len <= MAX_INDEX && len <= end - 8,
            "invalid recording index size"
        );
        ensure!(
            Sha256::digest(&bytes[..end])[..] == bytes[end..],
            "recording checksum mismatch"
        );
        let mut offset = 8 + len;
        let mut chunk: Self = serde_json::from_slice(&bytes[8..offset])?;
        let n = chunk.screens.len();
        let duration = chunk.duration;
        ensure!(
            chunk.number > 0 && (1..=PERIOD).contains(&duration) && (1..=MAX_OUTPUTS).contains(&n),
            "invalid recording interval"
        );
        ensure!(
            chunk.focus.len() <= MAX_SAMPLES
                && ordered(chunk.focus.iter().map(|f| f.0), duration)
                && chunk.focus.iter().all(|(_, i)| i.is_none_or(|i| i < n)),
            "invalid recorded focus"
        );
        ensure!(chunk.shapes.len() <= MAX_SAMPLES, "too many cursor shapes");
        for shape in &chunk.shapes {
            shape.rgba()?;
        }
        let mut names = Vec::new();
        for s in &mut chunk.screens {
            ensure!(
                (1..=128).contains(&s.name.len())
                    && !s.name.chars().any(char::is_control)
                    && !names.contains(&s.name),
                "invalid screen name"
            );
            names.push(s.name.clone());
            ensure!(
                s.pictures.len() <= MAX_SAMPLES
                    && ordered(s.pictures.iter().map(|p| p.at), duration)
                    && s.pointers.len() <= MAX_SAMPLES
                    && ordered(s.pointers.iter().map(|p| p.at), duration),
                "invalid recording timestamps"
            );
            for pointer in &s.pointers {
                ensure!(
                    pointer
                        .shape
                        .is_none_or(|i| i < chunk.shapes.len() && pointer.position.is_some()),
                    "invalid cursor shape"
                );
                if let Some((x, y, w, h)) = pointer.position {
                    ensure!(
                        (1..=65536).contains(&w)
                            && (1..=65536).contains(&h)
                            && (0.0..=w as f32).contains(&x)
                            && (0.0..=h as f32).contains(&y),
                        "invalid cursor position"
                    );
                }
            }
            for p in &mut s.pictures {
                ensure!(
                    (1..=end - offset).contains(&p.length),
                    "invalid picture length"
                );
                p.jpeg = bytes.slice(offset..offset + p.length);
                let (w, h) = JpegDecoder::new(Cursor::new(&p.jpeg))?.dimensions();
                ensure!(
                    (1..=4096).contains(&w)
                        && (1..=4096).contains(&h)
                        && p.jpeg.ends_with(&[0xff, 0xd9]),
                    "invalid recording JPEG"
                );
                offset += p.length;
            }
        }
        ensure!(offset == end, "unclaimed recording bytes");
        Ok(chunk)
    }
}
