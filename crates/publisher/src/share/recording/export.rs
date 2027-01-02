//! Optional offline video conversion. Only fixed-size RGBA frames reach
//! FFmpeg. Neither a recording nor its metadata supplies FFmpeg arguments.
use std::{
    fs::DirBuilder,
    io::{Cursor, Write},
    os::unix::fs::DirBuilderExt,
    path::Path,
    process::{Command, Stdio},
};

use anyhow::{Context, Result, ensure};
use clap::ValueEnum;
use image::{
    ImageDecoder, ImageFormat, Rgba, RgbaImage,
    codecs::jpeg::JpegDecoder,
    imageops::{self, FilterType},
};

use super::{
    Replay,
    chunk::{Chunk, PERIOD, Picture, Pointer},
};
use crate::resize_rgb_image_to_fit;

const FPS: u32 = 30;

#[derive(Copy, Clone, ValueEnum, PartialEq)]
pub(in crate::share) enum Format {
    Mp4,
    Dash,
}

/// Follow the last focused output when keyboard focus leaves the shared set.
struct Video {
    width: u32,
    height: u32,
    selected: usize,
}

impl Video {
    fn new(chunk: &Chunk) -> Result<Self> {
        let selected = chunk.focus[0].1.unwrap_or(0);
        let jpeg = &chunk.screens[selected].pictures[0].jpeg;
        let (w, h) = JpegDecoder::new(Cursor::new(jpeg))?.dimensions();
        let scale = (1920.0 / w.max(h) as f32).min(1.0);
        let side = |v: u32| {
            ((v as f32 * scale).round() as u32)
                .max(16)
                .next_multiple_of(2)
        };
        Ok(Self {
            width: side(w),
            height: side(h),
            selected,
        })
    }

    fn background(&self, picture: &Picture) -> Result<(RgbaImage, u32, u32)> {
        let rgb =
            image::load_from_memory_with_format(&picture.jpeg, ImageFormat::Jpeg)?.into_rgb8();
        let fitted = resize_rgb_image_to_fit(rgb, self.width, self.height);
        let (w, h) = fitted.dimensions();
        let mut canvas = RgbaImage::from_pixel(self.width, self.height, Rgba([0, 0, 0, 255]));
        let screen = image::DynamicImage::ImageRgb8(fitted).into_rgba8();
        imageops::replace(
            &mut canvas,
            &screen,
            i64::from((self.width - w) / 2),
            i64::from((self.height - h) / 2),
        );
        Ok((canvas, w, h))
    }

    fn write(&mut self, chunk: &Chunk, out: &mut impl Write) -> Result<()> {
        let mut background = None;
        let mut current = None;
        let mut frame = RgbaImage::new(self.width, self.height);
        for count in 0..(u32::from(chunk.duration) * FPS).div_ceil(1000) {
            let ms = (count * 1000 / FPS) as u16;
            let focus = chunk.focus.partition_point(|f| f.0 <= ms);
            self.selected = chunk.focus[..focus]
                .iter()
                .rev()
                .find_map(|f| f.1)
                .unwrap_or(self.selected);
            let screen = &chunk.screens[self.selected];
            let index = screen.pictures.partition_point(|p| p.at <= ms) - 1;
            if current != Some((self.selected, index)) {
                background = Some(self.background(&screen.pictures[index])?);
                current = Some((self.selected, index));
            }
            let (image, w, h) = background.as_ref().expect("initial picture");
            let pointer = &screen.pointers[screen.pointers.partition_point(|p| p.at <= ms) - 1];
            if pointer.position.is_some() {
                frame.copy_from_slice(image);
                overlay(&mut frame, *w, *h, chunk, pointer)?;
                out.write_all(&frame)?;
            } else {
                out.write_all(image)?;
            }
        }
        Ok(())
    }
}

/// A visible pointer can have position metadata only, as in the browser.
fn arrow() -> RgbaImage {
    RgbaImage::from_fn(18, 24, |x, y| {
        let inside = |x: i32, y: i32| {
            (0..=21).contains(&y)
                && x >= 0
                && ((x <= y && x + y < 25)
                    || ((12..=23).contains(&y) && (0..=7).contains(&(x * 2 - y + 3))))
        };
        let (x, y) = (x as i32 - 1, y as i32 - 1);
        if !inside(x, y) {
            Rgba([0, 0, 0, 0])
        } else if [(0, -1), (0, 1), (1, 0), (-1, 0)]
            .iter()
            .all(|(a, b)| inside(x + a, y + b))
        {
            Rgba([16, 24, 32, 255])
        } else {
            Rgba([255; 4])
        }
    })
}

fn overlay(frame: &mut RgbaImage, w: u32, h: u32, chunk: &Chunk, pointer: &Pointer) -> Result<()> {
    let Some((x, y, sw, sh)) = pointer.position else {
        return Ok(());
    };
    let (bitmap, hx, hy) = if let Some(idx) = pointer.shape {
        let shape = &chunk.shapes[idx];
        let pixels = RgbaImage::from_raw(shape.width, shape.height, shape.rgba()?)
            .context("cursor dimensions")?;
        (pixels, shape.x, shape.y)
    } else {
        (arrow(), 1, 1)
    };
    let sx = w as f32 / sw as f32;
    let sy = h as f32 / sh as f32;
    let scale = sx
        .max(15.0 / bitmap.width() as f32)
        .min(512.0 / bitmap.width().max(bitmap.height()) as f32);
    let side = |v: u32| ((v as f32 * scale).round() as u32).max(1);
    let cursor = imageops::resize(
        &bitmap,
        side(bitmap.width()),
        side(bitmap.height()),
        FilterType::Triangle,
    );
    let left = i64::from((frame.width() - w) / 2) + (x * sx - hx as f32 * scale).round() as i64;
    let top = i64::from((frame.height() - h) / 2) + (y * sy - hy as f32 * scale).round() as i64;
    imageops::overlay(frame, &cursor, left, top);
    Ok(())
}

fn encoder() -> Result<&'static str> {
    let output = Command::new("ffmpeg")
        .args(["-hide_banner", "-encoders"])
        .output()
        .context("install FFmpeg with libx264 or libopenh264 for video export")?;
    let list = String::from_utf8_lossy(&output.stdout);
    ["libx264", "libopenh264"]
        .into_iter()
        .find(|name| {
            list.lines()
                .any(|line| line.split_whitespace().nth(1) == Some(*name))
        })
        .context("FFmpeg needs the libx264 or libopenh264 encoder")
}

fn render(
    input: &Replay,
    intervals: &[(u32, u16)],
    output: &Path,
    format: Format,
    codec: &str,
) -> Result<()> {
    let first = intervals[0].0;
    let mut video = Video::new(&input.load(first)?.1)?;
    let mut command = Command::new("ffmpeg");
    command.current_dir(output).stdin(Stdio::piped()).args([
        "-nostdin",
        "-n",
        "-hide_banner",
        "-loglevel",
        "error",
        "-f",
        "rawvideo",
        "-pixel_format",
        "rgba",
        "-video_size",
        &format!("{}x{}", video.width, video.height),
        "-framerate",
        &FPS.to_string(),
        "-i",
        "pipe:0",
        "-an",
        "-c:v",
        codec,
        "-pix_fmt",
        "yuv420p",
        "-threads",
        "2",
        "-b:v",
        "2M",
        "-bf",
        "0",
        "-g",
        "60",
        "-force_key_frames",
        "expr:gte(t,n_forced*2)",
    ]);
    match format {
        Format::Mp4 => command.args([
            "-f",
            "segment",
            "-segment_time",
            "2",
            "-reset_timestamps",
            "1",
            "-segment_start_number",
            &first.to_string(),
            "-segment_format_options",
            "movflags=+faststart",
            "%010d.mp4",
        ]),
        Format::Dash => command.args([
            "-f",
            "dash",
            "-seg_duration",
            "2",
            "-use_template",
            "1",
            "-use_timeline",
            "1",
            "-init_seg_name",
            "init.mp4",
            "-media_seg_name",
            "$Number%09d$.m4s",
            "stream.mpd",
        ]),
    };
    let mut child = command.spawn().context("starting FFmpeg")?;
    let mut pipe = child.stdin.take().expect("piped FFmpeg input");
    let result = intervals.iter().try_for_each(|&(n, _)| {
        let (_, chunk) = input.load(n)?;
        video
            .write(&chunk, &mut pipe)
            .with_context(|| format!("rendering recording file {n}"))
    });
    drop(pipe);
    let status = child.wait()?;
    result?;
    ensure!(status.success(), "FFmpeg exited with {status}");
    Ok(())
}

pub(in crate::share) fn export(source: &Path, destination: &Path, format: Format) -> Result<()> {
    let input = Replay::open(source, false)?;
    let intervals = input.intervals();
    let consecutive = |a: &(u32, u16), b: &(u32, u16)| a.1 == PERIOD && a.0 + 1 == b.0;
    ensure!(
        format != Format::Dash || intervals.chunk_by(consecutive).count() == 1,
        "DASH needs a contiguous recording, use --format mp4 for separate clips across gaps"
    );
    let codec = encoder()?;
    DirBuilder::new()
        .mode(0o700)
        .create(destination)
        .context("choose a new export directory")?;
    for run in intervals.chunk_by(consecutive) {
        render(&input, run, destination, format, codec)
            .context("export incomplete, discard partial video files")?;
    }
    println!("{}", destination.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::recording::{chunk::Shape, tests::sample};
    use base64::{Engine, prelude::BASE64_STANDARD};

    #[test]
    fn video_tracks_keyboard_focus_cursor_motion_and_visibility() {
        let mut chunk = sample(uuid::Uuid::nil(), 1);
        chunk.duration = 134;
        chunk.focus = vec![(0, Some(0)), (33, Some(1)), (100, None)];
        chunk.shapes.push(Shape {
            width: 16,
            height: 1,
            x: 1,
            y: 0,
            pixels: BASE64_STANDARD.encode([255; 64]),
        });
        for (at, x) in [(66, 2.0), (100, 6.0)] {
            chunk.screens[1].pointers.push(Pointer {
                at,
                position: Some((x, 1.0, 24, 16)),
                shape: Some(0),
            });
        }
        chunk.screens[1].pointers.push(Pointer {
            at: 133,
            position: None,
            shape: None,
        });
        let mut video = Video::new(&chunk).unwrap();
        let mut bytes = Vec::new();
        video.write(&chunk, &mut bytes).unwrap();
        let frames: Vec<_> = bytes.chunks(24 * 16 * 4).collect();
        assert_eq!(frames.len(), 5);
        assert_ne!(frames[0], frames[1]);
        assert_eq!(frames[1], frames[4]);
        let row = |frame: usize, x: usize| frames[frame][4 * (24 + x)];
        assert_eq!(row(2, 1), 255);
        assert_eq!(row(3, 1), row(1, 1));
        assert_eq!(row(3, 5), 255);
    }
}
