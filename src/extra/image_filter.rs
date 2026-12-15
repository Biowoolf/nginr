//! Фильтры изображений (`image_filter`): размер, поворот, resize, crop и JPEG.

use image::{DynamicImage, ImageDecoder, ImageEncoder};

use crate::trace;

use super::span::trace_len;
use super::ImageFilter;

const MAX_PIXELS: u64 = 25_000_000;

#[derive(Debug)]
pub(crate) enum ImageOut {
    Empty,
    Bytes {
        content_type: &'static str,
        body: Vec<u8>,
    },
}

#[derive(Debug)]
pub(crate) enum ImageFail {
    NotImage,
    TooBig,
}

/// Заголовок JPEG, PNG или GIF. Пиксели не читаются. Слишком большой кадр — [`ImageFail::TooBig`].
#[cfg(test)]
pub(crate) fn filter_image(
    bytes: &[u8],
    mode: ImageFilter,
    quality: u8,
) -> Result<ImageOut, ImageFail> {
    filter_image_observed(bytes, mode, quality, None)
}

/// То же для `spawn_blocking`: родитель `CURRENT` захватывается до ухода в
/// блокирующий поток, иначе task-local контекст там уже не виден.
pub(crate) async fn filter_image_blocking(
    bytes: Vec<u8>,
    mode: ImageFilter,
    quality: u8,
) -> Result<Result<ImageOut, ImageFail>, tokio::task::JoinError> {
    let parent = trace::current();
    tokio::task::spawn_blocking(move || {
        filter_image_observed(&bytes, mode, quality, parent.as_ref())
    })
    .await
}

fn filter_image_observed(
    bytes: &[u8],
    mode: ImageFilter,
    quality: u8,
    parent: Option<&trace::TraceContext>,
) -> Result<ImageOut, ImageFail> {
    let mut span = match parent {
        Some(parent) => {
            trace::start_child_with(parent, "http.image_filter", trace::SpanKind::Internal)
        }
        None => trace::start_child("http.image_filter", trace::SpanKind::Internal),
    };
    let recording = span.is_recording();
    if recording {
        span.set_str("operation", image_operation(mode));
        span.set_i64("in_bytes", trace_len(bytes.len()));
    }
    let result = filter_image_core(bytes, mode, quality);
    match &result {
        Ok(out) => {
            if recording {
                let out_len = match out {
                    ImageOut::Empty => 0,
                    ImageOut::Bytes { body, .. } => body.len(),
                };
                span.set_i64("out_bytes", trace_len(out_len));
            }
            span.finish_with("complete");
        }
        Err(fail) => {
            if recording {
                span.set_i64("out_bytes", 0);
                span.record_error(image_fail_kind(fail));
            }
            span.finish_with("error");
        }
    }
    result
}

fn filter_image_core(bytes: &[u8], mode: ImageFilter, quality: u8) -> Result<ImageOut, ImageFail> {
    let (width, height) = image_header(bytes)?;
    if u64::from(width) * u64::from(height) > MAX_PIXELS {
        return Err(ImageFail::TooBig);
    }
    match mode {
        ImageFilter::Off => Err(ImageFail::NotImage),
        ImageFilter::Test => Ok(ImageOut::Empty),
        ImageFilter::Size => {
            let body = format!("{{\"width\":{width},\"height\":{height}}}");
            Ok(ImageOut::Bytes {
                content_type: "application/json",
                body: body.into_bytes(),
            })
        }
        ImageFilter::Rotate(degrees) => {
            let image = turn(decode_image(bytes)?, degrees);
            jpeg_bytes(image, quality)
        }
        ImageFilter::Resize { width, height } => {
            let image = decode_image(bytes)?.resize_exact(
                width,
                height,
                image::imageops::FilterType::Triangle,
            );
            jpeg_bytes(image, quality)
        }
        ImageFilter::Crop { width, height } => {
            let image = crop_box(decode_image(bytes)?, width, height);
            jpeg_bytes(image, quality)
        }
    }
}

fn image_operation(mode: ImageFilter) -> &'static str {
    match mode {
        ImageFilter::Off => "off",
        ImageFilter::Test => "test",
        ImageFilter::Size => "size",
        ImageFilter::Rotate(_) => "rotate",
        ImageFilter::Resize { .. } => "resize",
        ImageFilter::Crop { .. } => "crop",
    }
}

fn image_fail_kind(fail: &ImageFail) -> &'static str {
    match fail {
        ImageFail::NotImage => "not_image",
        ImageFail::TooBig => "too_big",
    }
}

fn image_header(bytes: &[u8]) -> Result<(u32, u32), ImageFail> {
    let Some((width, height)) = png_size(bytes)
        .or_else(|| jpeg_size(bytes))
        .or_else(|| gif_size(bytes))
    else {
        return Err(ImageFail::NotImage);
    };
    if width == 0 || height == 0 {
        return Err(ImageFail::NotImage);
    }
    Ok((width, height))
}

fn png_size(bytes: &[u8]) -> Option<(u32, u32)> {
    const SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 24 || &bytes[..8] != SIG {
        return None;
    }
    if &bytes[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
    let height = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
    Some((width, height))
}

fn gif_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 10 {
        return None;
    }
    if &bytes[..6] != b"GIF87a" && &bytes[..6] != b"GIF89a" {
        return None;
    }
    let width = u32::from(u16::from_le_bytes([bytes[6], bytes[7]]));
    let height = u32::from(u16::from_le_bytes([bytes[8], bytes[9]]));
    Some((width, height))
}

fn jpeg_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut index = 2usize;
    while index + 1 < bytes.len() {
        if bytes[index] != 0xFF {
            return None;
        }
        while index < bytes.len() && bytes[index] == 0xFF {
            index += 1;
        }
        if index >= bytes.len() {
            return None;
        }
        let marker = bytes[index];
        index += 1;
        if marker == 0xD8 || marker == 0xD9 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if index + 1 >= bytes.len() {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([bytes[index], bytes[index + 1]]));
        if len < 2 || index + len > bytes.len() {
            return None;
        }
        if sof_marker(marker) {
            if len < 7 {
                return None;
            }
            let height = u32::from(u16::from_be_bytes([bytes[index + 3], bytes[index + 4]]));
            let width = u32::from(u16::from_be_bytes([bytes[index + 5], bytes[index + 6]]));
            return Some((width, height));
        }
        if marker == 0xDA {
            return None;
        }
        index += len;
    }
    None
}

fn sof_marker(marker: u8) -> bool {
    matches!(marker, 0xC0..=0xCF) && marker != 0xC4 && marker != 0xC8 && marker != 0xCC
}

fn decode_image(bytes: &[u8]) -> Result<DynamicImage, ImageFail> {
    let reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| ImageFail::NotImage)?;
    match reader.format() {
        Some(image::ImageFormat::Jpeg | image::ImageFormat::Png | image::ImageFormat::Gif) => {}
        _ => return Err(ImageFail::NotImage),
    }
    let mut decoder = reader.into_decoder().map_err(|_| ImageFail::NotImage)?;
    let (width, height) = decoder.dimensions();
    if width == 0 || height == 0 || u64::from(width) * u64::from(height) > MAX_PIXELS {
        return Err(ImageFail::TooBig);
    }
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(MAX_PIXELS.saturating_mul(8));
    decoder
        .set_limits(limits)
        .map_err(|_| ImageFail::NotImage)?;
    DynamicImage::from_decoder(decoder).map_err(|_| ImageFail::NotImage)
}

fn turn(image: DynamicImage, degrees: u16) -> DynamicImage {
    match degrees {
        90 => image.rotate90(),
        180 => image.rotate180(),
        _ => image.rotate270(),
    }
}

fn crop_box(image: DynamicImage, width: u32, height: u32) -> DynamicImage {
    let source_w = image.width().max(1);
    let source_h = image.height().max(1);
    let target_aspect = f64::from(width) / f64::from(height);
    let source_aspect = f64::from(source_w) / f64::from(source_h);
    let (crop_w, crop_h) = if source_aspect > target_aspect {
        let crop_w = fit_u32(f64::from(source_h) * target_aspect, source_w);
        (crop_w, source_h)
    } else {
        let crop_h = fit_u32(f64::from(source_w) / target_aspect, source_h);
        (source_w, crop_h)
    };
    let x = source_w.saturating_sub(crop_w) / 2;
    let y = source_h.saturating_sub(crop_h) / 2;
    let mut image = image;
    image.crop(x, y, crop_w, crop_h).resize_exact(
        width,
        height,
        image::imageops::FilterType::Triangle,
    )
}

fn fit_u32(value: f64, limit: u32) -> u32 {
    if !value.is_finite() || value < 1.0 {
        return 1;
    }
    if value >= f64::from(limit) {
        return limit;
    }
    value.round() as u32
}

fn jpeg_bytes(image: DynamicImage, quality: u8) -> Result<ImageOut, ImageFail> {
    let rgb = image.to_rgb8();
    let mut body = Vec::new();
    let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut body, quality);
    encoder
        .write_image(
            rgb.as_raw(),
            rgb.width(),
            rgb.height(),
            image::ExtendedColorType::Rgb8,
        )
        .map_err(|_| ImageFail::NotImage)?;
    Ok(ImageOut::Bytes {
        content_type: "image/jpeg",
        body,
    })
}
