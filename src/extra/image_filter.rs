//! Фильтры изображений (`image_filter`): размер, поворот, resize, crop, sharpen.
//!
//! Итоговый формат совпадает с исходным: JPEG, PNG, GIF или WebP. Поэтому
//! `image_filter_interlace on` пишет progressive JPEG, Adam7 PNG и interlaced GIF,
//! `image_filter_transparency` управляет палитровой прозрачностью GIF и PNG,
//! а альфа-канал truecolor PNG сохраняется всегда.

use std::io::Cursor;

use flate2::write::ZlibEncoder;
use flate2::Compression;
use image::{DynamicImage, ImageDecoder, ImageEncoder};

use crate::trace;

use super::span::trace_len;
use super::{ImageEncode, ImageFilter, ImageOptions, ImageProcess};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SourceFormat {
    Jpeg,
    Png { palette: bool },
    Gif,
    Webp,
}

/// Заголовок JPEG, PNG, GIF или WebP. Пиксели не читаются. Слишком большой кадр — [`ImageFail::TooBig`].
#[cfg(test)]
pub(crate) fn filter_image(
    bytes: &[u8],
    mode: ImageFilter,
    encode: ImageEncode,
) -> Result<ImageOut, ImageFail> {
    filter_image_observed(bytes, mode, encode, None)
}

/// То же для `spawn_blocking`: родитель `CURRENT` захватывается до ухода в
/// блокирующий поток, иначе task-local контекст там уже не виден.
pub(crate) async fn filter_image_blocking(
    bytes: Vec<u8>,
    mode: ImageFilter,
    encode: ImageEncode,
) -> Result<Result<ImageOut, ImageFail>, tokio::task::JoinError> {
    let parent = trace::current();
    let _permit = crate::extra::cpu_permit().await;
    tokio::task::spawn_blocking(move || {
        filter_image_observed(&bytes, mode, encode, parent.as_ref())
    })
    .await
}

fn filter_image_observed(
    bytes: &[u8],
    mode: ImageFilter,
    encode: ImageEncode,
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
    let result = filter_image_core(bytes, mode, encode);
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

fn filter_image_core(
    bytes: &[u8],
    mode: ImageFilter,
    encode: ImageEncode,
) -> Result<ImageOut, ImageFail> {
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
        ImageFilter::Rotate(degrees) => render_image(
            decode_image(bytes)?,
            ImageProcess::Rotate(degrees),
            ImageOptions::default(),
            encode,
        ),
        ImageFilter::Resize { width, height } => render_image(
            decode_image(bytes)?,
            ImageProcess::Resize { width, height },
            ImageOptions::default(),
            encode,
        ),
        ImageFilter::Crop { width, height } => render_image(
            decode_image(bytes)?,
            ImageProcess::Crop { width, height },
            ImageOptions::default(),
            encode,
        ),
        ImageFilter::Processed(process, options) => {
            render_image(decode_image(bytes)?, process, options, encode)
        }
    }
}

/// Геометрическая операция, затем sharpen по итоговой картинке (как в nginx:
/// `gdImageSharpen` вызывается уже после resize/crop/rotate) и кодирование
/// в исходный формат.
fn render_image(
    decoded: DecodedImage,
    process: ImageProcess,
    options: ImageOptions,
    encode: ImageEncode,
) -> Result<ImageOut, ImageFail> {
    let image = match process {
        ImageProcess::Rotate(degrees) => turn(decoded.image, degrees),
        ImageProcess::Resize { width, height } => {
            decoded
                .image
                .resize_exact(width, height, image::imageops::FilterType::Triangle)
        }
        ImageProcess::Crop { width, height } => crop_box(decoded.image, width, height),
    };
    encode_image(image, decoded.format, options.sharpen, encode)
}

fn image_operation(mode: ImageFilter) -> &'static str {
    match mode {
        ImageFilter::Off => "off",
        ImageFilter::Test => "test",
        ImageFilter::Size => "size",
        ImageFilter::Rotate(_) => "rotate",
        ImageFilter::Resize { .. } => "resize",
        ImageFilter::Crop { .. } => "crop",
        ImageFilter::Processed(process, _) => match process {
            ImageProcess::Rotate(_) => "rotate",
            ImageProcess::Resize { .. } => "resize",
            ImageProcess::Crop { .. } => "crop",
        },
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
        .or_else(|| webp_size(bytes))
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

fn png_palette(bytes: &[u8]) -> bool {
    bytes.len() > 25 && bytes[25] == 3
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

fn webp_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 16 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return None;
    }
    let mut offset = 12usize;
    while offset + 8 <= bytes.len() {
        let tag = &bytes[offset..offset + 4];
        let size = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().ok()?) as usize;
        let data = offset + 8;
        if data + size > bytes.len() {
            return None;
        }
        if tag == b"VP8X" && size >= 10 {
            let width =
                1 + u32::from_le_bytes([bytes[data + 4], bytes[data + 5], bytes[data + 6], 0]);
            let height =
                1 + u32::from_le_bytes([bytes[data + 7], bytes[data + 8], bytes[data + 9], 0]);
            return Some((width, height));
        }
        if tag == b"VP8 " && size >= 10 {
            let width = u32::from(u16::from_le_bytes([bytes[data + 6], bytes[data + 7]]) & 0x3fff);
            let height = u32::from(u16::from_le_bytes([bytes[data + 8], bytes[data + 9]]) & 0x3fff);
            return Some((width, height));
        }
        if tag == b"VP8L" && size >= 5 && bytes[data] == 0x2f {
            let bits = u32::from_le_bytes(bytes[data + 1..data + 5].try_into().ok()?);
            let width = (bits & 0x3fff) + 1;
            let height = ((bits >> 14) & 0x3fff) + 1;
            return Some((width, height));
        }
        offset = data + size + (size & 1);
    }
    None
}

struct DecodedImage {
    image: DynamicImage,
    format: SourceFormat,
}

fn source_format(bytes: &[u8]) -> Option<SourceFormat> {
    if png_size(bytes).is_some() {
        return Some(SourceFormat::Png {
            palette: png_palette(bytes),
        });
    }
    if jpeg_size(bytes).is_some() {
        return Some(SourceFormat::Jpeg);
    }
    if gif_size(bytes).is_some() {
        return Some(SourceFormat::Gif);
    }
    if webp_size(bytes).is_some() {
        return Some(SourceFormat::Webp);
    }
    None
}

fn decode_image(bytes: &[u8]) -> Result<DecodedImage, ImageFail> {
    let format = source_format(bytes).ok_or(ImageFail::NotImage)?;
    let reader = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| ImageFail::NotImage)?;
    match (format, reader.format()) {
        (SourceFormat::Jpeg, Some(image::ImageFormat::Jpeg))
        | (SourceFormat::Png { .. }, Some(image::ImageFormat::Png))
        | (SourceFormat::Gif, Some(image::ImageFormat::Gif))
        | (SourceFormat::Webp, Some(image::ImageFormat::WebP)) => {}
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
    let image = DynamicImage::from_decoder(decoder).map_err(|_| ImageFail::NotImage)?;
    Ok(DecodedImage { image, format })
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

fn encode_image(
    image: DynamicImage,
    format: SourceFormat,
    sharpen: u32,
    encode: ImageEncode,
) -> Result<ImageOut, ImageFail> {
    let mut rgba = image.to_rgba8();
    if sharpen > 0 {
        sharpen_rgba(&mut rgba, sharpen);
    }
    let keep_alpha = keep_alpha(format, encode.transparency, &rgba);
    if !keep_alpha {
        flatten_white(&mut rgba);
    }
    match format {
        SourceFormat::Jpeg => jpeg_bytes(&rgba, encode.jpeg_quality, encode.interlace),
        SourceFormat::Png { .. } => png_bytes(&rgba, keep_alpha, encode.interlace),
        SourceFormat::Gif => gif_bytes(&rgba, encode.interlace),
        SourceFormat::Webp => webp_bytes(&rgba, keep_alpha, encode.webp_quality),
    }
}

fn keep_alpha(format: SourceFormat, transparency: bool, rgba: &image::RgbaImage) -> bool {
    let has_alpha = rgba.pixels().any(|pixel| pixel.0[3] < 255);
    if !has_alpha {
        return false;
    }
    match format {
        // Документация nginx: альфа-канал PNG сохраняется всегда.
        SourceFormat::Png { palette: false } => true,
        SourceFormat::Png { palette: true } | SourceFormat::Gif => transparency,
        SourceFormat::Webp => true,
        SourceFormat::Jpeg => false,
    }
}

fn flatten_white(image: &mut image::RgbaImage) {
    for pixel in image.pixels_mut() {
        let alpha = u16::from(pixel.0[3]);
        if alpha == 255 {
            continue;
        }
        for channel in pixel.0.iter_mut().take(3) {
            let value = u16::from(*channel);
            *channel = ((value * alpha + 255 * (255 - alpha)) / 255) as u8;
        }
        pixel.0[3] = 255;
    }
}

fn jpeg_bytes(
    image: &image::RgbaImage,
    quality: u8,
    progressive: bool,
) -> Result<ImageOut, ImageFail> {
    let width = u16::try_from(image.width()).map_err(|_| ImageFail::TooBig)?;
    let height = u16::try_from(image.height()).map_err(|_| ImageFail::TooBig)?;
    let rgb = DynamicImage::ImageRgba8(image.clone()).to_rgb8();
    let mut body = Vec::new();
    let mut encoder = jpeg_encoder::Encoder::new(&mut body, quality);
    encoder.set_progressive(progressive);
    encoder
        .encode(rgb.as_raw(), width, height, jpeg_encoder::ColorType::Rgb)
        .map_err(|_| ImageFail::NotImage)?;
    Ok(ImageOut::Bytes {
        content_type: "image/jpeg",
        body,
    })
}

fn png_bytes(
    image: &image::RgbaImage,
    keep_alpha: bool,
    interlace: bool,
) -> Result<ImageOut, ImageFail> {
    let body = if keep_alpha {
        encode_png(image.as_raw(), image.width(), image.height(), 4, interlace)?
    } else {
        let rgb = DynamicImage::ImageRgba8(image.clone()).to_rgb8();
        encode_png(rgb.as_raw(), rgb.width(), rgb.height(), 3, interlace)?
    };
    Ok(ImageOut::Bytes {
        content_type: "image/png",
        body,
    })
}

fn encode_png(
    pixels: &[u8],
    width: u32,
    height: u32,
    channels: u8,
    interlace: bool,
) -> Result<Vec<u8>, ImageFail> {
    if interlace {
        return encode_png_adam7(pixels, width, height, channels);
    }
    let mut body = Vec::new();
    let color = if channels == 4 {
        image::ExtendedColorType::Rgba8
    } else {
        image::ExtendedColorType::Rgb8
    };
    image::codecs::png::PngEncoder::new(&mut body)
        .write_image(pixels, width, height, color)
        .map_err(|_| ImageFail::NotImage)?;
    Ok(body)
}

/// Крейт `png` 0.18 пишет флаг interlacing, но не переставляет пиксели Adam7.
/// Поэтому interlaced PNG собирается здесь: IHDR, zlib от семи проходов, IEND.
fn encode_png_adam7(
    pixels: &[u8],
    width: u32,
    height: u32,
    channels: u8,
) -> Result<Vec<u8>, ImageFail> {
    let raw = adam7_filtered(pixels, width, height, channels)?;
    let mut zlib = ZlibEncoder::new(Vec::new(), Compression::default());
    std::io::Write::write_all(&mut zlib, &raw).map_err(|_| ImageFail::NotImage)?;
    let idat = zlib.finish().map_err(|_| ImageFail::NotImage)?;
    let mut body = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8);
    ihdr.push(if channels == 4 { 6 } else { 2 });
    ihdr.extend_from_slice(&[0, 0, 1]);
    write_png_chunk(&mut body, b"IHDR", &ihdr);
    write_png_chunk(&mut body, b"IDAT", &idat);
    write_png_chunk(&mut body, b"IEND", &[]);
    Ok(body)
}

fn adam7_filtered(
    pixels: &[u8],
    width: u32,
    height: u32,
    channels: u8,
) -> Result<Vec<u8>, ImageFail> {
    const PASSES: [(u32, u32, u32, u32); 7] = [
        (0, 0, 8, 8),
        (4, 0, 8, 8),
        (0, 4, 4, 8),
        (2, 0, 4, 4),
        (0, 2, 2, 4),
        (1, 0, 2, 2),
        (0, 1, 1, 2),
    ];
    let channels = usize::from(channels);
    let width = usize::try_from(width).map_err(|_| ImageFail::TooBig)?;
    let height = usize::try_from(height).map_err(|_| ImageFail::TooBig)?;
    let stride = width.checked_mul(channels).ok_or(ImageFail::TooBig)?;
    if pixels.len() != stride.checked_mul(height).ok_or(ImageFail::TooBig)? {
        return Err(ImageFail::NotImage);
    }
    let mut raw = Vec::new();
    for (x0, y0, dx, dy) in PASSES {
        let x0 = x0 as usize;
        let y0 = y0 as usize;
        let dx = dx as usize;
        let dy = dy as usize;
        if x0 >= width || y0 >= height {
            continue;
        }
        let mut y = y0;
        while y < height {
            raw.push(0);
            let mut x = x0;
            while x < width {
                let index = y * stride + x * channels;
                raw.extend_from_slice(&pixels[index..index + channels]);
                x += dx;
            }
            y += dy;
        }
    }
    Ok(raw)
}

fn write_png_chunk(body: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    body.extend_from_slice(&(data.len() as u32).to_be_bytes());
    body.extend_from_slice(kind);
    body.extend_from_slice(data);
    let mut crc = crc32fast::Hasher::new();
    crc.update(kind);
    crc.update(data);
    body.extend_from_slice(&crc.finalize().to_be_bytes());
}

fn gif_bytes(image: &image::RgbaImage, interlace: bool) -> Result<ImageOut, ImageFail> {
    let width = u16::try_from(image.width()).map_err(|_| ImageFail::TooBig)?;
    let height = u16::try_from(image.height()).map_err(|_| ImageFail::TooBig)?;
    let mut pixels = image.as_raw().clone();
    let mut frame = gif::Frame::from_rgba_speed(width, height, &mut pixels, 1);
    if interlace {
        let ordered = gif_interlace(
            frame.buffer.as_ref(),
            usize::from(width),
            usize::from(height),
        );
        frame.buffer = ordered.into();
        frame.interlaced = true;
    }
    let mut body = Vec::new();
    {
        let mut encoder =
            gif::Encoder::new(&mut body, width, height, &[]).map_err(|_| ImageFail::NotImage)?;
        encoder
            .write_frame(&frame)
            .map_err(|_| ImageFail::NotImage)?;
        encoder.into_inner().map_err(|_| ImageFail::NotImage)?;
    }
    Ok(ImageOut::Bytes {
        content_type: "image/gif",
        body,
    })
}

fn gif_interlace(indices: &[u8], width: usize, height: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(indices.len());
    for (start, step) in [(0usize, 8usize), (4, 8), (2, 4), (1, 2)] {
        let mut y = start;
        while y < height {
            let row = y * width;
            out.extend_from_slice(&indices[row..row + width]);
            y += step;
        }
    }
    out
}

fn webp_bytes(
    image: &image::RgbaImage,
    keep_alpha: bool,
    quality: u8,
) -> Result<ImageOut, ImageFail> {
    let mut body = Vec::new();
    let mut encoder = image_webp::WebPEncoder::new(&mut body);
    let mut params = image_webp::EncoderParams::default();
    params.use_lossy = true;
    params.lossy_quality = quality;
    encoder.set_params(params);
    if keep_alpha {
        encoder
            .encode(
                image.as_raw(),
                image.width(),
                image.height(),
                image_webp::ColorType::Rgba8,
            )
            .map_err(|_| ImageFail::NotImage)?;
    } else {
        let rgb = DynamicImage::ImageRgba8(image.clone()).to_rgb8();
        encoder
            .encode(
                rgb.as_raw(),
                rgb.width(),
                rgb.height(),
                image_webp::ColorType::Rgb8,
            )
            .map_err(|_| ImageFail::NotImage)?;
    }
    Ok(ImageOut::Bytes {
        content_type: "image/webp",
        body,
    })
}

/// Unsharp mask по восьми соседям: `out = center + amount * (center - avg)`.
/// `percent` — проценты nginx (`image_filter_sharpen`), `100` = amount 1.0.
/// Края кадра не трогаем (нет полного окрестного окружения); для кадров
/// меньше 3x3 обработка ничего не меняет. Значения насыщаются в 0..=255.
/// Альфа-канал не меняется.
fn sharpen_rgba(image: &mut image::RgbaImage, percent: u32) {
    let (width, height) = image.dimensions();
    if width < 3 || height < 3 {
        return;
    }
    let amount = f64::from(percent) / 100.0;
    let source = image.as_raw().clone();
    let stride = width as usize * 4;
    for y in 1..height - 1 {
        for x in 1..width - 1 {
            let center = (y as usize) * stride + (x as usize) * 4;
            let mut neighbor_sum = [0u32; 3];
            for dy in 0..3 {
                let row = (y as usize + dy - 1) * stride;
                for dx in 0..3 {
                    if dx == 1 && dy == 1 {
                        continue;
                    }
                    let index = row + (x as usize + dx - 1) * 4;
                    for channel in 0..3 {
                        neighbor_sum[channel] += u32::from(source[index + channel]);
                    }
                }
            }
            let mut pixel = image.get_pixel(x, y).0;
            for channel in 0..3 {
                let base = f64::from(source[center + channel]);
                let average = f64::from(neighbor_sum[channel]) / 8.0;
                let sharpened = base + amount * (base - average);
                pixel[channel] = sharpened.round().clamp(0.0, 255.0) as u8;
            }
            image.put_pixel(x, y, image::Rgba(pixel));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ExtendedColorType, Rgb, RgbImage, Rgba, RgbaImage};

    fn encode_default() -> ImageEncode {
        ImageEncode::default()
    }

    fn png_of(image: &RgbImage) -> Vec<u8> {
        let mut bytes = Vec::new();
        image::codecs::png::PngEncoder::new(&mut bytes)
            .write_image(
                image.as_raw(),
                image.width(),
                image.height(),
                ExtendedColorType::Rgb8,
            )
            .unwrap();
        bytes
    }

    fn striped(width: u32, height: u32) -> RgbImage {
        let mut image = RgbImage::from_pixel(width, height, Rgb([20, 20, 20]));
        let stripe = width / 2;
        for y in 0..height {
            for x in stripe.saturating_sub(1)..=(stripe + 1).min(width - 1) {
                image.put_pixel(x, y, Rgb([230, 230, 230]));
            }
        }
        image
    }

    fn encoded_body(out: Result<ImageOut, ImageFail>, content_type: &str) -> Vec<u8> {
        let ImageOut::Bytes {
            content_type: got,
            body,
        } = out.unwrap()
        else {
            panic!("ожидалось тело {content_type}");
        };
        assert_eq!(got, content_type);
        body
    }

    fn jpeg_has_sof(body: &[u8], marker: u8) -> bool {
        body.windows(2).any(|pair| pair == [0xFF, marker])
    }

    #[test]
    fn sharpen_rgba_enhances_a_bright_pixel_and_leaves_borders() {
        let mut image = RgbaImage::from_pixel(5, 5, Rgba([100, 100, 100, 255]));
        image.put_pixel(2, 2, Rgba([200, 200, 200, 128]));

        let mut untouched = image.clone();
        sharpen_rgba(&mut untouched, 0);
        assert_eq!(untouched, image, "0 процентов — строго без изменений");

        let mut sharpened = image.clone();
        sharpen_rgba(&mut sharpened, 100);
        for channel in 0..3 {
            let center = sharpened.get_pixel(2, 2).0[channel];
            let neighbor = sharpened.get_pixel(1, 2).0[channel];
            assert!(center > 200, "центр яркой точки усилился: {center}");
            assert!(neighbor < 100, "сосед яркой точки затемнился: {neighbor}");
        }
        assert_eq!(sharpened.get_pixel(2, 2).0[3], 128);
        assert_eq!(sharpened.get_pixel(0, 0), image.get_pixel(0, 0));
        assert_eq!(sharpened.get_pixel(4, 2), image.get_pixel(4, 2));

        let mut extreme = image.clone();
        sharpen_rgba(&mut extreme, u32::MAX);
        assert_eq!(extreme.get_pixel(2, 2).0[0], 255);
        assert_eq!(extreme.get_pixel(1, 2).0[0], 0);

        let mut tiny = RgbaImage::from_pixel(2, 2, Rgba([10, 20, 30, 255]));
        let before = tiny.clone();
        sharpen_rgba(&mut tiny, 500);
        assert_eq!(tiny, before);
    }

    #[test]
    fn sharpen_changes_png_output_for_every_geometry_operation() {
        let png = png_of(&striped(24, 24));
        let options = ImageOptions { sharpen: 150 };
        let cases = [
            (
                ImageFilter::Rotate(90),
                ImageFilter::Rotate(90).with_options(options),
            ),
            (
                ImageFilter::Resize {
                    width: 16,
                    height: 16,
                },
                ImageFilter::Resize {
                    width: 16,
                    height: 16,
                }
                .with_options(options),
            ),
            (
                ImageFilter::Crop {
                    width: 16,
                    height: 16,
                },
                ImageFilter::Crop {
                    width: 16,
                    height: 16,
                }
                .with_options(options),
            ),
        ];
        for (plain, sharpened) in cases {
            assert!(!matches!(plain, ImageFilter::Processed(..)));
            assert!(matches!(sharpened, ImageFilter::Processed(..)));
            let plain_body = encoded_body(filter_image(&png, plain, encode_default()), "image/png");
            let sharp_body =
                encoded_body(filter_image(&png, sharpened, encode_default()), "image/png");
            assert_ne!(plain_body, sharp_body, "{plain:?}");
            let decoded = image::load_from_memory(&sharp_body).unwrap();
            assert!(decoded.width() > 0 && decoded.height() > 0);
        }
    }

    #[test]
    fn sharpen_zero_keeps_legacy_bytes_and_options_do_not_affect_test_or_size() {
        let png = png_of(&striped(16, 16));
        let legacy = ImageFilter::Resize {
            width: 8,
            height: 8,
        };
        let explicit_zero = legacy.with_options(ImageOptions { sharpen: 0 });
        assert_eq!(legacy, explicit_zero);
        assert_eq!(
            encoded_body(filter_image(&png, legacy, encode_default()), "image/png"),
            encoded_body(
                filter_image(&png, explicit_zero, encode_default()),
                "image/png"
            )
        );

        let options = ImageOptions { sharpen: 300 };
        for mode in [ImageFilter::Off, ImageFilter::Test, ImageFilter::Size] {
            assert_eq!(mode.with_options(options), mode);
        }
        assert!(matches!(
            filter_image(&png, ImageFilter::Test, encode_default()),
            Ok(ImageOut::Empty)
        ));
        let ImageOut::Bytes { body, .. } =
            filter_image(&png, ImageFilter::Size, encode_default()).unwrap()
        else {
            panic!("size должен вернуть JSON");
        };
        assert_eq!(body.as_slice(), &br#"{"width":16,"height":16}"#[..]);

        let strong = legacy.with_options(ImageOptions { sharpen: 1001 });
        let body = encoded_body(filter_image(&png, strong, encode_default()), "image/png");
        assert!(image::load_from_memory(&body).is_ok());
    }

    #[test]
    fn interlace_writes_progressive_jpeg_and_adam7_png() {
        let png = png_of(&striped(16, 16));
        let jpeg = {
            let rgb = striped(16, 16);
            let mut body = Vec::new();
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut body, 90)
                .write_image(rgb.as_raw(), 16, 16, ExtendedColorType::Rgb8)
                .unwrap();
            body
        };
        let mut encode = encode_default();
        encode.interlace = true;
        let progressive = encoded_body(
            filter_image(
                &jpeg,
                ImageFilter::Resize {
                    width: 12,
                    height: 12,
                },
                encode,
            ),
            "image/jpeg",
        );
        assert!(jpeg_has_sof(&progressive, 0xC2), "ожидался SOF2");
        let baseline = encoded_body(
            filter_image(
                &jpeg,
                ImageFilter::Resize {
                    width: 12,
                    height: 12,
                },
                encode_default(),
            ),
            "image/jpeg",
        );
        assert!(jpeg_has_sof(&baseline, 0xC0), "ожидался SOF0");

        let interlaced = encoded_body(
            filter_image(
                &png,
                ImageFilter::Resize {
                    width: 12,
                    height: 12,
                },
                encode,
            ),
            "image/png",
        );
        assert_eq!(interlaced[28], 1, "IHDR interlace");
        let decoded = image::load_from_memory(&interlaced).unwrap();
        assert_eq!((decoded.width(), decoded.height()), (12, 12));

        let ImageOut::Bytes { body: gif_src, .. } =
            gif_bytes(&DynamicImage::ImageRgb8(striped(16, 16)).to_rgba8(), false).unwrap()
        else {
            panic!("gif");
        };
        let interlaced_gif = encoded_body(
            filter_image(
                &gif_src,
                ImageFilter::Resize {
                    width: 12,
                    height: 12,
                },
                encode,
            ),
            "image/gif",
        );
        let plain_gif = encoded_body(
            filter_image(
                &gif_src,
                ImageFilter::Resize {
                    width: 12,
                    height: 12,
                },
                encode_default(),
            ),
            "image/gif",
        );
        assert!(gif_image_interlaced(&interlaced_gif), "GIF interlace");
        assert!(!gif_image_interlaced(&plain_gif), "GIF без interlace");
        let interlaced_pixels = image::load_from_memory(&interlaced_gif).unwrap().to_rgba8();
        let plain_pixels = image::load_from_memory(&plain_gif).unwrap().to_rgba8();
        assert_eq!(interlaced_pixels.as_raw(), plain_pixels.as_raw());
    }

    fn gif_image_interlaced(bytes: &[u8]) -> bool {
        assert!(bytes.starts_with(b"GIF89a") || bytes.starts_with(b"GIF87a"));
        let packed = bytes[10];
        let mut index = 13usize;
        if packed & 0x80 != 0 {
            index += 3 * (1 << ((packed & 0x07) + 1));
        }
        while index < bytes.len() {
            match bytes[index] {
                0x3B => break,
                0x21 => {
                    index += 2;
                    while index < bytes.len() {
                        let len = usize::from(bytes[index]);
                        index += 1;
                        if len == 0 {
                            break;
                        }
                        index += len;
                    }
                }
                0x2C => {
                    return bytes.get(index + 9).copied().unwrap_or(0) & 0x40 != 0;
                }
                _ => break,
            }
        }
        false
    }

    #[test]
    fn png_alpha_survives_and_gif_transparency_follows_the_flag() {
        let mut rgba = RgbaImage::from_pixel(8, 8, Rgba([10, 20, 30, 255]));
        rgba.put_pixel(0, 0, Rgba([10, 20, 30, 0]));
        let mut png = Vec::new();
        image::codecs::png::PngEncoder::new(&mut png)
            .write_image(rgba.as_raw(), 8, 8, ExtendedColorType::Rgba8)
            .unwrap();
        let mut off = encode_default();
        off.transparency = false;
        let kept = encoded_body(
            filter_image(
                &png,
                ImageFilter::Resize {
                    width: 4,
                    height: 4,
                },
                off,
            ),
            "image/png",
        );
        let decoded = image::load_from_memory(&kept).unwrap().to_rgba8();
        assert!(decoded.pixels().any(|pixel| pixel.0[3] < 255));

        let ImageOut::Bytes { body: gif_src, .. } = gif_bytes(&rgba, false).unwrap() else {
            panic!("gif");
        };
        let mut on = encode_default();
        on.transparency = true;
        let preserved = encoded_body(
            filter_image(&gif_src, ImageFilter::Rotate(180), on),
            "image/gif",
        );
        let preserved = image::load_from_memory(&preserved).unwrap().to_rgba8();
        assert!(preserved.pixels().any(|pixel| pixel.0[3] < 255));

        let flattened = encoded_body(
            filter_image(&gif_src, ImageFilter::Rotate(180), off),
            "image/gif",
        );
        let flattened = image::load_from_memory(&flattened).unwrap().to_rgba8();
        assert!(flattened.pixels().all(|pixel| pixel.0[3] == 255));
    }

    #[test]
    fn webp_resize_keeps_webp_and_quality_changes_bytes() {
        let rgb = striped(16, 16);
        let ImageOut::Bytes { body: webp, .. } =
            webp_bytes(&DynamicImage::ImageRgb8(rgb).to_rgba8(), false, 80).unwrap()
        else {
            panic!("webp");
        };
        assert!(matches!(
            filter_image(&webp, ImageFilter::Test, encode_default()),
            Ok(ImageOut::Empty)
        ));
        let mut low = encode_default();
        low.webp_quality = 20;
        let mut high = encode_default();
        high.webp_quality = 90;
        let low_body = encoded_body(
            filter_image(
                &webp,
                ImageFilter::Resize {
                    width: 8,
                    height: 8,
                },
                low,
            ),
            "image/webp",
        );
        let high_body = encoded_body(
            filter_image(
                &webp,
                ImageFilter::Resize {
                    width: 8,
                    height: 8,
                },
                high,
            ),
            "image/webp",
        );
        assert_ne!(low_body, high_body);
        assert!(image::load_from_memory(&low_body).is_ok());
    }
}
