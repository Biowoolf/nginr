//! Фильтры изображений (`image_filter`): размер, поворот, resize, crop, sharpen и JPEG.
//!
//! Итоговый формат — всегда baseline JPEG. Поэтому `image_filter_interlace on`
//! (progressive JPEG/GIF/PNG), `image_filter_transparency on` (альфа-канал в
//! выходе) и `image_filter_webp_quality` отвергаются парсером, а не выдают
//! себя за поддержанные.

use image::{DynamicImage, ImageDecoder, ImageEncoder};

use crate::trace;

use super::span::trace_len;
use super::{ImageFilter, ImageOptions, ImageProcess};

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
        ImageFilter::Rotate(degrees) => render_image(
            decode_image(bytes)?,
            ImageProcess::Rotate(degrees),
            ImageOptions::default(),
            quality,
        ),
        ImageFilter::Resize { width, height } => render_image(
            decode_image(bytes)?,
            ImageProcess::Resize { width, height },
            ImageOptions::default(),
            quality,
        ),
        ImageFilter::Crop { width, height } => render_image(
            decode_image(bytes)?,
            ImageProcess::Crop { width, height },
            ImageOptions::default(),
            quality,
        ),
        ImageFilter::Processed(process, options) => {
            render_image(decode_image(bytes)?, process, options, quality)
        }
    }
}

/// Геометрическая операция, затем sharpen по итоговой картинке (как в nginx:
/// `gdImageSharpen` вызывается уже после resize/crop/rotate) и JPEG-кодирование.
fn render_image(
    image: DynamicImage,
    process: ImageProcess,
    options: ImageOptions,
    quality: u8,
) -> Result<ImageOut, ImageFail> {
    let image = match process {
        ImageProcess::Rotate(degrees) => turn(image, degrees),
        ImageProcess::Resize { width, height } => {
            image.resize_exact(width, height, image::imageops::FilterType::Triangle)
        }
        ImageProcess::Crop { width, height } => crop_box(image, width, height),
    };
    jpeg_bytes(image, quality, options.sharpen)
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

fn jpeg_bytes(image: DynamicImage, quality: u8, sharpen: u32) -> Result<ImageOut, ImageFail> {
    let mut rgb = image.to_rgb8();
    if sharpen > 0 {
        sharpen_rgb(&mut rgb, sharpen);
    }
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

/// Unsharp mask по восьми соседям: `out = center + amount * (center - avg)`.
/// `percent` — проценты nginx (`image_filter_sharpen`), `100` = amount 1.0.
/// Края кадра не трогаем (нет полного окрестного окружения); для кадров
/// меньше 3x3 обработка ничего не меняет. Значения насыщаются в 0..=255.
fn sharpen_rgb(image: &mut image::RgbImage, percent: u32) {
    let (width, height) = image.dimensions();
    if width < 3 || height < 3 {
        return;
    }
    let amount = f64::from(percent) / 100.0;
    let source = image.as_raw().clone();
    let stride = width as usize * 3;
    for y in 1..height - 1 {
        for x in 1..width - 1 {
            let center = (y as usize) * stride + (x as usize) * 3;
            let mut neighbor_sum = [0u32; 3];
            for dy in 0..3 {
                let row = (y as usize + dy - 1) * stride;
                for dx in 0..3 {
                    if dx == 1 && dy == 1 {
                        continue;
                    }
                    let index = row + (x as usize + dx - 1) * 3;
                    for channel in 0..3 {
                        neighbor_sum[channel] += u32::from(source[index + channel]);
                    }
                }
            }
            let mut pixel = [0u8; 3];
            for channel in 0..3 {
                let base = f64::from(source[center + channel]);
                let average = f64::from(neighbor_sum[channel]) / 8.0;
                let sharpened = base + amount * (base - average);
                pixel[channel] = sharpened.round().clamp(0.0, 255.0) as u8;
            }
            // Пишем поверх исходного буфера: края и углы остаются нетронутыми
            // без отдельного копирования, а лишней полной копии кадра нет.
            image.put_pixel(x, y, image::Rgb(pixel));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ExtendedColorType, Rgb, RgbImage};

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

    /// Тёмный фон и светлая вертикальная полоса — высокочастотная деталь,
    /// на которой unsharp mask обязан дать заметно другой результат.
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

    fn jpeg_body(out: Result<ImageOut, ImageFail>) -> Vec<u8> {
        let ImageOut::Bytes { content_type, body } = out.unwrap() else {
            panic!("ожидался JPEG");
        };
        assert_eq!(content_type, "image/jpeg");
        assert!(body.starts_with(&[0xFF, 0xD8]));
        body
    }

    #[test]
    fn sharpen_rgb_enhances_a_bright_pixel_and_leaves_borders() {
        let mut image = RgbImage::from_pixel(5, 5, Rgb([100, 100, 100]));
        image.put_pixel(2, 2, Rgb([200, 200, 200]));

        let mut untouched = image.clone();
        sharpen_rgb(&mut untouched, 0);
        assert_eq!(untouched, image, "0 процентов — строго без изменений");

        let mut sharpened = image.clone();
        sharpen_rgb(&mut sharpened, 100);
        for channel in 0..3 {
            let center = sharpened.get_pixel(2, 2).0[channel];
            let neighbor = sharpened.get_pixel(1, 2).0[channel];
            assert!(center > 200, "центр яркой точки усилился: {center}");
            assert!(neighbor < 100, "сосед яркой точки затемнился: {neighbor}");
        }
        assert_eq!(sharpened.get_pixel(0, 0), image.get_pixel(0, 0));
        assert_eq!(sharpened.get_pixel(4, 2), image.get_pixel(4, 2));

        // Огромный процент насыщает к 0/255 и не паникует.
        let mut extreme = image.clone();
        sharpen_rgb(&mut extreme, u32::MAX);
        assert_eq!(extreme.get_pixel(2, 2).0[0], 255);
        assert_eq!(extreme.get_pixel(1, 2).0[0], 0);

        // Кадр меньше 3x3 не имеет внутренних пикселей — остаётся как был.
        let mut tiny = RgbImage::from_pixel(2, 2, Rgb([10, 20, 30]));
        let before = tiny.clone();
        sharpen_rgb(&mut tiny, 500);
        assert_eq!(tiny, before);
    }

    #[test]
    fn sharpen_changes_jpeg_output_for_every_geometry_operation() {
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
            let plain_body = jpeg_body(filter_image(&png, plain, 90));
            let sharp_body = jpeg_body(filter_image(&png, sharpened, 90));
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
            jpeg_body(filter_image(&png, legacy, 80)),
            jpeg_body(filter_image(&png, explicit_zero, 80))
        );

        let options = ImageOptions { sharpen: 300 };
        for mode in [ImageFilter::Off, ImageFilter::Test, ImageFilter::Size] {
            assert_eq!(mode.with_options(options), mode);
        }
        assert!(matches!(
            filter_image(&png, ImageFilter::Test, 75),
            Ok(ImageOut::Empty)
        ));
        let ImageOut::Bytes { body, .. } = filter_image(&png, ImageFilter::Size, 75).unwrap()
        else {
            panic!("size должен вернуть JSON");
        };
        assert_eq!(body.as_slice(), &br#"{"width":16,"height":16}"#[..]);

        // >1000 тоже допустим (nginx не ограничивает сверху) и не ломает вывод.
        let strong = legacy.with_options(ImageOptions { sharpen: 1001 });
        let body = jpeg_body(filter_image(&png, strong, 80));
        assert!(image::load_from_memory(&body).is_ok());
    }
}
