//! Отдача медиа с середины: FLV-префикс и MP4-смещение по `moov`/`start`.

/// 13 байт: заголовок FLV и нулевой previous-tag size.
pub const FLV_PREFIX: [u8; 13] = *b"FLV\x01\x05\x00\x00\x00\x09\x00\x00\x00\x00";

/// Дальше этого окна атом `moov` не ищем и файл не читаем.
#[cfg(test)]
pub const MP4_SCAN: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mp4Fail {
    Query,
    Past,
    File,
}

pub fn query_start(query: &str) -> Option<&str> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (key == "start").then_some(value)
    })
}

pub fn parse_byte_offset(text: &str) -> Result<u64, ()> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    text.parse().map_err(|_| ())
}

#[derive(Clone, Copy)]
struct Seconds {
    whole: u64,
    frac: u64,
    scale: u64,
}

pub fn valid_seconds(text: &str) -> bool {
    parse_seconds(text).is_ok()
}

fn parse_seconds(text: &str) -> Result<Seconds, ()> {
    if text.is_empty() || text.len() > 24 {
        return Err(());
    }
    let mut pieces = text.split('.');
    let whole = pieces.next().unwrap_or("");
    let frac = pieces.next().unwrap_or("0");
    if pieces.next().is_some() || whole.is_empty() || frac.is_empty() {
        return Err(());
    }
    if !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !frac.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(());
    }
    if whole.len() > 9 || frac.len() > 6 {
        return Err(());
    }
    let scale = 10u64
        .checked_pow(u32::try_from(frac.len()).map_err(|_| ())?)
        .ok_or(())?;
    Ok(Seconds {
        whole: whole.parse().map_err(|_| ())?,
        frac: frac.parse().map_err(|_| ())?,
        scale,
    })
}

impl Seconds {
    fn ticks(self, timescale: u32) -> Result<u64, ()> {
        let scale = u128::from(self.scale);
        let step = u128::from(timescale);
        let whole = u128::from(self.whole).checked_mul(step).ok_or(())?;
        let frac = u128::from(self.frac).checked_mul(step).ok_or(())? / scale;
        u64::try_from(whole.checked_add(frac).ok_or(())?).map_err(|_| ())
    }
}

/// Смещение медиабайтов. `head` — не больше [`MP4_SCAN`] от начала файла.
#[cfg(test)]
pub fn mp4_offset(head: &[u8], entire: bool, start: &str, key_frame: bool) -> Result<u64, Mp4Fail> {
    mp4_offset_scan(head, entire, start, key_frame, MP4_SCAN)
}

pub fn mp4_offset_scan(
    head: &[u8],
    entire: bool,
    start: &str,
    key_frame: bool,
    scan: u64,
) -> Result<u64, Mp4Fail> {
    let seconds = parse_seconds(start).map_err(|_| Mp4Fail::Query)?;
    let window = &head[..head.len().min(scan as usize)];
    let moov = find_moov(window, entire).map_err(|_| Mp4Fail::File)?;
    let mut tracks = Vec::new();
    walk_moov(moov, &mut tracks).map_err(|_| Mp4Fail::File)?;
    let track = pick_track(&tracks).ok_or(Mp4Fail::File)?;
    let ticks = seconds.ticks(track.timescale).map_err(|_| Mp4Fail::File)?;
    if track.duration > 0 && ticks >= track.duration {
        return Err(Mp4Fail::Past);
    }
    let mut sample = sample_at(&track.stts, ticks)?;
    if key_frame && !track.stss.is_empty() {
        sample = previous_sync(&track.stss, sample);
    }
    sample_offset(track, sample).map_err(|_| Mp4Fail::File)
}

#[derive(Default)]
struct Track {
    handler: [u8; 4],
    timescale: u32,
    duration: u64,
    stts: Vec<(u32, u32)>,
    stss: Vec<u32>,
    stsc: Vec<(u32, u32)>,
    sample_size: u32,
    sizes: Vec<u32>,
    chunks: Vec<u64>,
}

struct AtomSpan {
    kind: [u8; 4],
    body: usize,
    end: usize,
}

fn find_moov(buf: &[u8], entire: bool) -> Result<&[u8], ()> {
    let mut index = 0;
    while let Some(atom) = atom_at(buf, index, entire)? {
        if atom.kind == *b"moov" {
            return Ok(&buf[atom.body..atom.end]);
        }
        index = atom.end;
    }
    Err(())
}

fn atom_at(buf: &[u8], index: usize, allow_rest: bool) -> Result<Option<AtomSpan>, ()> {
    if index == buf.len() {
        return Ok(None);
    }
    if index + 8 > buf.len() {
        return Err(());
    }
    let size32 = u32::from_be_bytes(buf[index..index + 4].try_into().map_err(|_| ())?);
    let kind: [u8; 4] = buf[index + 4..index + 8].try_into().map_err(|_| ())?;
    let (header, total) = match size32 {
        0 if allow_rest => {
            let total = buf.len() - index;
            if total < 8 {
                return Err(());
            }
            (8usize, total)
        }
        0 => return Err(()),
        1 => {
            if index + 16 > buf.len() {
                return Err(());
            }
            let wide = u64::from_be_bytes(buf[index + 8..index + 16].try_into().map_err(|_| ())?);
            let total = usize::try_from(wide).map_err(|_| ())?;
            if total < 16 {
                return Err(());
            }
            (16usize, total)
        }
        size if size < 8 => return Err(()),
        size => (8usize, usize::try_from(size).map_err(|_| ())?),
    };
    let end = index.checked_add(total).ok_or(())?;
    if end > buf.len() {
        return Err(());
    }
    Ok(Some(AtomSpan {
        kind,
        body: index + header,
        end,
    }))
}

fn walk_moov(buf: &[u8], tracks: &mut Vec<Track>) -> Result<(), ()> {
    let mut index = 0;
    while let Some(atom) = atom_at(buf, index, false)? {
        let body = &buf[atom.body..atom.end];
        match atom.kind.as_slice() {
            b"trak" => {
                tracks.push(Track::default());
                walk_moov(body, tracks)?;
            }
            b"mdia" | b"minf" | b"stbl" | b"edts" | b"dinf" => walk_moov(body, tracks)?,
            b"mdhd" => fill_mdhd(body, tracks)?,
            b"hdlr" => fill_hdlr(body, tracks)?,
            b"stts" => fill_pairs(body, 8, tracks, |track, count, delta| {
                track.stts.push((count, delta));
            })?,
            b"stss" => fill_stss(body, tracks)?,
            b"stsc" => fill_stsc(body, tracks)?,
            b"stsz" => fill_stsz(body, tracks)?,
            b"stco" => fill_chunks(body, false, tracks)?,
            b"co64" => fill_chunks(body, true, tracks)?,
            _ => {}
        }
        index = atom.end;
    }
    Ok(())
}

fn last_track(tracks: &mut [Track]) -> Result<&mut Track, ()> {
    tracks.last_mut().ok_or(())
}

fn fill_mdhd(body: &[u8], tracks: &mut [Track]) -> Result<(), ()> {
    let track = last_track(tracks)?;
    let version = *body.first().ok_or(())?;
    if version == 0 {
        track.timescale = u32_at(body, 12)?;
        track.duration = u64::from(u32_at(body, 16)?);
    } else if version == 1 {
        track.timescale = u32_at(body, 20)?;
        track.duration = u64_at(body, 24)?;
    } else {
        return Err(());
    }
    if track.timescale == 0 {
        return Err(());
    }
    Ok(())
}

fn fill_hdlr(body: &[u8], tracks: &mut [Track]) -> Result<(), ()> {
    let track = last_track(tracks)?;
    let start = 8;
    if body.len() < start + 4 {
        return Err(());
    }
    track.handler = body[start..start + 4].try_into().map_err(|_| ())?;
    Ok(())
}

fn fill_pairs(
    body: &[u8],
    entry: usize,
    tracks: &mut [Track],
    mut push: impl FnMut(&mut Track, u32, u32),
) -> Result<(), ()> {
    let track = last_track(tracks)?;
    let count = entry_count(body, entry)?;
    let mut at = 8;
    for _ in 0..count {
        let first = u32_at(body, at)?;
        let second = u32_at(body, at + 4)?;
        push(track, first, second);
        at += entry;
    }
    Ok(())
}

fn fill_stss(body: &[u8], tracks: &mut [Track]) -> Result<(), ()> {
    let track = last_track(tracks)?;
    let count = entry_count(body, 4)?;
    let mut at = 8;
    for _ in 0..count {
        track.stss.push(u32_at(body, at)?);
        at += 4;
    }
    Ok(())
}

fn fill_stsc(body: &[u8], tracks: &mut [Track]) -> Result<(), ()> {
    let track = last_track(tracks)?;
    let count = entry_count(body, 12)?;
    let mut at = 8;
    for _ in 0..count {
        let first = u32_at(body, at)?;
        let samples = u32_at(body, at + 4)?;
        track.stsc.push((first, samples));
        at += 12;
    }
    Ok(())
}

fn fill_stsz(body: &[u8], tracks: &mut [Track]) -> Result<(), ()> {
    let track = last_track(tracks)?;
    track.sample_size = u32_at(body, 4)?;
    let count = u32_at(body, 8)?;
    if track.sample_size == 0 {
        let bytes = usize::try_from(count)
            .map_err(|_| ())?
            .checked_mul(4)
            .ok_or(())?;
        if body.len() < 12 + bytes {
            return Err(());
        }
        let mut at = 12;
        for _ in 0..count {
            track.sizes.push(u32_at(body, at)?);
            at += 4;
        }
    }
    Ok(())
}

fn fill_chunks(body: &[u8], wide: bool, tracks: &mut [Track]) -> Result<(), ()> {
    let track = last_track(tracks)?;
    let width = if wide { 8 } else { 4 };
    let count = entry_count(body, width)?;
    let mut at = 8;
    for _ in 0..count {
        let offset = if wide {
            u64_at(body, at)?
        } else {
            u64::from(u32_at(body, at)?)
        };
        track.chunks.push(offset);
        at += width;
    }
    Ok(())
}

fn entry_count(body: &[u8], entry: usize) -> Result<u32, ()> {
    let count = u32_at(body, 4)?;
    let bytes = usize::try_from(count)
        .map_err(|_| ())?
        .checked_mul(entry)
        .ok_or(())?;
    if body.len() < 8 + bytes {
        return Err(());
    }
    Ok(count)
}

fn u32_at(buf: &[u8], at: usize) -> Result<u32, ()> {
    let end = at.checked_add(4).ok_or(())?;
    let bytes = buf.get(at..end).ok_or(())?;
    Ok(u32::from_be_bytes(bytes.try_into().map_err(|_| ())?))
}

fn u64_at(buf: &[u8], at: usize) -> Result<u64, ()> {
    let end = at.checked_add(8).ok_or(())?;
    let bytes = buf.get(at..end).ok_or(())?;
    Ok(u64::from_be_bytes(bytes.try_into().map_err(|_| ())?))
}

fn pick_track(tracks: &[Track]) -> Option<&Track> {
    let ready = |track: &&Track| {
        track.timescale > 0
            && !track.stts.is_empty()
            && !track.stsc.is_empty()
            && !track.chunks.is_empty()
    };
    tracks
        .iter()
        .find(|track| track.handler == *b"vide" && ready(track))
        .or_else(|| tracks.iter().find(ready))
}

fn sample_at(stts: &[(u32, u32)], ticks: u64) -> Result<u64, Mp4Fail> {
    let mut passed = 0u64;
    let mut index = 0u64;
    for &(count, delta) in stts {
        let count = u64::from(count);
        let delta = u64::from(delta);
        if count == 0 {
            continue;
        }
        let span = count.checked_mul(delta).ok_or(Mp4Fail::File)?;
        let end = passed.checked_add(span).ok_or(Mp4Fail::File)?;
        if ticks < end {
            let into = (ticks - passed).checked_div(delta).unwrap_or(0);
            let into = into.min(count - 1);
            return Ok(index + into);
        }
        passed = end;
        index = index.checked_add(count).ok_or(Mp4Fail::File)?;
    }
    Err(Mp4Fail::Past)
}

fn previous_sync(stss: &[u32], sample: u64) -> u64 {
    let want = sample + 1;
    let mut best = 0u64;
    let mut seen = false;
    for &number in stss {
        if number == 0 {
            continue;
        }
        if u64::from(number) <= want {
            best = u64::from(number) - 1;
            seen = true;
        } else {
            break;
        }
    }
    if seen {
        best
    } else {
        0
    }
}

fn sample_offset(track: &Track, sample: u64) -> Result<u64, ()> {
    let mut first_sample = 0u64;
    for index in 0..track.stsc.len() {
        let start_chunk = u64::from(track.stsc[index].0);
        let per_chunk = u64::from(track.stsc[index].1);
        if start_chunk == 0 || per_chunk == 0 {
            return Err(());
        }
        let end_chunk = if index + 1 < track.stsc.len() {
            u64::from(track.stsc[index + 1].0)
        } else {
            u64::try_from(track.chunks.len()).map_err(|_| ())? + 1
        };
        if end_chunk <= start_chunk {
            return Err(());
        }
        let nchunks = end_chunk - start_chunk;
        let nsamples = nchunks.checked_mul(per_chunk).ok_or(())?;
        let end_sample = first_sample.checked_add(nsamples).ok_or(())?;
        if sample < end_sample {
            let into = sample - first_sample;
            let chunk_index = (start_chunk - 1) + into / per_chunk;
            let sample_in_chunk = into % per_chunk;
            let chunk_at = usize::try_from(chunk_index).map_err(|_| ())?;
            let chunk_off = *track.chunks.get(chunk_at).ok_or(())?;
            let extra = bytes_before(track, sample - sample_in_chunk, sample_in_chunk)?;
            return chunk_off.checked_add(extra).ok_or(());
        }
        first_sample = end_sample;
    }
    Err(())
}

fn bytes_before(track: &Track, first: u64, count: u64) -> Result<u64, ()> {
    if track.sample_size > 0 {
        return u64::from(track.sample_size).checked_mul(count).ok_or(());
    }
    let start = usize::try_from(first).map_err(|_| ())?;
    let count = usize::try_from(count).map_err(|_| ())?;
    let end = start.checked_add(count).ok_or(())?;
    if end > track.sizes.len() {
        return Err(());
    }
    let mut sum = 0u64;
    for size in &track.sizes[start..end] {
        sum = sum.checked_add(u64::from(*size)).ok_or(())?;
    }
    Ok(sum)
}
