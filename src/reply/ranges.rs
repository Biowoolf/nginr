pub(crate) enum Ranges {
    Absent,
    Ignore,
    One { start: u64, end: u64 },
    Unsatisfiable { len: u64 },
}

pub(crate) fn classify_range(header: Option<&str>, len: u64, max_ranges: u32) -> Ranges {
    let Some(header) = header else {
        return Ranges::Absent;
    };
    let Some(rest) = header.trim().strip_prefix("bytes=") else {
        return Ranges::Ignore;
    };
    if max_ranges == 0 {
        return Ranges::Ignore;
    }
    let specs: Vec<&str> = rest
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();
    if specs.len() != 1 || specs.len() > max_ranges as usize {
        return Ranges::Ignore;
    }
    match parse_one(specs[0], len) {
        One::Bad => Ranges::Ignore,
        One::Miss => Ranges::Unsatisfiable { len },
        One::Hit { start, end } => Ranges::One { start, end },
    }
}

enum One {
    Bad,
    Miss,
    Hit { start: u64, end: u64 },
}

fn parse_one(spec: &str, len: u64) -> One {
    if let Some(suffix_text) = spec.strip_prefix('-') {
        let Ok(suffix) = suffix_text.parse::<u64>() else {
            return One::Bad;
        };
        if suffix == 0 || len == 0 {
            return One::Miss;
        }
        if suffix >= len {
            return One::Hit {
                start: 0,
                end: len - 1,
            };
        }
        return One::Hit {
            start: len - suffix,
            end: len - 1,
        };
    }
    let Some((start_text, end_text)) = spec.split_once('-') else {
        return One::Bad;
    };
    if start_text.is_empty() {
        return One::Bad;
    }
    let Ok(start) = start_text.parse::<u64>() else {
        return One::Bad;
    };
    if end_text.is_empty() {
        if len == 0 || start >= len {
            return One::Miss;
        }
        return One::Hit {
            start,
            end: len - 1,
        };
    }
    let Ok(end) = end_text.parse::<u64>() else {
        return One::Bad;
    };
    if start > end || len == 0 || start >= len {
        return One::Miss;
    }
    One::Hit {
        start,
        end: end.min(len - 1),
    }
}
